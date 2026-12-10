use std::collections::HashMap;
use std::sync::LazyLock;

use anyhow::{Context, Result, anyhow, bail};
use regex::Regex;

pub fn set(content: &str, document: Option<&str>, key: &str, value: &str) -> Result<String> {
    let path = parse_path(key)?;
    let value = NewValue::parse(value).with_context(|| format!("value for {key}"))?;
    let mut text = content.to_string();
    for _ in 0..=path.len() {
        let plan = {
            let parsed = select(&text, document)?;
            parsed.plan(&path, &value, key)?
        };
        match plan {
            Plan::Expand(edits) => text = apply(&text, edits),
            Plan::Done(edits) => {
                let updated = apply(&text, edits);
                verify(&updated, document, key, &path, &value).with_context(|| format!("cannot set {key}"))?;
                return Ok(updated);
            }
        }
    }
    bail!("cannot set {key}: it sits in nested flow collections that could not be expanded")
}

pub fn get(content: &str, document: Option<&str>, key: &str) -> Option<String> {
    let path = parse_path(key).ok()?;
    let parsed = select(content, document).ok()?;
    let node = parsed.find(&path)?;
    parsed.value(node)
}

pub fn documents(content: &str) -> Vec<&str> {
    split(content)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(lines, _)| Some(&content[lines.first()?.0..lines.last()?.1]))
        .filter(|document| document.lines().any(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#')))
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Segment {
    Key(String),
    Index(usize),
    Select(String, String),
    Append,
}

fn parse_path(key: &str) -> Result<Vec<Segment>> {
    let mut segments = Vec::new();
    let mut rest = key.trim();
    if rest.is_empty() {
        bail!("the key is empty");
    }
    loop {
        if let Some(inner) = rest.strip_prefix('[') {
            let close = inner.find(']').ok_or_else(|| anyhow!("key {key} has an unclosed ["))?;
            segments.push(bracket(&inner[..close]).with_context(|| format!("key {key}"))?);
            rest = &inner[close + 1..];
        } else if let Some(inner) = rest.strip_prefix('"') {
            let close = inner.find('"').ok_or_else(|| anyhow!("key {key} has an unclosed quote"))?;
            segments.push(Segment::Key(inner[..close].to_string()));
            rest = &inner[close + 1..];
        } else {
            let end = rest.find(['.', '[']).unwrap_or(rest.len());
            if end == 0 {
                bail!("key {key} has an empty part");
            }
            segments.push(Segment::Key(rest[..end].to_string()));
            rest = &rest[end..];
        }
        if rest.is_empty() {
            break;
        }
        if let Some(after) = rest.strip_prefix('.') {
            if after.is_empty() || after.starts_with('[') {
                bail!("key {key} has an empty part");
            }
            rest = after;
        } else if !rest.starts_with('[') {
            bail!("key {key} is not valid near {rest}");
        }
    }
    if segments.iter().rev().skip(1).any(|segment| *segment == Segment::Append) {
        bail!("[+] must be the last part of key {key}");
    }
    Ok(segments)
}

fn bracket(inner: &str) -> Result<Segment> {
    let inner = inner.trim();
    if inner == "+" {
        return Ok(Segment::Append);
    }
    if let Ok(index) = inner.parse::<usize>() {
        return Ok(Segment::Index(index));
    }
    let (field, value) = inner.split_once('=').ok_or_else(|| anyhow!("[{inner}] is not an index, [+] or [field=value]"))?;
    let field = field.trim();
    if field.is_empty() {
        bail!("[{inner}] has no field name");
    }
    let value = value.trim().trim_matches(|character| character == '"' || character == '\'');
    Ok(Segment::Select(field.to_string(), value.to_string()))
}

fn display(path: &[Segment]) -> String {
    let mut text = String::new();
    for segment in path {
        match segment {
            Segment::Key(key) => {
                if !text.is_empty() {
                    text.push('.');
                }
                if key.contains(['.', '[', ']']) {
                    text.push_str(&format!("\"{key}\""));
                } else {
                    text.push_str(key);
                }
            }
            Segment::Index(index) => text.push_str(&format!("[{index}]")),
            Segment::Select(field, value) => text.push_str(&format!("[{field}={value}]")),
            Segment::Append => text.push_str("[+]"),
        }
    }
    if text.is_empty() { "the document".into() } else { text }
}

type Lines = Vec<(usize, usize)>;

fn line_spans(text: &str) -> Lines {
    let mut spans = Vec::new();
    let mut start = if text.starts_with('\u{feff}') { '\u{feff}'.len_utf8() } else { 0 };
    while start <= text.len() {
        let end = text[start..].find('\n').map(|offset| start + offset);
        let stop = end.unwrap_or(text.len());
        let trimmed = if stop > start && text.as_bytes()[stop - 1] == b'\r' { stop - 1 } else { stop };
        if end.is_none() && start == text.len() {
            break;
        }
        spans.push((start, trimmed));
        match end {
            Some(end) => start = end + 1,
            None => break,
        }
    }
    spans
}

fn marker(line: &str) -> Option<&str> {
    ["---", "..."].into_iter().find_map(|mark| {
        let rest = line.strip_prefix(mark)?;
        (rest.is_empty() || rest.starts_with([' ', '\t'])).then(|| rest.trim_start())
    })
}

fn split(text: &str) -> Result<Vec<(Lines, usize)>> {
    let mut documents = Vec::new();
    let mut current = Vec::new();
    let mut first = 0;
    for (number, (start, end)) in line_spans(text).into_iter().enumerate() {
        let line = &text[start..end];
        if let Some(rest) = marker(line) {
            if !rest.is_empty() && !rest.starts_with('#') {
                bail!("line {}: content after a document marker is not supported", number + 1);
            }
            documents.push((std::mem::take(&mut current), first));
            first = number + 1;
        } else if current.is_empty() && line.starts_with('%') {
            first = number + 1;
        } else {
            current.push((start, end));
        }
    }
    documents.push((current, first));
    Ok(documents)
}

fn select<'a>(text: &'a str, selector: Option<&str>) -> Result<Document<'a>> {
    let mut parsed = Vec::new();
    let mut failures = Vec::new();
    for (lines, first) in split(text)? {
        match Document::parse(text, lines, first) {
            Ok(document) if document.root.is_some() => parsed.push(document),
            Ok(_) => {}
            Err(error) => failures.push(error),
        }
    }
    let Some(selector) = selector else {
        if let Some(error) = failures.into_iter().next() {
            return Err(error);
        }
        return match parsed.len() {
            1 => Ok(parsed.remove(0)),
            0 => bail!("the file has no YAML document"),
            count => bail!("the file has {count} YAML documents; name one as Kind/name"),
        };
    };
    let (kind, name) = selector.split_once('/').ok_or_else(|| anyhow!("document {selector} is not written as Kind/name"))?;
    let mut matching: Vec<Document> = parsed
        .into_iter()
        .filter(|document| {
            document.text_at(&[Segment::Key("kind".into())]).as_deref() == Some(kind)
                && document.text_at(&[Segment::Key("metadata".into()), Segment::Key("name".into())]).as_deref() == Some(name)
        })
        .collect();
    match matching.len() {
        1 => Ok(matching.remove(0)),
        0 => match failures.into_iter().next() {
            Some(error) => Err(error.context(format!("no readable {selector} document in the file"))),
            None => bail!("the file has no {selector} document"),
        },
        count => bail!("{count} documents in the file match {selector}"),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Style {
    Plain,
    Single,
    Double,
    Literal,
    Folded,
}

#[derive(Debug)]
enum Kind {
    Map(Vec<Entry>),
    Seq(Vec<Item>),
    Scalar(Style),
    Alias(Option<usize>),
    Empty,
}

#[derive(Debug)]
struct Entry {
    key: String,
    merge: bool,
    column: usize,
    key_start: usize,
    key_end: usize,
    colon_end: usize,
    value: usize,
}

#[derive(Debug)]
struct Item {
    column: usize,
    dash_end: usize,
    value: usize,
}

#[derive(Debug)]
struct Node {
    kind: Kind,
    anchor: bool,
    tagged: bool,
    flow: bool,
    props: usize,
    start: usize,
    end: usize,
    indent: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    Value,
    Fresh,
}

#[derive(Default)]
struct Props {
    start: Option<usize>,
    anchor: Option<String>,
    tagged: bool,
}

struct KeyInfo {
    text: String,
    merge: bool,
    start: usize,
    end: usize,
    colon_end: usize,
}

#[derive(Clone, Copy)]
enum Holder {
    Root,
    Entry { colon_end: usize, column: usize },
    Item { dash_end: usize, column: usize },
}

#[derive(Clone, Copy)]
struct Layout {
    step: usize,
    sequence: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Block {
    Map(Vec<(String, Block)>),
    Seq(Vec<Block>),
    Leaf(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum NewValue {
    Scalar { text: String, explicit: bool },
    Raw(String),
    Block(Block),
}

enum Plan {
    Expand(Vec<Edit>),
    Done(Vec<Edit>),
}

struct Edit {
    start: usize,
    end: usize,
    text: String,
}

impl Edit {
    fn new(start: usize, end: usize, text: impl Into<String>) -> Edit {
        Edit { start, end, text: text.into() }
    }
}

fn apply(text: &str, mut edits: Vec<Edit>) -> String {
    edits.sort_by(|a, b| b.start.cmp(&a.start).then(b.end.cmp(&a.end)));
    let mut updated = text.to_string();
    for edit in edits {
        updated.replace_range(edit.start..edit.end, &edit.text);
    }
    updated
}

fn verify(text: &str, document: Option<&str>, key: &str, path: &[Segment], value: &NewValue) -> Result<()> {
    if let Err(error) = serde_saphyr::from_multiple::<serde::de::IgnoredAny>(text) {
        let message = error.to_string();
        bail!("the edit would leave invalid YAML: {}", message.lines().next().unwrap_or_default());
    }
    if let NewValue::Scalar { text: wanted, .. } = value
        && path.last() != Some(&Segment::Append)
    {
        let found = get(text, document, key);
        let null = found.is_none() && is_null(wanted);
        if found.as_deref() != Some(wanted.as_str()) && !null {
            bail!("the edited file does not read back {wanted}");
        }
    }
    Ok(())
}

impl NewValue {
    fn parse(value: &str) -> Result<NewValue> {
        if value.trim().is_empty() {
            bail!("the value is empty");
        }
        let lines = line_spans(value);
        if lines.iter().any(|&(start, end)| marker(&value[start..end]).is_some()) {
            bail!("the value must be a single YAML document");
        }
        let parsed = Document::parse(value, lines, 0)?;
        let root = parsed.root.ok_or_else(|| anyhow!("the value is empty"))?;
        if parsed.nodes.iter().any(|node| node.anchor || node.tagged || matches!(node.kind, Kind::Alias(_))) {
            bail!("anchors, aliases and tags are not supported in values");
        }
        let node = &parsed.nodes[root];
        Ok(match &node.kind {
            Kind::Map(entries) if entries.is_empty() => NewValue::Raw("{}".into()),
            Kind::Seq(items) if items.is_empty() => NewValue::Raw("[]".into()),
            Kind::Map(_) | Kind::Seq(_) => NewValue::Block(parsed.block_of(root)?),
            Kind::Scalar(Style::Plain) => NewValue::Scalar { text: fold(&value[node.start..node.end]), explicit: false },
            Kind::Scalar(Style::Single | Style::Double) => NewValue::Scalar { text: parsed.scalar(root).unwrap_or_default(), explicit: true },
            Kind::Scalar(_) => bail!("block scalars (| or >) are not supported in values"),
            Kind::Empty | Kind::Alias(_) => bail!("the value is empty"),
        })
    }

    fn token(&self, flow: bool) -> Option<String> {
        match self {
            NewValue::Scalar { text, explicit } => Some(format_scalar(text, *explicit, None, flow)),
            NewValue::Raw(raw) => Some(raw.clone()),
            NewValue::Block(_) => None,
        }
    }

    fn leaf(&self) -> Block {
        match self {
            NewValue::Block(block) => block.clone(),
            other => Block::Leaf(other.token(false).unwrap_or_default()),
        }
    }
}

fn nest(segments: &[Segment], leaf: Block) -> Result<Block> {
    let Some((first, rest)) = segments.split_first() else {
        return Ok(leaf);
    };
    let child = nest(rest, leaf)?;
    match first {
        Segment::Key(name) => Ok(Block::Map(vec![(format_key(name), child)])),
        Segment::Append => Ok(Block::Seq(vec![child])),
        other => bail!("cannot create {} because the list does not exist", display(std::slice::from_ref(other))),
    }
}

fn emit_lines(block: &Block, indent: usize, layout: Layout) -> Vec<String> {
    let mut lines = Vec::new();
    emit(block, indent, layout, &mut lines);
    lines
}

fn inline(block: &Block) -> Option<String> {
    match block {
        Block::Leaf(text) => Some(text.clone()),
        Block::Map(entries) if entries.is_empty() => Some("{}".into()),
        Block::Seq(items) if items.is_empty() => Some("[]".into()),
        _ => None,
    }
}

fn emit(block: &Block, indent: usize, layout: Layout, lines: &mut Vec<String>) {
    let pad = " ".repeat(indent);
    match block {
        Block::Map(entries) => {
            for (key, child) in entries {
                match inline(child) {
                    Some(text) if text.is_empty() => lines.push(format!("{pad}{key}:")),
                    Some(text) => lines.push(format!("{pad}{key}: {text}")),
                    None => {
                        lines.push(format!("{pad}{key}:"));
                        let offset = if matches!(child, Block::Seq(_)) { layout.sequence } else { layout.step };
                        emit(child, indent + offset, layout, lines);
                    }
                }
            }
        }
        Block::Seq(items) => {
            for item in items {
                match inline(item) {
                    Some(text) if text.is_empty() => lines.push(format!("{pad}-")),
                    Some(text) => lines.push(format!("{pad}- {text}")),
                    None => {
                        for (index, line) in emit_lines(item, 0, layout).into_iter().enumerate() {
                            lines.push(if index == 0 { format!("{pad}- {line}") } else { format!("{pad}  {line}") });
                        }
                    }
                }
            }
        }
        Block::Leaf(text) => lines.push(format!("{pad}{text}")),
    }
}

static NON_STRING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?x)^(?:
        ~|null|Null|NULL
        |y|Y|yes|Yes|YES|n|N|no|No|NO|true|True|TRUE|false|False|FALSE|on|On|ON|off|Off|OFF
        |[-+]?[0-9][0-9_]*
        |0o[0-7_]+|[-+]?0b[01_]+|[-+]?0x[0-9a-fA-F_]+
        |[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+(?:\.[0-9_]*)?
        |[-+]?(?:[0-9][0-9_]*)?\.[0-9_]*(?:[eE][-+]?[0-9]+)?
        |[-+]?[0-9][0-9_]*[eE][-+]?[0-9]+
        |[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN)
        |[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}(?:[Tt\ ].*)?
        |=|<<
        )$",
    )
    .expect("valid regex")
});

fn non_string(text: &str) -> bool {
    text.is_empty() || NON_STRING.is_match(text)
}

fn is_null(text: &str) -> bool {
    matches!(text, "" | "~" | "null" | "Null" | "NULL")
}

fn plain_ok(text: &str, flow: bool) -> bool {
    let Some(first) = text.chars().next() else {
        return false;
    };
    let second = text.chars().nth(1);
    let indicator_start = "-?:,[]{}#&*!|>'\"%@`".contains(first);
    let safe_indicator = matches!(first, '-' | '?' | ':') && second.is_some_and(|next| !next.is_whitespace() && !(flow && ",[]{}".contains(next)));
    text.trim() == text
        && !text.chars().any(|character| character.is_control())
        && (!indicator_start || safe_indicator)
        && !text.contains(": ")
        && !text.contains(" #")
        && !text.ends_with(':')
        && !text.starts_with("---")
        && !text.starts_with("...")
        && !(flow && text.contains([',', '[', ']', '{', '}']))
}

fn double(text: &str) -> String {
    let mut quoted = String::from("\"");
    for character in text.chars() {
        match character {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            '\n' => quoted.push_str("\\n"),
            '\t' => quoted.push_str("\\t"),
            '\r' => quoted.push_str("\\r"),
            other if other.is_control() => quoted.push_str(&format!("\\u{:04X}", other as u32)),
            other => quoted.push(other),
        }
    }
    quoted.push('"');
    quoted
}

fn single(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

fn format_scalar(text: &str, explicit: bool, old: Option<(Style, &str)>, flow: bool) -> String {
    let old_string = match old {
        Some((Style::Plain, raw)) => raw.contains('\n') || !non_string(raw.trim()),
        Some(_) => true,
        None => false,
    };
    let string = explicit || old_string;
    match old.map(|(style, _)| style) {
        Some(Style::Single) if !text.chars().any(|character| character.is_control()) => single(text),
        Some(Style::Single | Style::Double) => double(text),
        _ if plain_ok(text, flow) && !(string && non_string(text)) => text.to_string(),
        _ => double(text),
    }
}

fn format_key(name: &str) -> String {
    if plain_ok(name, false) && !non_string(name) { name.to_string() } else { double(name) }
}

fn fold(raw: &str) -> String {
    if !raw.contains('\n') {
        return raw.to_string();
    }
    let lines: Vec<&str> = raw.split('\n').map(|line| line.trim_end_matches('\r')).collect();
    let mut folded = String::new();
    let mut breaks = 0;
    for (index, line) in lines.iter().enumerate() {
        let piece = match index {
            0 => line.trim_end(),
            _ if index + 1 == lines.len() => line.trim_start(),
            _ => line.trim(),
        };
        if index > 0 {
            if piece.is_empty() && index + 1 != lines.len() {
                breaks += 1;
                continue;
            }
            if breaks > 0 {
                folded.push_str(&"\n".repeat(breaks));
                breaks = 0;
            } else {
                folded.push(' ');
            }
        }
        folded.push_str(piece);
    }
    folded
}

fn hex_char(chars: &mut std::iter::Peekable<std::str::Chars>, digits: usize) -> Option<char> {
    let code: String = (0..digits).filter_map(|_| chars.next()).collect();
    u32::from_str_radix(&code, 16).ok().and_then(char::from_u32)
}

fn decode_double(inner: &str) -> String {
    let mut decoded = String::new();
    let mut chars = inner.chars().peekable();
    while let Some(character) = chars.next() {
        match character {
            '\\' => match chars.next() {
                Some('n') => decoded.push('\n'),
                Some('t') | Some('\t') => decoded.push('\t'),
                Some('r') => decoded.push('\r'),
                Some('0') => decoded.push('\0'),
                Some('a') => decoded.push('\u{7}'),
                Some('b') => decoded.push('\u{8}'),
                Some('e') => decoded.push('\u{1b}'),
                Some('f') => decoded.push('\u{c}'),
                Some('v') => decoded.push('\u{b}'),
                Some('N') => decoded.push('\u{85}'),
                Some('_') => decoded.push('\u{a0}'),
                Some('L') => decoded.push('\u{2028}'),
                Some('P') => decoded.push('\u{2029}'),
                Some('x') => decoded.extend(hex_char(&mut chars, 2)),
                Some('u') => decoded.extend(hex_char(&mut chars, 4)),
                Some('U') => decoded.extend(hex_char(&mut chars, 8)),
                Some('\r') | Some('\n') => {
                    while chars.peek().is_some_and(|next| matches!(next, '\n' | ' ' | '\t')) {
                        chars.next();
                    }
                }
                Some(other) => decoded.push(other),
                None => decoded.push('\\'),
            },
            '\r' | '\n' => {
                while decoded.ends_with([' ', '\t']) {
                    decoded.pop();
                }
                let mut breaks = 0;
                loop {
                    while chars.peek().is_some_and(|next| matches!(next, ' ' | '\t' | '\r')) {
                        chars.next();
                    }
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                        breaks += 1;
                    } else {
                        break;
                    }
                }
                if breaks == 0 {
                    decoded.push(' ');
                } else {
                    decoded.push_str(&"\n".repeat(breaks));
                }
            }
            other => decoded.push(other),
        }
    }
    decoded
}

fn decode_single(inner: &str) -> String {
    fold(inner).replace("''", "'")
}

fn fold_block(lines: &[&str]) -> String {
    let mut folded = String::new();
    let mut breaks = 0;
    let mut started = false;
    for line in lines {
        if line.is_empty() {
            breaks += 1;
            continue;
        }
        if started {
            if breaks > 0 {
                folded.push_str(&"\n".repeat(breaks));
            } else {
                folded.push(' ');
            }
        }
        folded.push_str(line);
        breaks = 0;
        started = true;
    }
    folded
}

fn closing_on_line(rest: &str, quote: u8) -> Option<usize> {
    let bytes = rest.as_bytes();
    let mut index = 1;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' if quote == b'"' => index += 2,
            byte if byte == quote => {
                if quote == b'\'' && bytes.get(index + 1) == Some(&b'\'') {
                    index += 2;
                    continue;
                }
                return Some(index);
            }
            _ => index += 1,
        }
    }
    None
}

fn plain_key_end(rest: &str) -> Option<usize> {
    let bytes = rest.as_bytes();
    for (index, &byte) in bytes.iter().enumerate() {
        match byte {
            b'#' if index > 0 && matches!(bytes[index - 1], b' ' | b'\t') => return None,
            b':' if matches!(bytes.get(index + 1), None | Some(b' ') | Some(b'\t')) => return (index > 0).then_some(index),
            _ => {}
        }
    }
    None
}

struct Document<'a> {
    text: &'a str,
    lines: Lines,
    first_line: usize,
    newline: &'static str,
    nodes: Vec<Node>,
    anchors: HashMap<String, usize>,
    root: Option<usize>,
}

impl<'a> Document<'a> {
    fn parse(text: &'a str, lines: Lines, first_line: usize) -> Result<Document<'a>> {
        let newline = if text.contains("\r\n") { "\r\n" } else { "\n" };
        let mut document = Document { text, lines, first_line, newline, nodes: Vec::new(), anchors: HashMap::new(), root: None };
        document.root = document.parse_root()?;
        Ok(document)
    }

    fn parse_root(&mut self) -> Result<Option<usize>> {
        let Some(first) = self.next_content(0) else {
            return Ok(None);
        };
        let start = self.content_start(first);
        let (root, next) = self.node(first, start, -1, Place::Fresh, start)?;
        if let Some(extra) = self.next_content(next) {
            bail!("line {}: unexpected content", self.number(extra));
        }
        Ok(Some(root))
    }

    fn line(&self, index: usize) -> &'a str {
        &self.text[self.lines[index].0..self.lines[index].1]
    }

    fn indent(&self, index: usize) -> usize {
        let line = self.line(index);
        line.len() - line.trim_start_matches(' ').len()
    }

    fn content_start(&self, index: usize) -> usize {
        self.lines[index].0 + self.indent(index)
    }

    fn blank(&self, index: usize) -> bool {
        self.line(index).trim().is_empty()
    }

    fn skippable(&self, index: usize) -> bool {
        let trimmed = self.line(index).trim_start();
        trimmed.is_empty() || trimmed.starts_with('#')
    }

    fn next_content(&self, from: usize) -> Option<usize> {
        (from..self.lines.len()).find(|&index| !self.skippable(index))
    }

    fn number(&self, index: usize) -> usize {
        self.first_line + index + 1
    }

    fn line_of(&self, offset: usize) -> usize {
        match self.lines.binary_search_by(|line| line.0.cmp(&offset)) {
            Ok(index) => index,
            Err(index) => index.saturating_sub(1),
        }
    }

    fn rest(&self, line: usize, offset: usize) -> &'a str {
        &self.text[offset..self.lines[line].1]
    }

    fn skip_blank(&self, line: usize, offset: usize) -> usize {
        let rest = self.rest(line, offset);
        offset + rest.len() - rest.trim_start_matches([' ', '\t']).len()
    }

    fn dash(&self, line: usize, offset: usize) -> bool {
        let rest = self.rest(line, offset);
        rest == "-" || rest.starts_with("- ") || rest.starts_with("-\t")
    }

    fn expect_end(&self, line: usize, offset: usize) -> Result<()> {
        let tail = self.rest(line, offset).trim_start();
        if tail.is_empty() || tail.starts_with('#') {
            return Ok(());
        }
        bail!("line {}: unexpected text after a value", self.number(line))
    }

    fn push(&mut self, kind: Kind, start: usize, end: usize, indent: usize, flow: bool) -> usize {
        self.nodes.push(Node { kind, anchor: false, tagged: false, flow, props: start, start, end, indent });
        self.nodes.len() - 1
    }

    fn attach(&mut self, id: usize, props: Props) {
        let node = &mut self.nodes[id];
        if let Some(start) = props.start {
            node.props = node.props.min(start);
        }
        node.tagged |= props.tagged;
        if let Some(name) = props.anchor {
            node.anchor = true;
            self.anchors.insert(name, id);
        }
    }

    fn properties(&self, line: usize, pos: usize) -> (Props, usize) {
        let end = self.lines[line].1;
        let mut props = Props::default();
        let mut cursor = pos;
        loop {
            let rest = &self.text[cursor..end];
            let token = &rest[..rest.find([' ', '\t']).unwrap_or(rest.len())];
            if let Some(name) = token.strip_prefix('&').filter(|name| !name.is_empty()) {
                props.anchor = Some(name.to_string());
            } else if token.starts_with('!') && token != "!!merge" {
                props.tagged = true;
            } else {
                break;
            }
            props.start.get_or_insert(cursor);
            cursor = self.skip_blank(line, cursor + token.len());
        }
        (props, cursor)
    }

    fn node(&mut self, line: usize, pos: usize, parent: isize, place: Place, head: usize) -> Result<(usize, usize)> {
        let (props, pos) = self.properties(line, pos);
        let rest = self.rest(line, pos);
        if rest.is_empty() || rest.starts_with('#') {
            return self.below(line, parent, place, head, props);
        }
        let fresh = place == Place::Fresh;
        let (id, next) = if fresh && self.dash(line, pos) {
            self.sequence(line, pos)?
        } else if fresh && (rest == "?" || rest.starts_with("? ")) {
            bail!("line {}: explicit keys (?) are not supported", self.number(line))
        } else if fresh && self.key_at(line, pos).is_some() {
            self.mapping(line, pos)?
        } else {
            match rest.as_bytes()[0] {
                b'*' => self.alias(line, pos)?,
                b'"' | b'\'' => self.quoted(line, pos)?,
                b'|' | b'>' => self.block_scalar(line, pos, parent)?,
                b'{' | b'[' => self.flow_root(pos)?,
                _ => self.plain(line, pos, parent),
            }
        };
        self.attach(id, props);
        Ok((id, next))
    }

    fn below(&mut self, line: usize, parent: isize, place: Place, head: usize, props: Props) -> Result<(usize, usize)> {
        if let Some(next) = self.next_content(line + 1) {
            let column = self.indent(next);
            let start = self.content_start(next);
            let nested = column as isize > parent || (place == Place::Value && column as isize == parent && self.dash(next, start));
            if nested {
                let (id, after) = self.node(next, start, parent, Place::Fresh, head)?;
                self.attach(id, props);
                return Ok((id, after));
            }
        }
        let id = self.push(Kind::Empty, head, head, 0, false);
        self.attach(id, props);
        Ok((id, line + 1))
    }

    fn key_at(&self, line: usize, pos: usize) -> Option<KeyInfo> {
        let end = self.lines[line].1;
        let mut start = pos;
        let mut merge_tag = false;
        if let Some(after) = self.text[pos..end].strip_prefix("!!merge")
            && after.starts_with([' ', '\t'])
        {
            merge_tag = true;
            start = self.skip_blank(line, pos + "!!merge".len());
        }
        let rest = &self.text[start..end];
        let (text, plain, key_end) = match rest.as_bytes().first()? {
            b'"' => {
                let close = closing_on_line(rest, b'"')?;
                (decode_double(&rest[1..close]), false, start + close + 1)
            }
            b'\'' => {
                let close = closing_on_line(rest, b'\'')?;
                (decode_single(&rest[1..close]), false, start + close + 1)
            }
            byte if b"[]{}#&*!|>%@`,".contains(byte) => return None,
            _ => {
                let colon = plain_key_end(rest)?;
                let key = rest[..colon].trim_end();
                (key.to_string(), true, start + key.len())
            }
        };
        let after = &self.text[key_end..end];
        let spaces = after.len() - after.trim_start_matches([' ', '\t']).len();
        let tail = after[spaces..].strip_prefix(':')?;
        if !(tail.is_empty() || tail.starts_with([' ', '\t'])) {
            return None;
        }
        let merge = merge_tag || (plain && text == "<<");
        Some(KeyInfo { text, merge, start, end: key_end, colon_end: key_end + spaces + 1 })
    }

    fn mapping(&mut self, line: usize, pos: usize) -> Result<(usize, usize)> {
        let column = pos - self.lines[line].0;
        let mut entries = Vec::new();
        let (mut line, mut pos) = (line, pos);
        loop {
            let key = self.key_at(line, pos).ok_or_else(|| anyhow!("line {}: expected a key", self.number(line)))?;
            let value_start = self.skip_blank(line, key.colon_end);
            let (value, after) = self.node(line, value_start, column as isize, Place::Value, key.colon_end)?;
            entries.push(Entry { key: key.text, merge: key.merge, column, key_start: key.start, key_end: key.end, colon_end: key.colon_end, value });
            match self.next_content(after) {
                Some(next) if self.indent(next) == column => {
                    let start = self.content_start(next);
                    if self.dash(next, start) {
                        bail!("line {}: a list item where a key was expected", self.number(next));
                    }
                    line = next;
                    pos = start;
                }
                Some(next) if self.indent(next) > column => bail!("line {}: unexpected indentation", self.number(next)),
                _ => {
                    let start = entries.first().map(|entry| entry.key_start).unwrap_or(pos);
                    let end = entries.last().map(|entry| self.nodes[entry.value].end.max(entry.colon_end)).unwrap_or(pos);
                    return Ok((self.push(Kind::Map(entries), start, end, column, false), after));
                }
            }
        }
    }

    fn sequence(&mut self, line: usize, pos: usize) -> Result<(usize, usize)> {
        let column = pos - self.lines[line].0;
        let start = pos;
        let mut items = Vec::new();
        let (mut line, mut pos) = (line, pos);
        loop {
            let dash_end = pos + 1;
            let content = self.skip_blank(line, dash_end);
            let (value, after) = self.node(line, content, column as isize, Place::Fresh, dash_end)?;
            items.push(Item { column, dash_end, value });
            match self.next_content(after) {
                Some(next) if self.indent(next) == column && self.dash(next, self.content_start(next)) => {
                    line = next;
                    pos = self.content_start(next);
                }
                Some(next) if self.indent(next) > column => bail!("line {}: unexpected indentation", self.number(next)),
                _ => {
                    let end = items.last().map(|item| self.nodes[item.value].end.max(item.dash_end)).unwrap_or(pos);
                    return Ok((self.push(Kind::Seq(items), start, end, column, false), after));
                }
            }
        }
    }

    fn alias(&mut self, line: usize, pos: usize) -> Result<(usize, usize)> {
        let rest = self.rest(line, pos);
        let length = rest.find([' ', '\t']).unwrap_or(rest.len());
        let target = self.anchors.get(&rest[1..length]).copied();
        self.expect_end(line, pos + length)?;
        Ok((self.push(Kind::Alias(target), pos, pos + length, 0, false), line + 1))
    }

    fn closing(&self, pos: usize, quote: u8) -> Result<usize> {
        let bytes = self.text.as_bytes();
        let limit = self.limit();
        let mut index = pos + 1;
        while index < limit {
            match bytes[index] {
                b'\\' if quote == b'"' => index += 2,
                byte if byte == quote => {
                    if quote == b'\'' && bytes.get(index + 1) == Some(&b'\'') {
                        index += 2;
                        continue;
                    }
                    return Ok(index);
                }
                _ => index += 1,
            }
        }
        bail!("line {}: unterminated quoted value", self.number(self.line_of(pos)))
    }

    fn quoted(&mut self, _line: usize, pos: usize) -> Result<(usize, usize)> {
        let quote = self.text.as_bytes()[pos];
        let close = self.closing(pos, quote)?;
        let last = self.line_of(close);
        self.expect_end(last, close + 1)?;
        let style = if quote == b'"' { Style::Double } else { Style::Single };
        Ok((self.push(Kind::Scalar(style), pos, close + 1, 0, false), last + 1))
    }

    fn block_scalar(&mut self, line: usize, pos: usize, parent: isize) -> Result<(usize, usize)> {
        let header = self.rest(line, pos).as_bytes();
        let mut length = 1;
        while length < header.len() && length <= 2 && matches!(header[length], b'+' | b'-' | b'1'..=b'9') {
            length += 1;
        }
        self.expect_end(line, pos + length)?;
        let mut content_indent = None;
        let mut last = None;
        let mut index = line + 1;
        while index < self.lines.len() {
            if self.blank(index) {
                index += 1;
                continue;
            }
            let indent = self.indent(index);
            if indent as isize <= parent || indent < *content_indent.get_or_insert(indent) {
                break;
            }
            last = Some(index);
            index += 1;
        }
        let style = if header[0] == b'|' { Style::Literal } else { Style::Folded };
        let end = last.map(|last| self.lines[last].1).unwrap_or(pos + length);
        let next = last.map(|last| last + 1).unwrap_or(line + 1);
        Ok((self.push(Kind::Scalar(style), pos, end, 0, false), next))
    }

    fn plain_end(&self, line: usize, pos: usize) -> (usize, bool) {
        let rest = self.rest(line, pos);
        let bytes = rest.as_bytes();
        let cut = (1..bytes.len()).find(|&index| bytes[index] == b'#' && matches!(bytes[index - 1], b' ' | b'\t'));
        let kept = &rest[..cut.unwrap_or(rest.len())];
        (pos + kept.trim_end().len(), cut.is_some())
    }

    fn plain(&mut self, line: usize, pos: usize, parent: isize) -> (usize, usize) {
        let (mut end, mut commented) = self.plain_end(line, pos);
        let mut last = line;
        let mut index = line + 1;
        while !commented && index < self.lines.len() {
            if self.blank(index) {
                index += 1;
                continue;
            }
            if self.line(index).trim_start().starts_with('#') || self.indent(index) as isize <= parent {
                break;
            }
            (end, commented) = self.plain_end(index, self.content_start(index));
            last = index;
            index += 1;
        }
        (self.push(Kind::Scalar(Style::Plain), pos, end, 0, false), last + 1)
    }

    fn limit(&self) -> usize {
        self.lines.last().map(|line| line.1).unwrap_or(0)
    }

    fn flow_byte(&self, offset: usize) -> u8 {
        if offset < self.limit() { self.text.as_bytes()[offset] } else { 0 }
    }

    fn flow_space(&self, mut offset: usize) -> usize {
        let bytes = self.text.as_bytes();
        let limit = self.limit();
        while offset < limit {
            match bytes[offset] {
                b' ' | b'\t' | b'\r' | b'\n' => offset += 1,
                b'#' => {
                    while offset < limit && bytes[offset] != b'\n' {
                        offset += 1;
                    }
                }
                _ => break,
            }
        }
        offset
    }

    fn flow_token_end(&self, mut offset: usize) -> usize {
        while !matches!(self.flow_byte(offset), 0 | b' ' | b'\t' | b'\r' | b'\n' | b',' | b'[' | b']' | b'{' | b'}') {
            offset += 1;
        }
        offset
    }

    fn flow_plain_end(&self, start: usize) -> usize {
        let mut offset = start;
        let mut end = start;
        loop {
            match self.flow_byte(offset) {
                0 | b',' | b'[' | b']' | b'{' | b'}' | b'\n' | b'\r' => break,
                b':' if matches!(self.flow_byte(offset + 1), 0 | b' ' | b'\t' | b'\n' | b'\r' | b',' | b']' | b'}') => break,
                b'#' if offset > start && matches!(self.flow_byte(offset - 1), b' ' | b'\t') => break,
                b' ' | b'\t' => offset += 1,
                _ => {
                    offset += 1;
                    end = offset;
                }
            }
        }
        end
    }

    fn flow_root(&mut self, pos: usize) -> Result<(usize, usize)> {
        let (id, end) = self.flow_node(pos)?;
        let last = self.line_of(end.saturating_sub(1));
        self.expect_end(last, end)?;
        Ok((id, last + 1))
    }

    fn flow_properties(&self, mut offset: usize) -> (Props, usize) {
        let mut props = Props::default();
        loop {
            offset = self.flow_space(offset);
            let byte = self.flow_byte(offset);
            if byte != b'&' && byte != b'!' {
                return (props, offset);
            }
            let end = self.flow_token_end(offset);
            if byte == b'&' {
                props.anchor = Some(self.text[offset + 1..end].to_string());
            } else {
                props.tagged = true;
            }
            props.start.get_or_insert(offset);
            offset = end;
        }
    }

    fn flow_node(&mut self, start: usize) -> Result<(usize, usize)> {
        let (props, start) = self.flow_properties(start);
        let (id, end) = match self.flow_byte(start) {
            b'{' => self.flow_map(start)?,
            b'[' => self.flow_seq(start)?,
            quote @ (b'"' | b'\'') => {
                let close = self.closing(start, quote)?;
                let style = if quote == b'"' { Style::Double } else { Style::Single };
                (self.push(Kind::Scalar(style), start, close + 1, 0, true), close + 1)
            }
            b'*' => {
                let end = self.flow_token_end(start);
                let target = self.anchors.get(&self.text[start + 1..end]).copied();
                (self.push(Kind::Alias(target), start, end, 0, true), end)
            }
            _ => {
                let end = self.flow_plain_end(start);
                let kind = if end == start { Kind::Empty } else { Kind::Scalar(Style::Plain) };
                (self.push(kind, start, end, 0, true), end)
            }
        };
        self.attach(id, props);
        Ok((id, end))
    }

    fn flow_key(&self, start: usize) -> Result<(String, usize, bool)> {
        match self.flow_byte(start) {
            quote @ (b'"' | b'\'') => {
                let close = self.closing(start, quote)?;
                let inner = &self.text[start + 1..close];
                let text = if quote == b'"' { decode_double(inner) } else { decode_single(inner) };
                Ok((text, close + 1, false))
            }
            _ => {
                let end = self.flow_plain_end(start);
                if end == start {
                    bail!("line {}: expected a key in a flow mapping", self.number(self.line_of(start)));
                }
                let raw = &self.text[start..end];
                Ok((fold(raw), end, raw == "<<"))
            }
        }
    }

    fn flow_map(&mut self, open: usize) -> Result<(usize, usize)> {
        let mut entries = Vec::new();
        let mut cursor = self.flow_space(open + 1);
        loop {
            match self.flow_byte(cursor) {
                b'}' => break,
                0 => bail!("line {}: unterminated flow mapping", self.number(self.line_of(open))),
                _ => {}
            }
            let (key, key_end, merge) = self.flow_key(cursor)?;
            let after_key = self.flow_space(key_end);
            let (value, value_end, colon_end) = if self.flow_byte(after_key) == b':' {
                let colon_end = after_key + 1;
                let next = self.flow_space(colon_end);
                if matches!(self.flow_byte(next), b',' | b'}') {
                    (self.push(Kind::Empty, colon_end, colon_end, 0, true), colon_end, colon_end)
                } else {
                    let (value, end) = self.flow_node(next)?;
                    (value, end, colon_end)
                }
            } else {
                (self.push(Kind::Empty, key_end, key_end, 0, true), key_end, key_end)
            };
            entries.push(Entry { key, merge, column: 0, key_start: cursor, key_end, colon_end, value });
            cursor = self.flow_space(value_end);
            match self.flow_byte(cursor) {
                b',' => cursor = self.flow_space(cursor + 1),
                b'}' => break,
                _ => bail!("line {}: expected , or }} in a flow mapping", self.number(self.line_of(cursor))),
            }
        }
        Ok((self.push(Kind::Map(entries), open, cursor + 1, 0, true), cursor + 1))
    }

    fn flow_seq(&mut self, open: usize) -> Result<(usize, usize)> {
        let mut items = Vec::new();
        let mut cursor = self.flow_space(open + 1);
        loop {
            match self.flow_byte(cursor) {
                b']' => break,
                0 => bail!("line {}: unterminated flow list", self.number(self.line_of(open))),
                _ => {}
            }
            let (value, end) = self.flow_node(cursor)?;
            let after = self.flow_space(end);
            if self.flow_byte(after) == b':' {
                bail!("line {}: key: value pairs inside flow lists are not supported", self.number(self.line_of(after)));
            }
            items.push(Item { column: 0, dash_end: cursor, value });
            cursor = after;
            match self.flow_byte(cursor) {
                b',' => cursor = self.flow_space(cursor + 1),
                b']' => break,
                _ => bail!("line {}: expected , or ] in a flow list", self.number(self.line_of(cursor))),
            }
        }
        Ok((self.push(Kind::Seq(items), open, cursor + 1, 0, true), cursor + 1))
    }

    fn resolve(&self, mut id: usize) -> Option<usize> {
        for _ in 0..32 {
            match self.nodes[id].kind {
                Kind::Alias(Some(target)) => id = target,
                Kind::Alias(None) => return None,
                _ => return Some(id),
            }
        }
        None
    }

    fn merge_sources(&self, id: usize) -> Vec<usize> {
        let Some(id) = self.resolve(id) else {
            return Vec::new();
        };
        match &self.nodes[id].kind {
            Kind::Map(_) => vec![id],
            Kind::Seq(items) => items
                .iter()
                .filter_map(|item| self.resolve(item.value))
                .filter(|&source| matches!(self.nodes[source].kind, Kind::Map(_)))
                .collect(),
            _ => Vec::new(),
        }
    }

    fn lookup(&self, map: usize, key: &str, depth: usize) -> Option<usize> {
        let Kind::Map(entries) = &self.nodes[map].kind else {
            return None;
        };
        if let Some(entry) = entries.iter().find(|entry| !entry.merge && entry.key == key) {
            return Some(entry.value);
        }
        if depth > 16 {
            return None;
        }
        entries
            .iter()
            .filter(|entry| entry.merge)
            .flat_map(|entry| self.merge_sources(entry.value))
            .find_map(|source| self.lookup(source, key, depth + 1))
    }

    fn field(&self, item: usize, field: &str) -> Option<String> {
        let item = self.resolve(item)?;
        let value = self.resolve(self.lookup(item, field, 0)?)?;
        self.scalar(value)
    }

    fn find(&self, path: &[Segment]) -> Option<usize> {
        let mut node = self.root?;
        for segment in path {
            node = self.resolve(node)?;
            node = match (segment, &self.nodes[node].kind) {
                (Segment::Key(key), Kind::Map(_)) => self.lookup(node, key, 0)?,
                (Segment::Index(index), Kind::Seq(items)) => items.get(*index)?.value,
                (Segment::Select(field, wanted), Kind::Seq(items)) => {
                    items.iter().map(|item| item.value).find(|&item| self.field(item, field).as_deref() == Some(wanted.as_str()))?
                }
                _ => return None,
            };
        }
        self.resolve(node)
    }

    fn text_at(&self, path: &[Segment]) -> Option<String> {
        self.find(path).and_then(|node| self.scalar(node))
    }

    fn scalar(&self, id: usize) -> Option<String> {
        let node = &self.nodes[id];
        let Kind::Scalar(style) = node.kind else {
            return None;
        };
        let raw = &self.text[node.start..node.end];
        match style {
            Style::Plain => Some(fold(raw)).filter(|text| !is_null(text)),
            Style::Single => Some(decode_single(&raw[1..raw.len() - 1])),
            Style::Double => Some(decode_double(&raw[1..raw.len() - 1])),
            Style::Literal | Style::Folded => Some(self.block_value(node, style)),
        }
    }

    fn block_value(&self, node: &Node, style: Style) -> String {
        let header_line = self.line_of(node.start);
        let header = self.rest(header_line, node.start);
        let indicators: String = header.chars().skip(1).take_while(|character| matches!(character, '+' | '-' | '1'..='9')).collect();
        let last = self.line_of(node.end);
        let lines: Vec<&str> = (header_line + 1..=last).filter(|&index| index > header_line).map(|index| self.line(index)).collect();
        let indent = lines.iter().find(|line| !line.trim().is_empty()).map(|line| line.len() - line.trim_start_matches(' ').len()).unwrap_or(0);
        let content: Vec<&str> = lines.iter().map(|line| line.get(indent..).unwrap_or("")).collect();
        if content.iter().all(|line| line.is_empty()) {
            return String::new();
        }
        let text = if style == Style::Literal { content.join("\n") } else { fold_block(&content) };
        if indicators.contains('-') { text } else { format!("{text}\n") }
    }

    fn block_text(&self, node: &Node) -> String {
        let first = self.line_of(node.start);
        let last = self.line_of(node.end);
        let column = node.start - self.lines[first].0;
        let mut lines = vec![self.text[node.start..self.lines[first].1].to_string()];
        for index in first + 1..=last {
            let line = self.line(index);
            let strip = column.min(line.len() - line.trim_start_matches(' ').len());
            lines.push(line[strip..].to_string());
        }
        lines.join("\n")
    }

    fn value(&self, id: usize) -> Option<String> {
        let id = self.resolve(id)?;
        let node = &self.nodes[id];
        match &node.kind {
            Kind::Scalar(_) => self.scalar(id),
            Kind::Map(_) | Kind::Seq(_) if node.flow => Some(self.text[node.start..node.end].to_string()),
            Kind::Map(_) | Kind::Seq(_) => Some(self.block_text(node)),
            Kind::Empty | Kind::Alias(_) => None,
        }
    }

    fn null(&self, id: usize) -> bool {
        match self.nodes[id].kind {
            Kind::Empty => true,
            Kind::Scalar(Style::Plain) => self.scalar(id).is_none(),
            _ => false,
        }
    }

    fn describe(&self, id: usize) -> &'static str {
        match self.nodes[id].kind {
            Kind::Map(_) => "a mapping",
            Kind::Seq(_) => "a list",
            Kind::Scalar(_) => "a single value",
            Kind::Alias(_) => "an alias",
            Kind::Empty => "empty",
        }
    }

    fn shared(&self, id: usize) -> bool {
        let node = &self.nodes[id];
        node.anchor || matches!(node.kind, Kind::Alias(_)) || matches!(&node.kind, Kind::Map(entries) if entries.iter().any(|entry| entry.merge))
    }

    fn children(&self, id: usize) -> Vec<usize> {
        match &self.nodes[id].kind {
            Kind::Map(entries) => entries.iter().map(|entry| entry.value).collect(),
            Kind::Seq(items) => items.iter().map(|item| item.value).collect(),
            _ => Vec::new(),
        }
    }

    fn anchored_below(&self, id: usize) -> bool {
        self.children(id).into_iter().any(|child| self.nodes[child].anchor || self.anchored_below(child))
    }

    fn layout(&self) -> Layout {
        let mut step = None;
        let mut sequence = None;
        for node in self.nodes.iter().filter(|node| !node.flow) {
            let Kind::Map(entries) = &node.kind else { continue };
            for entry in entries {
                let value = &self.nodes[entry.value];
                match value.kind {
                    _ if value.flow => {}
                    Kind::Map(_) if step.is_none() => step = value.indent.checked_sub(entry.column).filter(|offset| *offset > 0),
                    Kind::Seq(_) if sequence.is_none() => sequence = value.indent.checked_sub(entry.column),
                    _ => {}
                }
            }
        }
        let step = step.unwrap_or(2);
        Layout { step, sequence: sequence.unwrap_or(step) }
    }

    fn block_of(&self, id: usize) -> Result<Block> {
        let node = &self.nodes[id];
        if node.anchor {
            bail!("a value inside is shared through a YAML anchor");
        }
        Ok(match &node.kind {
            Kind::Map(entries) => Block::Map(
                entries
                    .iter()
                    .map(|entry| Ok((self.text[entry.key_start..entry.key_end].to_string(), self.block_of(entry.value)?)))
                    .collect::<Result<_>>()?,
            ),
            Kind::Seq(items) => Block::Seq(items.iter().map(|item| self.block_of(item.value)).collect::<Result<_>>()?),
            Kind::Empty => Block::Leaf(String::new()),
            Kind::Alias(_) => Block::Leaf(self.text[node.props..node.end].to_string()),
            Kind::Scalar(Style::Literal | Style::Folded) => bail!("block scalars (| or >) cannot be moved"),
            Kind::Scalar(_) => {
                let raw = &self.text[node.props..node.end];
                if raw.contains('\n') { Block::Leaf(double(&self.scalar(id).unwrap_or_default())) } else { Block::Leaf(raw.to_string()) }
            }
        })
    }

    fn plan(&self, path: &[Segment], value: &NewValue, key: &str) -> Result<Plan> {
        let mut node = self.root.ok_or_else(|| anyhow!("the document is empty"))?;
        let layout = self.layout();
        let shared = || anyhow!("{key} is shared through a YAML anchor, alias or merge key; edit it by hand");
        let mut holder = Holder::Root;
        let mut flow_root = None;
        let mut parent_flow = false;
        for (index, segment) in path.iter().enumerate() {
            if self.shared(node) {
                return Err(shared());
            }
            let current = &self.nodes[node];
            if current.flow && flow_root.is_none() {
                flow_root = Some((node, holder));
            }
            let here = Spot { node, holder, parent_flow, flow_root, layout };
            let remaining = &path[index..];
            let next = match (segment, &current.kind) {
                (Segment::Key(name), Kind::Map(entries)) => match entries.iter().find(|entry| entry.key == *name) {
                    Some(entry) => (entry.value, Holder::Entry { colon_end: entry.colon_end, column: entry.column }),
                    None => return self.extend(here, remaining, value),
                },
                (Segment::Index(position), Kind::Seq(items)) => {
                    let item = items.get(*position).ok_or_else(|| anyhow!("{} has no item {position}", display(&path[..index])))?;
                    (item.value, Holder::Item { dash_end: item.dash_end, column: item.column })
                }
                (Segment::Select(field, wanted), Kind::Seq(items)) => {
                    let item = items
                        .iter()
                        .find(|item| self.field(item.value, field).as_deref() == Some(wanted.as_str()))
                        .ok_or_else(|| anyhow!("{} has no item with {field}={wanted}", display(&path[..index])))?;
                    (item.value, Holder::Item { dash_end: item.dash_end, column: item.column })
                }
                (Segment::Append, Kind::Seq(_)) => return self.append(here, value),
                (Segment::Key(_) | Segment::Append, _) if self.null(node) => return self.create(here, remaining, value),
                _ => bail!("{} is {}, so {} cannot be set", display(&path[..index]), self.describe(node), display(remaining)),
            };
            parent_flow = current.flow;
            (node, holder) = next;
        }
        if self.shared(node) || self.anchored_below(node) {
            return Err(shared());
        }
        self.replace(Spot { node, holder, parent_flow, flow_root, layout }, value)
    }

    fn extend(&self, here: Spot, remaining: &[Segment], value: &NewValue) -> Result<Plan> {
        let node = &self.nodes[here.node];
        if node.flow {
            if self.children(here.node).is_empty() && !here.parent_flow {
                return self.create(here, remaining, value);
            }
            return self.expand(here);
        }
        let block = nest(remaining, value.leaf())?;
        let lines = emit_lines(&block, node.indent, here.layout);
        let last = self.line_of(node.end);
        Ok(Plan::Done(vec![Edit::new(self.lines[last].1, self.lines[last].1, format!("{}{}", self.newline, lines.join(self.newline)))]))
    }

    fn create(&self, here: Spot, remaining: &[Segment], value: &NewValue) -> Result<Plan> {
        if here.parent_flow {
            return self.expand(here);
        }
        if self.nodes[here.node].tagged {
            bail!("{} has an explicit YAML tag; edit it by hand", display(remaining));
        }
        let block = nest(remaining, value.leaf())?;
        Ok(Plan::Done(self.replace_with_block(here, &block)))
    }

    fn append(&self, here: Spot, value: &NewValue) -> Result<Plan> {
        let node = &self.nodes[here.node];
        let Kind::Seq(items) = &node.kind else {
            bail!("only lists can be appended to");
        };
        if node.flow {
            if let Some(token) = value.token(true) {
                let edit = match items.last() {
                    Some(item) => Edit::new(self.nodes[item.value].end, self.nodes[item.value].end, format!(", {token}")),
                    None => Edit::new(node.start + 1, node.start + 1, token),
                };
                return Ok(Plan::Done(vec![edit]));
            }
            if items.is_empty() && !here.parent_flow {
                return self.create(here, &[Segment::Append], value);
            }
            return self.expand(here);
        }
        let lines = emit_lines(&Block::Seq(vec![value.leaf()]), node.indent, here.layout);
        let last = self.line_of(node.end);
        Ok(Plan::Done(vec![Edit::new(self.lines[last].1, self.lines[last].1, format!("{}{}", self.newline, lines.join(self.newline)))]))
    }

    fn expand(&self, here: Spot) -> Result<Plan> {
        let (id, holder) = here.flow_root.ok_or_else(|| anyhow!("no flow collection to expand"))?;
        let block = self.block_of(id)?;
        if inline(&block).is_some() {
            bail!("an empty flow collection cannot be expanded");
        }
        Ok(Plan::Expand(self.replace_with_block(Spot { node: id, holder, ..here }, &block)))
    }

    fn replace(&self, here: Spot, value: &NewValue) -> Result<Plan> {
        let node = &self.nodes[here.node];
        let scalar = matches!(node.kind, Kind::Scalar(_));
        if node.tagged && !(scalar && !matches!(value, NewValue::Block(_))) {
            bail!("the value has an explicit YAML tag; edit it by hand");
        }
        match value {
            NewValue::Block(_) if here.parent_flow => self.expand(here),
            NewValue::Block(block) => Ok(Plan::Done(self.replace_with_block(here, block))),
            _ => {
                let token = match (value, &node.kind) {
                    (NewValue::Scalar { text, explicit }, Kind::Scalar(style)) => {
                        format_scalar(text, *explicit, Some((*style, &self.text[node.start..node.end])), here.parent_flow)
                    }
                    _ => value.token(here.parent_flow).unwrap_or_default(),
                };
                Ok(Plan::Done(self.replace_with_token(here, token)))
            }
        }
    }

    fn indicator(holder: Holder) -> Option<usize> {
        match holder {
            Holder::Entry { colon_end, .. } => Some(colon_end),
            Holder::Item { dash_end, .. } => Some(dash_end),
            Holder::Root => None,
        }
    }

    fn replace_with_token(&self, here: Spot, token: String) -> Vec<Edit> {
        let node = &self.nodes[here.node];
        let block = !node.flow && matches!(node.kind, Kind::Map(_) | Kind::Seq(_));
        if matches!(node.kind, Kind::Empty) {
            return vec![Edit::new(node.start, node.start, format!(" {token}"))];
        }
        if !block {
            return vec![Edit::new(node.start, node.end, token)];
        }
        let first = self.line_of(node.start);
        let last = self.line_of(node.end);
        match Self::indicator(here.holder) {
            Some(at) if self.line_of(at) < first => vec![
                Edit::new(at, at, format!(" {token}")),
                Edit::new(self.lines[first - 1].1, self.lines[last].1, String::new()),
            ],
            _ => vec![Edit::new(node.start, self.lines[last].1, token)],
        }
    }

    fn replace_with_block(&self, here: Spot, replacement: &Block) -> Vec<Edit> {
        let node = &self.nodes[here.node];
        let block = !node.flow && matches!(node.kind, Kind::Map(_) | Kind::Seq(_));
        let first = self.line_of(node.start);
        let last = self.line_of(node.end);
        match here.holder {
            Holder::Entry { colon_end, column } => {
                let indent = match (&node.kind, replacement) {
                    (Kind::Map(_), Block::Map(_)) | (Kind::Seq(_), Block::Seq(_)) if block => node.indent,
                    (_, Block::Seq(_)) => column + here.layout.sequence,
                    _ => column + here.layout.step,
                };
                let lines = emit_lines(replacement, indent, here.layout).join(self.newline);
                if block {
                    return vec![Edit::new(self.lines[first].0, self.lines[last].1, lines)];
                }
                let end = node.end.max(colon_end);
                let line_end = self.lines[self.line_of(end)].1;
                vec![Edit::new(colon_end, end, String::new()), Edit::new(line_end, line_end, format!("{}{lines}", self.newline))]
            }
            Holder::Item { dash_end, column } => {
                let pad = " ".repeat(column + 2);
                let compact: Vec<String> = emit_lines(replacement, 0, here.layout)
                    .into_iter()
                    .enumerate()
                    .map(|(index, line)| if index == 0 { line } else { format!("{pad}{line}") })
                    .collect();
                let end = if block { self.lines[last].1 } else { node.end.max(dash_end) };
                vec![Edit::new(dash_end, end, format!(" {}", compact.join(self.newline)))]
            }
            Holder::Root => {
                let column = node.start - self.lines[first].0;
                let lines = emit_lines(replacement, column, here.layout).join(self.newline);
                vec![Edit::new(self.lines[first].0, self.lines[last].1, lines)]
            }
        }
    }
}

#[derive(Clone, Copy)]
struct Spot {
    node: usize,
    holder: Holder,
    parent_flow: bool,
    flow_root: Option<(usize, Holder)>,
    layout: Layout,
}

#[cfg(test)]
mod tests {
    use super::*;

    const RELEASE: &str = "---
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: kodi-mcp
spec:
  values:
    controllers:
      kodi-mcp:
        initContainers:
          download:
            image:
              repository: docker.io/library/alpine
              tag: 3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
            securityContext: &securityContext
              allowPrivilegeEscalation: false
              capabilities: { drop: [\"ALL\"] }
        containers:
          app:
            # the runtime image
            image:
              repository: mcr.microsoft.com/dotnet/runtime-deps
              tag: 10.0-noble-chiseled-extra # pinned by renovate

            probes:
              liveness:
                spec:
                  httpGet:
                    port: &port 5720
            securityContext: *securityContext
    service:
      app:
        ports:
          http:
            port: *port
";

    fn changed_lines(before: &str, after: &str) -> Vec<(String, String)> {
        let old: Vec<&str> = before.lines().collect();
        let new: Vec<&str> = after.lines().collect();
        assert_eq!(old.len(), new.len(), "line count changed:\n{after}");
        old.iter().zip(&new).filter(|(a, b)| a != b).map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }

    #[test]
    fn replaces_a_nested_scalar_and_keeps_everything_else() {
        let key = "spec.values.controllers.kodi-mcp.containers.app.image.tag";
        let updated = set(RELEASE, None, key, "10.1-noble@sha256:6ea61654283daf48dbdbcc36cc88b69083a35a995d23ccb315c2e8239bb66e36").unwrap();
        assert_eq!(
            changed_lines(RELEASE, &updated),
            vec![(
                "              tag: 10.0-noble-chiseled-extra # pinned by renovate".into(),
                "              tag: 10.1-noble@sha256:6ea61654283daf48dbdbcc36cc88b69083a35a995d23ccb315c2e8239bb66e36 # pinned by renovate".into()
            )]
        );
        assert_eq!(get(&updated, Some("HelmRelease/kodi-mcp"), key).as_deref(), Some("10.1-noble@sha256:6ea61654283daf48dbdbcc36cc88b69083a35a995d23ccb315c2e8239bb66e36"));
    }

    #[test]
    fn strings_stay_strings() {
        let text = "image:\n  tag: v1.19\n  single: 'abc'\n  double: \"x\"\n  replicas: 1\n  enabled: true\n";
        let cases = [
            ("image.tag", "1.20", "  tag: \"1.20\""),
            ("image.tag", "yes", "  tag: \"yes\""),
            ("image.tag", "on", "  tag: \"on\""),
            ("image.tag", "null", "  tag: \"null\""),
            ("image.tag", "~", "  tag: \"~\""),
            ("image.tag", "0123", "  tag: \"0123\""),
            ("image.tag", "1e3", "  tag: \"1e3\""),
            ("image.tag", "v1.21", "  tag: v1.21"),
            ("image.single", "it's", "  single: 'it''s'"),
            ("image.single", "1.20", "  single: '1.20'"),
            ("image.double", "a \"b\"", "  double: \"a \\\"b\\\"\""),
            ("image.replicas", "3", "  replicas: 3"),
            ("image.replicas", "\"3\"", "  replicas: \"3\""),
            ("image.enabled", "false", "  enabled: false"),
            ("image.tag", "a: b c", "  tag: \"a: b c\""),
        ];
        for (key, value, line) in cases {
            let value = if value == "a: b c" { "\"a: b c\"" } else { value };
            let updated = set(text, None, key, value).unwrap();
            assert!(updated.lines().any(|candidate| candidate == line), "{key}={value} gave:\n{updated}");
        }
    }

    #[test]
    fn new_keys_follow_the_value_text() {
        let text = "spec:\n  values: {}\n";
        let updated = set(text, None, "spec.values.image.tag", "\"1.20\"").unwrap();
        assert_eq!(updated, "spec:\n  values:\n    image:\n      tag: \"1.20\"\n");
        let updated = set(&updated, None, "spec.values.image.pullPolicy", "IfNotPresent").unwrap();
        assert_eq!(updated, "spec:\n  values:\n    image:\n      tag: \"1.20\"\n      pullPolicy: IfNotPresent\n");
    }

    #[test]
    fn creates_missing_maps_with_the_file_indentation() {
        let text = "apiVersion: apps/v1\nkind: Deployment\nspec:\n    template:\n        spec:\n            containers:\n            -   name: app\n                image: nginx\n";
        let updated = set(text, None, "spec.template.spec.containers[name=app].securityContext.readOnlyRootFilesystem", "true").unwrap();
        assert_eq!(
            updated,
            "apiVersion: apps/v1\nkind: Deployment\nspec:\n    template:\n        spec:\n            containers:\n            -   name: app\n                image: nginx\n                securityContext:\n                    readOnlyRootFilesystem: true\n"
        );
    }

    #[test]
    fn selects_list_items_by_name_and_index() {
        let text = "spec:\n  containers:\n    - name: app\n      image: nginx:1.0 # main\n    - name: sidecar\n      image: busybox:1.0\n";
        let updated = set(text, None, "spec.containers[name=sidecar].image", "busybox:1.1").unwrap();
        assert_eq!(changed_lines(text, &updated), vec![("      image: busybox:1.0".into(), "      image: busybox:1.1".into())]);
        let updated = set(text, None, "spec.containers[0].image", "nginx:1.1").unwrap();
        assert_eq!(changed_lines(text, &updated), vec![("      image: nginx:1.0 # main".into(), "      image: nginx:1.1 # main".into())]);
        let error = set(text, None, "spec.containers[name=other].image", "x").unwrap_err();
        assert!(error.to_string().contains("no item with name=other"), "{error}");
        assert_eq!(get(text, None, "spec.containers[name=app].image").as_deref(), Some("nginx:1.0"));
        assert_eq!(get(text, None, "spec.containers[1].name").as_deref(), Some("sidecar"));
    }

    #[test]
    fn selects_list_items_by_any_field() {
        let text = "containers:\n  - name: app\n    ports:\n      - containerPort: 8080\n        name: http\n      - containerPort: \"9090\"\n        name: metrics\n    volumeMounts:\n      - mountPath: /tmp\n        name: tmp\n      - mountPath: /var/cache.d\n        name: cache\n";
        let updated = set(text, None, "containers[name=app].volumeMounts[mountPath=/tmp].readOnly", "true").unwrap();
        assert!(updated.contains("      - mountPath: /tmp\n        name: tmp\n        readOnly: true\n      - mountPath: /var/cache.d\n"), "{updated}");
        let updated = set(text, None, "containers[name=app].ports[containerPort=8080].name", "web").unwrap();
        assert_eq!(changed_lines(text, &updated), vec![("        name: http".into(), "        name: web".into())]);
        assert_eq!(get(text, None, "containers[name=app].ports[containerPort=9090].name").as_deref(), Some("metrics"));
        assert_eq!(get(text, None, "containers[name=app].ports[containerPort=\"8080\"].name").as_deref(), Some("http"));
        assert_eq!(get(text, None, "containers[name=app].volumeMounts[mountPath=/var/cache.d].name").as_deref(), Some("cache"));
        let error = set(text, None, "containers[name=app].ports[containerPort=1].name", "x").unwrap_err();
        assert!(error.to_string().contains("no item with containerPort=1"), "{error}");
    }

    #[test]
    fn appends_to_lists() {
        let text = "args:\n  - one\nflow: [a, b]\nempty: []\n";
        let updated = set(text, None, "args[+]", "two").unwrap();
        assert_eq!(updated, "args:\n  - one\n  - two\nflow: [a, b]\nempty: []\n");
        let updated = set(&updated, None, "flow[+]", "c d").unwrap();
        assert!(updated.contains("flow: [a, b, c d]\n"), "{updated}");
        let updated = set(&updated, None, "empty[+]", "x,y").unwrap();
        assert!(updated.contains("empty: [\"x,y\"]\n"), "{updated}");
        let updated = set(&updated, None, "args[+]", "{name: FOO, value: bar}").unwrap();
        assert!(updated.contains("  - two\n  - name: FOO\n    value: bar\n"), "{updated}");
        let updated = set(&updated, None, "missing.list[+]", "first").unwrap();
        assert!(updated.ends_with("missing:\n  list:\n    - first\n"), "{updated}");
        assert!(set(text, None, "args[+].name", "x").is_err());
    }

    #[test]
    fn writes_collections_in_block_style() {
        let text = "spec:\n  securityContext: {}\n  resources:\n    limits:\n      memory: 1Gi\n  # keep this\n  replicas: 1\n";
        let updated = set(text, None, "spec.securityContext", "{capabilities: {drop: [ALL]}, runAsNonRoot: true}").unwrap();
        assert_eq!(
            updated,
            "spec:\n  securityContext:\n    capabilities:\n      drop:\n        - ALL\n    runAsNonRoot: true\n  resources:\n    limits:\n      memory: 1Gi\n  # keep this\n  replicas: 1\n"
        );
        let updated = set(text, None, "spec.resources", "requests:\n  cpu: 10m\n").unwrap();
        assert_eq!(updated, "spec:\n  securityContext: {}\n  resources:\n    requests:\n      cpu: 10m\n  # keep this\n  replicas: 1\n");
        let updated = set(text, None, "spec.resources", "none").unwrap();
        assert_eq!(updated, "spec:\n  securityContext: {}\n  resources: none\n  # keep this\n  replicas: 1\n");
        let updated = set(text, None, "spec.replicas", "[1, 2]").unwrap();
        assert!(updated.ends_with("  # keep this\n  replicas:\n    - 1\n    - 2\n"), "{updated}");
    }

    #[test]
    fn expands_flow_collections_for_structural_changes() {
        let text = "securityContext:\n  capabilities: { drop: [\"ALL\"] } # strict\n";
        let updated = set(text, None, "securityContext.capabilities.drop[0]", "NET_RAW").unwrap();
        assert_eq!(updated, "securityContext:\n  capabilities: { drop: [\"NET_RAW\"] } # strict\n");
        let updated = set(text, None, "securityContext.capabilities.add", "[NET_BIND_SERVICE]").unwrap();
        assert_eq!(updated, "securityContext:\n  capabilities: # strict\n    drop:\n      - \"ALL\"\n    add:\n      - NET_BIND_SERVICE\n");
        assert_eq!(get(&updated, None, "securityContext.capabilities.drop[0]").as_deref(), Some("ALL"));
    }

    #[test]
    fn picks_documents_by_kind_and_name() {
        let text = "--- # first\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\ndata:\n  key: one\n---\t# second\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: b\ndata:\n  key: one\n...\n";
        let updated = set(text, Some("ConfigMap/b"), "data.key", "two").unwrap();
        assert_eq!(updated, text.replacen("name: b\ndata:\n  key: one", "name: b\ndata:\n  key: two", 1));
        assert!(set(text, None, "data.key", "two").unwrap_err().to_string().contains("2 YAML documents"));
        assert!(set(text, Some("ConfigMap/c"), "data.key", "two").unwrap_err().to_string().contains("no ConfigMap/c"));
        assert_eq!(get(text, Some("ConfigMap/a"), "data.key").as_deref(), Some("one"));
        assert_eq!(documents(text).len(), 2);
        assert!(set("a: 1\n---#b\nc: 2\n", None, "a", "2").is_err());
    }

    #[test]
    fn refuses_values_shared_through_anchors() {
        let base = "spec.values.controllers.kodi-mcp";
        for key in [
            format!("{base}.initContainers.download.securityContext.readOnlyRootFilesystem"),
            format!("{base}.containers.app.securityContext"),
            format!("{base}.containers.app.probes.liveness.spec.httpGet.port"),
            format!("{base}.initContainers.download"),
        ] {
            let error = set(RELEASE, None, &key, "true").unwrap_err();
            assert!(error.to_string().contains("shared through a YAML anchor"), "{key}: {error}");
        }
        let merged = "base: &base\n  image: a\n  tag: '1'\nservice:\n  <<: *base\n  tag: '2'\nother:\n  !!merge <<: *base\n";
        for key in ["base.tag", "service.tag", "service.extra", "other.image"] {
            let error = set(merged, None, key, "x").unwrap_err();
            assert!(error.to_string().contains("shared through a YAML anchor"), "{key}: {error}");
        }
        assert_eq!(get(merged, None, "service.image").as_deref(), Some("a"));
        assert_eq!(get(merged, None, "service.tag").as_deref(), Some("2"));
        assert_eq!(get(merged, None, "other.tag").as_deref(), Some("1"));
        assert_eq!(get(RELEASE, None, "spec.values.service.app.ports.http.port").as_deref(), Some("5720"));
        assert!(set(RELEASE, None, &format!("{base}.containers.app.image.repository"), "ghcr.io/example/runtime").is_ok());
    }

    #[test]
    fn reads_values_of_every_style() {
        let text = "a: \"line\\none\"\nb: 'it''s'\nc: |\n  first\n  second\nd: >-\n  folded\n  text\ne:\nf: ~\ng: [x, {y: z}]\nh:\n  i: 1\n  j:\n    - k\nname: &app demo\nref: *app\n";
        assert_eq!(get(text, None, "a").as_deref(), Some("line\none"));
        assert_eq!(get(text, None, "b").as_deref(), Some("it's"));
        assert_eq!(get(text, None, "c").as_deref(), Some("first\nsecond\n"));
        assert_eq!(get(text, None, "d").as_deref(), Some("folded text"));
        assert_eq!(get(text, None, "e"), None);
        assert_eq!(get(text, None, "f"), None);
        assert_eq!(get(text, None, "g").as_deref(), Some("[x, {y: z}]"));
        assert_eq!(get(text, None, "g[1].y").as_deref(), Some("z"));
        assert_eq!(get(text, None, "h").as_deref(), Some("i: 1\nj:\n  - k"));
        assert_eq!(get(text, None, "ref").as_deref(), Some("demo"));
        assert_eq!(get(text, None, "missing"), None);
        assert_eq!(get(text, None, "h.j[5]"), None);
    }

    #[test]
    fn replaces_block_scalars_and_empty_values() {
        let text = "script: |\n  echo one\n  echo two\nnext: 1\nempty: # nothing yet\n";
        let updated = set(text, None, "script", "echo three").unwrap();
        assert_eq!(updated, "script: echo three\nnext: 1\nempty: # nothing yet\n");
        let updated = set(text, None, "empty", "value").unwrap();
        assert_eq!(updated, "script: |\n  echo one\n  echo two\nnext: 1\nempty: value # nothing yet\n");
        let updated = set(text, None, "empty.nested", "1").unwrap();
        assert_eq!(updated, "script: |\n  echo one\n  echo two\nnext: 1\nempty: # nothing yet\n  nested: 1\n");
    }

    #[test]
    fn keeps_crlf_line_endings_and_quoted_keys() {
        let text = "metadata:\r\n  annotations:\r\n    \"reloader.stakater.com/auto\": \"true\"\r\n";
        let updated = set(text, None, "metadata.annotations.\"reloader.stakater.com/auto\"", "false").unwrap();
        assert_eq!(updated, "metadata:\r\n  annotations:\r\n    \"reloader.stakater.com/auto\": \"false\"\r\n");
        let updated = set(text, None, "metadata.labels.\"app.kubernetes.io/name\"", "demo").unwrap();
        assert_eq!(updated, "metadata:\r\n  annotations:\r\n    \"reloader.stakater.com/auto\": \"true\"\r\n  labels:\r\n    app.kubernetes.io/name: demo\r\n");
    }

    #[test]
    fn indentless_lists_and_compact_items() {
        let text = "items:\n- name: a\n  value: 1\n- name: b\nother: x\n";
        let updated = set(text, None, "items[name=b].value", "2").unwrap();
        assert_eq!(updated, "items:\n- name: a\n  value: 1\n- name: b\n  value: 2\nother: x\n");
        let updated = set(text, None, "items[+]", "{name: c}").unwrap();
        assert_eq!(updated, "items:\n- name: a\n  value: 1\n- name: b\n- name: c\nother: x\n");
        let updated = set(text, None, "items[0]", "plain").unwrap();
        assert_eq!(updated, "items:\n- plain\n- name: b\nother: x\n");
    }

    #[test]
    fn rejects_bad_keys_and_values() {
        assert!(parse_path("").is_err());
        assert!(parse_path("a..b").is_err());
        assert!(parse_path("a.").is_err());
        assert!(parse_path("a[x]").is_err());
        assert_eq!(
            parse_path("a.\"b.c\"[0][name=x][+]").unwrap(),
            vec![Segment::Key("a".into()), Segment::Key("b.c".into()), Segment::Index(0), Segment::Select("name".into(), "x".into()), Segment::Append]
        );
        assert!(set("a: 1\n", None, "a", "").is_err());
        assert!(set("a: 1\n", None, "a", "&x 1").is_err());
        assert!(set("a: 1\n", None, "a", "|\n  text").is_err());
        assert!(set("a: 1\n", None, "a.b", "1").unwrap_err().to_string().contains("a single value"));
        assert!(set("a: [1, 2\n", None, "a", "1").is_err());
    }

    #[test]
    fn validation_catches_broken_yaml() {
        assert!(serde_saphyr::from_multiple::<serde::de::IgnoredAny>("a: [1, 2\n").is_err());
        assert!(serde_saphyr::from_multiple::<serde::de::IgnoredAny>("a: 1\n---\nb: *missing\n").is_err());
        assert!(serde_saphyr::from_multiple::<serde::de::IgnoredAny>("--- # c\na: 1\n---\nb: 2\n").is_ok());
        assert!(serde_saphyr::from_multiple::<serde::de::IgnoredAny>("a: 1\n---#b\nc: 2\n").is_err());
    }
}
