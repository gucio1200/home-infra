import datetime
import difflib
import json
import os
import re
import signal
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

START = time.monotonic()
AGENT_URL = os.environ["AGENT_URL"]
MCP_URL = os.environ["KUBESCAPE_MCP_URL"]
WEBHOOK = os.environ["DISCORD_WEBHOOK"]
REPOSITORY = os.environ.get("GITHUB_REPOSITORY", "gucio1200/home-infra")
RENOVATE_LOGIN = os.environ.get("RENOVATE_LOGIN", "dojobjob[bot]")
GITHUB_API = os.environ.get("GITHUB_API", "https://api.github.com")
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")
DEADLINE = int(os.environ.get("DEADLINE_SECONDS", "3300"))
SKIP_NAMESPACES = set(os.environ.get("SKIP_NAMESPACES", "flux-system,kagent,kube-system,kubescape,rook-ceph").split(","))
TOP = int(os.environ.get("REPORT_TOP", "8"))
CANDIDATES = int(os.environ.get("HARDENING_CANDIDATES", "3"))
USER_AGENT = "cve-remediator-trigger"
SEVERITIES = ("Critical", "High")
APP_TEMPLATE = "oci://ghcr.io/bjw-s-labs/helm/app-template"
CVE_RESERVE, SCAN_RESERVE, PICK_RESERVE, AGENT_MINIMUM = 900, 600, 360, 300
SETTING = re.compile(r"\.securityContext\.([A-Za-z.]+) \|= (.+)$")
ADDED_LINE = re.compile(r"^\s*(securityContext:|readOnlyRootFilesystem: true|capabilities:|drop:( \[[A-Z_\", ]*\])?)\s*$")
REMOVED_LINE = re.compile(r"^\s*(securityContext: \{\}|readOnlyRootFilesystem: false|capabilities:( \{\})?|drop:( \[[A-Z_\", ]*\])?)\s*$")
ITEM_LINE = re.compile(r"^\s*- [\"']?[A-Z_]+[\"']?\s*$")
KEY_LINE = re.compile(r"""^( *)([\w./-]+|"[^"]*"|'[^']*')\s*:(?:\s+(.*))?$""")
KINDS = {"deployment": "Deployment", "statefulset": "StatefulSet", "daemonset": "DaemonSet", "cronjob": "CronJob", "job": "Job"}
POD_SPEC = {"Deployment": ("spec", "template", "spec"), "StatefulSet": ("spec", "template", "spec"), "DaemonSet": ("spec", "template", "spec"), "Job": ("spec", "template", "spec"), "CronJob": ("spec", "jobTemplate", "spec", "template", "spec")}
SUPPORTED = re.compile(r"^(readOnlyRootFilesystem: true|capabilities\.drop: \[.*[A-Z_].*\])$")
TANGLE = re.compile(r"(?:^|[\s:,\[{-])[&*][\w.-]|<<\s*:")
DOCUMENT_START = re.compile(r"^---(?:[ \t\r#][^\n]*)?$", re.M)
SERIES = re.compile(r"-[0-9a-f]{32}$")
CHART_REF = re.compile(r"^  chartRef:\s*\n(?:    [^\n]*\n)*?    name: [\"']?(\*?[\w.-]+)", re.M)
PULL_URL = re.compile(rf"https://github\.com/{re.escape(REPOSITORY)}/pull/(\d+)")


class Terminated(BaseException):
    pass


def terminate(signum, frame):
    raise Terminated()


def remaining():
    return DEADLINE - (time.monotonic() - START)


def request(url, payload=None, headers=None, timeout=60):
    data = None if payload is None else json.dumps(payload).encode()
    merged = {"User-Agent": USER_AGENT, **(headers or {})}
    if data is not None:
        merged["Content-Type"] = "application/json"
    with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=merged), timeout=timeout) as response:
        return response.headers, response.read().decode()


def messages(body):
    body = body.strip()
    if not body:
        return []
    if body[0] in "{[":
        parsed = json.loads(body)
        return parsed if isinstance(parsed, list) else [parsed]
    found, data = [], []
    for line in body.splitlines() + [""]:
        if line.startswith("data:"):
            data.append(line[5:].lstrip())
        elif not line.strip() and data:
            found.append(json.loads("\n".join(data)))
            data = []
    return found


class Mcp:
    def __init__(self, url):
        self.url = url
        self.session = None
        self.counter = 0
        self.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": USER_AGENT, "version": "1"}})
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def send(self, message):
        headers = {"Accept": "application/json, text/event-stream"}
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        response_headers, body = request(self.url, message, headers, 200)
        self.session = response_headers.get("Mcp-Session-Id") or self.session
        return messages(body)

    def rpc(self, method, params):
        self.counter += 1
        for message in self.send({"jsonrpc": "2.0", "id": self.counter, "method": method, "params": params}):
            if message.get("id") == self.counter:
                if "error" in message:
                    raise RuntimeError(f"{method}: {message['error']}")
                return message.get("result", {})
        raise RuntimeError(f"{method}: no response")

    def tool(self, name, arguments):
        result = self.rpc("tools/call", {"name": name, "arguments": arguments})
        text = "".join(part.get("text", "") for part in result.get("content", []) if part.get("type") == "text")
        if result.get("isError"):
            raise RuntimeError(f"{name}: {text[:300]}")
        return json.loads(text)

    def pages(self, name, arguments, key):
        token = None
        while True:
            page = self.tool(name, {**arguments, **({"continue": token} if token else {})})
            yield from (page.get(key[0]) or {}).get(key[1]) or []
            token = page.get("continue")
            if not token:
                return


def manifest_counts(mcp, name, namespace):
    found, offset = {}, 0
    while True:
        page = mcp.tool("list_vulnerabilities_in_manifest", {"manifest_name": name, "namespace": namespace, "min_severity": "High", "limit": 500, "offset": offset})
        entries = page.get("vulnerabilities") or []
        for entry in entries:
            severity = entry.get("severity")
            if severity not in SEVERITIES:
                continue
            fix = entry.get("fix") or {}
            fixed = fix.get("state") == "fixed" and bool(fix.get("versions"))
            previous = found.get(entry["id"])
            if previous:
                severity, fixed = min(previous[0], severity, key=SEVERITIES.index), previous[1] or fixed
            found[entry["id"]] = (severity, fixed)
        if not page.get("truncated") or not entries:
            break
        offset = page.get("next_offset") or offset + len(entries)
    return {severity: (sum(1 for s, f in found.values() if s == severity and f), sum(1 for s, _ in found.values() if s == severity)) for severity in SEVERITIES}


def image_cves(mcp):
    images, skipped, partial = {}, 0, False
    for manifest in mcp.pages("list_vulnerability_manifests", {"level": "image"}, ("vulnerability_manifests", "manifests")):
        if remaining() < CVE_RESERVE:
            partial = True
            break
        image = manifest.get("image-tag") or manifest.get("image-id") or manifest["manifest_name"]
        try:
            counts = manifest_counts(mcp, manifest["manifest_name"], manifest["namespace"])
        except Exception:
            skipped += 1
            continue
        previous = images.get(image)
        images[image] = counts if previous is None else {s: (max(previous[s][0], counts[s][0]), max(previous[s][1], counts[s][1])) for s in SEVERITIES}
    return images, skipped, partial


def github(path, accept="application/vnd.github+json"):
    headers = {"Accept": accept, "X-GitHub-Api-Version": "2022-11-28"}
    if GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    body = request(f"{GITHUB_API}{path}", headers=headers, timeout=30)[1]
    return body if accept.endswith("raw+json") else json.loads(body)


def raw(path, ref="main"):
    return github(f"/repos/{REPOSITORY}/contents/{path}?ref={ref}", "application/vnd.github.raw+json")


def renovate_updates():
    updates = []
    for pull in github(f"/repos/{REPOSITORY}/pulls?state=open&per_page=100"):
        if pull["user"]["login"] == RENOVATE_LOGIN:
            updates.append({"where": f"#{pull['number']}", "text": f"{pull['title']} {pull['head']['ref']}"})
    creator = urllib.parse.quote(RENOVATE_LOGIN)
    for issue in github(f"/repos/{REPOSITORY}/issues?state=open&per_page=100&creator={creator}"):
        if "pull_request" in issue or "Dashboard" not in issue["title"]:
            continue
        section = ""
        for line in (issue.get("body") or "").splitlines():
            if line.startswith("## "):
                section = line[3:].strip()
            elif line.lstrip().startswith("- [") and "-->" in line and "recreate-branch=" not in line:
                text = line.split("-->", 1)[1]
                pull = re.search(r"\(\.\./pull/(\d+)\)", text)
                updates.append({"where": f"#{pull.group(1)}" if pull else section, "text": text})
    return updates


def split_image(image):
    reference = image.split("@", 1)[0]
    slash, colon = reference.rfind("/"), reference.rfind(":")
    return (reference[:colon], reference[colon + 1:]) if colon > slash else (reference, "")


def display(image):
    name, _, digest = image.partition("@")
    return f"{name}@{digest[:19]}" if digest else image


def names(name):
    found = {name}
    for prefix in ("docker.io/library/", "docker.io/"):
        if name.startswith(prefix):
            found.add(name[len(prefix):])
    first, _, rest = name.partition("/")
    if not rest:
        found.update({f"docker.io/library/{name}", f"library/{name}"})
    elif "." in first or ":" in first or first == "localhost":
        if "/" in rest:
            found.add(rest)
    else:
        found.add(f"docker.io/{name}")
    return found


def matching(image, updates):
    if image.startswith("sha256:"):
        return []
    name = split_image(image)[0]
    patterns = [re.compile(rf"(?<![\w./-]){re.escape(candidate)}(?![\w./-])") for candidate in names(name)]
    return [update["where"] for update in updates if any(pattern.search(update["text"]) for pattern in patterns)]


def cve_report(images, updates, skipped, partial):
    title = f"**Podatności Critical/High, {datetime.date.today():%d.%m}** (z poprawką/wszystkie)"
    if not images:
        if partial:
            return [title, "kubescape: brak wyników, zabrakło czasu"]
        return [title, f"kubescape: nie udało się odczytać żadnego z {skipped} manifestów" if skipped else "kubescape: brak manifestów podatności"]
    rows = []
    for image, counts in images.items():
        (fixed_critical, critical), (fixed_high, high) = counts["Critical"], counts["High"]
        if critical + high:
            rows.append((fixed_critical, fixed_high, critical, high, image))
    rows.sort(reverse=True)
    fixable = [row for row in rows if row[0] + row[1]]
    unfixed = [row for row in rows if not row[0] + row[1]]
    lines = [title, f"Obrazy: {len(images)}, z Critical/High: {len(rows)}, z poprawką: {len(fixable)}"]
    pending, missing = [], []
    for fixed_critical, fixed_high, critical, high, image in fixable:
        line = f"- {display(image)}: C {fixed_critical}/{critical}, H {fixed_high}/{high}"
        where = matching(image, updates) if updates is not None else []
        if where:
            pending.append(f"{line} → {', '.join(dict.fromkeys(where))}")
        else:
            missing.append(line)
    if pending:
        lines.append("**Aktualizacja czeka (PR lub Dependency Dashboard)**")
        lines += pending[:TOP] + ([f"- i {len(pending) - TOP} więcej"] if len(pending) > TOP else [])
    if missing:
        lines.append("**Poprawka jest, brak PR Renovate dla obrazu** (obraz z chartu może czekać w PR chartu)" if updates is not None else "**Z poprawką**")
        lines += missing[:TOP] + ([f"- i {len(missing) - TOP} więcej"] if len(missing) > TOP else [])
    if unfixed:
        lines.append(f"Obrazy bez poprawki: {len(unfixed)} (C {sum(row[2] for row in unfixed)}, H {sum(row[3] for row in unfixed)})")
    if skipped:
        lines.append(f"Pominięte manifesty (błąd odczytu): {skipped}")
    if partial:
        lines.append("Raport niepełny: zabrakło czasu na resztę manifestów")
    return lines


def documents(text):
    return [document for document in DOCUMENT_START.split(text) if document.strip()]


def named(document, kind):
    match = re.search(rf"^kind: {re.escape(kind)}\s*\nmetadata:\s*\n(?:  [^\n]*\n)*?  name: (?:&[\w-]+ +)?[\"']?([\w.-]+)", document, re.M)
    return match.group(1) if match else None


def chart_name(document):
    match = CHART_REF.search(document)
    if not match or not match.group(1).startswith("*"):
        return match.group(1) if match else None
    anchor = re.search(rf"&{re.escape(match.group(1)[1:])} +[\"']?([\w.-]+)", document)
    return anchor.group(1) if anchor else None


def mapping(text):
    root, anchors = {}, {}
    stack, skip = [(-1, root)], None
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if skip is not None:
            if indent > skip:
                continue
            skip = None
        while stack[-1][0] >= indent:
            stack.pop()
        match = KEY_LINE.match(line)
        if not match:
            if stripped.startswith("<<:"):
                stack[-1][1]["<<"] = True
            skip = indent
            continue
        key, value, anchor = match.group(2).strip("\"'"), (match.group(3) or "").strip(), None
        if value.startswith("&"):
            anchor, _, value = value[1:].partition(" ")
            value = value.strip()
        if not value or value.startswith("#"):
            node = {}
            stack[-1][1][key] = node
            stack.append((indent, node))
            continue
        if value[0] in "|>":
            resolved, skip = None, indent
        elif value[0] == "*":
            resolved = anchors.get(value[1:].split()[0])
        elif value[0] in "\"'":
            end = value.find(value[0], 1)
            resolved = value[1:end] if end > 0 else None
        elif value[0] in "{[":
            resolved = None
        else:
            resolved = value.split(" #", 1)[0].strip()
        if anchor:
            anchors[anchor] = resolved
        stack[-1][1][key] = resolved
    return root


def produced(document):
    tree = mapping(document)
    spec, metadata = tree.get("spec"), tree.get("metadata")
    if not isinstance(spec, dict) or not isinstance(metadata, dict):
        return {}
    values, release = spec.get("values"), spec.get("releaseName") or metadata.get("name")
    if not isinstance(values, dict) or not isinstance(values.get("controllers"), dict) or not isinstance(release, str):
        return {}
    options = values.get("global") if isinstance(values.get("global"), dict) else {}
    full = options.get("fullnameOverride") or values.get("fullnameOverride")
    if not full:
        name = options.get("nameOverride") or release
        full = release if name in release else f"{release}-{name}"
    controllers = {key: controller for key, controller in values["controllers"].items() if isinstance(controller, dict) and str(controller.get("enabled", "true")).lower() not in ("false", "no", "off")}
    always = str(options.get("alwaysAppendIdentifierToResourceName", "")).lower() == "true"
    if "{{" in f"{release}{full}":
        return {}
    found = {}
    for key, controller in controllers.items():
        force, prefix, suffix = (controller.get(field) for field in ("forceRename", "prefix", "suffix"))
        if "<<" in controller or "{{" in f"{force}{prefix}{suffix}":
            return {}
        if force:
            resource = force
        else:
            resource = full[:63].rstrip("-")
            if prefix and resource != prefix:
                resource = f"{prefix}-{resource}"
            if (len(controllers) > 1 or always) and not resource.endswith(f"-{key}") and resource != key:
                resource = f"{resource}-{key}"
            if suffix and not resource.endswith(f"-{suffix}"):
                resource = f"{resource}-{suffix}"
        kind = KINDS.get(str(controller.get("type") or "deployment").lower())
        if kind:
            found[(kind, resource.lower())] = (key, controller)
    return found


def line_paths(lines):
    names = {}
    for _ in range(2):
        paths, stack, block = [], [], None
        for number, line in enumerate(lines):
            stripped, indent = line.strip(), len(line) - len(line.lstrip(" "))
            if block is not None and stripped and indent <= block[0]:
                block = None
            if block is not None:
                paths.append(block[1] if stripped else None)
                continue
            if DOCUMENT_START.match(line):
                stack = []
            if not stripped or stripped.startswith("#") or DOCUMENT_START.match(line):
                paths.append(None)
                continue
            if stripped == "-" or stripped.startswith("- "):
                while stack and (stack[-1][0] > indent or (stack[-1][0] == indent and stack[-1][2] is not None)):
                    stack.pop()
                stack.append((indent, f"[{names.get(number, '')}]", number))
                rest = stripped[1:].lstrip()
                indent += len(stripped) - len(rest)
                match = KEY_LINE.match(f"{' ' * indent}{rest}")
                if not match:
                    paths.append(tuple(entry[1] for entry in stack))
                    if rest[:1] in ("|", ">"):
                        block = (stack[-1][0], paths[-1])
                    continue
            else:
                while stack and stack[-1][0] >= indent:
                    stack.pop()
                match = KEY_LINE.match(line)
                if not match:
                    paths.append(tuple(entry[1] for entry in stack) + ("?",))
                    continue
            key, value = match.group(2).strip("\"'"), (match.group(3) or "").strip()
            if value.startswith("&"):
                value = value[1:].partition(" ")[2].strip()
            if key == "name" and stack and stack[-1][2] is not None:
                names.setdefault(stack[-1][2], value.split(" #", 1)[0].strip().strip("\"'"))
            path = tuple(entry[1] for entry in stack) + (key,)
            paths.append(path)
            if not value or value.startswith("#"):
                stack.append((indent, key, None))
            elif value[0] in "|>":
                block = (indent, path)
    return paths


def document_chunks(lines):
    chunks = [[]]
    for number, line in enumerate(lines):
        if DOCUMENT_START.match(line):
            chunks.append([])
        else:
            chunks[-1].append(number)
    return [chunk for chunk in chunks if any(lines[number].strip() for number in chunk)]


def tangled(lines, paths, numbers, context):
    for number in numbers:
        path = paths[number]
        if path and TANGLE.search(lines[number]):
            parent = path[:-1] if path[-1] == "?" else path
            if parent == context[:len(parent)] or path[:len(context)] == context:
                return True
    return False


def container_key(controller, container):
    containers = controller.get("containers")
    for key, values in (containers.items() if isinstance(containers, dict) else []):
        if isinstance(values, dict) and "<<" not in values:
            override = values.get("nameOverride")
            if (override or key) == container and "{{" not in str(override or ""):
                return key
    return None


class Repository:
    def __init__(self):
        self.directories, self.cache = {}, {}
        for entry in github(f"/repos/{REPOSITORY}/git/trees/main?recursive=1").get("tree", []):
            parts = entry["path"].split("/")
            if entry["type"] == "blob" and len(parts) == 6 and parts[:2] == ["k8s", "apps"]:
                self.directories.setdefault("/".join(parts[:5]), set()).add(parts[5])
        self.namespaces = {directory.split("/")[2] for directory in self.directories}

    def read(self, path):
        if path not in self.cache:
            self.cache[path] = documents(raw(path))
        return self.cache[path]

    def in_namespace(self, namespace):
        return [(directory, files) for directory, files in sorted(self.directories.items()) if directory.split("/")[2] == namespace]

    def app_template(self, directory, document):
        chart = chart_name(document)
        if not chart or "ocirepository.yaml" not in self.directories[directory]:
            return False
        return any(named(source, "OCIRepository") == chart and APP_TEMPLATE in source for source in self.read(f"{directory}/ocirepository.yaml"))

    def definition(self, namespace, kind, name, containers):
        for directory, files in self.in_namespace(namespace):
            if "helmrelease.yaml" not in files:
                continue
            for document in self.read(f"{directory}/helmrelease.yaml"):
                match = produced(document).get((kind, name))
                if not match:
                    continue
                if not self.app_template(directory, document):
                    return None
                key, controller = match
                lines = document.splitlines()
                paths = line_paths(lines)
                found = {}
                for container in containers:
                    entry = container_key(controller, container)
                    location = ("spec", "values", "controllers", key, "containers", entry)
                    if entry and not tangled(lines, paths, range(len(lines)), location + ("securityContext",)):
                        found[container] = location
                return (f"{directory}/helmrelease.yaml", found) if found else None
        for directory, files in self.in_namespace(namespace):
            app = directory.split("/")[3]
            if "helmrelease.yaml" in files or not (name == app or name.startswith(f"{app}-")):
                continue
            for file in sorted(files):
                if not file.endswith(".yaml") or file == "kustomization.yaml":
                    continue
                for document in self.read(f"{directory}/{file}"):
                    if named(document, kind) == name:
                        lines = document.splitlines()
                        paths = line_paths(lines)
                        locations = {container: POD_SPEC[kind] + ("containers", f"[{container}]") for container in containers}
                        found = {
                            container: location for container, location in locations.items()
                            if any(path and path[:len(location)] == location for path in paths) and not tangled(lines, paths, range(len(lines)), location + ("securityContext",))
                        }
                        return (f"{directory}/{file}", found) if found else None
        return None


def existing_branches():
    return {ref["ref"].removeprefix("refs/heads/"): (ref.get("object") or {}).get("sha") for ref in github(f"/repos/{REPOSITORY}/git/matching-refs/heads/hardening/")}


def drift_candidates(mcp, namespaces, branches):
    newest, listed, errors, partial = {}, 0, 0, False
    for item in mcp.pages("list_container_profiles", {}, ("container_profiles", "profiles")):
        if item["namespace"] not in namespaces or SERIES.search(item["profile_name"]):
            continue
        if remaining() < SCAN_RESERVE:
            partial = True
            break
        listed += 1
        try:
            metadata = mcp.tool("get_container_profile", {"namespace": item["namespace"], "profile_name": item["profile_name"]}).get("metadata") or {}
        except Exception:
            errors += 1
            continue
        labels, annotations = metadata.get("labels") or {}, metadata.get("annotations") or {}
        if "kubescape.io/report-series-id" in annotations:
            continue
        key = (item["namespace"], labels.get("kubescape.io/workload-kind", ""), labels.get("kubescape.io/workload-name", ""), labels.get("kubescape.io/workload-container-name", ""))
        learned = (
            annotations.get("kubescape.io/status") == "completed"
            and annotations.get("kubescape.io/completion") == "complete"
            and annotations.get("kubescape.io/workload-container-type", "containers") == "containers"
        )
        created = metadata.get("creationTimestamp", "")
        if all(key) and (key not in newest or created > newest[key][0]):
            newest[key] = (created, item["profile_name"], learned)
    workloads = {}
    for (namespace, kind, name, container), (_, profile, learned) in sorted(newest.items()):
        branch = f"hardening/{namespace}-{name}"
        if not learned or branch in branches:
            continue
        if remaining() < SCAN_RESERVE:
            partial = True
            break
        try:
            fixes = mcp.tool("get_configuration_drift", {"namespace": namespace, "profile_name": profile, "workload_name": name, "workload_kind": kind})
        except Exception:
            errors += 1
            continue
        settings = [f"{match.group(1)}: {match.group(2)}" for fix in fixes or [] if (match := SETTING.search(fix.get("YamlExpression", "")))]
        settings = [setting for setting in settings if SUPPORTED.match(setting)]
        if settings:
            workloads.setdefault((namespace, kind, name, branch), []).append((container, settings))
    return workloads, listed, errors, partial


def pick(workloads, repository):
    keys = sorted(workloads)
    start = datetime.date.today().toordinal() % len(keys) if keys else 0
    chosen, errors = [], 0
    for key in keys[start:] + keys[:start]:
        if len(chosen) == CANDIDATES or remaining() < PICK_RESERVE:
            break
        namespace, kind, name, branch = key
        suggested = dict(workloads[key])
        try:
            found = repository.definition(namespace, kind, name, sorted(suggested))
        except Exception:
            errors += 1
            continue
        if found:
            path, locations = found
            chosen.append((namespace, kind, name, path, branch, [(container, locations[container], suggested[container]) for container in sorted(locations)]))
    return chosen, errors


def agent_message(candidates):
    lines = ["Workloads to harden, in order of preference:"]
    for index, (namespace, kind, name, path, branch, containers) in enumerate(candidates, 1):
        lines.append(f"{index}. {kind} {name} in namespace {namespace}, defined in {path}, branch {branch}")
        for container, location, settings in containers:
            where = f" at values path {'.'.join(location)}" if location[:2] == ("spec", "values") else ""
            lines.append(f"   container {container}{where}: {'; '.join(settings)}")
    return "\n".join(lines)


def texts(message):
    parts = (message or {}).get("parts", [])
    return [part["text"] for part in parts if part.get("kind") == "text" and part.get("text")]


def run_agent(text, timeout):
    message_id = f"cve-remediator-{int(time.time())}"
    payload = {
        "jsonrpc": "2.0",
        "id": message_id,
        "method": "message/send",
        "params": {
            "message": {"kind": "message", "role": "user", "messageId": message_id, "parts": [{"kind": "text", "text": text}]},
            "configuration": {"blocking": True},
        },
    }
    response = json.loads(request(AGENT_URL, payload, {"A2A-Version": "0.3"}, timeout)[1])
    if "error" in response:
        raise RuntimeError(str(response["error"])[:300])
    result = response.get("result", {})
    if result.get("kind") == "message":
        return " ".join(texts(result)).strip(), "completed"
    parts = [text for artifact in result.get("artifacts", []) for text in texts(artifact)]
    state = result.get("status", {}).get("state", "unknown")
    if not parts:
        parts = texts(result.get("status", {}).get("message"))
    answer = " ".join(parts).strip()
    return (answer if state == "completed" else f"zadanie {state}: {answer}"), state


def is_bot(user):
    return (user or {}).get("type") == "Bot" and user.get("login") != RENOVATE_LOGIN


def bot_commits(since):
    commits = github(f"/repos/{REPOSITORY}/commits?sha=main&since={since}&per_page=100")
    return [commit["sha"][:7] for commit in commits if is_bot(commit.get("author")) or is_bot(commit.get("committer"))]


def recent_pulls(since):
    return [pull for pull in github(f"/repos/{REPOSITORY}/pulls?state=all&sort=created&direction=desc&per_page=50") if pull.get("created_at", "") >= since]


def drop_items(text):
    stripped = text.split(" #", 1)[0].strip()
    if stripped.startswith("drop:"):
        return set(re.findall(r"[A-Z_]+", stripped[5:]))
    return {stripped[1:].strip().strip("\"'")} if ITEM_LINE.match(text) else set()


def diff_lines(old, new):
    changed, kept = [], []
    for tag, start, end, new_start, new_end in difflib.SequenceMatcher(None, old, new, autojunk=False).get_opcodes():
        if tag == "equal":
            kept += zip(range(start, end), range(new_start, new_end))
        else:
            changed += [("-", index) for index in range(start, end)] + [("+", index) for index in range(new_start, new_end)]
    return changed, kept


def allowed(settings):
    keys = {setting.split(":", 1)[0] for setting in settings}
    shapes = {()} | ({("readOnlyRootFilesystem",)} if "readOnlyRootFilesystem" in keys else set())
    if "capabilities.drop" in keys:
        shapes |= {("capabilities",), ("capabilities", "drop"), ("capabilities", "drop", "[]")}
    items = {item for setting in settings if setting.startswith("capabilities.drop:") for item in re.findall(r"[A-Z_]+", setting.split(":", 1)[1])}
    return shapes, items


def scope(lines, kind, name, helm):
    for chunk in document_chunks(lines):
        document = "\n".join(lines[number] for number in chunk) + "\n"
        if (kind, name) in produced(document) if helm else named(document, kind) == name:
            return set(chunk)
    return set()


def drops(lines, paths, lines_in_scope, prefix):
    target = prefix + ("capabilities", "drop")
    return {item for number in lines_in_scope if paths[number] and paths[number][:len(target)] == target for item in drop_items(lines[number])}


def pull_summary(pull, candidate):
    _, kind, name, path, _, containers = candidate
    rules = {location + ("securityContext",): allowed(settings) for _, location, settings in containers}
    helm = next(iter(rules))[:2] == ("spec", "values")
    files = github(f"/repos/{REPOSITORY}/pulls/{pull['number']}/files?per_page=100")
    outside = [item["filename"] for item in files if item["filename"] != path]
    touched = len(outside) < len(files)
    added, removed, expected, problems = [], [], [], [] if touched else ["PR nie zmienia pliku kandydata"]
    if touched:
        base = github(f"/repos/{REPOSITORY}/compare/{pull['base']['sha']}...{pull['head']['sha']}")["merge_base_commit"]["sha"]
        sides = {}
        for sign, ref in (("-", base), ("+", pull["head"]["sha"])):
            lines = raw(path, ref).splitlines()
            sides[sign] = (lines, line_paths(lines), scope(lines, kind, name, helm))
        if not sides["-"][2] or not sides["+"][2]:
            problems.append("nie znaleziono workloadu w pliku")
        if any(tangled(*sides[sign], context) for sign in "-+" for context in rules):
            problems.append("kotwica, alias lub << przy securityContext")
        changed, kept = diff_lines(sides["-"][0], sides["+"][0])
        moved = [sides["-"][0][old].strip() for old, new in kept if sides["-"][1][old] != sides["+"][1][new]]
        if moved:
            problems.append(f"zmieniona struktura YAML: {' | '.join(moved)[:200]}")
        for sign, index in changed:
            lines, paths, lines_in_scope = sides[sign]
            text = lines[index]
            if not text.strip():
                continue
            line_path = paths[index] if index in lines_in_scope else None
            prefix = next((context for context in rules if line_path and line_path[:len(context)] == context), None)
            relative = line_path[len(prefix):] if prefix else None
            if prefix and relative in rules[prefix][0] and (ITEM_LINE if relative[-1:] == ("[]",) else ADDED_LINE if sign == "+" else REMOVED_LINE).match(text):
                if sign == "-":
                    expected.append(text.strip())
            else:
                (added if sign == "+" else removed).append(text.strip())
        for context, (_, listed) in rules.items():
            old, new = (drops(*sides[sign], context) for sign in "-+")
            if old - new and "ALL" not in new:
                problems.append(f"capabilities.drop traci {', '.join(sorted(old - new))}")
            if new - old - listed:
                problems.append(f"capabilities.drop dodaje {', '.join(sorted(new - old - listed))}")
        lines, paths, lines_in_scope = sides["+"]
        keys = [paths[number] for number in sorted(lines_in_scope) if paths[number] and paths[number][-1] not in ("[]", "?") and any(paths[number][:len(context)] == context for context in rules)]
        duplicates = sorted({".".join(key[-2:]) for key in keys if keys.count(key) > 1})
        if duplicates:
            problems.append(f"zduplikowane klucze: {', '.join(duplicates)}")
    notes = [f"+{sum(item.get('additions', 0) for item in files)}/-{sum(item.get('deletions', 0) for item in files)}"]
    if outside:
        notes.append(f"UWAGA, pliki spoza kandydata: {', '.join(outside)[:200]}")
    if problems:
        notes.append(f"UWAGA, {'; '.join(problems)[:300]}")
    if added:
        notes.append(f"UWAGA, inne dodane linie: {' | '.join(added)[:300]}")
    if removed:
        notes.append(f"UWAGA, inne usunięte linie: {' | '.join(removed)[:300]}")
    if expected:
        notes.append(f"usunięte linie: {' | '.join(expected)[:300]}")
    return ", ".join(notes), bool(outside or added or removed or problems)


def mask(text):
    return re.sub(r"https?://\S+", "<link>", PULL_URL.sub(lambda match: f"#{match.group(1)}", text))


def hardening(mcp):
    try:
        mcp = mcp or Mcp(MCP_URL)
        repository = Repository()
        before = existing_branches()
        workloads, listed, errors, partial = drift_candidates(mcp, repository.namespaces - SKIP_NAMESPACES, before)
        candidates, lookup_errors = pick(workloads, repository)
        errors += lookup_errors
        stats = f"profile: {listed}, workloady z sugestiami: {len(workloads)}" + (f", błędy: {errors}" if errors else "") + (", przerwane: brak czasu" if partial else "")
        if not candidates:
            if partial:
                return f"**Hardening:** przerwane, brak czasu ({stats})", False
            if not listed:
                return f"**Hardening:** brak profili kontenerów ({stats})", False
            reason = "brak workloadów app-template ani manifestów do zmiany" if workloads else "brak kandydatów"
            return f"**Hardening:** {reason} ({stats})", errors < listed
        if remaining() < AGENT_MINIMUM:
            return f"**Hardening:** pominięte, za mało czasu ({stats})", False
        since = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        try:
            answer, state = run_agent(agent_message(candidates), int(remaining()))
        except Exception as error:
            answer, state = f"błąd wywołania agenta: {error}", "error"
        by_branch = {candidate[4]: candidate for candidate in candidates}
        try:
            after, pulls, pushed = existing_branches(), recent_pulls(since), bot_commits(since)
        except Exception as error:
            return f"**Hardening:** {mask(answer)[:200]}; nie udało się sprawdzić gałęzi i PR: {mask(str(error))[:100]} ({stats})", False
        changed = sorted(branch for branch, sha in after.items() if before.get(branch) != sha)
        ours = sorted((pull for pull in pulls if pull["head"]["ref"] in by_branch and (pull["head"].get("repo") or {}).get("full_name") == REPOSITORY), key=lambda pull: pull["number"])
        numbers = [pull["number"] for pull in ours]
        stray = [branch for branch in changed if branch not in by_branch]
        foreign = sorted(pull["number"] for pull in pulls if pull not in ours and (pull["head"]["ref"].startswith("hardening/") or is_bot(pull.get("user"))))
        cited = sorted({int(number) for number in PULL_URL.findall(answer)} - set(numbers))
        warnings = [f"UWAGA, zmienione gałęzie spoza kandydatów: {', '.join(stray)[:200]}"] if stray else []
        warnings += [f"UWAGA, nowe PR spoza kandydatów: {', '.join(f'#{number}' for number in foreign)}"] if foreign else []
        warnings += [f"UWAGA, commity bota na main: {', '.join(pushed)}"] if pushed else []
        warnings += [f"gałąź bez PR: {branch}" for branch in changed if branch in by_branch and not any(pull["head"]["ref"] == branch for pull in ours)]
        warnings += ["UWAGA, więcej niż jeden PR"] if len(numbers) > 1 else []
        warnings += ["UWAGA, PR nie do main"] if any(pull["base"]["ref"] != "main" for pull in ours) else []
        warnings += [f"UWAGA, odpowiedź agenta wskazuje PR spoza kandydatów: {', '.join(f'#{number}' for number in cited)}"] if cited else []
        ok = state == "completed" and not partial and not warnings
        if numbers:
            details = []
            for pull in ours:
                try:
                    summary, suspicious = pull_summary(pull, by_branch[pull["head"]["ref"]])
                except Exception as error:
                    summary, suspicious = f"brak podsumowania zmian: {mask(str(error))[:100]}", True
                details.append(f"https://github.com/{REPOSITORY}/pull/{pull['number']} ({summary})")
                ok = ok and not suspicious
            state_note = [] if state == "completed" else [f"zadanie {state}"]
            return f"**Hardening:** {'; '.join(details)} ({'; '.join([stats] + state_note + warnings)})", ok
        reason = mask(answer)[:200] or "brak odpowiedzi"
        return f"**Hardening:** {reason} ({'; '.join([stats] + warnings)})", ok
    except Exception as error:
        return f"**Hardening:** błąd: {mask(str(error))}", False


def post(content):
    payload = {"username": USER_AGENT, "content": content, "allowed_mentions": {"parse": []}}
    failure = "unknown"
    for attempt in range(3):
        try:
            request(WEBHOOK, payload, timeout=30)
            return True
        except urllib.error.HTTPError as error:
            failure = f"HTTP {error.code}"
            if error.code == 429:
                try:
                    delay = float(json.loads(error.read().decode() or "{}").get("retry_after", 1))
                except ValueError:
                    delay = 1.0
            elif error.code >= 500:
                delay = 2 + 3 * attempt
            else:
                break
        except OSError as error:
            failure, delay = type(error).__name__, 2 + 3 * attempt
        if attempt < 2:
            time.sleep(min(delay, 30))
    print(f"discord: {failure}", file=sys.stderr)
    return False


def notify(text):
    ok, chunk = True, ""
    for line in text.splitlines():
        line = line[:1900]
        if chunk and len(chunk) + len(line) + 1 > 1900:
            ok = post(chunk) and ok
            time.sleep(1)
            chunk = ""
        chunk = f"{chunk}\n{line}" if chunk else line
    if chunk:
        ok = post(chunk) and ok
    return ok


def main():
    signal.signal(signal.SIGTERM, terminate)
    ok, mcp, reported = True, None, False
    try:
        try:
            updates, problems = renovate_updates(), []
        except Exception as error:
            updates, problems, ok = None, [f"Renovate: błąd GitHub API: {error}"], False
        try:
            mcp = Mcp(MCP_URL)
            images, skipped, partial = image_cves(mcp)
            report = cve_report(images, updates, skipped, partial)
            ok = ok and bool(images) and not partial
        except Exception as error:
            mcp, ok = None, False
            report = [f"kubescape: błąd: {error}"]
        ok = notify("\n".join(report + problems)) and ok
        reported = True
        line, hardened = hardening(mcp)
        ok = notify(line) and hardened and ok
    except Terminated:
        notify(f"**{'Hardening' if reported else 'Podatności'}:** przerwane, zadanie przekroczyło limit czasu")
        return 1
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
