pub fn set(_content: &str, _document: Option<&str>, _key: &str, _value: &str) -> anyhow::Result<String> {
    anyhow::bail!("YAML editing is not implemented")
}

pub fn get(_content: &str, _document: Option<&str>, _key: &str) -> Option<String> {
    None
}
