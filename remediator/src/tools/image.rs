use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ImageRef {
    pub registry: String,
    pub repository: String,
    pub tag: Option<String>,
    pub digest: Option<String>,
}

fn valid_digest(digest: &str) -> bool {
    digest
        .strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
}

fn valid_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 128
        && tag.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
        && tag.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn valid_repository(repository: &str) -> bool {
    !repository.is_empty()
        && repository.split('/').all(|part| {
            !part.is_empty()
                && part.bytes().next().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                && part.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
        })
}

impl ImageRef {
    pub fn parse(text: &str) -> Option<ImageRef> {
        let text = text.trim();
        let (rest, digest) = match text.split_once('@') {
            Some((rest, digest)) => (rest, Some(digest.to_string())),
            None => (text, None),
        };
        if digest.as_deref().is_some_and(|d| !valid_digest(d)) {
            return None;
        }
        let slash = rest.rfind('/');
        let colon = rest.rfind(':');
        let (name, tag) = match colon {
            Some(c) if slash.is_none_or(|s| c > s) => (&rest[..c], Some(rest[c + 1..].to_string())),
            _ => (rest, None),
        };
        if tag.as_deref().is_some_and(|t| !valid_tag(t)) {
            return None;
        }
        let (registry, repository) = match name.split_once('/') {
            Some((first, remainder)) if first.contains('.') || first.contains(':') || first == "localhost" => {
                (first.to_string(), remainder.to_string())
            }
            _ => ("docker.io".to_string(), name.to_string()),
        };
        let registry = match registry.as_str() {
            "index.docker.io" | "registry-1.docker.io" => "docker.io".to_string(),
            _ => registry,
        };
        let repository = if registry == "docker.io" && !repository.contains('/') {
            format!("library/{repository}")
        } else {
            repository
        };
        if !valid_repository(&repository) || registry.is_empty() {
            return None;
        }
        Some(ImageRef { registry, repository, tag, digest })
    }

    pub fn name(&self) -> String {
        format!("{}/{}", self.registry, self.repository)
    }

    pub fn spellings(&self) -> Vec<String> {
        let mut found = vec![self.name()];
        if self.registry == "docker.io" {
            found.push(self.repository.clone());
            found.push(format!("index.docker.io/{}", self.repository));
            if let Some(short) = self.repository.strip_prefix("library/") {
                found.push(short.to_string());
                found.push(format!("docker.io/{short}"));
            }
        }
        found
    }

    pub fn with(&self, tag: &str, digest: &str) -> ImageRef {
        ImageRef { tag: Some(tag.to_string()), digest: Some(digest.to_string()), ..self.clone() }
    }

    pub fn short(&self) -> String {
        self.repository.rsplit('/').next().unwrap_or(&self.repository).to_string()
    }
}

impl fmt::Display for ImageRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.name())?;
        if let Some(tag) = &self.tag {
            write!(formatter, ":{tag}")?;
        }
        if let Some(digest) = &self.digest {
            write!(formatter, "@{digest}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd";

    #[test]
    fn parses_full_reference() {
        let image = ImageRef::parse(&format!("ghcr.io/home-operations/prowlarr:3.1.0.5799@{DIGEST}")).unwrap();
        assert_eq!(image.registry, "ghcr.io");
        assert_eq!(image.repository, "home-operations/prowlarr");
        assert_eq!(image.tag.as_deref(), Some("3.1.0.5799"));
        assert_eq!(image.digest.as_deref(), Some(DIGEST));
        assert_eq!(image.short(), "prowlarr");
    }

    #[test]
    fn normalizes_docker_hub() {
        let image = ImageRef::parse("python:3.15-alpine").unwrap();
        assert_eq!(image.name(), "docker.io/library/python");
        assert!(image.spellings().contains(&"python".to_string()));
        assert!(image.spellings().contains(&"docker.io/library/python".to_string()));
        let image = ImageRef::parse("index.docker.io/anchore/grype:v0.122.1").unwrap();
        assert_eq!(image.name(), "docker.io/anchore/grype");
    }

    #[test]
    fn keeps_registry_port_and_digest_only() {
        let image = ImageRef::parse(&format!("registry:5000/team/app@{DIGEST}")).unwrap();
        assert_eq!(image.registry, "registry:5000");
        assert_eq!(image.tag, None);
        let image = ImageRef::parse(&format!("docker.io/library/python@{DIGEST}")).unwrap();
        assert_eq!(image.tag, None);
        assert_eq!(image.to_string(), format!("docker.io/library/python@{DIGEST}"));
    }

    #[test]
    fn rejects_bad_input() {
        assert!(ImageRef::parse("ghcr.io/a/b:tag@sha256:xyz").is_none());
        assert!(ImageRef::parse("ghcr.io/A/b:tag").is_none());
        assert!(ImageRef::parse("ghcr.io/a/b:$(id)").is_none());
        assert!(ImageRef::parse("ghcr.io/a//b:1").is_none());
    }
}
