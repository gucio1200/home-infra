use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};
use oci_client::client::{ClientConfig, ClientProtocol};
use oci_client::secrets::RegistryAuth;
use oci_client::{Client, Reference};

use crate::tools::image::ImageRef;

const PAGE: usize = 1000;
const MAX_TAGS: usize = 20000;

pub struct Registry {
    client: Client,
}

impl Registry {
    pub fn new() -> Registry {
        Registry { client: Client::new(ClientConfig { protocol: ClientProtocol::Https, ..Default::default() }) }
    }

    fn reference(image: &ImageRef, tag: &str) -> Reference {
        Reference::with_tag(image.registry.clone(), image.repository.clone(), tag.to_string())
    }

    fn pinned(image: &ImageRef) -> Result<Reference> {
        match (&image.digest, &image.tag) {
            (Some(digest), _) => Ok(Reference::with_digest(image.registry.clone(), image.repository.clone(), digest.clone())),
            (None, Some(tag)) => Ok(Registry::reference(image, tag)),
            (None, None) => bail!("{} has no tag or digest", image.name()),
        }
    }

    pub async fn tags(&self, image: &ImageRef) -> Result<Vec<String>> {
        let reference = Registry::reference(image, "latest");
        let mut found: Vec<String> = Vec::new();
        let mut last: Option<String> = None;
        loop {
            let page = self
                .client
                .list_tags(&reference, &RegistryAuth::Anonymous, Some(PAGE), last.as_deref())
                .await
                .with_context(|| format!("list tags of {}", image.name()))?;
            let count = page.tags.len();
            let next = page.tags.last().cloned();
            found.extend(page.tags);
            if count < PAGE || found.len() >= MAX_TAGS || next.is_none() || next == last {
                break;
            }
            last = next;
        }
        found.sort();
        found.dedup();
        Ok(found)
    }

    pub async fn digest(&self, image: &ImageRef, tag: &str) -> Result<Option<String>> {
        let reference = Registry::reference(image, tag);
        match self.client.fetch_manifest_digest(&reference, &RegistryAuth::Anonymous).await {
            Ok(digest) => Ok(Some(digest)),
            Err(oci_client::errors::OciDistributionError::ImageManifestNotFoundError(_)) => Ok(None),
            Err(error) => Err(error).with_context(|| format!("resolve {}:{tag}", image.name())),
        }
    }

    pub async fn labels(&self, image: &ImageRef) -> Result<BTreeMap<String, String>> {
        let reference = Registry::pinned(image)?;
        let (_, _, config) = self
            .client
            .pull_manifest_and_config(&reference, &RegistryAuth::Anonymous)
            .await
            .with_context(|| format!("read the image config of {image}"))?;
        config_labels(&config).with_context(|| format!("the image config of {image} is not JSON"))
    }
}

fn config_labels(config: &str) -> Result<BTreeMap<String, String>> {
    let value: serde_json::Value = serde_json::from_str(config)?;
    let labels = value.pointer("/config/Labels").and_then(serde_json::Value::as_object);
    Ok(labels
        .into_iter()
        .flatten()
        .filter_map(|(key, value)| value.as_str().map(|text| (key.clone(), text.to_string())))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_labels_from_the_image_config() {
        let config = r#"{"architecture":"amd64","os":"linux","config":{"Env":["PATH=/bin"],"Labels":{"org.opencontainers.image.source":"https://github.com/Prowlarr/Prowlarr","build":"7","number":1}},"rootfs":{"type":"layers","diff_ids":[]}}"#;
        let labels = config_labels(config).unwrap();
        assert_eq!(labels.get("org.opencontainers.image.source").map(String::as_str), Some("https://github.com/Prowlarr/Prowlarr"));
        assert_eq!(labels.len(), 2);
        assert!(config_labels(r#"{"config":{"Labels":null}}"#).unwrap().is_empty());
        assert!(config_labels(r#"{"os":"linux"}"#).unwrap().is_empty());
        assert!(config_labels("not json").is_err());
    }

    #[test]
    fn pins_by_digest_then_tag() {
        let digest = "sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd";
        let image = ImageRef::parse(&format!("ghcr.io/home-operations/prowlarr:3.1.0.5799@{digest}")).unwrap();
        assert_eq!(Registry::pinned(&image).unwrap().digest(), Some(digest));
        let image = ImageRef::parse("ghcr.io/home-operations/prowlarr:3.1.0.5799").unwrap();
        assert_eq!(Registry::pinned(&image).unwrap().tag(), Some("3.1.0.5799"));
        assert!(Registry::pinned(&ImageRef::parse("ghcr.io/home-operations/prowlarr").unwrap()).is_err());
    }
}
