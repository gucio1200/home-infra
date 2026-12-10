use anyhow::{Context, Result};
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
}
