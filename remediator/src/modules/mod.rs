pub mod actions;
pub mod analysts;
pub mod forges;
pub mod notifiers;
pub mod patchers;
pub mod platforms;
pub mod sources;

use crate::tools::repo::Files;

pub struct Snapshot {
    pub sha: String,
    pub files: Files,
}
