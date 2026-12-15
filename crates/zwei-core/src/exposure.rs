//! Exposure: the position an attacker must hold to exploit a Finding.

use serde::{Deserialize, Serialize};

/// The position an attacker must hold to exploit a Finding.
///
/// Outside: `Internet`, `Repo`, `Content`. Inside: `Network`, `Local`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Exposure {
    Internet,
    Repo,
    Content,
    Network,
    Local,
}

impl Exposure {
    /// True for Outside Exposure (`internet`, `repo`, `content`).
    pub fn is_outside(self) -> bool {
        matches!(
            self,
            Exposure::Internet | Exposure::Repo | Exposure::Content
        )
    }
}
