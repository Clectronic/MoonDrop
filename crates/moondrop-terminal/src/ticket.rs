//! Compatibility types for the Windows agent and challenge generator.
//! For production ticket issuance, verification and Open proofs see [`crate::auth`].
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Shell {
    PowerShell,
    Cmd,
}

impl Shell {
    pub const fn wire_tag(self) -> u8 {
        match self {
            Self::PowerShell => 1,
            Self::Cmd => 2,
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Denied {
    #[error("authorization denied")]
    Policy,
    #[error("invalid signature")]
    Signature,
    #[error("invalid lifetime")]
    Time,
    #[error("nonce already used")]
    Replay,
    #[error("target busy")]
    Busy,
    #[error("invalid grid")]
    Grid,
}

/// Local nonce source, not the serialized Challenge frame.
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Challenge {
    pub random: [u8; 32],
}
impl Challenge {
    pub fn fresh() -> Result<Self, Denied> {
        let mut random = [0; 32];
        getrandom::fill(&mut random).map_err(|_| Denied::Policy)?;
        Ok(Self { random })
    }
}
