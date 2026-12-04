use std::sync::Arc;

use crate::error::JwtError;
use crate::keys::{Jwks, KeyRepository};

/// The JWK Set publishing the user-token public key.
#[derive(Debug, Clone)]
pub struct PublishJwks {
    keys: Arc<KeyRepository>,
}

impl PublishJwks {
    /// Publishes the keys of `keys`.
    pub fn new(keys: Arc<KeyRepository>) -> Self {
        Self { keys }
    }

    /// The JWK Set.
    ///
    /// Fails with `KeyLoadFailed` when the public key can't be loaded.
    pub async fn execute(&self) -> Result<Jwks, JwtError> {
        self.keys.jwks().await
    }
}
