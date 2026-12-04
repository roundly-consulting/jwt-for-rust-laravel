use std::sync::Arc;

use crate::claims::Claims;
use crate::denylist::Denylist;
use crate::error::{ClaimMismatch, JwtError};

/// Refuses a revoked token, and (failing closed) one whose `jti` can't be looked up.
pub(crate) struct CheckRevocation {
    denylist: Arc<dyn Denylist>,
}

impl CheckRevocation {
    pub(crate) fn new(denylist: Arc<dyn Denylist>) -> Self {
        Self { denylist }
    }

    pub(crate) async fn execute(&self, claims: &Claims) -> Result<(), JwtError> {
        let jti = claims
            .get_str("jti")
            .filter(|jti| !jti.is_empty())
            .ok_or(JwtError::ClaimMismatch(ClaimMismatch::NoJti))?;
        if self.denylist.has(jti).await? {
            return Err(JwtError::TokenRevoked { jti: jti.to_owned() });
        }
        Ok(())
    }
}
