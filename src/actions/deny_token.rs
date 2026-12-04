use std::sync::Arc;

use laravel::time::Timestamp;

use crate::claims::Claims;
use crate::denylist::Denylist;
use crate::error::JwtError;

/// Puts a token on the denylist until its expiry.
pub struct DenyToken {
    denylist: Arc<dyn Denylist>,
}

impl DenyToken {
    /// Denies through `denylist`.
    pub fn new(denylist: Arc<dyn Denylist>) -> Self {
        Self { denylist }
    }

    /// Denies the token the verified `claims` belong to (its `jti`, until its `exp`).
    ///
    /// Fails with `ClaimMismatch` when the claims carry no string `jti` or integer `exp`, and
    /// when the denylist store fails.
    pub async fn execute(&self, claims: &Claims) -> Result<(), JwtError> {
        let jti = claims.string("jti")?;
        let exp = claims.int("exp")?;
        let until = Timestamp::from_second(exp).unwrap_or(if exp < 0 { Timestamp::MIN } else { Timestamp::MAX });
        self.denylist.deny(jti, until).await
    }
}
