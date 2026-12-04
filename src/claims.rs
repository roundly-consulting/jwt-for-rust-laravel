//! A verified token's claims, with typed readers that fail with the PHP twin's messages.

use crypto_for_rust_laravel::jose::{self, Json, JsonObject};

use crate::error::{ClaimMismatch, JwtError, claim_error};

/// The decoded claims of a token that passed its signature and time checks, in their wire order.
#[derive(Debug, Clone, PartialEq)]
pub struct Claims {
    claims: jose::Claims,
}

impl Claims {
    /// Wraps a claims object.
    pub fn new(claims: JsonObject) -> Self {
        Self {
            claims: jose::Claims::new(claims),
        }
    }

    /// Whether the claim is present (even as `null`).
    pub fn has(&self, name: &str) -> bool {
        self.claims.has(name)
    }

    /// The claim, if present.
    pub fn get(&self, name: &str) -> Option<&Json> {
        self.claims.get(name)
    }

    /// The claim as a string, `None` when it is absent or not a string.
    pub fn get_str(&self, name: &str) -> Option<&str> {
        self.claims.get(name).and_then(Json::as_str)
    }

    /// The claim.
    ///
    /// Fails with `ClaimMismatch` when it is absent.
    pub fn require(&self, name: &str) -> Result<&Json, JwtError> {
        self.claims.require(name).map_err(claim_error)
    }

    /// The string claim.
    ///
    /// Fails with `ClaimMismatch` when it is absent or not a string.
    pub fn string(&self, name: &str) -> Result<&str, JwtError> {
        self.claims.string(name).map_err(claim_error)
    }

    /// The integer claim. A whole float (`1.0`) counts; a fraction, or a whole float outside
    /// the 64-bit range, doesn't.
    ///
    /// Fails with `ClaimMismatch` when it is absent, not an integer, or out of range.
    pub fn int(&self, name: &str) -> Result<i64, JwtError> {
        self.claims.int(name).map_err(claim_error)
    }

    /// The list-of-strings claim.
    ///
    /// Fails with `ClaimMismatch` when it is absent, not a list, or holds anything but strings.
    pub fn list(&self, name: &str) -> Result<Vec<String>, JwtError> {
        let items = match self.require(name)? {
            Json::Array(items) => items.iter().collect::<Vec<_>>(),
            // PHP decodes `{"0": …, "1": …}` to the same list as `[…]`.
            Json::Object(object)
                if object
                    .iter()
                    .enumerate()
                    .all(|(index, (key, _))| key == index.to_string()) =>
            {
                object.iter().map(|(_, value)| value).collect()
            }
            _ => {
                return Err(JwtError::ClaimMismatch(ClaimMismatch::NotA {
                    name: name.to_owned(),
                    kind: "a list",
                }));
            }
        };
        items
            .into_iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| JwtError::ClaimMismatch(ClaimMismatch::NotStrings(name.to_owned())))
            })
            .collect()
    }

    /// The OIDC `sid` claim, `None` when the token carries none.
    ///
    /// Fails when it is present but not a string.
    pub fn session_id(&self) -> Result<Option<&str>, JwtError> {
        if self.has("sid") {
            self.string("sid").map(Some)
        } else {
            Ok(None)
        }
    }

    /// The RFC 8176 `amr` claim, empty when the token carries none.
    ///
    /// Fails when it is present but not a list of strings.
    pub fn auth_methods(&self) -> Result<Vec<String>, JwtError> {
        if self.has("amr") {
            self.list("amr")
        } else {
            Ok(Vec::new())
        }
    }

    /// The OIDC `auth_time` claim (Unix seconds), `None` when the token carries none.
    ///
    /// Fails when it is present but not an integer.
    pub fn auth_time(&self) -> Result<Option<i64>, JwtError> {
        if self.has("auth_time") {
            self.int("auth_time").map(Some)
        } else {
            Ok(None)
        }
    }

    /// The `sub` claim as a canonical integer key (`"42"`, not `"042"`, `"+42"` or `" 42"`), for
    /// a host whose users have integer ids. `None` when it is absent or not one.
    pub fn subject_key(&self) -> Option<i64> {
        let subject = self.get_str("sub")?;
        let key = subject.parse::<i64>().ok()?;
        (key.to_string() == subject).then_some(key)
    }

    /// Whether the `permissions` claim lists `ability` (exactly). For claim-based authorization
    /// in a policy's `before`.
    pub fn permits(&self, ability: &str) -> bool {
        self.list("permissions")
            .is_ok_and(|permissions| permissions.iter().any(|permission| permission == ability))
    }

    /// Every claim, in order.
    pub fn all(&self) -> &JsonObject {
        self.claims.all()
    }

    /// The claims as PHP's `json_encode` writes them.
    pub fn to_json(&self) -> Option<String> {
        self.claims.all().to_php_json()
    }
}

impl From<jose::Claims> for Claims {
    fn from(claims: jose::Claims) -> Self {
        Self { claims }
    }
}
