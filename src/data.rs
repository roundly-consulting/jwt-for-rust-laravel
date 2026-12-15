//! What the API takes and returns: scopes, mint and issue requests, issued tokens.

use std::fmt;
use std::time::Duration;

use crypto_for_rust_laravel::jose::{Json, JsonObject};
use laravel::time::Timestamp;
use serde::Serialize;

use crate::error::InvalidRequest;

/// A token scope: a built-in one, or any custom string.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(into = "String")]
pub enum Scope {
    /// `access`: a user's API access token.
    Access,
    /// `2fa_pending`: a second-factor challenge.
    TwoFaPending,
    /// `email_verify`: an email-verification link.
    EmailVerify,
    /// `service`: a machine-to-machine token.
    Service,
    /// Any other scope.
    Custom(String),
}

impl Scope {
    /// The wire value (`access`, `2fa_pending`, …).
    pub fn as_str(&self) -> &str {
        match self {
            Self::Access => "access",
            Self::TwoFaPending => "2fa_pending",
            Self::EmailVerify => "email_verify",
            Self::Service => "service",
            Self::Custom(scope) => scope,
        }
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<&str> for Scope {
    fn from(scope: &str) -> Self {
        match scope {
            "access" => Self::Access,
            "2fa_pending" => Self::TwoFaPending,
            "email_verify" => Self::EmailVerify,
            "service" => Self::Service,
            other => Self::Custom(other.to_owned()),
        }
    }
}

impl From<String> for Scope {
    fn from(scope: String) -> Self {
        Self::from(scope.as_str())
    }
}

impl From<Scope> for String {
    fn from(scope: Scope) -> Self {
        scope.as_str().to_owned()
    }
}

/// A freshly minted or issued token. Its `Debug` redacts the bearer token.
#[derive(Clone, PartialEq, Eq)]
pub struct IssuedToken {
    /// The compact JWS.
    pub token: String,
    /// When it expires (its `exp`).
    pub expires_at: Timestamp,
    /// Its `jti`.
    pub jti: String,
}

impl std::fmt::Debug for IssuedToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedToken")
            .field("token", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .field("jti", &self.jti)
            .finish()
    }
}

/// A user token of any scope: what [`JwtApi::mint`](crate::JwtApi::mint) signs.
#[derive(Debug, Clone, PartialEq)]
pub struct MintRequest {
    /// The `sub`.
    pub subject: String,
    /// The `scope`.
    pub scope: Scope,
    /// The lifetime (whole seconds). Zero mints a token that is already at its `exp`.
    pub ttl: Duration,
    /// Extra claims; the registered ones (`iss`, `aud`, `sub`, `iat`, `nbf`, `exp`, `jti`,
    /// `scope`) always win over these.
    pub claims: JsonObject,
    /// The `aud`, instead of the configured `JWT_AUDIENCE`.
    pub audience: Option<String>,
}

impl MintRequest {
    /// A token for `subject` with `scope`, living `ttl`.
    pub fn new(subject: impl Into<String>, scope: impl Into<Scope>, ttl: Duration) -> Self {
        Self {
            subject: subject.into(),
            scope: scope.into(),
            ttl,
            claims: JsonObject::new(),
            audience: None,
        }
    }

    /// Adds extra claims (later names replace earlier values in place).
    #[must_use]
    #[allow(clippy::needless_pass_by_value, reason = "a builder takes what it is given")]
    pub fn claims(mut self, claims: JsonObject) -> Self {
        for (name, value) in claims.iter() {
            self.claims.insert(name, value.clone());
        }
        self
    }

    /// Mints for `audience` instead of the configured one.
    #[must_use]
    pub fn audience(mut self, audience: impl Into<String>) -> Self {
        self.audience = Some(audience.into());
        self
    }
}

/// An access token (`scope=access`), built fluently.
///
/// ```
/// use jwt_for_rust_laravel::data::AccessTokenRequest;
///
/// let request = AccessTokenRequest::new("user-1")
///     .email("ada@example.com", true)
///     .token_version(3)
///     .permissions(["posts.view", "posts.edit"])
///     .session_id("sess-1")
///     .auth_methods(["pwd", "otp"]);
/// assert_eq!(request.subject, "user-1");
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct AccessTokenRequest {
    /// The `sub`.
    pub subject: String,
    /// The `email` claim (`null` when not set).
    pub email: Option<String>,
    /// The `email_verified` claim.
    pub email_verified: bool,
    /// The `tv` claim (the user's token version).
    pub token_version: i64,
    /// The `permissions` claim.
    pub permissions: Vec<String>,
    /// Extra claims; the access-token and registered claims always win over these.
    pub extra_claims: JsonObject,
    /// The `aud`, instead of the configured one.
    pub audience: Option<String>,
    /// The lifetime in seconds, instead of `JWT_TTL`.
    pub ttl: Option<i64>,
    /// The OIDC `sid` claim.
    pub session_id: Option<String>,
    /// The RFC 8176 `amr` claim.
    pub auth_methods: Option<Vec<String>>,
    /// The OIDC `auth_time` claim (Unix seconds).
    pub auth_time: Option<i64>,
    /// The first invalid value a builder was given; the mint refuses the request with it.
    pub(crate) invalid: Option<InvalidRequest>,
}

impl AccessTokenRequest {
    /// An access token for `subject` (an id, rendered as a string).
    #[allow(
        clippy::needless_pass_by_value,
        reason = "takes a string or an integer id, as PHP does"
    )]
    pub fn new(subject: impl ToString) -> Self {
        Self {
            subject: subject.to_string(),
            email: None,
            email_verified: false,
            token_version: 0,
            permissions: Vec::new(),
            extra_claims: JsonObject::new(),
            audience: None,
            ttl: None,
            session_id: None,
            auth_methods: None,
            auth_time: None,
            invalid: None,
        }
    }

    /// The `email` and `email_verified` claims.
    #[must_use]
    pub fn email(mut self, email: impl Into<String>, verified: bool) -> Self {
        self.email = Some(email.into());
        self.email_verified = verified;
        self
    }

    /// The `tv` claim.
    #[must_use]
    pub fn token_version(mut self, version: i64) -> Self {
        self.token_version = version;
        self
    }

    /// The `permissions` claim.
    #[must_use]
    pub fn permissions<I, S>(mut self, permissions: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.permissions = permissions.into_iter().map(Into::into).collect();
        self
    }

    /// Merges extra claims (an open claim map; later names replace earlier values in place).
    #[must_use]
    #[allow(clippy::needless_pass_by_value, reason = "a builder takes what it is given")]
    pub fn with_claims(mut self, claims: JsonObject) -> Self {
        for (name, value) in claims.iter() {
            self.extra_claims.insert(name, value.clone());
        }
        self
    }

    /// Adds one extra claim.
    #[must_use]
    pub fn with_claim(mut self, name: impl Into<String>, value: impl Into<Json>) -> Self {
        self.extra_claims.insert(name, value.into());
        self
    }

    /// Mints for `audience` instead of the configured `JWT_AUDIENCE`.
    #[must_use]
    pub fn audience(mut self, audience: impl Into<String>) -> Self {
        self.audience = Some(audience.into());
        self
    }

    /// The lifetime in seconds. Under one second, the mint is refused.
    #[must_use]
    pub fn ttl(mut self, seconds: i64) -> Self {
        if seconds < 1 {
            return self.refuse(InvalidRequest::Ttl);
        }
        self.ttl = Some(seconds);
        self
    }

    /// The OIDC `sid` claim: the login session the token belongs to. Empty, and the mint is
    /// refused.
    #[must_use]
    #[allow(
        clippy::needless_pass_by_value,
        reason = "takes a string or an integer id, as PHP does"
    )]
    pub fn session_id(mut self, session_id: impl ToString) -> Self {
        let session_id = session_id.to_string();
        if session_id.is_empty() {
            return self.refuse(InvalidRequest::SessionId);
        }
        self.session_id = Some(session_id);
        self
    }

    /// The RFC 8176 `amr` claim (`pwd`, `otp`, `hwk`, …); duplicates are dropped, the first
    /// occurrence wins. No method, or an empty one, and the mint is refused.
    #[must_use]
    pub fn auth_methods<I, S>(mut self, methods: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let methods: Vec<String> = methods.into_iter().map(Into::into).collect();
        if methods.is_empty() || methods.iter().any(String::is_empty) {
            return self.refuse(InvalidRequest::AuthMethods);
        }
        let mut unique: Vec<String> = Vec::with_capacity(methods.len());
        for method in methods {
            if !unique.contains(&method) {
                unique.push(method);
            }
        }
        self.auth_methods = Some(unique);
        self
    }

    /// The OIDC `auth_time` claim: when the subject actually authenticated.
    #[must_use]
    pub fn auth_time(mut self, time: Timestamp) -> Self {
        self.auth_time = Some(time.as_second());
        self
    }

    /// The access-token claim map handed to the generic mint: the extras, then `email`,
    /// `email_verified`, `tv`, `permissions`, and `sid`, `amr`, `auth_time` when set.
    pub fn to_claims(&self) -> JsonObject {
        let mut claims = self.extra_claims.clone();
        claims.insert("email", self.email.as_deref().map_or(Json::Null, Json::from));
        claims.insert("email_verified", Json::Bool(self.email_verified));
        claims.insert("tv", Json::Int(self.token_version));
        claims.insert(
            "permissions",
            Json::Array(
                self.permissions
                    .iter()
                    .map(|permission| Json::from(permission.as_str()))
                    .collect(),
            ),
        );
        if let Some(session_id) = &self.session_id {
            claims.insert("sid", Json::from(session_id.as_str()));
        }
        if let Some(methods) = &self.auth_methods {
            claims.insert(
                "amr",
                Json::Array(methods.iter().map(|method| Json::from(method.as_str())).collect()),
            );
        }
        if let Some(time) = self.auth_time {
            claims.insert("auth_time", Json::Int(time));
        }
        claims
    }

    /// The first invalid value a builder was given, else the first invalid public field set
    /// directly (a TTL under one second, an empty session id, no or an empty auth method).
    pub fn invalid(&self) -> Option<InvalidRequest> {
        self.invalid.or_else(|| {
            if self.ttl.is_some_and(|ttl| ttl < 1) {
                Some(InvalidRequest::Ttl)
            } else if self.session_id.as_deref().is_some_and(str::is_empty) {
                Some(InvalidRequest::SessionId)
            } else if self
                .auth_methods
                .as_ref()
                .is_some_and(|methods| methods.is_empty() || methods.iter().any(String::is_empty))
            {
                Some(InvalidRequest::AuthMethods)
            } else {
                None
            }
        })
    }

    fn refuse(mut self, reason: InvalidRequest) -> Self {
        self.invalid.get_or_insert(reason);
        self
    }
}

/// A service token (HS256, `scope=service`).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ServiceTokenRequest {
    /// The `aud`, instead of `JWT_SERVICE_AUDIENCE`.
    pub audience: Option<String>,
    /// Caller claims; a registered name is refused, never merged.
    pub claims: JsonObject,
    /// The lifetime, instead of `SERVICE_JWT_TTL`: whole seconds from 1 to `JWT_SERVICE_MAX_TTL`.
    pub ttl: Option<Duration>,
    /// The `sub`: non-empty, at most 255 bytes, no control characters or surrounding whitespace.
    pub subject: Option<String>,
}

impl ServiceTokenRequest {
    /// A token for the default audience.
    pub fn new() -> Self {
        Self::default()
    }

    /// A token for `audience`.
    pub fn to(audience: impl Into<String>) -> Self {
        Self::new().audience(audience)
    }

    /// The `aud`.
    #[must_use]
    pub fn audience(mut self, audience: impl Into<String>) -> Self {
        self.audience = Some(audience.into());
        self
    }

    /// Adds caller claims.
    #[must_use]
    #[allow(clippy::needless_pass_by_value, reason = "a builder takes what it is given")]
    pub fn claims(mut self, claims: JsonObject) -> Self {
        for (name, value) in claims.iter() {
            self.claims.insert(name, value.clone());
        }
        self
    }

    /// Adds one caller claim.
    #[must_use]
    pub fn claim(mut self, name: impl Into<String>, value: impl Into<Json>) -> Self {
        self.claims.insert(name, value.into());
        self
    }

    /// The lifetime.
    #[must_use]
    pub fn ttl(mut self, ttl: Duration) -> Self {
        self.ttl = Some(ttl);
        self
    }

    /// The `sub`.
    #[must_use]
    pub fn subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = Some(subject.into());
        self
    }
}

/// How [`verify`](crate::JwtApi#method.verify) checks a user token.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifyOptions {
    /// The audience to pin, instead of `JWT_AUDIENCE`.
    pub audience: Option<String>,
    /// Whether a revoked token (and, failing closed, one without a `jti`) is refused too.
    pub check_denylist: bool,
}

impl VerifyOptions {
    /// Pins `audience`.
    #[must_use]
    pub fn audience(mut self, audience: impl Into<String>) -> Self {
        self.audience = Some(audience.into());
        self
    }

    /// Refuses revoked tokens too.
    #[must_use]
    pub fn check_denylist(mut self) -> Self {
        self.check_denylist = true;
        self
    }
}
