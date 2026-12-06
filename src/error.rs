//! The package's errors: one variant per PHP exception class, with the PHP twin's messages.
//!
//! [`JwtError::kind`] names the PHP class (`TokenExpired`, `ClaimMismatch`, …), so a log line or
//! a `TokenVerificationFailed` listener reads the same in both languages. Token rejections render
//! 401; misconfiguration and key errors render 500.

use std::fmt;

use crypto_for_rust_laravel::error::{CryptoError, TokenNotYetValid};
use crypto_for_rust_laravel::signature::Algorithm;
use package_toolkit_for_rust_laravel::translation;

/// Everything the package can fail with.
#[derive(Debug, Clone, thiserror::Error, laravel::errors::Status)]
pub enum JwtError {
    /// The key doesn't fit the algorithm, or the token's `alg` isn't the pinned one.
    #[error("{0}")]
    #[status(401)]
    AlgorithmMismatch(AlgorithmMismatch),

    /// A claim is missing, mistyped, or doesn't match what the verifier expects.
    #[error("{0}")]
    #[status(401)]
    ClaimMismatch(ClaimMismatch),

    /// An HMAC secret is empty.
    #[error("The HMAC secret is empty.")]
    #[status(500)]
    EmptySecret,

    /// PEM key material was given as an HMAC secret.
    #[error("A PEM-encoded key cannot be used as an HMAC secret.")]
    #[status(500)]
    PemAsHmacSecret,

    /// An HMAC secret is too short or has no entropy (crypto's message).
    #[error("{0}")]
    #[status(500)]
    WeakSecret(CryptoError),

    /// The signature doesn't verify.
    #[error("{} signature verification failed.", .0.as_str())]
    #[status(401)]
    InvalidSignature(Algorithm),

    /// A key file is missing, unreadable or unusable.
    #[error("{0}")]
    #[status(500)]
    KeyLoadFailed(KeyLoadFailed),

    /// The token isn't a well-formed compact JWS.
    #[error("{0}")]
    #[status(401)]
    MalformedToken(MalformedToken),

    /// The token is past `exp` (plus the leeway).
    #[error("The token has expired.")]
    #[status(401)]
    TokenExpired,

    /// The token's `nbf` or `iat` is in the future (beyond the leeway).
    #[error("{0}")]
    #[status(401)]
    TokenNotYetValid(TokenNotYetValid),

    /// The token's `jti` is on the denylist.
    #[error("{}", revoked_message())]
    #[status(401)]
    TokenRevoked {
        /// The revoked token id.
        jti: String,
    },

    /// A claim value can't be encoded to JSON.
    #[error("A claim value could not be encoded to JSON.")]
    #[status(500)]
    UnencodableClaims,

    /// The token carries a `crit` header.
    #[error("The `crit` header is not supported.")]
    #[status(401)]
    UnexpectedCriticalHeader,

    /// The token's `typ` header is present and isn't `JWT`.
    #[error("The token `typ` header must be \"JWT\" when present.")]
    #[status(401)]
    UnexpectedTokenType,

    /// User tokens or a guard are misconfigured.
    #[error("{0}")]
    #[status(500)]
    JwtMisconfigured(JwtMisconfigured),

    /// Service tokens are misconfigured, or a service-token call is invalid.
    #[error("{0}")]
    #[status(500)]
    ServiceAuthMisconfigured(ServiceAuthMisconfigured),

    /// An access-token request was built with an invalid value (PHP's `InvalidArgumentException`).
    #[error("{0}")]
    #[status(500)]
    InvalidRequest(InvalidRequest),

    /// A cache or other framework call failed (the denylist store, an event listener).
    #[error("{0}")]
    #[status(500)]
    Framework(laravel::Error),
}

/// The PHP class an error stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
pub enum JwtErrorKind {
    /// `AlgorithmMismatch`.
    AlgorithmMismatch,
    /// `ClaimMismatch`.
    ClaimMismatch,
    /// `EmptySecret`.
    EmptySecret,
    /// `PemAsHmacSecret`.
    PemAsHmacSecret,
    /// `WeakSecret`.
    WeakSecret,
    /// `InvalidSignature`.
    InvalidSignature,
    /// `KeyLoadFailed`.
    KeyLoadFailed,
    /// `MalformedToken`.
    MalformedToken,
    /// `TokenExpired`.
    TokenExpired,
    /// `TokenNotYetValid`.
    TokenNotYetValid,
    /// `TokenRevoked`.
    TokenRevoked,
    /// `UnencodableClaims`.
    UnencodableClaims,
    /// `UnexpectedCriticalHeader`.
    UnexpectedCriticalHeader,
    /// `UnexpectedTokenType`.
    UnexpectedTokenType,
    /// `JwtMisconfigured`.
    JwtMisconfigured,
    /// `ServiceAuthMisconfigured`.
    ServiceAuthMisconfigured,
    /// `InvalidArgumentException`.
    InvalidArgument,
    /// A framework error (no PHP class of the package's own).
    Framework,
}

impl JwtErrorKind {
    /// The PHP class basename.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AlgorithmMismatch => "AlgorithmMismatch",
            Self::ClaimMismatch => "ClaimMismatch",
            Self::EmptySecret => "EmptySecret",
            Self::PemAsHmacSecret => "PemAsHmacSecret",
            Self::WeakSecret => "WeakSecret",
            Self::InvalidSignature => "InvalidSignature",
            Self::KeyLoadFailed => "KeyLoadFailed",
            Self::MalformedToken => "MalformedToken",
            Self::TokenExpired => "TokenExpired",
            Self::TokenNotYetValid => "TokenNotYetValid",
            Self::TokenRevoked => "TokenRevoked",
            Self::UnencodableClaims => "UnencodableClaims",
            Self::UnexpectedCriticalHeader => "UnexpectedCriticalHeader",
            Self::UnexpectedTokenType => "UnexpectedTokenType",
            Self::JwtMisconfigured => "JwtMisconfigured",
            Self::ServiceAuthMisconfigured => "ServiceAuthMisconfigured",
            Self::InvalidArgument => "InvalidArgumentException",
            Self::Framework => "Framework",
        }
    }
}

impl fmt::Display for JwtErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl JwtError {
    /// The stable code a client may branch on, for errors that have one (`token_revoked`).
    pub const TOKEN_REVOKED: &'static str = "token_revoked";

    /// The PHP class this error stands for.
    pub fn kind(&self) -> JwtErrorKind {
        match self {
            Self::AlgorithmMismatch(_) => JwtErrorKind::AlgorithmMismatch,
            Self::ClaimMismatch(_) => JwtErrorKind::ClaimMismatch,
            Self::EmptySecret => JwtErrorKind::EmptySecret,
            Self::PemAsHmacSecret => JwtErrorKind::PemAsHmacSecret,
            Self::WeakSecret(_) => JwtErrorKind::WeakSecret,
            Self::InvalidSignature(_) => JwtErrorKind::InvalidSignature,
            Self::KeyLoadFailed(_) => JwtErrorKind::KeyLoadFailed,
            Self::MalformedToken(_) => JwtErrorKind::MalformedToken,
            Self::TokenExpired => JwtErrorKind::TokenExpired,
            Self::TokenNotYetValid(_) => JwtErrorKind::TokenNotYetValid,
            Self::TokenRevoked { .. } => JwtErrorKind::TokenRevoked,
            Self::UnencodableClaims => JwtErrorKind::UnencodableClaims,
            Self::UnexpectedCriticalHeader => JwtErrorKind::UnexpectedCriticalHeader,
            Self::UnexpectedTokenType => JwtErrorKind::UnexpectedTokenType,
            Self::JwtMisconfigured(_) => JwtErrorKind::JwtMisconfigured,
            Self::ServiceAuthMisconfigured(_) => JwtErrorKind::ServiceAuthMisconfigured,
            Self::InvalidRequest(_) => JwtErrorKind::InvalidArgument,
            Self::Framework(_) => JwtErrorKind::Framework,
        }
    }

    /// The stable code of a revoked token (`token_revoked`), `None` for every other error.
    pub fn error_code(&self) -> Option<&'static str> {
        matches!(self, Self::TokenRevoked { .. }).then_some(Self::TOKEN_REVOKED)
    }

    /// Whether this is a JWT exception in PHP's sense (`JwtException`): a token or key failure,
    /// as opposed to a misconfiguration, an invalid call or a framework failure.
    pub fn is_jwt_exception(&self) -> bool {
        !matches!(
            self,
            Self::JwtMisconfigured(_)
                | Self::ServiceAuthMisconfigured(_)
                | Self::InvalidRequest(_)
                | Self::Framework(_)
        )
    }

    /// Whether a guard treats this error as "not authenticated" (every JWT exception but a key
    /// that can't be loaded, which is the operator's error and surfaces as a 500).
    pub fn is_rejection(&self) -> bool {
        self.is_jwt_exception() && !matches!(self, Self::KeyLoadFailed(_))
    }
}

impl From<laravel::Error> for JwtError {
    fn from(error: laravel::Error) -> Self {
        Self::Framework(error)
    }
}

fn revoked_message() -> String {
    const KEY: &str = "jwt::errors.token_revoked";
    let line = translation::trans(KEY);
    if line == KEY {
        "The token has been revoked.".to_owned()
    } else {
        line
    }
}

/// Why the algorithm doesn't fit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AlgorithmMismatch {
    /// The token's `alg` header isn't the pinned algorithm.
    #[error("Token algorithm does not match the pinned algorithm.")]
    Pinned,
    /// The key can't be used with the algorithm.
    #[error("Key type is not valid for algorithm [{}].", .0.as_str())]
    KeyForAlgorithm(Algorithm),
}

/// Which claim check failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClaimMismatch {
    /// A required claim is absent.
    #[error("Required claim [{0}] is missing.")]
    Missing(String),
    /// A claim has the wrong type (`a string`, `an integer`, `a list`, …).
    #[error("Claim [{name}] is not {kind}.")]
    NotA {
        /// The claim.
        name: String,
        /// What it should be.
        kind: &'static str,
    },
    /// A list claim holds something other than strings.
    #[error("Claim [{0}] must be a list of strings.")]
    NotStrings(String),
    /// The `iss` isn't the configured issuer.
    #[error("Token issuer does not match the expected issuer.")]
    Issuer,
    /// The `aud` isn't the expected audience.
    #[error("Token audience does not match the expected audience.")]
    Audience,
    /// A service token's `scope` isn't `service`.
    #[error("Service token scope is not \"service\".")]
    ServiceScope,
    /// A service token's `aud` isn't this service.
    #[error("Service token audience does not match this service.")]
    ServiceAudience,
    /// A service token carries no `iss`.
    #[error("Service token issuer is missing.")]
    ServiceIssuerMissing,
    /// A service token's `iss` isn't on the allow-list.
    #[error("Service token issuer is not allow-listed.")]
    ServiceIssuerNotAllowed,
    /// The denylist check needs a `jti` the token doesn't carry.
    #[error("The token carries no jti, so its revocation cannot be checked.")]
    NoJti,
}

/// Why a token isn't a well-formed compact JWS.
#[derive(Debug, Clone, thiserror::Error)]
pub enum MalformedToken {
    /// Over 8192 bytes.
    #[error("The token exceeds the maximum permitted length.")]
    TooLong,
    /// Not three dot-separated segments.
    #[error("A compact JWS must have exactly three segments.")]
    Segments,
    /// The header isn't base64url.
    #[error("The token header is not valid base64url.")]
    HeaderEncoding,
    /// The header isn't JSON.
    #[error("The token header is not valid JSON.")]
    HeaderJson,
    /// The header isn't a JSON object.
    #[error("The token header must be a JSON object.")]
    HeaderObject,
    /// The payload isn't base64url (read before verification, to pick a per-issuer secret).
    #[error("The token payload is not valid base64url.")]
    PayloadEncoding,
    /// The payload isn't JSON (read before verification, to pick a per-issuer secret).
    #[error("The token payload is not valid JSON.")]
    PayloadJson,
    /// The signature couldn't be produced.
    #[error("Failed to produce a {} signature.", .0.as_str())]
    Signing(Algorithm),
    /// What crypto's JWS reader reported, in its words.
    #[error("{0}")]
    Crypto(CryptoError),
}

/// Why a key couldn't be loaded.
#[derive(Debug, Clone, thiserror::Error)]
pub enum KeyLoadFailed {
    /// No private key at the path.
    #[error(
        "JWT private key not found at [{0}]. Run `laravel jwt:generate-keys` on the issuer app, or set JWT_PRIVATE_KEY_PATH."
    )]
    PrivateKeyMissing(String),
    /// No public key at the path.
    #[error("JWT public key not found at [{0}]. Copy the issuer's `jwt-public.pem` there, or set JWT_PUBLIC_KEY_PATH.")]
    PublicKeyMissing(String),
    /// The file exists but this process can't read it.
    #[error(
        "JWT {kind} key at [{path}] is unreadable by this process. Grant the app's user read access to it (keep a private key owner-only, 0600)."
    )]
    Unreadable {
        /// `private` or `public`.
        kind: &'static str,
        /// The path.
        path: String,
    },
    /// No private key path is configured.
    #[error("No JWT private key path configured. Set JWT_PRIVATE_KEY_PATH to mint user tokens.")]
    PrivateKeyNotConfigured,
    /// No public key path is configured.
    #[error("No JWT public key path configured. Set JWT_PUBLIC_KEY_PATH to verify user tokens.")]
    PublicKeyNotConfigured,
    /// The key was read but crypto refused it.
    #[error("The configured {kind} JWT key is unusable: {source} RS256 requires an RSA key of a minimum of 2048 bits.")]
    Unusable {
        /// `private` or `public`.
        kind: &'static str,
        /// Crypto's reason.
        source: CryptoError,
    },
}

/// A user-token or guard misconfiguration.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JwtMisconfigured {
    /// `JWT_ISSUER` isn't set.
    #[error("JWT user tokens are misconfigured: JWT_ISSUER is not set.")]
    MissingIssuer,
    /// `JWT_AUDIENCE` isn't set (or an empty audience was passed).
    #[error("JWT user tokens are misconfigured: JWT_AUDIENCE is not set.")]
    MissingAudience,
    /// No `jwt` guard is registered under the name.
    #[error("Auth guard [{0}] is not configured with the jwt driver.")]
    NotAJwtGuard(String),
    /// Two guard providers registered the same name.
    #[error("Auth guard [{0}] is registered more than once.")]
    DuplicateGuard(String),
    /// Two guard providers registered the same host user type: guards are addressed by type,
    /// so the second would silently replace the first.
    #[error(
        "Auth guards [{first}] and [{second}] authenticate the same user type; give each jwt guard its own user type."
    )]
    SharedUserType {
        /// The guard registered first.
        first: String,
        /// The guard registered second.
        second: String,
    },
    /// An access-token request names another audience than the guard's.
    #[error("The access-token request names audience [{requested}], but jwt guard [{guard}] mints for [{expected}].")]
    ConflictingAudience {
        /// The guard.
        guard: String,
        /// The request's audience.
        requested: String,
        /// The guard's audience.
        expected: String,
    },
    /// `SERVICE_JWT_SECRETS` holds a pair that isn't `issuer:secret`.
    #[error(
        "Configuration value [jwt.service.secrets] must be a comma-separated list of issuer:secret pairs, a malformed pair was given."
    )]
    MalformedSecretPair,
    /// `SERVICE_JWT_SECRETS` names an issuer twice (the issuer is shown when it can't be a secret).
    #[error("{}", duplicate_issuer_message(.issuer.as_deref(), *.first, *.second))]
    DuplicateSecretIssuer {
        /// The issuer, when it looks like one (never a value that may be a secret).
        issuer: Option<String>,
        /// The first entry naming it (1-based).
        first: usize,
        /// The second entry naming it.
        second: usize,
    },
}

fn duplicate_issuer_message(issuer: Option<&str>, first: usize, second: usize) -> String {
    match issuer {
        Some(issuer) => format!(
            "Configuration value [jwt.service.secrets] names issuer [{issuer}] more than once, each issuer needs exactly one secret."
        ),
        None => format!(
            "Configuration value [jwt.service.secrets]: entries {first} and {second} name the same issuer, each issuer needs exactly one secret. The issuer is not shown as it may be a secret, check each entry is written issuer:secret."
        ),
    }
}

/// A service-token misconfiguration, or an invalid service-token call.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ServiceAuthMisconfigured {
    /// No shared secret.
    #[error("Service token auth is misconfigured: SERVICE_JWT_SECRET is not set.")]
    MissingSecret,
    /// A configured secret is unusable (crypto's reason).
    #[error("Service token auth is misconfigured: {0}")]
    InvalidSecret(String),
    /// No issuer and no service name to fall back to.
    #[error(
        "Service token auth is misconfigured: JWT_SERVICE_ISSUER is not set and no service name (JWT_SERVICE_NAME) could be derived."
    )]
    MissingIssuer,
    /// No audience given and no default.
    #[error("Service token auth is misconfigured: no audience given and JWT_SERVICE_AUDIENCE is not set.")]
    MissingAudience,
    /// No service name to pin inbound audiences to.
    #[error(
        "Service token auth is misconfigured: no service name — set JWT_SERVICE_NAME (jwt.service.name), so inbound audiences can be pinned."
    )]
    MissingServiceName,
    /// Per-issuer mode without a secret for this service's own issuer.
    #[error(
        "Service token auth is misconfigured: SERVICE_JWT_SECRETS has no entry for this service's own issuer [{0}]."
    )]
    OwnIssuerSecretMissing(String),
    /// A per-call TTL outside 1..max, or with a fraction of a second.
    #[error(
        "Service token auth is misconfigured: a per-call service token ttl must be a whole number of seconds from 1 to {0} (jwt.service.max_ttl)."
    )]
    InvalidTtl(i64),
    /// A subject that isn't a clean identifier.
    #[error("Service token auth is misconfigured: the service token subject is invalid — {0}.")]
    InvalidSubject(&'static str),
    /// Registered claims supplied by the caller.
    #[error(
        "Service token auth is misconfigured: [{}] are registered claims and cannot be supplied by a caller.",
        .0.join(", ")
    )]
    ReservedClaims(Vec<String>),
}

/// An access-token request built with an invalid value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InvalidRequest {
    /// A TTL under one second.
    #[error("An access token TTL must be at least one second.")]
    Ttl,
    /// An empty session id.
    #[error("A session id must not be empty.")]
    SessionId,
    /// No authentication method, or an empty one.
    #[error("Authentication methods must be a non-empty list of non-empty strings.")]
    AuthMethods,
    /// `JwtFake::acting_as` without a string or integer `sub`.
    #[error("JwtFake::acting_as() needs a string or integer \"sub\" claim.")]
    ActingAsSubject,
}

/// Maps a claim-reader failure from crypto onto the package's `ClaimMismatch`.
pub(crate) fn claim_error(error: CryptoError) -> JwtError {
    use crypto_for_rust_laravel::error::ClaimMismatch as Crypto;

    match error {
        CryptoError::ClaimMismatch(Crypto::Missing(name)) => JwtError::ClaimMismatch(ClaimMismatch::Missing(name)),
        CryptoError::ClaimMismatch(Crypto::NotA { name, kind }) => {
            JwtError::ClaimMismatch(ClaimMismatch::NotA { name, kind })
        }
        other => JwtError::MalformedToken(MalformedToken::Crypto(other)),
    }
}
