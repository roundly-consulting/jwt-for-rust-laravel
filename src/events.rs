//! The package's events, with the PHP twin's names and fields. They are dispatched at once.

use laravel::event::Event;
use laravel::time::Timestamp;

use crate::error::JwtErrorKind;

/// A user token was minted.
#[derive(Debug, Clone, Event)]
#[event(at_dispatch)]
pub struct UserTokenIssued {
    /// The `sub`.
    pub subject: String,
    /// The `scope`.
    pub scope: String,
    /// The `jti`.
    pub jti: String,
    /// The `exp`.
    pub expires_at: Timestamp,
}

/// A service token was issued.
#[derive(Debug, Clone, Event)]
#[event(at_dispatch)]
pub struct ServiceTokenIssued {
    /// The `iss`.
    pub issuer: String,
    /// The `aud`.
    pub audience: Option<String>,
    /// The `jti`.
    pub jti: String,
    /// The `exp`.
    pub expires_at: Timestamp,
    /// The `sub`, when the token carries one.
    pub subject: Option<String>,
}

/// A token id was put on the denylist.
#[derive(Debug, Clone, Event)]
#[event(at_dispatch)]
pub struct TokenDenied {
    /// The denied `jti`.
    pub jti: String,
    /// Until when (its `exp`).
    pub until: Timestamp,
}

/// An explicit user-token verification failed (guards resolve silently and don't dispatch it).
#[derive(Debug, Clone, Event)]
#[event(at_dispatch)]
pub struct TokenVerificationFailed {
    /// The error message.
    pub reason: String,
    /// The PHP exception class it stands for (the PHP event's `exceptionClass`, without the
    /// namespace: no class names leave the package).
    pub kind: JwtErrorKind,
}
