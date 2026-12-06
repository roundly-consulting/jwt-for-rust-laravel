//! RS256 user tokens, HS256 service tokens, request guards, a `jti` denylist and a recording
//! fake for Laravel Rust, wire-compatible with the PHP `jwt-for-laravel`: a token either
//! language mints verifies in the other.
//!
//! The public API comes in three layers that run the same code:
//!
//! - [`jwt()`]: the facade stand-in, resolving the [`JwtApi`] contract from the container (a
//!   test can swap in [`JwtFake`]);
//! - [`JwtManager`]: the contract's implementation, for dependency injection;
//! - [`actions`]: the use cases themselves.
//!
//! ```ignore
//! Application::configure().with_providers(|providers| {
//!     providers.add(jwt_for_rust_laravel::JwtServiceProvider);
//!     providers.add(jwt_for_rust_laravel::JwtGuardServiceProvider::<TokenUser>::new("users"));
//! });
//! ```

use laravel::container::Inject;

pub mod actions;
mod authorization;
mod claims;
mod commands;
mod config;
mod contract;
pub mod data;
mod denylist;
pub mod error;
pub mod events;
mod fake;
mod guards;
mod handles;
pub mod jose;
mod keys;
mod manager;
mod provider;
mod support;

pub use authorization::{authorize_from_claims, authorize_from_token};
pub use claims::Claims;
pub use config::{JwtConfig, secret_map};
pub use contract::JwtApi;
pub use crypto_for_rust_laravel::jose::{Json, JsonObject};
pub use data::{AccessTokenRequest, IssuedToken, MintRequest, Scope, ServiceTokenRequest, VerifyOptions};
pub use denylist::{CacheDenylist, Denylist, InMemoryDenylist};
pub use error::{JwtError, JwtErrorKind};
pub use fake::{JwtFake, RecordedToken};
pub use guards::{
    ChecksPermissions, GuardOptions, GuardRegistry, GuardSettings, JwtGuard, JwtGuardServiceProvider, JwtUser,
    ServiceGuard, ServiceIdentity, TokenUser, TokenVersion,
};
pub use handles::{GuardTokens, ServiceTokens};
pub use keys::{Jwks, KeyRepository};
pub use manager::JwtManager;
pub use provider::JwtServiceProvider;
pub use support::resolve_key_path;

/// For your own [`Denylist`].
pub use package_toolkit_for_rust_laravel::async_trait;

/// The translation namespace: `jwt::errors.token_revoked`.
pub const NAMESPACE: &str = "jwt";

/// The package's API, as registered in the container: the manager, or a fake in tests.
///
/// # Errors
///
/// [`NoApplication`](package_toolkit_for_rust_laravel::app::NoApplication) outside an
/// application, or when the provider isn't registered.
pub async fn jwt() -> laravel::Result<Inject<dyn JwtApi>> {
    package_toolkit_for_rust_laravel::app::resolve::<dyn JwtApi>().await
}
