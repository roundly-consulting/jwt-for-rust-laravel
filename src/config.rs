//! The package's settings, read from the PHP twin's environment variables.

use std::path::PathBuf;
use std::sync::Arc;

use laravel::config::Section;
use laravel::str::Str;
use package_toolkit_for_rust_laravel::config::{Ranged, Secret};

use crate::error::{JwtError, JwtMisconfigured};

/// `i64::MAX`, the open upper bound of a TTL.
const OPEN: i64 = i64::MAX;

/// The package's settings. A blank variable takes its default; one that doesn't parse stops the
/// application at boot.
#[derive(Clone, Debug, Section)]
pub struct JwtConfig {
    /// The RS256 private key (`JWT_PRIVATE_KEY_PATH`, default `storage/jwt-private.key`). Only
    /// minting reads it. A relative path is anchored at the application's base path.
    #[env("JWT_PRIVATE_KEY_PATH")]
    pub private_key_path: Option<String>,

    /// The RS256 public key (`JWT_PUBLIC_KEY_PATH`, default `storage/jwt-public.pem`).
    #[env("JWT_PUBLIC_KEY_PATH")]
    pub public_key_path: Option<String>,

    /// The `iss` user tokens carry and must carry (`JWT_ISSUER`; minting and verifying fail
    /// without it).
    #[env("JWT_ISSUER")]
    pub issuer: Option<String>,

    /// The `aud` user tokens carry by default and must carry (`JWT_AUDIENCE`; required like the
    /// issuer).
    #[env("JWT_AUDIENCE")]
    pub audience: Option<String>,

    /// Access-token lifetime in seconds (`JWT_TTL`, at least 1).
    #[env("JWT_TTL", default = "900")]
    pub ttl: Ranged<1, OPEN>,

    /// `2fa_pending` token lifetime in seconds (`JWT_CHALLENGE_TTL`, at least 1).
    #[env("JWT_CHALLENGE_TTL", default = "300")]
    pub challenge_ttl: Ranged<1, OPEN>,

    /// `email_verify` token lifetime in seconds (`JWT_VERIFY_TTL`, at least 1).
    #[env("JWT_VERIFY_TTL", default = "3600")]
    pub verify_ttl: Ranged<1, OPEN>,

    /// Clock-skew grace in seconds for `exp`, `nbf` and `iat` (`JWT_LEEWAY`, at least 0).
    #[env("JWT_LEEWAY", default = "10")]
    pub leeway: Ranged<0, OPEN>,

    /// The `kid` header minted into user tokens and published in the JWK Set (`JWT_KID`).
    #[env("JWT_KID")]
    pub kid: Option<String>,

    /// Whether `jwt` guards refuse revoked tokens, and tokens without a `jti`
    /// (`JWT_CHECK_DENYLIST`).
    #[env("JWT_CHECK_DENYLIST", default = true)]
    pub check_denylist: bool,

    /// The cache store of the `jti` denylist (`JWT_DENYLIST_STORE`, default the app's default
    /// store).
    #[env("JWT_DENYLIST_STORE")]
    pub denylist_store: Option<String>,

    /// The cache key prefix of the denylist (`JWT_DENYLIST_PREFIX`).
    #[env("JWT_DENYLIST_PREFIX", default = "jwt:denylist:")]
    pub denylist_prefix: String,

    /// The mesh-wide HS256 secret (`SERVICE_JWT_SECRET`, at least 32 random bytes).
    #[env("SERVICE_JWT_SECRET")]
    pub service_secret: Option<Secret>,

    /// Per-issuer HS256 secrets, `billing:<secret>,api:<secret>` (`SERVICE_JWT_SECRETS`);
    /// overrides the shared secret when set.
    #[env("SERVICE_JWT_SECRETS")]
    pub service_secrets: Option<Secret>,

    /// This service's own name: the `aud` inbound service tokens must carry
    /// (`JWT_SERVICE_NAME`, else `APP_SERVICE`, else a slug of `APP_NAME`).
    #[env("JWT_SERVICE_NAME")]
    pub service_name: Option<String>,

    /// A host's service identifier (`APP_SERVICE`), the fallback of the service name and issuer.
    #[env("APP_SERVICE")]
    pub app_service: Option<String>,

    /// The `iss` of minted service tokens (`JWT_SERVICE_ISSUER`, else `APP_SERVICE`, else the
    /// service name).
    #[env("JWT_SERVICE_ISSUER")]
    pub service_issuer: Option<String>,

    /// The default audience of minted service tokens (`JWT_SERVICE_AUDIENCE`).
    #[env("JWT_SERVICE_AUDIENCE")]
    pub service_audience: Option<String>,

    /// Service-token lifetime in seconds (`SERVICE_JWT_TTL`, at least 1).
    #[env("SERVICE_JWT_TTL", default = "60")]
    pub service_ttl: Ranged<1, OPEN>,

    /// The longest per-call service-token TTL, in seconds (`JWT_SERVICE_MAX_TTL`, at least 1).
    #[env("JWT_SERVICE_MAX_TTL", default = "3600")]
    pub service_max_ttl: Ranged<1, OPEN>,

    /// Whether the service guard refuses revoked tokens (`JWT_SERVICE_CHECK_DENYLIST`).
    #[env("JWT_SERVICE_CHECK_DENYLIST", default = false)]
    pub service_check_denylist: bool,

    /// The issuers inbound service tokens may come from, comma-separated (`JWT_SERVICE_ISSUERS`;
    /// empty allows any).
    #[env("JWT_SERVICE_ISSUERS")]
    pub service_issuers: Option<String>,

    /// Whether [`authorize_from_claims`](crate::authorize_from_claims) and
    /// [`authorize_from_token`](crate::authorize_from_token) grant abilities from a token's
    /// `permissions` claim (`JWT_AUTHORIZE_FROM_CLAIMS`, off by default; a value that isn't a
    /// boolean stops the application).
    #[env("JWT_AUTHORIZE_FROM_CLAIMS", default = false)]
    pub authorize_from_claims: bool,
}

/// The effective settings, resolved once from the config section and the `app` section.
#[derive(Debug, Clone)]
pub(crate) struct Settings {
    pub(crate) private_key_path: PathBuf,
    pub(crate) public_key_path: PathBuf,
    pub(crate) issuer: Option<String>,
    pub(crate) audience: Option<String>,
    pub(crate) ttl: i64,
    pub(crate) challenge_ttl: i64,
    pub(crate) verify_ttl: i64,
    pub(crate) leeway: i64,
    pub(crate) kid: Option<String>,
    pub(crate) check_denylist: bool,
    pub(crate) denylist_store: Option<String>,
    pub(crate) denylist_prefix: String,
    pub(crate) service: Arc<ServiceSettings>,
}

/// The service-token half of [`Settings`].
#[derive(Debug, Clone)]
pub(crate) struct ServiceSettings {
    pub(crate) secret: Option<Secret>,
    pub(crate) secrets: Vec<(String, Secret)>,
    pub(crate) name: String,
    pub(crate) issuer: String,
    pub(crate) audience: Option<String>,
    pub(crate) ttl: i64,
    pub(crate) max_ttl: i64,
    pub(crate) check_denylist: bool,
    pub(crate) issuers: Vec<String>,
}

impl Settings {
    /// Resolves the settings of the running application.
    ///
    /// Fails when `SERVICE_JWT_SECRETS` is malformed.
    pub(crate) fn current() -> Result<Self, JwtError> {
        Self::of(laravel::config().section::<JwtConfig>())
    }

    /// The settings of `config`, with the running application's name and paths.
    pub(crate) fn of(config: &JwtConfig) -> Result<Self, JwtError> {
        let app = &laravel::config().app;
        Self::resolve(config, &app.name, &app.base_path, |name| app.storage_path(name))
    }

    pub(crate) fn resolve(
        config: &JwtConfig,
        app_name: &str,
        base_path: &std::path::Path,
        storage_path: impl Fn(&str) -> PathBuf,
    ) -> Result<Self, JwtError> {
        let key_path = |value: Option<&String>, default: &str| match value.and_then(|value| present(value)) {
            Some(path) => crate::support::resolve_key_path(path, base_path),
            None => storage_path(default),
        };
        let name = service_name(config.service_name.as_deref(), config.app_service.as_deref(), app_name);
        let issuer = config
            .service_issuer
            .as_deref()
            .and_then(present)
            .or_else(|| config.app_service.as_deref().and_then(present))
            .map_or_else(|| name.clone(), str::to_owned);
        Ok(Self {
            private_key_path: key_path(config.private_key_path.as_ref(), "jwt-private.key"),
            public_key_path: key_path(config.public_key_path.as_ref(), "jwt-public.pem"),
            issuer: config.issuer.as_deref().and_then(present).map(str::to_owned),
            audience: config.audience.as_deref().and_then(present).map(str::to_owned),
            ttl: config.ttl.get(),
            challenge_ttl: config.challenge_ttl.get(),
            verify_ttl: config.verify_ttl.get(),
            leeway: config.leeway.get(),
            kid: config.kid.as_deref().and_then(present).map(str::to_owned),
            check_denylist: config.check_denylist,
            denylist_store: config.denylist_store.as_deref().and_then(present).map(str::to_owned),
            denylist_prefix: config.denylist_prefix.clone(),
            service: Arc::new(ServiceSettings {
                secret: config
                    .service_secret
                    .clone()
                    .filter(|secret| present(secret.expose()).is_some()),
                secrets: secret_map(config.service_secrets.as_ref().map(Secret::expose))?,
                name,
                issuer,
                audience: config.service_audience.as_deref().and_then(present).map(str::to_owned),
                ttl: config.service_ttl.get(),
                max_ttl: config.service_max_ttl.get(),
                check_denylist: config.service_check_denylist,
                issuers: config.service_issuers.as_deref().map_or_else(Vec::new, |list| {
                    list.split(',')
                        .map(php_trim)
                        .filter(|issuer| !issuer.is_empty())
                        .map(str::to_owned)
                        .collect()
                }),
            }),
        })
    }
}

/// `value` unless it is blank.
fn present(value: &str) -> Option<&str> {
    (!php_trim(value).is_empty()).then_some(value)
}

/// PHP's `trim()`: space, tab, newline, carriage return, NUL and vertical tab.
pub(crate) fn php_trim(value: &str) -> &str {
    value.trim_matches([' ', '\t', '\n', '\r', '\0', '\x0b'])
}

/// This service's own name: `JWT_SERVICE_NAME`, else `APP_SERVICE`, else a slug of the app name.
fn service_name(name: Option<&str>, app_service: Option<&str>, app_name: &str) -> String {
    [name, app_service]
        .into_iter()
        .flatten()
        .map(php_trim)
        .find(|value| !value.is_empty())
        .map_or_else(|| app_name.slug(), str::to_owned)
}

/// Parses `SERVICE_JWT_SECRETS`: comma-separated `issuer:secret` pairs, each side trimmed. A
/// malformed pair or an issuer named twice is refused, never dropped.
///
/// Fails with `JwtMisconfigured` naming the problem (an issuer only when it can't be a secret).
pub fn secret_map(value: Option<&str>) -> Result<Vec<(String, Secret)>, JwtError> {
    let Some(value) = value.and_then(present) else {
        return Ok(Vec::new());
    };
    let mut map: Vec<(String, Secret)> = Vec::new();
    for (index, pair) in value.split(',').enumerate() {
        let (issuer, secret) = pair
            .split_once(':')
            .map_or(("", ""), |(issuer, secret)| (php_trim(issuer), php_trim(secret)));
        if issuer.is_empty() || secret.is_empty() {
            return Err(JwtError::JwtMisconfigured(JwtMisconfigured::MalformedSecretPair));
        }
        if let Some(first) = map.iter().position(|(known, _)| known == issuer) {
            return Err(JwtError::JwtMisconfigured(JwtMisconfigured::DuplicateSecretIssuer {
                issuer: looks_like_issuer(issuer).then(|| issuer.to_owned()),
                first: first + 1,
                second: index + 1,
            }));
        }
        map.push((issuer.to_owned(), Secret::new(secret)));
    }
    Ok(map)
}

/// Short and identifier-shaped, so not a secret written the wrong way round.
fn looks_like_issuer(issuer: &str) -> bool {
    let mut chars = issuer.chars();
    issuer.len() < 32
        && chars.next().is_some_and(|first| first.is_ascii_alphanumeric())
        && chars.all(|char| char.is_ascii_alphanumeric() || matches!(char, '.' | '_' | '-'))
}
