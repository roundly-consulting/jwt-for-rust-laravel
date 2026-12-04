//! The test application and the PHP contract goldens.

#![allow(dead_code, reason = "each test binary uses a part")]

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use jwt_for_rust_laravel::{JwtApi, JwtConfig, JwtGuardServiceProvider, JwtManager, JwtServiceProvider, TokenUser};
use laravel::Application;
use laravel::foundation::ApplicationBuilder;
use serde_json::Value;

pub const DIR: &str = env!("CARGO_MANIFEST_DIR");

/// The instant the PHP goldens were minted and verified at.
pub const NOW: i64 = 1_700_000_000;

/// A golden from `tests/goldens/contract`.
pub fn golden(name: &str) -> Value {
    testing_for_rust_laravel::goldens::json(DIR, &format!("contract/{name}.json"))
}

pub fn text(value: &Value, key: &str) -> String {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} is not a string"))
        .to_owned()
}

/// The committed PHP key pair, written once to a temp directory: `(private, public)`.
pub fn key_files() -> &'static (PathBuf, PathBuf) {
    static FILES: OnceLock<(PathBuf, PathBuf)> = OnceLock::new();
    FILES.get_or_init(|| {
        let keys = golden("keys");
        let dir = std::env::temp_dir().join(format!("jwt-for-rust-laravel-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let private = dir.join("jwt-private.key");
        let public = dir.join("jwt-public.pem");
        std::fs::write(&private, text(&keys, "private_pem")).unwrap();
        std::fs::write(&public, text(&keys, "public_pem")).unwrap();
        (private, public)
    })
}

/// The env of the PHP goldens' context: issuer `jwt-issuer`, audience `web`, service `auth`
/// issuing as `billing` with the manifest's shared secret.
pub fn envs() -> Vec<(String, String)> {
    let (private, public) = key_files();
    let keys = golden("keys");
    vec![
        ("JWT_ISSUER".into(), "jwt-issuer".into()),
        ("JWT_AUDIENCE".into(), "web".into()),
        ("JWT_PRIVATE_KEY_PATH".into(), private.display().to_string()),
        ("JWT_PUBLIC_KEY_PATH".into(), public.display().to_string()),
        ("SERVICE_JWT_SECRET".into(), text(&keys, "hmac_secret")),
        ("JWT_SERVICE_NAME".into(), "auth".into()),
        ("JWT_SERVICE_ISSUER".into(), "billing".into()),
    ]
}

pub fn configure() -> ApplicationBuilder {
    testing_for_rust_laravel::app::configure(DIR, JwtServiceProvider).with_envs(envs())
}

/// The goldens' context, with a `users` guard of `TokenUser`s.
pub fn create() -> Application {
    configure()
        .with_providers(|providers| {
            providers.add(JwtGuardServiceProvider::<TokenUser>::new("users"));
        })
        .create()
}

/// The running application's config section, to vary per case.
pub fn config() -> JwtConfig {
    laravel::config().section::<JwtConfig>().clone()
}

/// A manager over `config`, behind the contract.
pub fn manager(config: &JwtConfig) -> Arc<dyn JwtApi> {
    Arc::new(JwtManager::from_config(config).unwrap())
}

pub fn travel_to(app: &Application, second: i64) {
    app.travel_to(laravel::time::Timestamp::from_second(second).unwrap());
}

/// JSON with every number as a float, so PHP's `1.0` equals Rust's `1`.
pub fn normalized(value: &Value) -> Value {
    match value {
        Value::Number(number) => serde_json::json!(number.as_f64()),
        Value::Array(items) => Value::Array(items.iter().map(normalized).collect()),
        Value::Object(map) => Value::Object(map.iter().map(|(key, item)| (key.clone(), normalized(item))).collect()),
        other => other.clone(),
    }
}

/// Claims as JSON.
pub fn claims_json(claims: &jwt_for_rust_laravel::Claims) -> Value {
    serde_json::from_str(&claims.to_json().unwrap()).unwrap()
}
