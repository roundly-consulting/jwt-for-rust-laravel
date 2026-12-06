//! Fleet sweep pins: no panic outside an application.

use jwt_for_rust_laravel::{JwtConfig, JwtError, JwtManager, jwt};
use package_toolkit_for_rust_laravel::app::NoApplication;

fn no_application(error: &JwtError) -> bool {
    matches!(error, JwtError::Framework(error) if error.downcast_ref::<NoApplication>().is_some())
}

#[tokio::test]
async fn the_helper_is_an_error_outside_an_application() {
    let error = jwt().await.err().unwrap_or_else(|| panic!("resolved"));
    assert!(error.downcast_ref::<NoApplication>().is_some());
}

#[test]
fn the_manager_constructors_are_an_error_outside_an_application() {
    let current = JwtManager::current().err().unwrap_or_else(|| panic!("built"));
    assert!(no_application(&current), "{current:?}");
    let config = JwtConfig::from_env(&laravel::config::Env::default());
    let built = JwtManager::from_config(&config)
        .err()
        .unwrap_or_else(|| panic!("built"));
    assert!(no_application(&built), "{built:?}");
}

#[test]
fn the_missing_key_hint_names_the_laravel_command() {
    let error = jwt_for_rust_laravel::error::KeyLoadFailed::PrivateKeyMissing("/keys/private.pem".into());
    assert!(
        error
            .to_string()
            .contains("Run `laravel jwt:generate-keys` on the issuer app"),
        "{error}"
    );
}
