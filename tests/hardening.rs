//! Error reporting, redaction and guard registration.

mod common;

use std::sync::{Arc, Mutex};

use crypto_for_rust_laravel::signature::Algorithm;
use jwt_for_rust_laravel::error::JwtMisconfigured;
use jwt_for_rust_laravel::{AccessTokenRequest, JwtError, JwtGuardServiceProvider, TokenUser, jwt};

/// A server-side failure (a broken key, a misconfiguration) is reported like any other 5xx, as
/// the PHP twin leaves its exceptions reportable; a rejected token (401) is not.
#[laravel::test]
async fn a_server_error_is_reported() -> laravel::Result<()> {
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink = Arc::clone(&seen);
    let app = common::configure()
        .with_errors(move |errors, _| {
            let sink = Arc::clone(&sink);
            errors.report_all(move |error| sink.lock().unwrap().push(error.to_string()));
        })
        .create();
    app.scope(async || {
        laravel::report(JwtError::JwtMisconfigured(JwtMisconfigured::MissingIssuer));
        Ok::<(), laravel::Error>(())
    })
    .await?;
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(seen[0].contains("JWT_ISSUER"), "{seen:?}");
    Ok(())
}

/// `{:?}` of an issued token never prints the bearer token itself.
#[laravel::test(app = common::create)]
async fn an_issued_token_redacts_its_debug() -> laravel::Result<()> {
    let issued = jwt()
        .await?
        .mint_access_token(AccessTokenRequest::new("user-1"))
        .await?;
    let debug = format!("{issued:?}");
    assert!(!debug.contains(&issued.token), "{debug}");
    assert!(debug.contains(&issued.jti), "{debug}");
    assert!(debug.contains("[redacted]"), "{debug}");
    Ok(())
}

fn shared_user_type() -> laravel::Application {
    common::configure()
        .with_providers(|providers| {
            providers.add(JwtGuardServiceProvider::<TokenUser>::new("users"));
            providers.add(
                JwtGuardServiceProvider::<TokenUser>::new("internal")
                    .audience("internal")
                    .check_denylist(false),
            );
        })
        .create()
}

/// Guards are addressed by user type, so a second guard for the same type would silently
/// replace the first one's audience, scope and denylist setting: it stops the boot instead.
#[tokio::test]
async fn two_guards_for_one_user_type_stop_the_boot() {
    let error = shared_user_type().boot().await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("Auth guards [users] and [internal] authenticate the same user type"),
        "{error}"
    );
}

/// A token whose unverified payload names `issuer`, with a junk signature.
fn token_from(issuer: &str) -> String {
    use crypto_for_rust_laravel::codec::base64url;
    let header = base64url::encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = base64url::encode(format!(r#"{{"iss":"{issuer}","aud":"auth","scope":"service"}}"#).as_bytes());
    format!("{header}.{payload}.{}", base64url::encode([7u8; 32]))
}

#[laravel::test(app = common::create)]
async fn per_issuer_mode_fails_alike_for_unknown_issuers_and_flags_a_bad_known_secret(
    app: laravel::Application,
) -> laravel::Result<()> {
    let _ = &app;
    let mut config = common::config();
    config.service_name = Some("auth".to_owned());
    config.service_secrets = Some(package_toolkit_for_rust_laravel::config::Secret::new(format!(
        "billing:{},weak:short",
        "abcdefgh".repeat(5)
    )));
    let manager = common::manager(&config);
    for _ in 0..2 {
        let unknown = manager.verify_service_token(&token_from("stranger")).await;
        assert!(
            matches!(unknown, Err(JwtError::InvalidSignature(Algorithm::HS256))),
            "{unknown:?}"
        );
    }
    let known = manager.verify_service_token(&token_from("billing")).await;
    assert!(
        matches!(known, Err(JwtError::InvalidSignature(Algorithm::HS256))),
        "{known:?}"
    );
    let weak = manager.verify_service_token(&token_from("weak")).await;
    assert!(matches!(weak, Err(JwtError::ServiceAuthMisconfigured(_))), "{weak:?}");
    Ok(())
}
