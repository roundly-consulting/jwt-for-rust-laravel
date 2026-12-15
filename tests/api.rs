//! The API around the wire: claims readers, requests, handles, errors, events and keys.

mod common;

use std::time::Duration;

use common::{NOW, create, travel_to};
use jwt_for_rust_laravel::error::{ClaimMismatch, InvalidRequest, JwtMisconfigured};
use jwt_for_rust_laravel::events::{ServiceTokenIssued, TokenDenied, TokenVerificationFailed, UserTokenIssued};
use jwt_for_rust_laravel::{
    AccessTokenRequest, Claims, Json, JsonObject, JwtError, JwtErrorKind, KeyRepository, MintRequest, Scope,
    ServiceTokenRequest, VerifyOptions, jwt, resolve_key_path,
};
use laravel::event;
use laravel::http::client;
use laravel::testing::prelude::*;

fn claims(json: &str) -> Claims {
    Claims::new(JsonObject::parse(json).unwrap())
}

#[test]
fn claims_read_like_php() {
    let claims = claims(
        r#"{"sub":"42","sid":"s-1","amr":{"0":"pwd","1":"otp"},"auth_time":1700000000,"permissions":["a","b"],"n":1,"odd":[1],"map":{"x":1}}"#,
    );
    assert!(claims.has("sub") && !claims.has("nope"));
    assert_eq!(claims.get("n"), Some(&Json::Int(1)));
    assert_eq!(claims.session_id().unwrap(), Some("s-1"));
    assert_eq!(claims.auth_methods().unwrap(), ["pwd", "otp"]);
    assert_eq!(claims.auth_time().unwrap(), Some(1_700_000_000));
    assert_eq!(claims.list("permissions").unwrap(), ["a", "b"]);
    assert_eq!(claims.subject_key(), Some(42));
    assert!(claims.permits("a") && !claims.permits("c"));
    assert_eq!(claims.all().len(), 8);
    assert_eq!(
        claims.list("odd").unwrap_err().to_string(),
        "Claim [odd] must be a list of strings."
    );
    assert!(matches!(
        claims.list("map"),
        Err(JwtError::ClaimMismatch(ClaimMismatch::NotA { kind: "a list", .. }))
    ));
    assert!(claims.string("n").is_err());
    assert!(claims.int("sub").is_err());
    assert!(claims.require("nope").is_err());

    let empty = self::claims("{}");
    assert_eq!(empty.session_id().unwrap(), None);
    assert_eq!(empty.auth_methods().unwrap(), Vec::<String>::new());
    assert_eq!(empty.auth_time().unwrap(), None);
    assert_eq!(empty.subject_key(), None);
    for subject in ["042", "+42", " 42", "4.2"] {
        assert_eq!(
            self::claims(&format!(r#"{{"sub":"{subject}"}}"#)).subject_key(),
            None,
            "{subject}"
        );
    }
}

#[test]
fn public_fields_set_directly_are_checked_too() {
    let mut ttl = AccessTokenRequest::new("1");
    ttl.ttl = Some(-30);
    assert_eq!(ttl.invalid(), Some(InvalidRequest::Ttl));
    let mut zero = AccessTokenRequest::new("1");
    zero.ttl = Some(0);
    assert_eq!(zero.invalid(), Some(InvalidRequest::Ttl));
    let mut session = AccessTokenRequest::new("1");
    session.session_id = Some(String::new());
    assert_eq!(session.invalid(), Some(InvalidRequest::SessionId));
    let mut none = AccessTokenRequest::new("1");
    none.auth_methods = Some(Vec::new());
    assert_eq!(none.invalid(), Some(InvalidRequest::AuthMethods));
    let mut blank = AccessTokenRequest::new("1");
    blank.auth_methods = Some(vec!["pwd".to_owned(), String::new()]);
    assert_eq!(blank.invalid(), Some(InvalidRequest::AuthMethods));
}

#[laravel::test(app = create)]
async fn a_mint_refuses_invalid_public_fields(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let mut request = AccessTokenRequest::new("1");
    request.ttl = Some(-30);
    let error = jwt().await?.mint_access_token(request).await.unwrap_err();
    assert!(
        matches!(error, JwtError::InvalidRequest(InvalidRequest::Ttl)),
        "{error:?}"
    );
    Ok(())
}

#[test]
fn access_token_requests_report_their_first_invalid_value() {
    assert_eq!(AccessTokenRequest::new("1").ttl(0).invalid(), Some(InvalidRequest::Ttl));
    assert_eq!(
        AccessTokenRequest::new("1").session_id("").invalid(),
        Some(InvalidRequest::SessionId)
    );
    assert_eq!(
        AccessTokenRequest::new("1")
            .auth_methods(Vec::<String>::new())
            .invalid(),
        Some(InvalidRequest::AuthMethods)
    );
    assert_eq!(
        AccessTokenRequest::new("1").auth_methods(["pwd", ""]).invalid(),
        Some(InvalidRequest::AuthMethods)
    );
    assert_eq!(
        AccessTokenRequest::new("1").ttl(0).session_id("").invalid(),
        Some(InvalidRequest::Ttl)
    );

    let mut extra = JsonObject::new();
    extra.insert("org", Json::Int(1));
    let request = AccessTokenRequest::new(7).with_claims(extra).session_id(9);
    assert_eq!(request.invalid(), None);
    let claims = request.to_claims();
    assert_eq!(claims.get("org"), Some(&Json::Int(1)));
    assert_eq!(claims.get("sid"), Some(&Json::from("9")));
}

#[test]
fn scopes_and_options_convert() {
    for (scope, name) in [
        (Scope::Access, "access"),
        (Scope::TwoFaPending, "2fa_pending"),
        (Scope::EmailVerify, "email_verify"),
        (Scope::Service, "service"),
        (Scope::Custom("reports".into()), "reports"),
    ] {
        assert_eq!(Scope::from(name), scope);
        assert_eq!(Scope::from(name.to_owned()).to_string(), name);
        assert_eq!(String::from(scope), name);
    }
    let options = VerifyOptions::default().audience("mobile").check_denylist();
    assert_eq!(options.audience.as_deref(), Some("mobile"));
    assert!(options.check_denylist);
    assert_eq!(
        ServiceTokenRequest::new().audience("geo").audience.as_deref(),
        Some("geo")
    );
}

#[test]
fn key_paths_anchor_like_php() {
    let base = std::path::Path::new("/app");
    assert_eq!(resolve_key_path("storage/k.pem", base), base.join("storage/k.pem"));
    assert_eq!(
        resolve_key_path("/etc/k.pem", base),
        std::path::PathBuf::from("/etc/k.pem")
    );
    assert_eq!(
        resolve_key_path("C:\\k.pem", base),
        std::path::PathBuf::from("C:\\k.pem")
    );
    assert_eq!(resolve_key_path("C:/k.pem", base), std::path::PathBuf::from("C:/k.pem"));
    assert_eq!(resolve_key_path("", base), std::path::PathBuf::new());
}

#[test]
fn errors_carry_php_kinds_codes_and_statuses() {
    let revoked = JwtError::TokenRevoked { jti: "j".into() };
    assert_eq!(revoked.error_code(), Some(JwtError::TOKEN_REVOKED));
    assert_eq!(JwtError::TokenExpired.error_code(), None);
    for (error, kind, status) in [
        (revoked.clone(), "TokenRevoked", 401),
        (JwtError::TokenExpired, "TokenExpired", 401),
        (JwtError::UnexpectedTokenType, "UnexpectedTokenType", 401),
        (JwtError::UnexpectedCriticalHeader, "UnexpectedCriticalHeader", 401),
        (JwtError::UnencodableClaims, "UnencodableClaims", 500),
        (JwtError::EmptySecret, "EmptySecret", 500),
        (JwtError::PemAsHmacSecret, "PemAsHmacSecret", 500),
        (
            JwtError::InvalidRequest(InvalidRequest::Ttl),
            "InvalidArgumentException",
            500,
        ),
        (
            JwtError::JwtMisconfigured(JwtMisconfigured::MissingIssuer),
            "JwtMisconfigured",
            500,
        ),
        (JwtError::Framework(laravel::Error::msg("down")), "Framework", 500),
    ] {
        assert_eq!(error.kind().as_str(), kind);
        assert_eq!(error.kind().to_string(), kind);
        assert_eq!(laravel::Error::from(error.clone()).status().as_u16(), status, "{kind}");
    }
    assert!(JwtError::TokenExpired.is_rejection());
    assert!(!JwtError::JwtMisconfigured(JwtMisconfigured::MissingIssuer).is_jwt_exception());
    assert!(matches!(
        JwtError::from(laravel::Error::msg("x")),
        JwtError::Framework(_)
    ));
    for kind in [
        JwtErrorKind::AlgorithmMismatch,
        JwtErrorKind::ClaimMismatch,
        JwtErrorKind::WeakSecret,
        JwtErrorKind::InvalidSignature,
        JwtErrorKind::KeyLoadFailed,
        JwtErrorKind::MalformedToken,
        JwtErrorKind::TokenNotYetValid,
        JwtErrorKind::ServiceAuthMisconfigured,
    ] {
        assert!(!kind.as_str().contains('\\'));
    }
}

#[laravel::test(app = create)]
async fn the_revoked_message_is_translated(app: Application) -> laravel::Result<()> {
    let _ = &app;
    tokio::task::yield_now().await;
    let revoked = JwtError::TokenRevoked { jti: "j".into() };
    assert_eq!(revoked.to_string(), "The token has been revoked.");
    package_toolkit_for_rust_laravel::locale::set("sk");
    assert_eq!(revoked.to_string(), "Token bol odvolaný.");
    Ok(())
}

#[laravel::test(app = create)]
async fn events_carry_the_php_payloads_and_no_class_names(app: Application) -> laravel::Result<()> {
    travel_to(&app, NOW);
    let events = event::fake();
    let api = jwt().await?;
    let token = api.mint_access_token(AccessTokenRequest::new("user-1")).await?;
    let service = api
        .services()
        .issue(ServiceTokenRequest::to("geo").subject("run:1"))
        .await?;
    api.logout(&token).await?;
    let failed = api.verify("not-a-token", VerifyOptions::default()).await.unwrap_err();
    assert_eq!(failed.kind(), JwtErrorKind::MalformedToken);

    events.assert_dispatched_where::<UserTokenIssued>(|event| {
        event.subject == "user-1"
            && event.scope == "access"
            && event.jti == token.jti
            && event.expires_at == token.expires_at
    });
    events.assert_dispatched_where::<ServiceTokenIssued>(|event| {
        event.issuer == "billing"
            && event.audience.as_deref() == Some("geo")
            && event.subject.as_deref() == Some("run:1")
            && event.jti == service.jti
    });
    events.assert_dispatched_where::<TokenDenied>(|event| event.jti == token.jti && event.until == token.expires_at);
    events.assert_dispatched_where::<TokenVerificationFailed>(|event| {
        event.kind == JwtErrorKind::MalformedToken && event.reason == "A compact JWS must have exactly three segments."
    });
    let kind = serde_json::to_value(JwtErrorKind::MalformedToken)?;
    testing_for_rust_laravel::json::assert_no_class_names(&serde_json::json!({ "kind": kind }));
    assert_eq!(kind, "MalformedToken");

    // A misconfiguration is not a token failure: no event.
    let mut config = common::config();
    config.issuer = None;
    let events = event::fake();
    let misconfigured = common::manager(&config)
        .verify(&token.token, VerifyOptions::default())
        .await;
    assert!(matches!(
        misconfigured,
        Err(JwtError::JwtMisconfigured(JwtMisconfigured::MissingIssuer))
    ));
    events.assert_not_dispatched::<TokenVerificationFailed>();
    Ok(())
}

#[laravel::test(app = create)]
async fn guard_handles_pin_the_guard_audience(app: Application) -> laravel::Result<()> {
    travel_to(&app, NOW);
    let api = jwt().await?;
    let users = api.guard("users").await?;
    let token = users
        .mint_access_token(AccessTokenRequest::new("user-1").audience("web"))
        .await?;
    assert_eq!(users.verify(&token.token, true).await?.get_str("aud"), Some("web"));
    assert_eq!(
        users
            .mint_access_token(AccessTokenRequest::new("user-1").audience("mobile"))
            .await
            .unwrap_err()
            .to_string(),
        "The access-token request names audience [mobile], but jwt guard [users] mints for [web]."
    );
    let other = api
        .mint_access_token(AccessTokenRequest::new("user-1").audience("mobile"))
        .await?;
    assert!(matches!(
        users.verify(&other.token, false).await,
        Err(JwtError::ClaimMismatch(_))
    ));
    api.logout(&token).await?;
    assert!(matches!(
        users.verify(&token.token, true).await,
        Err(JwtError::TokenRevoked { .. })
    ));
    assert!(users.verify(&token.token, false).await.is_ok());
    Ok(())
}

#[laravel::test(app = create)]
async fn service_handles_authenticate_outbound_requests(app: Application) -> laravel::Result<()> {
    travel_to(&app, NOW);
    let http = client::fake().with("geo.test/*", 204);
    let api = jwt().await?;
    let request = api
        .services()
        .authenticate(client::get("https://geo.test/ping"), Some("geo"))
        .await?;
    request.send().await?;
    let sent = http.sent();
    let bearer = sent[0]
        .header("authorization")
        .unwrap()
        .trim_start_matches("Bearer ")
        .to_owned();
    let payload = String::from_utf8(
        crypto_for_rust_laravel::codec::base64url::decode(bearer.split('.').nth(1).unwrap()).unwrap(),
    )?;
    assert!(payload.contains(r#""aud":"geo""#), "{payload}");

    // No audience and no default one: refused before anything is sent.
    assert!(
        api.services()
            .authenticate(client::get("https://geo.test/ping"), None)
            .await
            .is_err()
    );
    Ok(())
}

#[laravel::test(app = create)]
async fn keys_fail_with_php_messages(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let missing = KeyRepository::new(Some("/nonexistent/jwt-private.key".into()), None, None);
    assert_eq!(
        missing.private_key().await.unwrap_err().kind(),
        JwtErrorKind::KeyLoadFailed
    );
    assert!(missing.public_key().await.is_err());

    let dir = std::env::temp_dir().join(format!("jwt-for-rust-laravel-badkey-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let junk = dir.join("junk.pem");
    std::fs::write(&junk, "not a key")?;
    let unusable = KeyRepository::new(Some(junk.clone()), Some(junk.clone()), Some("k".into()));
    assert!(matches!(unusable.private_key().await, Err(JwtError::KeyLoadFailed(_))));
    assert!(matches!(unusable.jwks().await, Err(JwtError::KeyLoadFailed(_))));
    assert_eq!(unusable.kid(), Some("k"));
    let _ = std::fs::remove_dir_all(&dir);

    let none = KeyRepository::new(None, None, None);
    assert!(none.private_key().await.is_err());
    assert!(none.public_key().await.is_err());
    Ok(())
}

#[laravel::test(app = create)]
async fn minting_refuses_what_php_refuses(app: Application) -> laravel::Result<()> {
    travel_to(&app, NOW);
    let api = jwt().await?;
    assert!(matches!(
        api.mint_access_token(AccessTokenRequest::new("1").ttl(-1)).await,
        Err(JwtError::InvalidRequest(InvalidRequest::Ttl))
    ));
    assert!(matches!(
        api.mint(MintRequest::new("1", "access", Duration::from_secs(60)).audience(""))
            .await,
        Err(JwtError::JwtMisconfigured(JwtMisconfigured::MissingAudience))
    ));
    let mut nan = JsonObject::new();
    nan.insert("bad", Json::Float(f64::NAN));
    assert!(matches!(
        api.mint(MintRequest::new("1", "access", Duration::from_secs(60)).claims(nan))
            .await,
        Err(JwtError::UnencodableClaims)
    ));

    let mut config = common::config();
    config.audience = None;
    assert!(matches!(
        common::manager(&config)
            .mint_access_token(AccessTokenRequest::new("1"))
            .await,
        Err(JwtError::JwtMisconfigured(JwtMisconfigured::MissingAudience))
    ));
    Ok(())
}
