//! The README's usage example, run as written.

mod common;

use jwt_for_rust_laravel::{
    AccessTokenRequest, JwtGuard, JwtGuardServiceProvider, JwtServiceProvider, ServiceTokenRequest, TokenUser, jwt,
};
use laravel::auth::{Authenticatable, Authenticate};
use laravel::testing::prelude::*;

async fn me(Authenticated(user): Authenticated<TokenUser>) -> String {
    user.auth_id()
}

fn create() -> Application {
    testing_for_rust_laravel::app::configure(common::DIR, JwtServiceProvider)
        .with_envs(common::envs())
        .with_providers(|providers| {
            providers.add(JwtGuardServiceProvider::<TokenUser>::new("users"));
        })
        .with_routing(|routing, _| {
            routing.api(|route| {
                route
                    .middleware(Authenticate::via::<JwtGuard<TokenUser>>())
                    .group(|route| {
                        route.get("/me", me);
                    });
            });
        })
        .create()
}

#[laravel::test(app = create)]
async fn the_readme_example_works(app: Application) -> laravel::Result<()> {
    // At login: an RS256 access token for JWT_ISSUER / JWT_AUDIENCE.
    let token = jwt()
        .await?
        .mint_access_token(
            AccessTokenRequest::new("user-1")
                .email("ada@example.com", true)
                .permissions(["posts.view"]),
        )
        .await?;

    // Calling another service: a short-lived HS256 token addressed to it.
    let call = jwt()
        .await?
        .services()
        .issue(ServiceTokenRequest::to("billing"))
        .await?;

    app.get("/api/me")
        .token(&token.token)
        .await
        .assert_ok()
        .assert_see("user-1");
    assert_eq!(call.token.split('.').count(), 3);
    Ok(())
}

#[test]
fn the_readme_shows_the_example_it_tests() {
    let readme = std::fs::read_to_string(format!("{}/README.md", common::DIR)).unwrap();
    let test = std::fs::read_to_string(format!("{}/tests/readme.rs", common::DIR)).unwrap();
    for line in [
        "providers.add(JwtGuardServiceProvider::<TokenUser>::new(\"users\"));",
        "route.middleware(Authenticate::via::<JwtGuard<TokenUser>>()).group(|route| {",
        "AccessTokenRequest::new(\"user-1\")",
        ".email(\"ada@example.com\", true)",
        ".permissions([\"posts.view\"]),",
        ".issue(ServiceTokenRequest::to(\"billing\"))",
    ] {
        assert!(readme.contains(line), "README lacks {line}");
        assert!(test.contains(line), "the test lacks {line}");
    }
}
