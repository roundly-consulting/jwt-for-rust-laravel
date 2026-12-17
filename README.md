<!-- roundly-hero:start -->
<p align="center">
  <a href="https://roundly-consulting.com/open-source/docs/jwt-for-rust-laravel?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=jwt-for-rust-laravel">
    <img src="https://raw.githubusercontent.com/roundly-consulting/jwt-for-rust-laravel/main/art/hero.png" alt="JWT for Rust Laravel — Roundly open source" width="100%">
  </a>
</p>
<!-- roundly-hero:end -->

<!-- roundly-badges:start -->
<p align="center">
  <a href="https://crates.io/crates/jwt-for-rust-laravel"><img src="https://img.shields.io/crates/v/jwt-for-rust-laravel?style=flat-square&label=release" alt="Latest release"></a>
  <a href="https://docs.rs/jwt-for-rust-laravel"><img src="https://img.shields.io/docsrs/jwt-for-rust-laravel?style=flat-square&label=docs.rs" alt="docs.rs"></a>
  <a href="https://github.com/roundly-consulting/jwt-for-rust-laravel/actions/workflows/run-tests.yml"><img src="https://img.shields.io/github/actions/workflow/status/roundly-consulting/jwt-for-rust-laravel/run-tests.yml?branch=main&style=flat-square&label=tests" alt="Tests"></a>
  <a href="https://github.com/roundly-consulting/jwt-for-rust-laravel/actions/workflows/lint.yml"><img src="https://img.shields.io/github/actions/workflow/status/roundly-consulting/jwt-for-rust-laravel/lint.yml?branch=main&style=flat-square&label=lint" alt="Lint"></a>
  <a href="https://donate.stripe.com/dRmeVe8FX5PF1Qd9pXcEw00"><img src="https://img.shields.io/badge/donate-support%20our%20open%20source-F24E29?style=flat-square&logo=stripe&logoColor=white" alt="Donate"></a>
  <a href="https://www.patreon.com/cw/roundly"><img src="https://img.shields.io/badge/patreon-become%20a%20patron-F96854?style=flat-square&logo=patreon&logoColor=white" alt="Patreon"></a>
  <a href="https://roundly-consulting.com/support-us?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=jwt-for-rust-laravel#crypto"><img src="https://img.shields.io/badge/crypto-BTC%20%C2%B7%20ETH%20%C2%B7%20BNB%20%C2%B7%20SOL-F7931A?style=flat-square&logo=bitcoin&logoColor=white" alt="Crypto"></a>
</p>
<!-- roundly-badges:end -->

# JWT for Rust Laravel

RS256 user tokens, HS256 service tokens, request guards, a `jti` denylist and a recording fake for
Laravel Rust. It speaks the same wire format as `jwt-for-laravel`: a token either language mints
verifies in the other.

## Installation

Requires Rust 1.99 and Laravel Rust 0.4.

```bash
cargo add jwt-for-rust-laravel
```

## Usage

Register the provider and a guard, protect routes with it, and mint tokens through the helper:

```rust
use jwt_for_rust_laravel::{
    AccessTokenRequest, JwtGuard, JwtGuardServiceProvider, JwtServiceProvider, ServiceTokenRequest, TokenUser, jwt,
};
use laravel::auth::Authenticate;

Application::configure()
    .with_providers(|providers| {
        providers.add(JwtServiceProvider);
        providers.add(JwtGuardServiceProvider::<TokenUser>::new("users"));
    })
    .with_routing(|routing, _| {
        routing.api(|route| {
            route.middleware(Authenticate::via::<JwtGuard<TokenUser>>()).group(|route| {
                route.get("/me", me);
            });
        });
    });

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
```

Run `laravel jwt:generate-keys` once to write the key pair.

<!-- roundly-docs:start -->
## Documentation

The full documentation (configuration, every feature and its API, and testing) lives on our
website: **[roundly-consulting.com/open-source/docs/jwt-for-rust-laravel](https://roundly-consulting.com/open-source/docs/jwt-for-rust-laravel?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=jwt-for-rust-laravel)**

Release notes are in [CHANGELOG.md](CHANGELOG.md). To contribute, see the
[contributing guide](https://github.com/roundly-consulting/.github/blob/main/CONTRIBUTING.md).
<!-- roundly-docs:end -->

<!-- roundly-support:start -->
## Support our work

This crate is free and open source, built and maintained by
[Roundly Consulting](https://roundly-consulting.com/open-source?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=jwt-for-rust-laravel).
If it saves you time, please consider supporting our open-source work — a one-time donation, a
monthly pledge on Patreon or a crypto donation helps fund maintenance, new features and new
packages.

<a href="https://donate.stripe.com/dRmeVe8FX5PF1Qd9pXcEw00"><img src="https://img.shields.io/badge/Donate-Support%20Roundly%20open%20source-F24E29?style=for-the-badge&logo=stripe&logoColor=white" alt="Donate to Roundly open source"></a>
<a href="https://www.patreon.com/cw/roundly"><img src="https://img.shields.io/badge/Patreon-Become%20a%20patron-F96854?style=for-the-badge&logo=patreon&logoColor=white" alt="Become a patron on Patreon"></a>
<a href="https://roundly-consulting.com/support-us?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=jwt-for-rust-laravel#crypto"><img src="https://img.shields.io/badge/Crypto-BTC%20%C2%B7%20ETH%20%C2%B7%20BNB%20%C2%B7%20SOL-F7931A?style=for-the-badge&logo=bitcoin&logoColor=white" alt="Donate crypto: BTC, ETH, BNB or SOL"></a>
<!-- roundly-support:end -->

## License

The MIT License (MIT). See [LICENSE.md](LICENSE.md).
