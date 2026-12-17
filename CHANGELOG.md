# Changelog

All notable changes to `jwt-for-rust-laravel` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## 0.2.0 - 2026-12-17

### Changed

- Builds on Laravel Rust 0.4 (`laravel-rust = "0.4"`) and the 0.2 releases of `package-toolkit-for-rust-laravel`,
  `crypto-for-rust-laravel` (now on `aws-lc-rs`) and `testing-for-rust-laravel`.
- **Breaking:** `JwtGuard::user` and `ServiceGuard::user` take `&mut Request`, as Laravel Rust 0.4's
  `RequestGuard` does. `JwtGuard::claims(&request)` and `ServiceGuard::claims(&request)` still take `&Request`.

## 0.1.0 - 2026-12-16

### Changed

- Builds on Laravel Rust 0.3 (`laravel-rust = "0.3"`).

### Fixed

- In per-issuer mode a service token from an unknown issuer runs its random key through the same secret
  check a known issuer's secret does (PHP's `hmac($unknownIssuerSecret)`), so both paths do the same work.
- `JwtFake` keeps a host-registered `Denylist` (recording denials through it) and uses its in-memory one only
  in place of the package's cache denylist, as PHP's `useInMemoryDenylist` does.
- An `AccessTokenRequest` whose public `ttl`, `session_id` or `auth_methods` field is set directly to an
  invalid value is refused like the builders' (`InvalidRequest`), instead of minting `exp == iat`, `"sid":""`
  or an empty `amr`.
- A `jwt` guard keeps the token's grants in hidden context only while `JWT_AUTHORIZE_FROM_CLAIMS` is on,
  and keys them by an opaque user-type id instead of a Rust type path (queued jobs carry hidden context).
- `jwt()`, the guards' lookups and `JwtManager::current()` / `from_config()` return an error
  outside an application instead of panicking.
- The README and the missing-private-key error name the console command as
  `laravel jwt:generate-keys`.
- 500-class `JwtError`s are reported again (the provider no longer calls `dont_report`).
- A second `jwt` guard for the same user type stops the boot instead of replacing the first guard's settings.
- `IssuedToken`'s `Debug` redacts the bearer token.

### Added

- `async_trait` re-exported at the crate root, for your own `Denylist`.
- `JWT_AUTHORIZE_FROM_CLAIMS` with `authorize_from_claims` / `authorize_from_token` for a policy's `before`
  (PHP's `Gate::before` claim authorization).
- Port of `jwt-for-laravel` 2.1.0: RS256 user tokens (access, `2fa_pending`, `email_verify`, custom scopes) with
  `kid`, HS256 service tokens (shared or per-issuer secrets, per-call TTL and subject, issuer allow-list), and a
  wire format pinned byte for byte by the PHP twin's contract goldens.
- `JwtGuard<U>` + `JwtGuardServiceProvider<U>` (`jwt` guards per host user type, token-version checks) and
  `ServiceGuard` for `Authenticate::via`.
- `jti` denylist on a cache store, `TokenRevoked` with the `token_revoked` code (en + sk).
- Events `UserTokenIssued`, `ServiceTokenIssued`, `TokenDenied`, `TokenVerificationFailed`.
- `jwt:generate-keys {--force}`.
- `JwtFake` with `acting_as` / `acting_as_service` and `assert_*` helpers.
