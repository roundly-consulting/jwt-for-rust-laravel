//! `jwt:generate-keys`.

mod common;

use std::path::PathBuf;

use jwt_for_rust_laravel::{JwtManager, JwtServiceProvider};
use laravel::testing::prelude::*;

fn all(run: &laravel::testing::TestCommandResult) -> String {
    format!("{}{}", run.output(), run.error_output())
}

fn directory(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("jwt-for-rust-laravel-keys-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn with_keys_in(dir: &std::path::Path) -> Application {
    testing_for_rust_laravel::app::configure(common::DIR, JwtServiceProvider)
        .with_envs(common::envs())
        .with_envs([
            (
                "JWT_PRIVATE_KEY_PATH",
                dir.join("nested/jwt-private.key").display().to_string(),
            ),
            (
                "JWT_PUBLIC_KEY_PATH",
                dir.join("nested/jwt-public.pem").display().to_string(),
            ),
        ])
        .create()
}

#[tokio::test]
async fn it_writes_a_working_key_pair_once() {
    let dir = directory("writes");
    let app = with_keys_in(&dir);
    let private = dir.join("nested/jwt-private.key");
    let public = dir.join("nested/jwt-public.pem");

    let run = app.command("jwt:generate-keys").await;
    run.assert_successful();
    assert!(all(&run).contains(&format!("Wrote private key to [{}] (0600).", private.display())));
    assert!(all(&run).contains(&format!("Wrote public key to [{}].", public.display())));
    assert!(all(&run).contains("Distribute the public key to verify-only services; keep the private key secret."));
    assert!(
        std::fs::read_to_string(&private)
            .unwrap()
            .starts_with(concat!("-----BEGIN ", "PRIVATE KEY"))
    );
    assert!(
        std::fs::read_to_string(&public)
            .unwrap()
            .starts_with("-----BEGIN PUBLIC KEY-----")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(std::fs::metadata(&private).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(&public).unwrap().permissions().mode() & 0o777, 0o644);
    }
    let first = std::fs::read(&private).unwrap();

    // The pair signs and verifies.
    app.scope(async || {
        use jwt_for_rust_laravel::JwtApi as _;
        let api = JwtManager::current().unwrap();
        let token = api
            .mint_access_token(jwt_for_rust_laravel::AccessTokenRequest::new("1"))
            .await
            .unwrap();
        api.verify_user_token(&token.token, None).await.unwrap();
    })
    .await;

    let again = app.command("jwt:generate-keys").await;
    again.assert_exit_code(1);
    assert!(all(&again).contains("JWT keys already exist. Re-run with --force to overwrite them."));
    assert_eq!(std::fs::read(&private).unwrap(), first);

    app.command("jwt:generate-keys --force").await.assert_successful();
    assert_ne!(std::fs::read(&private).unwrap(), first);
    let leftovers: Vec<_> = std::fs::read_dir(dir.join("nested"))
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().starts_with(".jwt-"))
        .collect();
    assert!(leftovers.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn it_changes_nothing_when_a_key_is_not_writable() {
    let dir = directory("readonly");
    std::fs::create_dir_all(dir.join("nested")).unwrap();
    let public = dir.join("nested/jwt-public.pem");
    std::fs::write(&public, "old").unwrap();
    let mut permissions = std::fs::metadata(&public).unwrap().permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(&public, permissions).unwrap();

    let app = with_keys_in(&dir);
    let run = app.command("jwt:generate-keys --force").await;
    run.assert_exit_code(1);
    assert!(
        all(&run).contains(&format!(
            "Unable to replace [{}]: it is not a writable file.",
            public.display()
        )),
        "{}",
        all(&run)
    );
    assert!(!dir.join("nested/jwt-private.key").exists());

    let mut permissions = std::fs::metadata(&public).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false, reason = "cleaning up the test's own file")]
    permissions.set_readonly(false);
    std::fs::set_permissions(&public, permissions).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn it_reports_a_directory_it_cannot_create() {
    let dir = directory("blocked");
    std::fs::create_dir_all(&dir).unwrap();
    // A file where the key directory should be.
    std::fs::write(dir.join("nested"), "not a directory").unwrap();

    let app = with_keys_in(&dir);
    let run = app.command("jwt:generate-keys").await;
    run.assert_exit_code(1);
    assert!(
        all(&run).contains(&format!(
            "Unable to create the directory [{}] for [{}].",
            dir.join("nested").display(),
            dir.join("nested/jwt-private.key").display()
        )),
        "{}",
        all(&run)
    );
    let _ = std::fs::remove_dir_all(&dir);
}
