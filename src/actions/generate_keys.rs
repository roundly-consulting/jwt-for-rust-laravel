use std::path::{Path, PathBuf};

use crypto_for_rust_laravel::signature::keys::RsaKey;

/// Why `jwt:generate-keys` stopped, worded as the PHP command words it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum GenerateKeysError {
    #[error("JWT keys already exist. Re-run with --force to overwrite them.")]
    Exists,
    #[error("Failed to generate an RSA keypair: {0}")]
    Generation(String),
    #[error("Unable to create the directory [{directory}] for [{path}].")]
    Directory { directory: String, path: String },
    #[error("Unable to replace [{0}]: it is not a writable file.")]
    NotWritable(String),
    #[error("Unable to create the private key at [{path}]. Check that [{directory}] is writable.")]
    StagePrivate { path: String, directory: String },
    #[error(
        "Unable to create the public key at [{path}]. Check that [{directory}] is writable. The existing keys are unchanged."
    )]
    StagePublic { path: String, directory: String },
    #[error("Unable to move the private key into place at [{0}]. The existing keys are unchanged.")]
    MovePrivate(String),
    #[error(
        "Wrote the private key, but could not move the public key into place at [{0}], so the pair no longer matches. Fix the permissions and re-run with --force."
    )]
    MovePublic(String),
}

/// Writes a fresh 2048-bit RSA key pair: the private key 0600, the public key 0644, each staged
/// in a temp file in its own directory and renamed into place, both checked before either is
/// written, so a run that can't finish changes nothing.
pub(crate) struct GenerateKeys;

impl GenerateKeys {
    pub(crate) async fn execute(&self, private: &Path, public: &Path, force: bool) -> Result<(), GenerateKeysError> {
        if !force && (exists(private).await || exists(public).await) {
            return Err(GenerateKeysError::Exists);
        }
        let pair = tokio::task::spawn_blocking(|| RsaKey::generate(2048))
            .await
            .map_err(|error| GenerateKeysError::Generation(error.to_string()))?
            .map_err(|error| GenerateKeysError::Generation(error.to_string()))?;
        let private_pem = pair
            .private_pem()
            .map_err(|error| GenerateKeysError::Generation(error.to_string()))?;
        let public_pem = pair.public_pem();

        for path in [private, public] {
            writable(path).await?;
        }

        let Some(private_temp) = stage(private, private_pem.as_bytes(), 0o600).await else {
            return Err(GenerateKeysError::StagePrivate {
                path: shown(private),
                directory: shown(&directory(private)),
            });
        };
        let Some(public_temp) = stage(public, public_pem.as_bytes(), 0o644).await else {
            let _ = tokio::fs::remove_file(&private_temp).await;
            return Err(GenerateKeysError::StagePublic {
                path: shown(public),
                directory: shown(&directory(public)),
            });
        };
        if tokio::fs::rename(&private_temp, private).await.is_err() {
            let _ = tokio::fs::remove_file(&private_temp).await;
            let _ = tokio::fs::remove_file(&public_temp).await;
            return Err(GenerateKeysError::MovePrivate(shown(private)));
        }
        if tokio::fs::rename(&public_temp, public).await.is_err() {
            let _ = tokio::fs::remove_file(&public_temp).await;
            return Err(GenerateKeysError::MovePublic(shown(public)));
        }
        Ok(())
    }
}

pub(crate) fn shown(path: &Path) -> String {
    path.display().to_string()
}

fn directory(path: &Path) -> PathBuf {
    path.parent().map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

async fn exists(path: &Path) -> bool {
    tokio::fs::symlink_metadata(path).await.is_ok()
}

/// Why a key can't be written to `path`, checked for both keys before anything is written.
async fn writable(path: &Path) -> Result<(), GenerateKeysError> {
    let directory = directory(path);
    if !tokio::fs::metadata(&directory).await.is_ok_and(|meta| meta.is_dir())
        && tokio::fs::create_dir_all(&directory).await.is_err()
    {
        return Err(GenerateKeysError::Directory {
            directory: shown(&directory),
            path: shown(path),
        });
    }
    if let Ok(meta) = tokio::fs::metadata(path).await
        && (!meta.is_file() || meta.permissions().readonly())
    {
        return Err(GenerateKeysError::NotWritable(shown(path)));
    }
    Ok(())
}

/// Writes `contents` to a new temp file next to `path` (so the rename is atomic), created
/// owner-only and given `mode`. `None` on any failure, with nothing left behind.
async fn stage(path: &Path, contents: &[u8], mode: u32) -> Option<PathBuf> {
    use tokio::io::AsyncWriteExt as _;

    let suffix = crate::support::uuid().ok()?;
    let temp = directory(path).join(format!(".jwt-{suffix}"));
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let written = async {
        let mut file = options.open(&temp).await.ok()?;
        file.write_all(contents).await.ok()?;
        file.flush().await.ok()?;
        set_mode(&temp, mode).await
    }
    .await;
    if written.is_none() {
        let _ = tokio::fs::remove_file(&temp).await;
        return None;
    }
    Some(temp)
}

#[cfg(unix)]
async fn set_mode(path: &Path, mode: u32) -> Option<()> {
    use std::os::unix::fs::PermissionsExt as _;

    tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .await
        .ok()
}

#[cfg(not(unix))]
async fn set_mode(_path: &Path, _mode: u32) -> Option<()> {
    Some(())
}
