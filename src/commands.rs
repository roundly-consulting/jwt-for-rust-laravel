//! The package's console commands.

use laravel::console::{Console, command};

use crate::actions::GenerateKeys;
use crate::actions::generate_keys::shown;
use crate::config::Settings;

/// `jwt:generate-keys {--force}`: writes the RS256 key pair to `JWT_PRIVATE_KEY_PATH` (0600)
/// and `JWT_PUBLIC_KEY_PATH`.
#[command("jwt:generate-keys")]
pub async fn generate_keys(
    /// Overwrite existing keys if present.
    #[arg(long)]
    force: bool,
    console: &mut Console,
) -> laravel::Result<u8> {
    let settings = Settings::current()?;
    let (private, public) = (&settings.private_key_path, &settings.public_key_path);
    match GenerateKeys.execute(private, public, force).await {
        Ok(()) => {
            console.info(format!("Wrote private key to [{}] (0600).", shown(private)));
            console.info(format!("Wrote public key to [{}].", shown(public)));
            console.warn("Distribute the public key to verify-only services; keep the private key secret.");
            Ok(0)
        }
        Err(error) => {
            console.error(error.to_string());
            Ok(1)
        }
    }
}
