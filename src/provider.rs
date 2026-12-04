use std::sync::Arc;

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::embed::Embedded;
use laravel::foundation::ServiceProvider;
use package_toolkit_for_rust_laravel::translation;

use crate::config::Settings;
use crate::denylist::{CacheDenylist, Denylist};
use crate::error::JwtError;
use crate::guards::{GuardRegistry, ServiceGuard};
use crate::{JwtApi, JwtManager, NAMESPACE};

static LANG: Embedded = laravel::embed!("resources/lang");

/// Registers the package: its config, translations, API, denylist, the guard registry, the
/// `service-jwt` guard and the `jwt:generate-keys` command. Register each `jwt` guard with a
/// [`JwtGuardServiceProvider`](crate::JwtGuardServiceProvider) after it.
#[derive(Debug, Clone, Copy, Default)]
pub struct JwtServiceProvider;

impl ServiceProvider for JwtServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        package_toolkit_for_rust_laravel::configure(config, env);
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        translation::register(NAMESPACE, &LANG);
        app.discover(env!("CARGO_CRATE_NAME"));
        app.errors().dont_report::<JwtError>();
        app.instance(GuardRegistry::default());
        app.instance(ServiceGuard::default());
        app.singleton_as(|_| async {
            let settings = Settings::current()?;
            Ok(Arc::new(CacheDenylist::new(
                settings.denylist_store,
                settings.denylist_prefix,
                settings.leeway,
            )) as Arc<dyn Denylist>)
        });
        app.singleton_as(|_| async { Ok(Arc::new(JwtManager::current()?) as Arc<dyn JwtApi>) });
    }

    fn boot(&self, _app: &Container) -> impl Future<Output = laravel::Result<()>> + Send {
        // A malformed SERVICE_JWT_SECRETS stops the boot, never a later request.
        std::future::ready(Settings::current().map(|_| ()).map_err(Into::into))
    }
}
