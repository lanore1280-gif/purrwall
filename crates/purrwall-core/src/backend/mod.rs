use crate::config::{AppConfig, BackendKind};
use crate::error::Result;

pub mod meow;

/// A side-effect-free configuration backend.
///
/// Applying files, starting processes and changing firewall state belong to a
/// separate layer and are intentionally outside this trait.
pub trait Backend {
    fn kind(&self) -> BackendKind;
    fn render(&self, config: &AppConfig) -> Result<String>;
}

pub fn backend_for(kind: BackendKind) -> &'static dyn Backend {
    static MEOW: meow::MeowBackend = meow::MeowBackend;
    match kind {
        BackendKind::Meow => &MEOW,
    }
}

pub fn render(config: &AppConfig) -> Result<String> {
    let mut normalized = config.clone();
    crate::userlists::materialize_user_lists(&mut normalized)?;
    backend_for(normalized.backend).render(&normalized)
}
