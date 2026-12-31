use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::id;
use std::time::{SystemTime, UNIX_EPOCH};

use purrwall_core::{AppConfig, Error, Result, render, validate};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyReport {
    pub revision: u64,
    pub generation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ControllerState {
    revision: u64,
    active_generation: Option<String>,
}

impl Default for ControllerState {
    fn default() -> Self {
        Self { revision: 0, active_generation: None }
    }
}

/// OS operations are injected so every failure transition can be tested without
/// touching the host. Production implementation must use procd and Meow.
pub trait ApplyRuntime {
    fn validate_candidate(&mut self, candidate: &Path) -> Result<()>;
    /// Whether this apply should restart a running dataplane. A stopped service
    /// still gets a fully validated and committed configuration, but is not started.
    fn activation_required(&mut self) -> Result<bool> { Ok(true) }
    fn apply(&mut self, current: &Path) -> Result<()>;
    fn readiness(&mut self) -> Result<()>;
    fn rollback(&mut self, previous: Option<&AppConfig>) -> Result<()>;
}

pub struct Store {
    root: PathBuf,
    live_config: PathBuf,
    candidate_dir: PathBuf,
}

impl Store {
    pub fn new(root: impl Into<PathBuf>, live_config: impl Into<PathBuf>, candidate_dir: impl Into<PathBuf>) -> Result<Self> {
        let store = Self { root: root.into(), live_config: live_config.into(), candidate_dir: candidate_dir.into() };
        fs::create_dir_all(store.generations_dir())?;
        fs::create_dir_all(&store.candidate_dir)?;
        if let Some(parent) = store.live_config.parent() {
            fs::create_dir_all(parent)?;
        }
        Ok(store)
    }

    pub fn save_draft(&self, config: &AppConfig) -> Result<()> {
        validate(config)?;
        write_atomic(&self.draft_path(), serde_json::to_string_pretty(config)?.as_bytes())
    }

    pub fn load_draft(&self) -> Result<Option<AppConfig>> {
        read_optional_json(&self.draft_path())
    }

    pub fn discard_draft(&self) -> Result<()> {
        match fs::remove_file(self.draft_path()) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    pub fn active_config(&self) -> Result<Option<AppConfig>> {
        let state = self.state()?;
        let Some(generation) = state.active_generation else { return Ok(None) };
        read_optional_json(&self.generation_dir(&generation).join("config.json"))
    }

    /// Updates live config.json, current rendered Meow config and the active generation's
    /// stored pair WITHOUT restarting procd itself, so a subsequent `recover` or service
    /// start keeps the change instead of restoring the previous generation.
    pub fn sync_active_config(&self, config: &AppConfig) -> Result<()> {
        validate(config)?;
        let rendered = render(config)?;
        write_atomic(&self.live_config, serde_json::to_string_pretty(config)?.as_bytes())?;
        write_atomic(&self.current_rendered_path(), rendered.as_bytes())?;
        if let Some(generation) = self.state()?.active_generation {
            let (cfg_path, meow_path) = self.generation_paths(&generation);
            if cfg_path.exists() {
                write_atomic(&cfg_path, serde_json::to_string_pretty(config)?.as_bytes())?;
            }
            if meow_path.exists() {
                write_atomic(&meow_path, rendered.as_bytes())?;
            }
        }
        Ok(())
    }

    pub fn revision(&self) -> Result<u64> {
        Ok(self.state()?.revision)
    }

    /// Restore the normalized and rendered pair selected by the atomic state
    /// manifest. No process is started here; procd remains the process owner.
    pub fn recover_files(&self) -> Result<bool> {
        let state = self.state()?;
        let Some(generation) = state.active_generation else { return Ok(false) };
        let paths = self.generation_paths(&generation);
        copy_atomic(&paths.0, &self.live_config)?;
        copy_atomic(&paths.1, &self.current_rendered_path())?;
        Ok(true)
    }

    pub fn apply(&self, config: &AppConfig, runtime: &mut dyn ApplyRuntime) -> Result<ApplyReport> {
        let _lock = ApplyLock::acquire(&self.root.join("apply.lock"))?;
        self.apply_locked(config, runtime)
    }

    fn apply_locked(&self, config: &AppConfig, runtime: &mut dyn ApplyRuntime) -> Result<ApplyReport> {
        validate(config)?;
        let rendered = render(config)?;
        let candidate = self.candidate_dir.join(format!("candidate-{}.meow.json", id()));
        write_new(&candidate, rendered.as_bytes())?;

        let mut current_replaced = false;
        let mut activation_started = false;
        let operation = (|| {
            let activate = runtime.activation_required()?;
            runtime.validate_candidate(&candidate)?;
            let state = self.state()?;
            copy_atomic(&candidate, &self.current_rendered_path())?;
            current_replaced = true;
            if activate {
                activation_started = true;
                runtime.apply(&self.current_rendered_path())?;
                runtime.readiness()?;
            }

            let revision = state.revision.checked_add(1).ok_or_else(|| Error::Message("revision overflow".to_owned()))?;
            let generation = format!("{revision:08}");
            let directory = self.generation_dir(&generation);
            fs::create_dir(&directory)?;
            write_new(&directory.join("config.json"), serde_json::to_string_pretty(config)?.as_bytes())?;
            write_new(&directory.join("meow.json"), rendered.as_bytes())?;
            write_atomic(&self.live_config, serde_json::to_string_pretty(config)?.as_bytes())?;
            let next = ControllerState { revision, active_generation: Some(generation.clone()) };
            write_atomic(&self.state_path(), serde_json::to_string_pretty(&next)?.as_bytes())?;
            Ok(ApplyReport { revision, generation })
        })();

        match operation {
            Ok(report) => {
                let _ = fs::remove_file(&candidate);
                let _ = self.discard_draft();
                Ok(report)
            }
            Err(error) => {
                let rollback = if activation_started {
                    self.rollback_after_failure(runtime)
                } else if current_replaced {
                    self.restore_current_files().map(|_| ())
                } else {
                    Ok(())
                };
                let _ = fs::remove_file(&candidate);
                match rollback {
                    Ok(()) => Err(error),
                    Err(rollback_error) => Err(Error::Message(format!("apply failed: {error}; rollback also failed: {rollback_error}"))),
                }
            }
        }
    }

    /// Explicit start/restart. An existing known-good generation is not given a
    /// new revision. The first successful start creates generation one only after
    /// candidate validation and a real readiness response.
    pub fn start(&self, runtime: &mut dyn ApplyRuntime) -> Result<ApplyReport> {
        let _lock = ApplyLock::acquire(&self.root.join("apply.lock"))?;
        let state = self.state()?;
        if let Some(generation) = state.active_generation.clone() {
            self.recover_files()?;
            let operation = (|| {
                runtime.apply(&self.current_rendered_path())?;
                runtime.readiness()?;
                Ok(ApplyReport { revision: state.revision, generation })
            })();
            return operation.map_err(|error| match runtime.rollback(None) {
                Ok(()) => error,
                Err(stop_error) => Error::Message(format!("start failed: {error}; service cleanup also failed: {stop_error}")),
            });
        }
        let config = read_optional_json::<AppConfig>(&self.live_config)?
            .ok_or_else(|| Error::Message("no active generation or boot configuration is available".to_owned()))?;
        self.apply_locked(&config, runtime)
    }

    pub fn stop(&self, runtime: &mut dyn ApplyRuntime) -> Result<()> {
        let _lock = ApplyLock::acquire(&self.root.join("apply.lock"))?;
        runtime.rollback(None)
    }

    /// Record a configuration only after an external boot path has already
    /// completed Meow and gateway readiness. Does not restart a running service.
    pub fn confirm_running(&self, config: &AppConfig) -> Result<ApplyReport> {
        let _lock = ApplyLock::acquire(&self.root.join("apply.lock"))?;
        validate(config)?;
        let rendered = render(config)?;
        let normalized = serde_json::to_string_pretty(config)?;
        let mut state = self.state()?;
        if let Some(generation) = state.active_generation.clone() {
            let (config_path, rendered_path) = self.generation_paths(&generation);
            if fs::read_to_string(config_path).ok().as_deref() == Some(normalized.as_str())
                && fs::read_to_string(rendered_path).ok().as_deref() == Some(rendered.as_str())
            {
                return Ok(ApplyReport { revision: state.revision, generation });
            }
        }
        let revision = state.revision.checked_add(1).ok_or_else(|| Error::Message("revision overflow".to_owned()))?;
        let generation = format!("{revision:08}");
        let directory = self.generation_dir(&generation);
        fs::create_dir(&directory)?;
        write_new(&directory.join("config.json"), normalized.as_bytes())?;
        write_new(&directory.join("meow.json"), rendered.as_bytes())?;
        write_atomic(&self.live_config, normalized.as_bytes())?;
        write_atomic(&self.current_rendered_path(), rendered.as_bytes())?;
        state.revision = revision;
        state.active_generation = Some(generation.clone());
        write_atomic(&self.state_path(), serde_json::to_string_pretty(&state)?.as_bytes())?;
        self.discard_draft()?;
        Ok(ApplyReport { revision, generation })
    }

    fn restore_current_files(&self) -> Result<bool> {
        let state = self.state()?;
        let previous = state.active_generation.as_deref().map(|generation| self.generation_paths(generation));
        if let Some((_, rendered)) = &previous {
            copy_atomic(rendered, &self.current_rendered_path())?;
        } else {
            match fs::remove_file(self.current_rendered_path()) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(previous.is_some())
    }

    fn rollback_after_failure(&self, runtime: &mut dyn ApplyRuntime) -> Result<()> {
        let state = self.state()?;
        let previous_config = state.active_generation.as_deref().map(|generation| {
            let (config, _) = self.generation_paths(generation);
            read_optional_json::<AppConfig>(&config)
        }).transpose()?.flatten();
        self.restore_current_files()?;
        runtime.rollback(previous_config.as_ref())
    }

    fn state(&self) -> Result<ControllerState> {
        Ok(read_optional_json(&self.state_path())?.unwrap_or_default())
    }

    fn generation_paths(&self, generation: &str) -> (PathBuf, PathBuf) {
        let directory = self.generation_dir(generation);
        (directory.join("config.json"), directory.join("meow.json"))
    }

    fn state_path(&self) -> PathBuf { self.root.join("state.json") }
    fn draft_path(&self) -> PathBuf { self.root.join("draft.json") }
    fn generations_dir(&self) -> PathBuf { self.root.join("generations") }
    fn generation_dir(&self, generation: &str) -> PathBuf { self.generations_dir().join(generation) }
    fn current_rendered_path(&self) -> PathBuf { self.root.join("current.meow.json") }
}

fn read_optional_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Option<T>> {
    match fs::read(path) {
        Ok(contents) => Ok(Some(serde_json::from_slice(&contents)?)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn temporary_path(path: &Path) -> Result<PathBuf> {
    let name = path.file_name().ok_or_else(|| Error::Message("path must name a file".to_owned()))?;
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    Ok(path.with_file_name(format!(".{}.{}.{}.tmp", name.to_string_lossy(), id(), nonce)))
}

fn write_new(path: &Path, contents: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(contents)?;
    file.sync_all()?;
    Ok(())
}

fn write_atomic(path: &Path, contents: &[u8]) -> Result<()> {
    let temporary = temporary_path(path)?;
    let result = (|| {
        write_new(&temporary, contents)?;
        replace_file(&temporary, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn copy_atomic(source: &Path, destination: &Path) -> Result<()> {
    write_atomic(destination, &fs::read(source)?)
}

#[cfg(unix)]
fn replace_file(source: &Path, destination: &Path) -> Result<()> {
    fs::rename(source, destination)?;
    Ok(())
}

/// Test/desktop fallback only. OpenWrt always takes the atomic Unix rename path.
#[cfg(not(unix))]
fn replace_file(source: &Path, destination: &Path) -> Result<()> {
    if destination.exists() {
        fs::remove_file(destination)?;
    }
    fs::rename(source, destination)?;
    Ok(())
}

struct ApplyLock {
    #[cfg(unix)]
    file: File,
    #[cfg(not(unix))]
    path: PathBuf,
    #[cfg(not(unix))]
    _file: File,
}

impl ApplyLock {
    #[cfg(unix)]
    fn acquire(path: &Path) -> Result<Self> {
        use std::os::fd::AsRawFd;
        let file = OpenOptions::new().create(true).write(true).open(path)?;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(Error::Message("another PurrWall apply is in progress".to_owned()));
        }
        Ok(Self { file })
    }

    #[cfg(not(unix))]
    fn acquire(path: &Path) -> Result<Self> {
        let file = OpenOptions::new().create_new(true).write(true).open(path)
            .map_err(|error| if error.kind() == std::io::ErrorKind::AlreadyExists {
                Error::Message("another PurrWall apply is in progress".to_owned())
            } else { Error::Io(error) })?;
        Ok(Self { _file: file, path: path.to_owned() })
    }
}

impl Drop for ApplyLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN); }
        }
        #[cfg(not(unix))]
        let _ = fs::remove_file(&self.path);
    }
}
