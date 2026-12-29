use std::fs;
use std::path::{Path, PathBuf};

use purrwall_controller::{ApplyRuntime, Store};
use purrwall_core::{AppConfig, Error, Result};

#[derive(Debug, PartialEq, Eq)]
enum Failure { None, Check, Apply, Readiness }

struct MockRuntime {
    fail: Failure,
    checks: usize,
    applies: usize,
    rollbacks: Vec<bool>,
    running: bool,
}

impl MockRuntime {
    fn new(fail: Failure) -> Self {
        Self { fail, checks: 0, applies: 0, rollbacks: Vec::new(), running: true }
    }
}

impl ApplyRuntime for MockRuntime {
    fn activation_required(&mut self) -> Result<bool> { Ok(self.running) }

    fn validate_candidate(&mut self, candidate: &Path) -> Result<()> {
        self.checks += 1;
        assert!(candidate.exists());
        if self.fail == Failure::Check { Err(Error::Message("injected Meow rejection".to_owned())) } else { Ok(()) }
    }

    fn apply(&mut self, current: &Path) -> Result<()> {
        self.applies += 1;
        assert!(current.exists());
        if self.fail == Failure::Apply { Err(Error::Message("injected procd failure".to_owned())) } else { Ok(()) }
    }

    fn readiness(&mut self) -> Result<()> {
        if self.fail == Failure::Readiness { Err(Error::Message("injected readiness failure".to_owned())) } else { Ok(()) }
    }

    fn rollback(&mut self, previous: Option<&AppConfig>) -> Result<()> {
        self.rollbacks.push(previous.is_some());
        Ok(())
    }
}

fn store(name: &str) -> (PathBuf, Store) {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/test-data").join(format!("{}-{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let store = Store::new(root.join("state"), root.join("etc/config.json"), root.join("tmp")).unwrap();
    (root, store)
}

#[test]
fn successful_apply_commits_versioned_known_good() {
    let (root, store) = store("success");
    let mut runtime = MockRuntime::new(Failure::None);
    let report = store.apply(&AppConfig::example(), &mut runtime).unwrap();
    assert_eq!(report.revision, 1);
    assert_eq!(store.revision().unwrap(), 1);
    assert_eq!(serde_json::to_value(store.active_config().unwrap()).unwrap(), serde_json::to_value(Some(AppConfig::example())).unwrap());
    assert!(root.join("state/generations/00000001/config.json").exists());
    assert!(root.join("state/generations/00000001/meow.json").exists());
    assert_eq!(runtime.rollbacks, Vec::<bool>::new());
}

#[test]
fn candidate_rejection_does_not_touch_active_dataplane() {
    let (_root, store) = store("check-failure");
    let mut first = MockRuntime::new(Failure::None);
    store.apply(&AppConfig::example(), &mut first).unwrap();
    let before = fs::read(_root.join("state/current.meow.json")).unwrap();
    let mut rejected = MockRuntime::new(Failure::Check);
    assert!(store.apply(&AppConfig::example(), &mut rejected).is_err());
    assert!(rejected.rollbacks.is_empty());
    assert_eq!(fs::read(_root.join("state/current.meow.json")).unwrap(), before);
    assert_eq!(store.revision().unwrap(), 1);
}

#[test]
fn readiness_failure_restores_previous_generation() {
    let (root, store) = store("readiness-failure");
    let mut first = MockRuntime::new(Failure::None);
    store.apply(&AppConfig::example(), &mut first).unwrap();
    let previous = fs::read(root.join("state/current.meow.json")).unwrap();
    let mut changed = AppConfig::example();
    changed.general.log_level = purrwall_core::config::LogLevel::Debug;
    let mut failing = MockRuntime::new(Failure::Readiness);
    let error = store.apply(&changed, &mut failing).unwrap_err().to_string();
    assert!(error.contains("injected readiness failure"));
    assert_eq!(failing.rollbacks, vec![true]);
    assert_eq!(fs::read(root.join("state/current.meow.json")).unwrap(), previous);
    assert_eq!(serde_json::to_value(store.active_config().unwrap()).unwrap(), serde_json::to_value(Some(AppConfig::example())).unwrap());
    assert_eq!(store.revision().unwrap(), 1);
    store.recover_files().unwrap();
    assert_eq!(serde_json::to_value(store.active_config().unwrap()).unwrap(), serde_json::to_value(Some(AppConfig::example())).unwrap());
}

#[test]
fn first_apply_failure_stops_and_cleans_current_file() {
    let (root, store) = store("first-failure");
    let mut runtime = MockRuntime::new(Failure::Apply);
    assert!(store.apply(&AppConfig::example(), &mut runtime).is_err());
    assert_eq!(runtime.rollbacks, vec![false]);
    assert!(!root.join("state/current.meow.json").exists());
    assert_eq!(store.revision().unwrap(), 0);
}

#[test]
fn stopped_apply_commits_without_starting_or_readiness() {
    let (root, store) = store("stopped-apply");
    let mut runtime = MockRuntime::new(Failure::Readiness);
    runtime.running = false;
    let report = store.apply(&AppConfig::example(), &mut runtime).unwrap();
    assert_eq!(report.revision, 1);
    assert_eq!(runtime.checks, 1);
    assert_eq!(runtime.applies, 0);
    assert!(runtime.rollbacks.is_empty());
    assert!(root.join("state/current.meow.json").exists());
}

#[test]
fn explicit_start_uses_known_good_and_readiness() {
    let (_root, store) = store("explicit-start");
    let mut stopped = MockRuntime::new(Failure::None);
    stopped.running = false;
    store.apply(&AppConfig::example(), &mut stopped).unwrap();
    let mut runtime = MockRuntime::new(Failure::None);
    let report = store.start(&mut runtime).unwrap();
    assert_eq!(report.revision, 1);
    assert_eq!(runtime.applies, 1);
    assert!(runtime.rollbacks.is_empty());
    store.stop(&mut runtime).unwrap();
    assert_eq!(runtime.rollbacks, vec![false]);
}

#[test]
fn failed_initial_start_stops_without_known_good() {
    let (root, store) = store("initial-start-failure");
    fs::write(root.join("etc/config.json"), serde_json::to_vec(&AppConfig::example()).unwrap()).unwrap();
    let mut runtime = MockRuntime::new(Failure::Readiness);
    assert!(store.start(&mut runtime).is_err());
    assert_eq!(runtime.rollbacks, vec![false]);
    assert_eq!(store.revision().unwrap(), 0);
    assert!(!root.join("state/current.meow.json").exists());
}

#[test]
fn confirm_running_records_only_after_external_readiness_without_restart() {
    let (root, store) = store("confirm-running");
    let report = store.confirm_running(&AppConfig::example()).unwrap();
    assert_eq!(report.revision, 1);
    assert!(root.join("state/current.meow.json").exists());
    let again = store.confirm_running(&AppConfig::example()).unwrap();
    assert_eq!(again, report);
    assert_eq!(store.revision().unwrap(), 1);
}

#[test]
fn draft_is_atomic_validated_and_discarded_after_apply() {
    let (_root, store) = store("draft");
    store.save_draft(&AppConfig::example()).unwrap();
    assert_eq!(serde_json::to_value(store.load_draft().unwrap()).unwrap(), serde_json::to_value(Some(AppConfig::example())).unwrap());
    let mut runtime = MockRuntime::new(Failure::None);
    store.apply(&AppConfig::example(), &mut runtime).unwrap();
    assert!(store.load_draft().unwrap().is_none());
    store.discard_draft().unwrap();
}
