//! `src/core`: the DNS service core (plan section 8) and the daemon entry
//! point. Startup order (plan section 5.2): parse config, probe io_uring,
//! check the store filesystem, start the storage worker (T1) and build
//! the RAM admin index, bind listeners, open the control socket, arm
//! signals, report readiness, run the reactor until shutdown.

pub mod cache;
pub mod codec;
pub mod config;
pub mod control;
pub mod local;
pub mod log;
pub mod metrics;
pub mod resolver;
pub mod rewrite;
pub mod server;
pub mod shared;

use crate::io::event::{EventWaiter, SignalWaiter};
use crate::io::probe;
use crate::log_info;
use shared::Shared;
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;

/// Top-level daemon error.
#[derive(Debug)]
pub struct CoreError(pub String);

impl core::fmt::Display for CoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CoreError {}

/// The config file path: `--config PATH` argument, `DNXPRO_CONFIG`
/// environment override, or the default device location.
fn config_path() -> PathBuf {
    if let Some(arg) = std::env::args().nth(1) {
        if arg == "--config" || arg.starts_with("--config=") {
            let value = std::env::args().nth(2).unwrap_or_default();
            return PathBuf::from(value);
        }
        if !arg.starts_with('-') {
            return PathBuf::from(arg);
        }
    }
    if let Some(env) = std::env::var_os("DNXPRO_CONFIG") {
        return PathBuf::from(env);
    }
    PathBuf::from("/etc/dnxpro/dnxpro.toml")
}

/// Runs the DNS server daemon.
///
/// # Errors
/// Returns a `CoreError` for every startup failure with a diagnostic; the
/// supervisor restarts the process on runtime failures (plan section 7.8).
pub fn run() -> Result<(), CoreError> {
    let path = config_path();
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) => {
            return Err(CoreError(format!(
                "cannot read config {}: {error}",
                path.display()
            )))
        }
    };
    let config = config::Config::parse(&text)
        .map_err(|error| CoreError(format!("config {}: {error}", path.display())))?;

    // Capability probe (plan section 7.3): a missing Tier-A opcode fails
    // startup with the diagnostic listing it.
    let report = probe::probe().map_err(|error| CoreError(error.to_string()))?;
    let missing = report.missing_tier_a();
    if !missing.is_empty() {
        return Err(CoreError(format!(
            "io_uring tier A unsupported: missing {}",
            missing.join(", ")
        )));
    }
    let ring_tier = report.tier().to_owned();

    // The store directory is created before the filesystem verdict so a
    // fresh install is checkable; on the device the parent exists and the
    // verdict then sees the UBI volume mount.
    std::fs::create_dir_all(&config.store_path)
        .map_err(|error| CoreError(format!("mkdir {}: {error}", config.store_path.display())))?;
    let verdict = crate::storage::fs::ubifs::check(&config.store_path);
    if let Some(reason) = crate::storage::fs::ubifs::should_stop(
        &verdict,
        config.require_ubifs,
        crate::storage::fs::ubifs::STOP_WRITE_BYTES,
    ) {
        return Err(CoreError(format!(
            "store path {}: {reason}",
            config.store_path.display()
        )));
    }

    // Storage worker (T1) with its eventfd wake-up (created here, written
    // by the worker through its own ring).
    let storage_event = EventWaiter::new().map_err(|error| CoreError(error.to_string()))?;
    let storage = crate::storage::worker::spawn(
        config.store_path.clone(),
        config.record_cap,
        storage_event.fd(),
    )
    .map_err(|error| CoreError(error.to_string()))?;

    // Initial snapshot: the whole admin dataset in RAM (plan section 8.6).
    let snapshot = match storage.wait_completion(std::time::Duration::from_secs(10)) {
        Some(crate::storage::StorageCompletion::Started { snapshot }) => Some(snapshot),
        Some(crate::storage::StorageCompletion::Failed { reason }) => {
            return Err(CoreError(format!("storage worker failed: {reason}")))
        }
        None => return Err(CoreError("storage worker startup timed out".into())),
        _ => None,
    }
    .ok_or_else(|| CoreError("no startup snapshot".into()))?;

    let locals = local::load_all(&config).map_err(|error| CoreError(error.to_string()))?;
    let cache = cache::AdminCache::from_snapshot(&snapshot, locals)
        .map_err(|error| CoreError(error.to_string()))?;

    let log = log::LogRing::new();
    log_info!(
        log,
        "dnxpro {} starting (io_uring tier {})",
        crate::VERSION,
        ring_tier
    );
    log_info!(
        log,
        "admin dataset: {} zones, {} records, {} bytes",
        cache.zones(),
        cache.records(),
        cache.bytes()
    );

    let mut shared = Shared::new(cache, config, storage, log, ring_tier);
    shared.set_config_path(&path);
    let shared = Rc::new(RefCell::new(shared));

    let signals = SignalWaiter::new().map_err(|error| CoreError(error.to_string()))?;
    let mut rt =
        crate::io::reactor::Reactor::new().map_err(|error| CoreError(error.to_string()))?;
    let _app = server::DnsApp::new(&mut rt, Rc::clone(&shared), signals, storage_event)
        .map_err(|error| CoreError(error.to_string()))?;
    let ctl_path = shared.borrow().config.control_path.clone();
    log_info!(
        shared.borrow().log,
        "ready: control socket {}",
        ctl_path.display()
    );
    // Readiness marker for supervisors (dev builds also mirror to stderr
    // when DNXPRO_STDERR=1; production uses the control-socket readiness
    // through `dnxtool status`).
    eprintln!("dnxpro: ready");

    let mut running = true;
    while running {
        {
            let shared = shared.borrow_mut();
            running = !shared.shutdown_requested();
        }
        if !running {
            break;
        }
        rt.run_once()
            .map_err(|error| CoreError(format!("reactor failure: {error}")))?;
    }

    log_info!(shared.borrow().log, "shutting down");
    let mut shared = shared.borrow_mut();
    let _ = shared.flush_pending();
    shared.storage.stop();
    if shared.storage.drain_completions().is_empty() {
        // Completions the worker cannot deliver after stop are fine: the
        // durable generation is committed or not, never half.
    }
    log_info!(shared.log, "stopped");
    Ok(())
}

/// Marker re-export of the shared-state type for the plan's file list.
pub use shared::ParkedReply;

const _KEEP_PATH: Option<&Path> = None;
