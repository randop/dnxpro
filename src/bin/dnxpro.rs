//! `dnxpro` daemon entry point.
//!
//! Startup order mirrors the plan: parse and validate configuration, probe
//! io_uring, bind listeners and the control socket, open storage, build the
//! admin index, then arm the workers. SIGHUP reloads configuration, SIGUSR1
//! logs a counter summary, SIGTERM/SIGINT request an orderly shutdown.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use dnxpro::core::config::Config;
use dnxpro::core::server::{Server, ServerError};

const DEFAULT_CONFIG: &str = "/etc/dnxpro.toml";

struct StderrLogger;

impl log::Log for StderrLogger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::max_level()
    }

    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            eprintln!(
                "{} {:<5} {}: {}",
                now(),
                record.level(),
                record.target(),
                record.args()
            );
        }
    }

    fn flush(&self) {}
}

fn now() -> String {
    // Avoid a date/time dependency: monotonic seconds since process start are
    // enough for boot logs; the init system timestamps persistent logs.
    use std::sync::OnceLock;
    static START: OnceLock<std::time::Instant> = OnceLock::new();
    let start = START.get_or_init(std::time::Instant::now);
    let elapsed = start.elapsed();
    // Integer formatting only: no float Display machinery in the daemon.
    format!("{:>4}.{:03}s", elapsed.as_secs(), elapsed.subsec_millis())
}

use dnxpro::core::config::level_from;
fn usage() {
    println!(
        "dnxpro {} — memory-bounded DNS forwarder\n\
         \n\
         Usage: dnxpro [--config PATH] [--check] [--version]\n\
         \n\
         --config PATH  TOML configuration (default: {DEFAULT_CONFIG})\n\
         --check        validate configuration and exit\n\
         --version      print the version and exit",
        env!("CARGO_PKG_VERSION")
    );
}

fn main() {
    let logger = Box::leak(Box::new(StderrLogger));
    if log::set_logger(logger).is_err() {
        eprintln!("dnxpro: logger already initialised");
    }
    log::set_max_level(log::LevelFilter::Info);

    let mut config_path =
        PathBuf::from(std::env::var("DNXPRO_CONFIG").unwrap_or_else(|_| DEFAULT_CONFIG.to_owned()));
    let mut check = false;
    let mut args = std::env::args().skip(1);
    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--config" => match args.next() {
                Some(path) => config_path = PathBuf::from(path),
                None => {
                    eprintln!("dnxpro: --config requires a path");
                    std::process::exit(1);
                }
            },
            "--check" => check = true,
            "--version" | "-V" => {
                println!("dnxpro {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--help" | "-h" => {
                usage();
                return;
            }
            other => {
                eprintln!("dnxpro: unknown argument {other:?}");
                usage();
                std::process::exit(1);
            }
        }
    }

    let config = match Config::load(&config_path) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("dnxpro: {}: {error}", config_path.display());
            std::process::exit(1);
        }
    };
    log::set_max_level(level_from(&config.log.level));
    match config.validate() {
        Ok(warnings) => {
            for warning in warnings {
                log::warn!("{warning}");
            }
        }
        Err(error) => {
            eprintln!("dnxpro: configuration is invalid: {error}");
            std::process::exit(1);
        }
    }
    if check {
        println!("{}: configuration is valid", config_path.display());
        return;
    }

    let signal_stop = Arc::new(AtomicBool::new(false));
    let reload = Arc::new(AtomicBool::new(false));
    let dump = Arc::new(AtomicBool::new(false));
    if let Err(e) = install_signals(&signal_stop, &reload, &dump) {
        eprintln!("installing signals: {e}");
        std::process::exit(1)
    }
    let server = match Server::start(config, config_path.clone()) {
        Ok(server) => server,
        Err(error) => {
            eprintln!("dnxpro: {error}");
            std::process::exit(1);
        }
    };
    for listener in server.listeners() {
        log::info!("listening on {listener}");
    }

    let stop = server.stop_flag();
    let mut failed = false;
    while !stop.load(Ordering::SeqCst) && !signal_stop.load(Ordering::SeqCst) {
        if server.listener_exited() && !stop.load(Ordering::SeqCst) {
            log::error!("DNS listener exited unexpectedly");
            failed = true;
            break;
        }
        if reload.swap(false, Ordering::SeqCst) {
            match server.reload() {
                Ok(warnings) => {
                    for warning in warnings {
                        log::warn!("{warning}");
                    }
                }
                Err(error) if error.publication_busy() => reload.store(true, Ordering::SeqCst),
                Err(error) => log::error!("reload failed: {error}"),
            }
        }
        if server.take_reload_notice() {
            log::info!("configuration reload applied through the control plane");
        }
        if dump.swap(false, Ordering::SeqCst) {
            log::info!("{}", server.pipeline().metrics().summary());
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    log::info!("shutting down");
    if let Err(error) = server.stop() {
        eprintln!("dnxpro: shutdown error: {error}");
        std::process::exit(1);
    }
    if failed {
        std::process::exit(1)
    }
}

fn install_signals(
    stop: &Arc<AtomicBool>,
    reload: &Arc<AtomicBool>,
    dump: &Arc<AtomicBool>,
) -> std::io::Result<()> {
    signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(stop))?;
    signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(stop))?;
    signal_hook::flag::register(signal_hook::consts::SIGHUP, Arc::clone(reload))?;
    signal_hook::flag::register(signal_hook::consts::SIGUSR1, Arc::clone(dump))?;
    Ok(())
}

#[allow(dead_code)]
fn _error_is_display(error: ServerError) -> String {
    error.to_string()
}
