//! Project log macros writing to a bounded RAM ring (plan section 4:
//! no `tracing`/`log`, no log files; AGENTS.md: no `println!` in
//! libraries, and nothing is written to UBIFS by default — NAND wear).
//!
//! The ring is dumped on SIGUSR1, on shutdown, and through the control
//! protocol later; before readiness the daemon mirrors to stderr for
//! operability (dev builds keep stderr enabled with the environment
//! variable `DNXPRO_STDERR=1`).

use std::collections::VecDeque;
use std::sync::Mutex;

/// Ring capacity in lines.
pub const CAP: usize = 512;
/// Line length cap.
pub const LINE_CAP: usize = 256;

/// One log line.
#[derive(Debug, Clone)]
pub struct LogLine {
    /// Milliseconds since start.
    pub since_start_ms: u64,
    /// Level letter.
    pub level: &'static str,
    /// Message (already bounded).
    pub message: String,
}

/// The bounded RAM log ring.
#[derive(Debug)]
pub struct LogRing {
    lines: Mutex<VecDeque<LogLine>>,
    start: std::time::Instant,
}

impl LogRing {
    /// A fresh ring.
    #[must_use]
    pub fn new() -> Self {
        LogRing {
            lines: Mutex::new(VecDeque::new()),
            start: std::time::Instant::now(),
        }
    }

    /// Pushes one line (bounded; oldest lines drop).
    pub fn push(&self, level: &'static str, message: &str) {
        let message = if message.len() > LINE_CAP {
            let cut = message.floor_char_boundary(LINE_CAP.saturating_sub("…".len()));
            format!("{}…", &message[..cut])
        } else {
            message.to_owned()
        };
        let mut guard = self.lines.lock().expect("log ring lock poisoned");
        if guard.len() >= CAP {
            guard.pop_front();
        }
        guard.push_back(LogLine {
            since_start_ms: self.start.elapsed().as_millis() as u64,
            level,
            message,
        });
    }

    /// Snapshot of the lines.
    #[must_use]
    pub fn snapshot(&self) -> Vec<LogLine> {
        let guard = self.lines.lock().expect("log ring lock poisoned");
        guard.iter().cloned().collect()
    }

    /// Lines held.
    #[must_use]
    pub fn len(&self) -> usize {
        let guard = self.lines.lock().expect("log ring lock poisoned");
        guard.len()
    }

    /// Whether the ring is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Logs at info level into `ring` (and stderr while enabled).
#[macro_export]
macro_rules! log_info {
    ($ring:expr, $($arg:tt)*) => {
        {
            let message = format!($($arg)*);
            $ring.push("info", &message);
            if std::env::var("DNXPRO_STDERR").as_deref() == Ok("1") {
                let _ = ::std::io::Write::write_fmt(&mut ::std::io::stderr(), format_args!("dnxpro info: {message}\n"));
            }
        }
    };
}

/// Logs at warn level.
#[macro_export]
macro_rules! log_warn {
    ($ring:expr, $($arg:tt)*) => {
        {
            let message = format!($($arg)*);
            $ring.push("warn", &message);
            if std::env::var("DNXPRO_STDERR").as_deref() == Ok("1") {
                let _ = ::std::io::Write::write_fmt(&mut ::std::io::stderr(), format_args!("dnxpro warn: {message}\n"));
            }
        }
    };
}

/// Logs at error level.
#[macro_export]
macro_rules! log_error {
    ($ring:expr, $($arg:tt)*) => {
        {
            let message = format!($($arg)*);
            $ring.push("error", &message);
            let _ = ::std::io::Write::write_fmt(&mut ::std::io::stderr(), format_args!("dnxpro error: {message}\n"));
        }
    };
}
