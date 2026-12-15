//! `io_uring` capability probing and tier selection, built on the `io-uring`
//! crate.
//!
//! The probe uses `IORING_REGISTER_PROBE` through
//! [`io_uring::Submitter::register_probe`], then records every advertised
//! opcode. Tier selection follows the plan: the baseline tier is sufficient
//! for the data plane, and the optimized tier is an opt-in improvement. A
//! missing baseline opcode always prevents daemon startup.

use io_uring::opcode;
use io_uring::{IoUring, Probe};
use std::fmt;

/// Baseline opcodes used by the data plane.
pub const REQUIRED_OPCODES: &[(u8, &str)] = &[
    (opcode::Nop::CODE, "NOP"),
    (opcode::Readv::CODE, "READV"),
    (opcode::Writev::CODE, "WRITEV"),
    (opcode::Fsync::CODE, "FSYNC"),
    (opcode::SendMsg::CODE, "SENDMSG"),
    (opcode::RecvMsg::CODE, "RECVMSG"),
    (opcode::Timeout::CODE, "TIMEOUT"),
    (opcode::Accept::CODE, "ACCEPT"),
    (opcode::Connect::CODE, "CONNECT"),
    (opcode::OpenAt::CODE, "OPENAT"),
    (opcode::Close::CODE, "CLOSE"),
    (opcode::AsyncCancel::CODE, "ASYNC_CANCEL"),
    (opcode::PollAdd::CODE, "POLL_ADD"),
    (opcode::Statx::CODE, "STATX"),
];

/// Opcodes for the optimized path (multishot receives, buffer selection,
/// larger single-shot reads).
pub const OPTIMIZED_OPCODES: &[(u8, &str)] = &[
    (opcode::Read::CODE, "READ"),
    (opcode::Write::CODE, "WRITE"),
    (opcode::Recv::CODE, "RECV"),
    (opcode::Send::CODE, "SEND"),
    (opcode::ProvideBuffers::CODE, "PROVIDE_BUFFERS"),
];

/// Kernel io_uring capability snapshot.
#[derive(Clone, Debug)]
pub struct Capabilities {
    /// Selected tier: `'A'`, `'B'`, or `None` when the baseline is
    /// incomplete.
    pub tier: Option<char>,
    /// Baseline opcodes that the kernel did not advertise.
    pub missing: Vec<&'static str>,
    /// Baseline opcodes that are present.
    pub present: Vec<&'static str>,
    /// All opcodes advertised by the kernel, ascending.
    pub opcodes: Vec<u8>,
    /// Whether completions may be dropped under completion-queue pressure.
    pub no_drop: bool,
}

impl Capabilities {
    /// Whether completions are guaranteed not to be dropped under load.
    #[must_use]
    pub fn no_drop(&self) -> bool {
        self.no_drop
    }

    /// Human-readable tier label used by status output.
    #[must_use]
    pub fn tier_label(&self) -> &'static str {
        match self.tier {
            Some('B') => "B (optimized)",
            Some(_) => "A (baseline)",
            None => "unavailable",
        }
    }

    /// Whether every optimized opcode is present.
    #[must_use]
    pub fn has_optimized_path(&self) -> bool {
        OPTIMIZED_OPCODES
            .iter()
            .all(|(op, _)| self.opcodes.binary_search(op).is_ok())
    }
}

/// Probe failure.
#[derive(Debug)]
pub enum ProbeError {
    /// Ring creation failed (io_uring unavailable, disabled by sysctl, or
    /// blocked by seccomp).
    Setup(std::io::Error),
    /// `IORING_REGISTER_PROBE` failed.
    Register(std::io::Error),
}

impl fmt::Display for ProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Setup(err) => write!(f, "io_uring setup: {err}"),
            Self::Register(err) => write!(f, "io_uring probe registration: {err}"),
        }
    }
}

impl std::error::Error for ProbeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Setup(err) | Self::Register(err) => Some(err),
        }
    }
}

/// Create a ring and probe the kernel's advertised operations.
///
/// # Errors
/// Returns [`ProbeError`] when the ring cannot be created or probed. Callers
/// that require the ring treat this as fatal; `dnxtool status` may report the
/// error text instead.
pub fn probe() -> Result<Capabilities, ProbeError> {
    let ring = IoUring::new(8).map_err(ProbeError::Setup)?;
    let mut probe = Probe::new();
    ring.submitter()
        .register_probe(&mut probe)
        .map_err(ProbeError::Register)?;

    let mut opcodes = Vec::with_capacity(64);
    for code in 0u16..=255 {
        let Ok(code) = u8::try_from(code) else {
            break;
        };
        if probe.is_supported(code) {
            opcodes.push(code);
        }
    }
    let mut present = Vec::new();
    let mut missing = Vec::new();
    for (code, name) in REQUIRED_OPCODES {
        if opcodes.binary_search(code).is_ok() {
            present.push(*name);
        } else {
            missing.push(*name);
        }
    }
    let no_drop = ring.params().is_feature_nodrop();
    let optimized = OPTIMIZED_OPCODES
        .iter()
        .all(|(code, _)| opcodes.binary_search(code).is_ok());
    let tier = if missing.is_empty() {
        Some(if optimized { 'B' } else { 'A' })
    } else {
        None
    };
    Ok(Capabilities {
        tier,
        missing,
        present,
        opcodes,
        no_drop,
    })
}

/// Create a data-plane ring with the requested queue depth.
///
/// # Errors
/// Returns the setup error from the kernel.
pub fn open_ring(entries: u32) -> std::io::Result<IoUring> {
    IoUring::new(entries.clamp(2, 32_768))
}

/// Describe the probe for status output.
#[must_use]
pub fn describe(capabilities: &Capabilities) -> String {
    let mut text = format!("io_uring tier {}", capabilities.tier_label());
    if capabilities.no_drop() {
        text.push_str(", no-drop completions");
    }
    if !capabilities.missing.is_empty() {
        text.push_str(", missing: ");
        text.push_str(&capabilities.missing.join(", "));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn required_opcodes_are_unique_and_named() {
        let mut names: Vec<&str> = REQUIRED_OPCODES.iter().map(|(_, name)| *name).collect();
        names.sort_unstable();
        let count = names.len();
        names.dedup();
        assert_eq!(names.len(), count);
    }

    #[test]
    fn probe_reports_a_tier() {
        let capabilities = match probe() {
            Ok(caps) => caps,
            Err(ProbeError::Setup(error)) => {
                eprintln!("skipping io_uring probe: setup failed: {error}");
                return;
            }
            Err(error) => panic!("io_uring probe failed: {error}"),
        };
        assert!(capabilities.tier.is_some(), "{:?}", capabilities.missing);
        assert!(capabilities.opcodes.contains(&opcode::RecvMsg::CODE));
        assert!(capabilities.opcodes.contains(&opcode::SendMsg::CODE));
        assert!(!capabilities.tier_label().is_empty());
    }

    #[test]
    fn ring_can_be_created() {
        if let Err(error) = open_ring(8) {
            eprintln!("skipping ring smoke test: setup failed: {error}");
        }
    }
}
