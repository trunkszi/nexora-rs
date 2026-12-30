//! Ring construction, resource accounting, and seeded faults.
use std::{
    fs, io,
    num::NonZeroU32,
    os::fd::IntoRawFd,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use liburing::{OperationId, OperationPayload};
use nexora::{Proactor, ProactorConfig, ProactorMode, SqPollConfig, SubsystemId};

use super::quarantine;

/// Failure that prevents a case from reporting its metrics.
#[derive(Debug, thiserror::Error)]
pub enum Fault {
    #[error("runtime: {0}")]
    Runtime(#[from] nexora::Error),
    #[error("ring: {0}")]
    Ring(#[from] liburing::UringError),
    #[error("protocol: {0}")]
    Protocol(#[from] nexora::ProtoError),
    #[error("system: {0}")]
    System(#[from] io::Error),
    #[error("{0}")]
    Expectation(String),
}
pub type Outcome<T> = Result<T, Fault>;

/// Rejects a broken expectation with its description.
///
/// # Errors
/// Returns [`Fault::Expectation`] when `holds` is false.
pub fn expect(holds: bool, what: impl Into<String>) -> Outcome<()> {
    if holds {
        Ok(())
    } else {
        Err(Fault::Expectation(what.into()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    EventDriven,
    SqPoll,
}
impl Mode {
    pub const ALL: [Self; 2] = [Self::EventDriven, Self::SqPoll];
}

/// Defect planted by a negative control.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mutant {
    None,
    FdLeak,
    TimerLeak,
    FreedBufferWrite,
}
impl Mutant {
    /// Parses a command-line name.
    ///
    /// # Errors
    /// Returns an error for an unknown name.
    pub fn parse(name: &str) -> Outcome<Self> {
        match name {
            "none" => Ok(Self::None),
            "fd_leak" => Ok(Self::FdLeak),
            "timer_leak" => Ok(Self::TimerLeak),
            "freed_buffer_write" => Ok(Self::FreedBufferWrite),
            other => Err(Fault::Expectation(format!("unknown mutant {other}"))),
        }
    }
}

/// Named integer metrics in report order.
#[derive(Debug, Default)]
pub struct Report(Vec<(&'static str, u64)>);
impl Report {
    pub fn set(&mut self, name: &'static str, value: u64) {
        self.0.push((name, value));
    }

    /// Renders one JSON object. Names are plain identifiers.
    #[must_use]
    pub fn json(&self) -> String {
        let fields: Vec<String> = self
            .0
            .iter()
            .map(|(name, value)| format!("\"{name}\": {value}"))
            .collect();
        format!("{{{}}}", fields.join(", "))
    }
}

/// Subsystem that owns operations staged by the harness itself.
pub const HARNESS: u8 = 200;

/// # Errors
/// Returns an error for the reserved zero identifier.
pub fn subsystem(raw: u8) -> Outcome<SubsystemId> {
    SubsystemId::new(raw).ok_or_else(|| Fault::Expectation(String::from("subsystem id 0")))
}

/// Identity of one harness operation.
///
/// # Errors
/// Returns an error for the reserved zero subsystem.
pub fn operation(subsystem_id: u8, payload: u64) -> Outcome<OperationId> {
    Ok(OperationId::pack(
        subsystem(subsystem_id)?,
        OperationPayload::new_unchecked(payload),
    ))
}

/// Opens a ring in `mode` without planting a defect.
///
/// # Errors
/// Returns ring setup errors. An unavailable mode is an error, never a skip.
pub fn open_ring(mode: Mode) -> Outcome<Proactor> {
    let mode = match mode {
        Mode::EventDriven => ProactorConfig::default().mode,
        Mode::SqPoll => {
            ProactorMode::SqPoll(SqPollConfig::pinned(polling_cpu()?).with_idle_ms(NonZeroU32::MIN))
        }
    };
    Ok(Proactor::new(ProactorConfig {
        mode,
        ..ProactorConfig::default()
    })?)
}

/// Creates rings and accumulates what their owners left behind.
pub struct Harness {
    mutant: Mutant,
    residue: u64,
}
impl Harness {
    /// Opens a ring in `mode` and plants the timer defect when selected.
    ///
    /// # Errors
    /// Returns ring setup errors. An unavailable mode is an error, never a skip.
    pub fn ring(&mut self, mode: Mode) -> Outcome<Proactor> {
        let mut ring = open_ring(mode)?;
        if self.mutant == Mutant::TimerLeak {
            // The operand must outlive an operation that nobody retires.
            let timeout = Box::leak(Box::new(liburing::ops::Timeout::new(Duration::from_secs(
                3600,
            ))?));
            ring.prepare_sqe_with(operation(HARNESS, 1)?, |sqe| {
                // SAFETY: `sqe` is exclusive here and the operand is never freed.
                unsafe { timeout.prepare(sqe) }
            })?;
            ring.submit()?;
        }
        Ok(ring)
    }

    /// Records operations that survived their owners, then closes the ring.
    pub fn retire(&mut self, ring: Proactor) {
        self.record_leftover(ring.operation_count() + ring.pending_cancel_count());
        drop(ring);
    }

    /// Records operations that outlived the work they were started for.
    pub fn record_leftover(&mut self, operations: usize) {
        self.residue += operations as u64;
    }

    /// Whether no operation has been left behind so far.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.residue == 0
    }
}

/// Runs `body` between two resource snapshots and appends the shared metrics.
///
/// # Errors
/// Returns setup errors and any failure reported by `body`.
pub fn measure(
    mutant: Mutant,
    body: impl FnOnce(&mut Harness) -> Outcome<Report>,
) -> Outcome<Report> {
    let mut harness = Harness { mutant, residue: 0 };
    let before = open_descriptors()?;
    let mut report = body(&mut harness)?;
    if mutant == Mutant::FdLeak {
        let _leaked = std::net::TcpListener::bind("127.0.0.1:0")?.into_raw_fd();
    }
    if mutant == Mutant::FreedBufferWrite {
        super::peer::write_into_freed_buffer()?;
    }
    report.set("fd_delta", open_descriptors()?.abs_diff(before));
    report.set("active_timers", harness.residue);
    report.set("uaf", quarantine::late_writes());
    report.set("quarantined_blocks", quarantine::held_total());
    Ok(report)
}

/// Counts open descriptors, excluding the one used for the count.
///
/// # Errors
/// Returns an error when the descriptor directory cannot be read.
pub fn open_descriptors() -> io::Result<u64> {
    let mut count = 0;
    for entry in fs::read_dir("/proc/self/fd")? {
        entry?;
        count += 1;
    }
    Ok(count - 1)
}

/// Repeats `turn` until it reports completion or `budget` elapses.
///
/// # Errors
/// Returns the first error produced by `turn`.
pub fn until(budget: Duration, mut turn: impl FnMut() -> Outcome<bool>) -> Outcome<bool> {
    let deadline = Instant::now() + budget;
    while Instant::now() < deadline {
        if turn()? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Highest CPU this process may use, kept apart from the submitting thread.
fn polling_cpu() -> Outcome<u32> {
    // SAFETY: An all-zero mask is a valid empty CPU set.
    let mut allowed = unsafe { std::mem::zeroed::<libc::cpu_set_t>() };
    // SAFETY: The mask is writable for its full size; pid zero is this thread.
    if unsafe { libc::sched_getaffinity(0, size_of_val(&allowed), &mut allowed) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    (0..libc::CPU_SETSIZE as usize)
        .rev()
        // SAFETY: The index is below CPU_SETSIZE and the mask is initialized.
        .find(|&cpu| unsafe { libc::CPU_ISSET(cpu, &allowed) })
        .and_then(|cpu| u32::try_from(cpu).ok())
        .ok_or_else(|| Fault::Expectation(String::from("no CPU is available for SQPOLL")))
}

static SIGPIPES: AtomicU64 = AtomicU64::new(0);
extern "C" fn count_sigpipe(_: libc::c_int) {
    SIGPIPES.fetch_add(1, Ordering::Relaxed);
}

/// Counts SIGPIPE deliveries after proving that a broken pipe raises one.
///
/// # Errors
/// Returns an error when the handler cannot be installed or does not observe
/// the signal of an unprotected write.
pub fn watch_sigpipe() -> Outcome<impl Fn() -> u64> {
    let handler: extern "C" fn(libc::c_int) = count_sigpipe;
    let mut ends = [0; 2];
    // SAFETY: The handler only touches an atomic. The pipe array has room for
    // both descriptors, each of which is closed exactly once.
    unsafe {
        if libc::signal(libc::SIGPIPE, handler as libc::sighandler_t) == libc::SIG_ERR
            || libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) != 0
        {
            return Err(io::Error::last_os_error().into());
        }
        libc::close(ends[0]);
        libc::write(ends[1], ends.as_ptr().cast(), 1);
        libc::close(ends[1]);
    }
    let baseline = SIGPIPES.load(Ordering::Relaxed);
    expect(baseline == 1, "the SIGPIPE handler missed a broken pipe")?;
    Ok(move || SIGPIPES.load(Ordering::Relaxed) - baseline)
}
