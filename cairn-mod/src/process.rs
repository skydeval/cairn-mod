//! Process hardening for `cairn serve`: no process memory on disk.
//!
//! Decode output and media bytes live in cairn's heap, so the process must
//! never be written out as a core dump. [`harden`] runs once at startup,
//! before any thread but the main one exists:
//!
//! - `RLIMIT_CORE` is set to 0 and the process is marked non-dumpable
//!   (`prctl(PR_SET_DUMPABLE, 0)`);
//! - every signal whose default action dumps core ([`CRASH_SIGNALS`]) gets a
//!   `sigaction` handler, run on an alternate signal stack, that only calls
//!   `_exit(134)`. A panic under `panic = "abort"` raises `SIGABRT` and is
//!   covered. This replaces std's stack-overflow `SIGSEGV` handler on
//!   purpose: the overflow message is lost and the process still exits;
//! - a warning is logged when `/proc/sys/kernel/core_pattern` is a pipe and
//!   `fs.suid_dumpable` is 2, the one setup in which the kernel still dumps a
//!   non-dumpable process.
//!
//! **Alternate stacks.** A handler for a stack overflow must run on another
//! stack. std gives the main thread and every thread it spawns one; tokio's
//! threads are std threads, and [`runtime`] also calls [`ensure_alt_stack`]
//! from `on_thread_start`, which installs one only on a thread that has none
//! (and frees it when the thread ends), so every thread cairn runs has one
//! whatever std does.

#![allow(unsafe_code)]

use std::cell::RefCell;

use crate::error::exit;

/// Every signal whose default action writes a core dump (signal(7)).
pub const CRASH_SIGNALS: [libc::c_int; 10] = [
    libc::SIGABRT,
    libc::SIGSEGV,
    libc::SIGBUS,
    libc::SIGILL,
    libc::SIGFPE,
    libc::SIGQUIT,
    libc::SIGSYS,
    libc::SIGTRAP,
    libc::SIGXCPU,
    libc::SIGXFSZ,
];

/// The size of each alternate signal stack cairn installs.
pub const ALT_STACK_SIZE: usize = 64 * 1024;

/// A step of [`harden`] that failed. Each is fatal at startup: running
/// without the protection would let a crash write decode output to disk.
#[derive(Debug, thiserror::Error)]
pub enum HardenError {
    /// `setrlimit(RLIMIT_CORE)` failed.
    #[error("cannot set RLIMIT_CORE to 0: {0}")]
    CoreLimit(std::io::Error),
    /// `prctl(PR_SET_DUMPABLE, 0)` failed.
    #[error("cannot mark the process non-dumpable: {0}")]
    Dumpable(std::io::Error),
    /// A `sigaction` call failed.
    #[error("cannot install the handler for signal {signal}: {error}")]
    Handler {
        /// The signal number.
        signal: libc::c_int,
        /// The OS error.
        error: std::io::Error,
    },
    /// The alternate signal stack could not be set up.
    #[error("cannot install an alternate signal stack: {0}")]
    AltStack(std::io::Error),
}

/// Apply every startup protection against process memory on disk, then
/// log the core-pattern warning if it applies.
///
/// # Errors
///
/// Any step that failed; the caller refuses to start.
pub fn harden() -> Result<(), HardenError> {
    set_core_limit_zero().map_err(HardenError::CoreLimit)?;
    set_non_dumpable().map_err(HardenError::Dumpable)?;
    ensure_alt_stack().map_err(HardenError::AltStack)?;
    install_crash_handlers()?;
    warn_on_core_pattern();
    Ok(())
}

fn set_core_limit_zero() -> std::io::Result<()> {
    let zero = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `zero` is a valid rlimit for the duration of the call.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn set_non_dumpable() -> std::io::Result<()> {
    // SAFETY: PR_SET_DUMPABLE takes plain integer arguments.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// The crash handler: async-signal-safe, it only calls `_exit(134)`.
extern "C" fn on_crash(_signal: libc::c_int) {
    // SAFETY: `_exit` is async-signal-safe and never returns.
    unsafe { libc::_exit(libc::c_int::from(exit::SIGNAL)) }
}

/// Install the `_exit(134)` handler for every signal in [`CRASH_SIGNALS`], on the
/// alternate stack, with every signal blocked while it runs.
///
/// # Errors
///
/// A `sigaction` call failed.
pub fn install_crash_handlers() -> Result<(), HardenError> {
    for signal in CRASH_SIGNALS {
        // SAFETY: a zeroed sigaction is a valid starting value; every field
        // used is set below, and the pointers passed live for the call.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = on_crash as extern "C" fn(libc::c_int) as libc::sighandler_t;
            action.sa_flags = libc::SA_ONSTACK;
            libc::sigfillset(&mut action.sa_mask);
            if libc::sigaction(signal, &action, std::ptr::null_mut()) != 0 {
                return Err(HardenError::Handler {
                    signal,
                    error: std::io::Error::last_os_error(),
                });
            }
        }
    }
    Ok(())
}

/// An alternate signal stack cairn installed on this thread; dropped (at
/// thread exit) it is disabled and unmapped.
struct AltStack {
    base: *mut libc::c_void,
}

impl Drop for AltStack {
    fn drop(&mut self) {
        // SAFETY: the stack was mapped by `ensure_alt_stack` with this size,
        // and is disabled before it is unmapped, so no handler can be using
        // it afterwards.
        unsafe {
            let disable = libc::stack_t {
                ss_sp: std::ptr::null_mut(),
                ss_flags: libc::SS_DISABLE,
                ss_size: 0,
            };
            libc::sigaltstack(&disable, std::ptr::null_mut());
            libc::munmap(self.base, ALT_STACK_SIZE);
        }
    }
}

thread_local! {
    static OWN_ALT_STACK: RefCell<Option<AltStack>> = const { RefCell::new(None) };
}

/// Whether the calling thread has an alternate signal stack.
pub fn has_alt_stack() -> bool {
    // SAFETY: querying with a null new stack only writes `current`.
    unsafe {
        let mut current: libc::stack_t = std::mem::zeroed();
        libc::sigaltstack(std::ptr::null(), &mut current) == 0
            && current.ss_flags & libc::SS_DISABLE == 0
    }
}

/// Give the calling thread an alternate signal stack unless it already has
/// one (std's, or one installed earlier).
///
/// # Errors
///
/// The stack could not be mapped or installed.
pub fn ensure_alt_stack() -> std::io::Result<()> {
    if has_alt_stack() {
        return Ok(());
    }
    // SAFETY: an anonymous private mapping of a fixed size; the result is
    // checked before use.
    let base = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            ALT_STACK_SIZE,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if base == libc::MAP_FAILED {
        return Err(std::io::Error::last_os_error());
    }
    let stack = libc::stack_t {
        ss_sp: base,
        ss_flags: 0,
        ss_size: ALT_STACK_SIZE,
    };
    // SAFETY: `stack` describes the mapping made above, which stays mapped
    // until the thread-local guard drops it.
    if unsafe { libc::sigaltstack(&stack, std::ptr::null_mut()) } != 0 {
        let error = std::io::Error::last_os_error();
        // SAFETY: the mapping was never installed.
        unsafe { libc::munmap(base, ALT_STACK_SIZE) };
        return Err(error);
    }
    OWN_ALT_STACK.with(|slot| *slot.borrow_mut() = Some(AltStack { base }));
    Ok(())
}

/// The multi-threaded runtime `cairn serve` runs on: every thread it starts
/// gets an alternate signal stack before it runs anything.
///
/// # Panics
///
/// The runtime cannot be built (out of threads or memory at startup).
pub fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .on_thread_start(|| {
            if let Err(e) = ensure_alt_stack() {
                // No safe way to continue without one: exit as a crash would.
                eprintln!("cairn: cannot install an alternate signal stack: {e}");
                // SAFETY: `_exit` never returns.
                unsafe { libc::_exit(libc::c_int::from(exit::SIGNAL)) }
            }
        })
        .build()
        .expect("tokio runtime")
}

/// Whether the kernel would still dump a non-dumpable process: a piped
/// `core_pattern` with `suid_dumpable` 2.
pub fn core_dump_risk(core_pattern: &str, suid_dumpable: &str) -> bool {
    core_pattern.trim_start().starts_with('|') && suid_dumpable.trim() == "2"
}

/// Log `event = "core_pattern_dumps_non_dumpable"` when [`core_dump_risk`]
/// holds for this host. Unreadable files are not a risk signal.
pub fn warn_on_core_pattern() {
    let pattern = std::fs::read_to_string("/proc/sys/kernel/core_pattern").unwrap_or_default();
    let suid = std::fs::read_to_string("/proc/sys/fs/suid_dumpable").unwrap_or_default();
    if core_dump_risk(&pattern, &suid) {
        tracing::warn!(
            event = "core_pattern_dumps_non_dumpable",
            "core_pattern is a pipe and fs.suid_dumpable is 2: the kernel can still dump \
             this process on a crash the handlers cannot catch; set fs.suid_dumpable to 0"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    const CHILD_ENV: &str = "CAIRN_HARDEN_CHILD";
    const MARK: &str = "CAIRN_CHILD:";

    /// Run [`child_entry`] in a fresh copy of this test binary with `mode`,
    /// and return its exit code and stdout. The parent test process never
    /// installs a handler.
    fn run_child(mode: &str) -> (Option<i32>, String) {
        let out = Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "--ignored",
                "--exact",
                "process::tests::child_entry",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_ENV, mode)
            .output()
            .expect("run child");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    }

    fn marked(stdout: &str) -> Vec<String> {
        stdout
            .lines()
            // libtest may print its own "test … " prefix on the same line.
            .filter_map(|l| l.find(MARK).map(|i| l[i + MARK.len()..].to_owned()))
            .collect()
    }

    #[allow(unconditional_recursion)]
    fn overflow(depth: u64) -> u64 {
        let frame = std::hint::black_box([depth; 512]);
        frame[7] + overflow(std::hint::black_box(depth + 1))
    }

    /// The child side: only runs when [`run_child`] starts it.
    #[test]
    #[ignore = "run by the hardening tests in a child process"]
    fn child_entry() {
        let Ok(mode) = std::env::var(CHILD_ENV) else {
            return;
        };
        harden().expect("harden");
        match mode.as_str() {
            "limits" => {
                let mut lim = libc::rlimit {
                    rlim_cur: 1,
                    rlim_max: 1,
                };
                // SAFETY: writes into `lim`; PR_GET_DUMPABLE takes no pointer.
                let (rc, dumpable) = unsafe {
                    (
                        libc::getrlimit(libc::RLIMIT_CORE, &mut lim),
                        libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0),
                    )
                };
                assert_eq!(rc, 0);
                println!("{MARK}core={} {}", lim.rlim_cur, lim.rlim_max);
                println!("{MARK}dumpable={dumpable}");
            }
            "abort" => std::process::abort(),
            "worker-altstack" => {
                let rt = runtime();
                let on_worker =
                    rt.block_on(async { tokio::spawn(async { has_alt_stack() }).await.unwrap() });
                let on_blocking = rt
                    .block_on(async { tokio::task::spawn_blocking(has_alt_stack).await.unwrap() });
                println!("{MARK}worker={on_worker} blocking={on_blocking}");
            }
            "worker-overflow" => {
                let rt = runtime();
                rt.block_on(async {
                    let _ = tokio::spawn(async { overflow(0) }).await;
                });
                println!("{MARK}survived");
            }
            other => {
                let signal: libc::c_int = other.parse().expect("a signal number");
                // SAFETY: raising a signal at our own process.
                unsafe { libc::raise(signal) };
                println!("{MARK}survived");
            }
        }
    }

    #[test]
    fn harden_sets_core_limit_zero_and_non_dumpable() {
        let (code, stdout) = run_child("limits");
        assert_eq!(code, Some(0), "{stdout}");
        assert_eq!(marked(&stdout), ["core=0 0", "dumpable=0"], "{stdout}");
    }

    #[test]
    fn abort_exits_134() {
        let (code, stdout) = run_child("abort");
        assert_eq!(code, Some(134), "{stdout}");
    }

    #[test]
    fn every_crash_signal_exits_134() {
        for signal in CRASH_SIGNALS {
            let (code, stdout) = run_child(&signal.to_string());
            assert_eq!(code, Some(134), "signal {signal}: {stdout}");
            assert!(marked(&stdout).is_empty(), "signal {signal} returned");
        }
    }

    #[test]
    fn without_the_handlers_a_crash_signal_is_not_exit_134() {
        // Precondition for the tests above: the exit code comes from the
        // handler, not from the signal's own default.
        let out = Command::new("sh")
            .args(["-c", "kill -SEGV $$"])
            .output()
            .expect("sh");
        assert_eq!(
            out.status.code(),
            None,
            "killed by the signal, no exit code"
        );
    }

    #[test]
    fn runtime_threads_have_alt_stacks() {
        let (code, stdout) = run_child("worker-altstack");
        assert_eq!(code, Some(0), "{stdout}");
        assert_eq!(marked(&stdout), ["worker=true blocking=true"], "{stdout}");
    }

    #[test]
    fn a_stack_overflow_on_a_worker_exits_134() {
        let (code, stdout) = run_child("worker-overflow");
        assert_eq!(code, Some(134), "{stdout}");
        assert!(marked(&stdout).is_empty(), "{stdout}");
    }

    #[test]
    fn ensure_alt_stack_installs_on_a_thread_without_one() {
        let installed = std::thread::spawn(|| {
            // Disable whatever std gave this thread, so the install path runs.
            // SAFETY: disabling the current thread's alternate stack.
            unsafe {
                let disable = libc::stack_t {
                    ss_sp: std::ptr::null_mut(),
                    ss_flags: libc::SS_DISABLE,
                    ss_size: 0,
                };
                assert_eq!(libc::sigaltstack(&disable, std::ptr::null_mut()), 0);
            }
            assert!(!has_alt_stack());
            ensure_alt_stack().unwrap();
            let ours = OWN_ALT_STACK.with(|s| s.borrow().is_some());
            (has_alt_stack(), ours)
        })
        .join()
        .unwrap();
        assert_eq!(installed, (true, true));
    }

    #[test]
    fn core_dump_risk_needs_a_pipe_and_suid_2() {
        assert!(core_dump_risk(
            "|/usr/lib/systemd/systemd-coredump %P\n",
            "2\n"
        ));
        assert!(!core_dump_risk("|/usr/share/apport/apport\n", "0\n"));
        assert!(!core_dump_risk("core\n", "2\n"));
        assert!(!core_dump_risk("", ""));
    }
}
