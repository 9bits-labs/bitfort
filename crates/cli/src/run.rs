//! The `bitfort run` engine: inject decrypted secrets into a child process, forward
//! signals, and propagate the child's exit code (docs/SPEC.md §7). Secrets win over
//! inherited env vars; the parent's plaintext buffers are zeroized right after spawn.
//!
//! On Unix the child runs in its own process group with the terminal handed to it, which
//! is what a wrapper has to do to stay out of the way: a terminal signal (Ctrl-C, Ctrl-Z)
//! then reaches the child once, from the kernel, instead of once from the kernel and again
//! from this process. `bitfort` keeps forwarding a signal aimed at itself, so
//! `kill <bitfort>` still stops the child.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::process::{Child, Command, Stdio};

use anyhow::{Context, Result};
use bitfort_core::scan::{Matcher, Redactor};
use bitfort_core::{keystore, Vault};
use zeroize::Zeroizing;

use crate::ui::Failure;

/// What `run --redact` filters: the values, and which of the child's output streams pass
/// through them. A stream that is not filtered is inherited, byte for byte.
pub struct Redaction<'m> {
    pub matcher: &'m Matcher,
    pub stdout: bool,
    pub stderr: bool,
}

/// Build the child command, inject the vault's secrets, run it, and return the code the CLI
/// should exit with. `clean` starts from a minimal environment (PATH + HOME) instead of
/// inheriting the parent's; secrets are overlaid last so they always win.
///
/// The vault has already been screened by [`crate::commands::refuse_process_control_vars`],
/// which every command that turns vault contents into an environment shares. It is taken by
/// value, so no caller keeps a copy, and a [`Vault`] wipes its values when it drops, on every
/// path out of here, error paths included (invariant 6). The copies `Command` makes for the
/// child are freed when `spawn` returns, and the allocator in `main.rs` wipes them.
///
/// With a [`Redaction`], each filtered stream goes through a pipe to a thread that writes it on
/// with every value replaced, and `run` returns once the child has exited and its output has
/// closed. The child keeps the terminal on stdin, so signals and job control are unchanged.
pub fn exec(
    vault: Vault,
    clean: bool,
    redaction: Option<Redaction>,
    command: &[String],
) -> Result<i32> {
    // Opened before anything is spawned. Handlers used to be installed after `spawn`
    // returned, leaving a window - measured at 16 to 54 us - in which a SIGTERM took
    // bitfort's default action, killed it, and orphaned a child holding every secret.
    let mut session = Session::open()?;

    let piped = redaction
        .as_ref()
        .map_or((false, false), |r| (r.stdout, r.stderr));
    let spawned = spawn(
        vault.vars(),
        clean,
        command,
        session.child_terminal(),
        piped,
    );
    // The child holds its own copy of the environment by now, and on a failure it never
    // will - either way this process is finished with the plaintext. Dropping here rather
    // than at the end of the function keeps the scrub as early as it has always been.
    drop(vault);
    let mut child = spawned?;
    let Some(Redaction { matcher, .. }) = redaction else {
        return session.supervise(child);
    };
    std::thread::scope(|scope| {
        let pumps = [
            child
                .stdout
                .take()
                .map(|from| scope.spawn(move || pump(matcher, from, io::stdout()))),
            child
                .stderr
                .take()
                .map(|from| scope.spawn(move || pump(matcher, from, io::stderr()))),
        ];
        let code = session.supervise(child);
        for pump in pumps.into_iter().flatten() {
            match pump
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            {
                // A reader that went away (`| head`) is the ordinary end of a pipeline.
                Err(e) if e.kind() != io::ErrorKind::BrokenPipe => {
                    // Not `eprintln!`, which panics when stderr is gone too.
                    let _ = writeln!(
                        io::stderr(),
                        "warning: could not pass on the child's output: {e}"
                    );
                }
                _ => {}
            }
        }
        code
    })
}

/// Copy one of the child's output streams to this process's, with each value replaced. A
/// failed write ends the copy and closes the child's pipe (see `Session::open`).
fn pump(matcher: &Matcher, mut from: impl Read, to: impl Write) -> io::Result<()> {
    const CHUNK: usize = 65_536;
    // The redactor flushes after each push, so this only joins its pieces into one write.
    let mut to = io::BufWriter::with_capacity(CHUNK, to);
    let mut redactor = Redactor::new(matcher, CHUNK);
    // The raw bytes can hold a value, so this buffer is wiped too.
    let mut buf = Zeroizing::new(vec![0u8; CHUNK]);
    loop {
        let n = match from.read(buf.as_mut_slice()) {
            Ok(0) => return redactor.finish(&mut to),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        redactor.push(&buf[..n], &mut to)?;
    }
}

/// Build the command and start the child. `piped` says which of stdout and stderr go to a
/// pipe for `--redact`; the others are inherited.
fn spawn(
    vars: &BTreeMap<String, String>,
    clean: bool,
    command: &[String],
    terminal: Option<Handover>,
    (stdout, stderr): (bool, bool),
) -> Result<Child> {
    let (program, args) = command.split_first().ok_or_else(|| {
        Failure::hinted("no command given to `run`", "bitfort run -- npm run dev")
    })?;
    let stream = |piped: bool| {
        if piped {
            Stdio::piped()
        } else {
            Stdio::inherit()
        }
    };

    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::inherit())
        .stdout(stream(stdout))
        .stderr(stream(stderr));

    if clean {
        // Minimal env: keep PATH (so the program resolves) and HOME, then secrets.
        cmd.env_clear();
        for key in ["PATH", "HOME"] {
            if let Ok(val) = std::env::var(key) {
                cmd.env(key, val);
            }
        }
    }
    // The headless recipe (docs/SPEC.md §7.1) puts the private keys in this process's own
    // environment, and without `--clean` the child inherits everything. A build step that
    // read `BITFORT_IDENTITY` would hold a key that decrypts every vault revision in git
    // history, for every environment that member belongs to (invariant 6, finding 1.5).
    for key in keystore::IDENTITY_VARS {
        cmd.env_remove(key);
    }
    for (key, value) in vars {
        cmd.env(key, value);
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: the closure runs in the child between `fork` and `exec`, where only
        // async-signal-safe work is allowed. It calls four libc functions and allocates
        // nothing.
        unsafe {
            cmd.pre_exec(move || {
                enter_own_process_group(terminal);
                Ok(())
            });
        }
    }
    #[cfg(not(unix))]
    let _ = terminal;

    cmd.spawn()
        .with_context(|| format!("failed to spawn `{program}`"))
}

/// Child side of the process-group move, run between `fork` and `exec`.
///
/// The parent makes the same two calls after `spawn` returns. Doing it on both sides is
/// what removes the race: whichever runs first wins, and the other is a no-op (or an
/// `EACCES` the parent ignores, which only means the child got there first).
#[cfg(unix)]
fn enter_own_process_group(terminal: Option<Handover>) {
    // SAFETY: async-signal-safe libc calls, no allocation, no shared state.
    unsafe {
        libc::setpgid(0, 0);
        if let Some(Handover { fd, sigttou }) = terminal {
            // The new group is in the background until this call lands, so `tcsetpgrp`
            // would raise SIGTTOU and stop the child before it ever ran. `Session::open`
            // already ignored it process-wide, which is what carries this call - so what
            // is put back afterwards is the disposition from *before* `run` touched it.
            // Restoring what this closure reads instead would leave the exec'd program
            // with SIGTTOU ignored, because `exec` preserves SIG_IGN.
            libc::tcsetpgrp(fd, libc::getpid());
            libc::signal(libc::SIGTTOU, sigttou);
        }
    }
}

/// What the child needs to take the terminal: the fd, and the SIGTTOU disposition to leave
/// the exec'd program with.
#[cfg(unix)]
#[derive(Clone, Copy)]
struct Handover {
    fd: std::os::unix::io::RawFd,
    sigttou: libc::sighandler_t,
}

/// Off Unix there is no terminal to hand over, and `spawn` never gets a `Some`.
#[cfg(not(unix))]
#[derive(Clone, Copy)]
struct Handover;

/// What `run` sets up around the child: the installed signal handlers, and the terminal the
/// child is given while it runs.
///
/// The two last different times. The terminal goes back when the child exits. The thread
/// that forwards signals runs until the process exits: under `--redact` the child's output can
/// stay open after the child exits, held by a process it started in its group, and a signal
/// aimed at bitfort must still reach that group. Stopped at the child's exit, it would leave
/// bitfort ignoring SIGTERM while it holds the values, because signal-hook does not put the
/// default action back when it unregisters.
#[cfg(unix)]
struct Session {
    /// Taken by the forwarder when the child starts.
    signals: Option<signal_hook::iterator::Signals>,
    terminal: Option<Terminal>,
}

/// The controlling terminal, and the process group that held it when `run` started.
///
/// Handing the terminal to the child is not decoration: a process group that is not the
/// terminal's foreground group is stopped by SIGTTIN the moment it reads stdin, which is
/// what a dev server does for its keyboard shortcuts. Dropping this puts the terminal back,
/// on every path out of `run`.
#[cfg(unix)]
struct Terminal {
    fd: std::os::unix::io::RawFd,
    previous: libc::pid_t,
    /// The SIGTTOU disposition from before `run` ignored it, for the child to exec with.
    sigttou: libc::sighandler_t,
    /// The group the terminal was last handed to, or `0`. What makes it safe to put the
    /// terminal back only when it is still where this process put it.
    handed_to: std::cell::Cell<libc::pid_t>,
}

#[cfg(unix)]
impl Terminal {
    /// The terminal `run` is entitled to hand over, if any.
    fn claimable(sigttou: libc::sighandler_t) -> Option<Self> {
        let fd = [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO]
            .into_iter()
            .find(|fd| unsafe { libc::isatty(*fd) } == 1)?;
        let previous = unsafe { libc::tcgetpgrp(fd) };
        // Only a terminal this process already holds. Under `bitfort run ... &` the
        // foreground group is the shell's, and taking it would steal the user's terminal.
        (previous >= 0 && previous == unsafe { libc::getpgrp() }).then_some(Self {
            fd,
            previous,
            sigttou,
            handed_to: std::cell::Cell::new(0),
        })
    }

    /// What the child needs to take the terminal itself, between `fork` and `exec`.
    fn handover(&self) -> Handover {
        Handover {
            fd: self.fd,
            sigttou: self.sigttou,
        }
    }

    /// Whether this process is the terminal's foreground group right now.
    fn is_foreground(&self) -> bool {
        unsafe { libc::tcgetpgrp(self.fd) == libc::getpgrp() }
    }

    fn give_to(&self, pgid: libc::pid_t) {
        // SIGTTOU is ignored for the whole of `run` (see `Session::open`), so this cannot
        // stop us once the child is the foreground group.
        unsafe { libc::tcsetpgrp(self.fd, pgid) };
        self.handed_to.set(pgid);
    }

    /// Put the terminal back where it was, but only if it is still where this process put
    /// it. After `bg` the shell has taken it back for its own prompt, and handing it to
    /// `previous` there would take it away from the user mid-keystroke.
    fn restore(&self) {
        let handed_to = self.handed_to.get();
        if handed_to != 0 && unsafe { libc::tcgetpgrp(self.fd) } == handed_to {
            unsafe { libc::tcsetpgrp(self.fd, self.previous) };
            self.handed_to.set(0);
        }
    }
}

#[cfg(unix)]
impl Drop for Terminal {
    fn drop(&mut self) {
        self.restore();
    }
}

#[cfg(unix)]
impl Session {
    fn open() -> Result<Self> {
        use signal_hook::consts::signal::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};

        let signals = signal_hook::iterator::Signals::new([SIGINT, SIGTERM, SIGHUP, SIGQUIT])
            .context("failed to install signal handlers")?;
        // Every `tcsetpgrp` below runs from a background process group once the child holds
        // the terminal, and the default action for the SIGTTOU that raises is to stop. The
        // disposition it replaces travels to the child, which must not inherit the ignore.
        // SAFETY: setting a disposition on this process, before any thread is started.
        let sigttou = unsafe { libc::signal(libc::SIGTTOU, libc::SIG_IGN) };
        // `main` restores the default SIGPIPE, which kills the process on a write to a closed
        // reader. Under `--redact` bitfort writes the child's output on, and dying there would
        // leave the child running with every secret. Ignored, the write fails with EPIPE, the
        // pump closes the child's pipe, and the child gets the signal on its own next write, as
        // it would with no bitfort between. The child still starts with the default:
        // `std::process::Command` resets SIGPIPE before `exec`, and run_redact.rs checks it.
        // SAFETY: as above.
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
        Ok(Self {
            signals: Some(signals),
            terminal: Terminal::claimable(sigttou),
        })
    }

    /// What the child needs to claim the terminal between `fork` and `exec`.
    fn child_terminal(&self) -> Option<Handover> {
        self.terminal.as_ref().map(Terminal::handover)
    }

    /// Run the child to completion and return the code the CLI should exit with. `drain`
    /// runs once the child has exited, while signals are still forwarded (see below).
    fn supervise(&mut self, child: Child) -> Result<i32> {
        let mut signals = self
            .signals
            .take()
            .context("the child was already supervised")?;
        let pid = child.id() as libc::pid_t;

        // The parent half of the move the child also makes; see `enter_own_process_group`.
        unsafe { libc::setpgid(pid, pid) };
        // Signal the child's whole group, so a child that spawns its own tree is covered -
        // but only once the group is confirmed to be the child's. Otherwise `-pid` names
        // bitfort's own group and the forwarder would signal itself, forever.
        let target = if unsafe { libc::getpgid(pid) } == pid {
            -pid
        } else {
            pid
        };
        if let Some(t) = &self.terminal {
            t.give_to(pid);
        }

        std::thread::spawn(move || {
            for sig in signals.forever() {
                // A terminal signal reached the child directly - it is the foreground
                // group. What arrives here is aimed at bitfort itself (`kill <pid>`, or a
                // SIGHUP on hangup), and the child should see it too.
                //
                // Best-effort: the child may have already exited (ESRCH), which is fine.
                unsafe { libc::kill(target, sig) };
            }
        });

        let outcome = wait_for(pid, target, self.terminal.as_ref());
        // The child has exited: the terminal goes back now, and dropping it restores it.
        self.terminal = None;
        outcome
    }
}

/// Wait for the child, following it into a stop when there is a terminal to follow it for.
///
/// Ctrl-Z reaches the child's group and not ours now, so nothing would otherwise stop this
/// process, and `bitfort` would sit in `waitpid` holding the terminal for a stopped child.
/// With a terminal it therefore gives the terminal back, stops alongside the child - the
/// shell sees one stopped job - and picks both up again when it is continued.
///
/// **Only** with a terminal. Off one (a pipe, CI, an MCP host) nothing put this process in a
/// job and nothing will continue it, so stopping here would strand a stopped child holding
/// every secret, take the signal forwarder down with it, and leave `kill <bitfort>` with no
/// effect. `WUNTRACED` is therefore not even asked for there, and `waitpid` blocks through a
/// stop exactly as it always did.
#[cfg(unix)]
fn wait_for(pid: libc::pid_t, target: libc::pid_t, terminal: Option<&Terminal>) -> Result<i32> {
    let flags = if terminal.is_some() {
        libc::WUNTRACED
    } else {
        0
    };
    loop {
        let mut status: libc::c_int = 0;
        let waited = unsafe { libc::waitpid(pid, &mut status, flags) };
        if waited < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(anyhow::Error::new(err).context("failed to wait for child"));
        }
        if libc::WIFSTOPPED(status) {
            if let Some(t) = terminal {
                t.restore();
                // SAFETY: stopping this process. Execution resumes here on SIGCONT.
                unsafe { libc::raise(libc::SIGTSTP) };
                // `fg` makes this process the foreground group again; `bg` leaves the
                // terminal with the shell. Only the first may hand it to the child, or a
                // backgrounded job would take the user's keystrokes from their prompt.
                if t.is_foreground() {
                    t.give_to(pid);
                }
                unsafe { libc::kill(target, libc::SIGCONT) };
            }
            continue;
        }
        if libc::WIFSIGNALED(status) {
            // Unix convention: a process killed by signal N exits as 128 + N.
            return Ok(128 + libc::WTERMSIG(status));
        }
        if libc::WIFEXITED(status) {
            return Ok(libc::WEXITSTATUS(status));
        }
    }
}

#[cfg(not(unix))]
struct Session;

// No build of the tests compiles this impl, so every mutant of it would survive. cargo-mutants
// reads `mutants::skip` from the source without evaluating the condition. The compiler never
// expands it, because the impl exists only where `unix` is false, so no `mutants` crate is
// needed.
#[cfg(not(unix))]
#[cfg_attr(unix, mutants::skip)]
impl Session {
    fn open() -> Result<Self> {
        Ok(Self)
    }

    fn child_terminal(&self) -> Option<Handover> {
        None
    }

    fn supervise(&mut self, mut child: Child) -> Result<i32> {
        let status = child.wait().context("failed to wait for child")?;
        Ok(status.code().unwrap_or(1))
    }
}
