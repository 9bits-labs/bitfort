//! The hidden prompt that `set` reads a value from.
//!
//! The prompt takes one line. A pasted key has several, and a reader that stops at the first
//! line end leaves the others in the terminal's input, where the shell runs them as commands and
//! saves them in its history file. So this reader turns on bracketed paste, in which the terminal
//! marks where a paste starts and ends, and refuses a paste of more than one line after it has
//! read all of it. A terminal without bracketed paste marks nothing: there, input that follows a
//! line end within [`PASTE_GAP`] belongs to the same paste.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicI32, AtomicPtr, Ordering};

use zeroize::Zeroizing;

/// The longest pause inside one paste, in milliseconds. A person does not press Enter and then
/// another key this fast.
const PASTE_GAP: libc::c_int = 50;

/// The same for a paste that the terminal marked and whose end has not come: the end is known to
/// follow, so a slow connection gets more time.
const MARKED_PASTE_GAP: libc::c_int = 1000;

const PASTE_START: &[u8] = b"\x1b[200~";
const PASTE_END: &[u8] = b"\x1b[201~";
const BRACKETED_PASTE_ON: &[u8] = b"\x1b[?2004h";
const BRACKETED_PASTE_OFF: &[u8] = b"\x1b[?2004l";

/// Print `prompt` on the terminal and read one line from it without echo. The line comes without
/// its line end and can be empty. `None`: there was more than one line, and none of it is kept.
pub fn read(prompt: &str) -> io::Result<Option<Zeroizing<String>>> {
    let tty = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
    let hidden = Hidden::start(&tty)?;
    (&tty).write_all(prompt.as_bytes())?;
    let mut line = LineReader::default();
    let mut buf = Zeroizing::new([0u8; 1024]);
    let (mut end, rest) = 'read: loop {
        let n = (&tty).read(&mut buf[..])?;
        if n == 0 {
            break (End::Enter, 0..0);
        }
        for (i, &byte) in buf[..n].iter().enumerate() {
            if let Some(end) = line.push(byte) {
                break 'read (end, i + 1..n);
            }
        }
    };
    // The rest of a paste, also of one that holds the byte of Ctrl-C, is not for the shell. More
    // line ends, such as the second byte of CR LF, do not make a second line.
    let mut more = !buf[rest].iter().all(is_line_end);
    let gap = if line.in_paste {
        MARKED_PASTE_GAP
    } else {
        PASTE_GAP
    };
    while waiting(tty.as_raw_fd(), gap)? {
        let n = (&tty).read(&mut buf[..])?;
        if n == 0 {
            break;
        }
        more |= !buf[..n].iter().all(is_line_end);
    }
    if more && end == End::Enter {
        end = End::ManyLines;
    }
    drop(hidden);
    (&tty).write_all(b"\n")?;
    match end {
        End::Enter => String::from_utf8(std::mem::take(&mut *line.text))
            .map(|text| Some(Zeroizing::new(text)))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "the value is not UTF-8")),
        End::ManyLines => Ok(None),
        End::Interrupt => {
            // The terminal is as it was, so the default action can end the process now.
            unsafe { libc::raise(libc::SIGINT) };
            Err(io::ErrorKind::Interrupted.into())
        }
    }
}

fn is_line_end(byte: &u8) -> bool {
    matches!(byte, b'\r' | b'\n')
}

/// Whether more input comes within `gap` milliseconds.
fn waiting(fd: RawFd, gap: libc::c_int) -> io::Result<bool> {
    // `select`, not `poll`: on macOS `poll` does not work on `/dev/tty`.
    // `as _`: the field types differ by platform, and libc deprecates their names on musl.
    let mut wait = libc::timeval {
        tv_sec: (gap / 1000) as _,
        tv_usec: (gap % 1000 * 1000) as _,
    };
    let ready = unsafe {
        let mut fds: libc::fd_set = std::mem::zeroed();
        libc::FD_SET(fd, &mut fds);
        libc::select(
            fd + 1,
            &mut fds,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut wait,
        )
    };
    match ready {
        -1 => Err(io::Error::last_os_error()),
        ready => Ok(ready > 0),
    }
}

/// The signals that end the process from outside while the prompt waits: `kill`, a closed
/// terminal, and Ctrl-C or Ctrl-\ sent by another process.
const ENDING: [libc::c_int; 4] = [libc::SIGTERM, libc::SIGHUP, libc::SIGINT, libc::SIGQUIT];

/// The terminal and its settings that [`put_back_and_end`] restores, while a [`Hidden`] lives.
static TTY: AtomicI32 = AtomicI32::new(-1);
static BEFORE: AtomicPtr<libc::termios> = AtomicPtr::new(std::ptr::null_mut());

/// Put the terminal back, then end the process by `signal`, as its default action does. Calls
/// only functions that a signal handler can call.
extern "C" fn put_back_and_end(signal: libc::c_int) {
    let tty = TTY.load(Ordering::SeqCst);
    let before = BEFORE.load(Ordering::SeqCst);
    unsafe {
        // In the background the shell has the terminal back already, and to change it from there
        // stops the process.
        if !before.is_null() && libc::tcgetpgrp(tty) == libc::getpgrp() {
            put_back(tty, before);
        }
        libc::signal(signal, libc::SIG_DFL);
        libc::raise(signal);
    }
}

/// # Safety
///
/// `before` points to the settings of the terminal `tty`.
unsafe fn put_back(tty: RawFd, before: *const libc::termios) {
    let off = BRACKETED_PASTE_OFF;
    libc::write(tty, off.as_ptr().cast(), off.len());
    libc::tcsetattr(tty, libc::TCSANOW, before);
}

/// The terminal with echo off and bracketed paste on. Dropping it puts the terminal back, and so
/// does each of the [`ENDING`] signals.
struct Hidden<'a> {
    tty: &'a File,
    before: Box<libc::termios>,
    /// The signals handled here, each with the action it had.
    handled: Vec<(libc::c_int, libc::sigaction)>,
}

impl<'a> Hidden<'a> {
    fn start(tty: &'a File) -> io::Result<Self> {
        let fd = tty.as_raw_fd();
        let mut before = std::mem::MaybeUninit::uninit();
        if unsafe { libc::tcgetattr(fd, before.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let before = Box::new(unsafe { before.assume_init() });
        let mut hidden = *before;
        // Without ISIG, Ctrl-C arrives as a byte, so the terminal is restored before the exit.
        hidden.c_lflag &= !(libc::ECHO | libc::ECHONL | libc::ICANON | libc::ISIG);
        hidden.c_cc[libc::VMIN] = 1;
        hidden.c_cc[libc::VTIME] = 0;
        let mut guard = Self {
            tty,
            before,
            handled: Vec::new(),
        };
        guard.handle_ending_signals();
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &hidden) } != 0 {
            return Err(io::Error::last_os_error());
        }
        guard.tty.try_clone()?.write_all(BRACKETED_PASTE_ON)?;
        Ok(guard)
    }

    fn handle_ending_signals(&mut self) {
        TTY.store(self.tty.as_raw_fd(), Ordering::SeqCst);
        BEFORE.store(&mut *self.before, Ordering::SeqCst);
        for signal in ENDING {
            unsafe {
                let mut was: libc::sigaction = std::mem::zeroed();
                libc::sigaction(signal, std::ptr::null(), &mut was);
                // `nohup` ignores SIGHUP so that the command goes on.
                if was.sa_sigaction == libc::SIG_IGN {
                    continue;
                }
                let mut action: libc::sigaction = std::mem::zeroed();
                action.sa_sigaction = put_back_and_end as extern "C" fn(libc::c_int) as usize;
                libc::sigaction(signal, &action, std::ptr::null_mut());
                self.handled.push((signal, was));
            }
        }
    }
}

impl Drop for Hidden<'_> {
    fn drop(&mut self) {
        unsafe {
            put_back(self.tty.as_raw_fd(), &*self.before);
            for (signal, was) in &self.handled {
                libc::sigaction(*signal, was, std::ptr::null_mut());
            }
        }
        BEFORE.store(std::ptr::null_mut(), Ordering::SeqCst);
    }
}

/// What ended the input.
#[derive(Debug, Clone, Copy, PartialEq)]
enum End {
    Enter,
    ManyLines,
    Interrupt,
}

/// The line typed so far, built one byte at a time.
#[derive(Default)]
struct LineReader {
    text: Zeroizing<Vec<u8>>,
    /// An escape sequence that is not complete yet.
    escape: Vec<u8>,
    in_paste: bool,
}

impl LineReader {
    /// Take one byte. Returns what ended the input, once it has ended.
    fn push(&mut self, byte: u8) -> Option<End> {
        if !self.escape.is_empty() {
            return self.push_escape(byte);
        }
        match byte {
            0x1b => self.escape.push(byte),
            0x03 => return Some(End::Interrupt),
            _ if self.in_paste => self.text.push(byte),
            b'\r' | b'\n' => return Some(End::Enter),
            // Ctrl-D ends an empty line, as it does in a shell.
            0x04 if self.text.is_empty() => return Some(End::Enter),
            0x08 | 0x7f => {
                // The bytes of one character: the last one and the UTF-8 bytes that lead to it.
                while self.text.pop().is_some_and(|b| b & 0xc0 == 0x80) {}
            }
            // Ctrl-U and Ctrl-W.
            0x15 => self.text.clear(),
            0x17 => {
                while self.text.pop_if(|b| *b == b' ').is_some() {}
                while self.text.pop_if(|b| *b != b' ').is_some() {}
            }
            // The other control characters have no use here, and with no echo nobody would see
            // that one is in the value. A tab can be typed on purpose.
            _ if byte.is_ascii_control() && byte != b'\t' => {}
            _ => self.text.push(byte),
        }
        None
    }

    fn push_escape(&mut self, byte: u8) -> Option<End> {
        if self.in_paste {
            // A new escape sequence starts, so the one before was text.
            if byte == 0x1b {
                self.text.append(&mut self.escape);
            }
            self.escape.push(byte);
            if self.escape == PASTE_END {
                self.escape.clear();
                self.in_paste = false;
                return self.end_paste();
            }
            // Any other escape sequence in a paste is part of the value.
            if !PASTE_END.starts_with(&self.escape) {
                self.text.append(&mut self.escape);
            }
            return None;
        }
        // The Esc key alone: what follows is a key of its own, or the start of a paste.
        if byte.is_ascii_control() {
            self.escape.clear();
            return self.push(byte);
        }
        self.escape.push(byte);
        if self.escape == PASTE_START {
            self.in_paste = true;
        }
        // Outside a paste a sequence is a key such as an arrow, which has no use here.
        let complete = match self.escape[1] {
            // A byte from `@` to `~` ends it. F1 on the Linux console is `ESC [ [ A`.
            b'[' | b'O' => {
                self.escape.len() > 2 && (b'@'..=b'~').contains(&byte) && self.escape != b"\x1b[["
            }
            // Alt and one character. The first byte says how many UTF-8 bytes it has.
            first => self.escape.len() > first.leading_ones().max(1) as usize,
        };
        if complete {
            self.escape.clear();
        }
        None
    }

    /// A paste that ends with a line end is submitted, as it was before the terminal marked it.
    fn end_paste(&mut self) -> Option<End> {
        let last = self.text.iter().rposition(|b| !is_line_end(b));
        let kept = last.map_or(0, |i| i + 1);
        let submitted = kept < self.text.len();
        self.text.truncate(kept);
        if self.text.iter().any(is_line_end) {
            return Some(End::ManyLines);
        }
        submitted.then_some(End::Enter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The end that `input` reaches, and the text kept.
    fn typed(input: &[u8]) -> (Option<End>, String) {
        let mut line = LineReader::default();
        let end = input.iter().find_map(|&b| line.push(b));
        (end, String::from_utf8(line.text.to_vec()).unwrap())
    }

    #[test]
    fn a_typed_line_ends_at_enter() {
        assert_eq!(typed(b"s3cret\r"), (Some(End::Enter), "s3cret".into()));
        assert_eq!(typed(b"\n"), (Some(End::Enter), String::new()));
        assert_eq!(typed(b"\x04"), (Some(End::Enter), String::new()));
        assert_eq!(typed(b"s3cret"), (None, "s3cret".into()));
    }

    #[test]
    fn the_editing_keys_work() {
        assert_eq!(typed("aé\x7f\r".as_bytes()).1, "a");
        assert_eq!(typed(b"\x7fa\r").1, "a");
        assert_eq!(typed(b"wrong\x15right\r").1, "right");
        assert_eq!(typed(b"one two \x17x\r").1, "one x");
        assert_eq!(typed(b"a\x1b[D\x1bOC\x1b[1;5Cb\r").1, "ab");
        assert_eq!(typed(b"a\x03").0, Some(End::Interrupt));
    }

    #[test]
    fn a_key_with_no_use_here_does_not_reach_the_value() {
        // Regression: Ctrl-D after text was stored, and Esc took the next key with it.
        assert_eq!(
            typed(b"s3cret\x04\x01\x0c\r"),
            (Some(End::Enter), "s3cret".into())
        );
        assert_eq!(typed(b"a\tb\r").1, "a\tb");
        assert_eq!(typed(b"ab\x1b[[Acd\r").1, "abcd");
        for key in ["x", "é", "€", "😀"] {
            assert_eq!(typed(format!("ab\x1b{key}cd\r").as_bytes()).1, "abcd");
        }
        assert_eq!(typed(b"a\x1b\r"), (Some(End::Enter), "a".into()));
        assert_eq!(typed(b"a\x1b\x03").0, Some(End::Interrupt));
        assert_eq!(
            typed(b"\x1b\x1b[200~s3cret\x1b[201~\r"),
            (Some(End::Enter), "s3cret".into())
        );
    }

    #[test]
    fn a_paste_of_one_line_is_kept() {
        let paste = |text: &str| typed(format!("\x1b[200~{text}\x1b[201~").as_bytes());
        assert_eq!(paste("s3cret"), (None, "s3cret".into()));
        // Copied with its line end, it needs no Enter.
        for text in ["s3cret\n", "s3cret\r", "s3cret\r\n"] {
            assert_eq!(paste(text), (Some(End::Enter), "s3cret".into()));
        }
        // An Esc before the end mark does not hide the mark.
        assert_eq!(paste("a\n\x1b").0, Some(End::ManyLines));
        // The value keeps an escape sequence that is no paste mark.
        assert_eq!(paste("a\x1b[31mb"), (None, "a\x1b[31mb".into()));
    }

    #[test]
    fn a_paste_of_several_lines_is_refused_at_its_end() {
        let paste = b"\x1b[200~-----BEGIN\rAAA\r-----END\r\x1b[201~";
        assert_eq!(typed(paste).0, Some(End::ManyLines));
        assert_eq!(typed(&paste[..paste.len() - 1]).0, None);
    }
}
