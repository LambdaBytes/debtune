//! Entrada del terminal sin el lector de eventos de crossterm.
//!
//! crossterm 0.27 (`src/event/source/unix/mio.rs`, crate de Debian) no sale de su bucle de lectura
//! cuando `read` devuelve 0 o un error distinto de `WouldBlock`/`Interrupted`, que es lo que pasa
//! al cortarse la sesión SSH: la TUI giraría sin volver a mirar sus banderas. Aquí se
//! espera con `poll` y un timeout, se lee con `read` y el fin de la entrada (EOF, EIO, `POLLHUP`)
//! es un corte de sesión. Solo se decodifican las teclas que usa la TUI (01 §6).

use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsFd, AsRawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use nix::errno::Errno;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Up,
    Down,
    Left,
    Right,
    /// Mueve el foco al campo o botón siguiente (01 §6).
    Tab,
    /// Shift+Tab: al anterior.
    BackTab,
    PageUp,
    PageDown,
    Enter,
    Esc,
    Backspace,
    /// F1.
    Help,
    /// F5.
    Refresh,
    /// Ctrl+C: en raw mode llega como byte, no como SIGINT.
    Interrupt,
    Char(char),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Key(Key),
    Resize,
    /// SIGINT, SIGTERM o SIGHUP.
    Terminate,
    /// La entrada terminó: el terminal ya no existe.
    Hangup,
    Timeout,
}

/// Banderas que ponen los handlers de señales (`signal_hook::flag`), sin otro efecto.
#[derive(Clone, Default)]
pub struct Signals {
    pub terminate: Arc<AtomicBool>,
    pub resize: Arc<AtomicBool>,
}

impl Signals {
    pub fn register() -> io::Result<Signals> {
        use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM, SIGWINCH};
        let signals = Signals::default();
        for signal in [SIGINT, SIGTERM, SIGHUP] {
            signal_hook::flag::register(signal, Arc::clone(&signals.terminate))?;
        }
        signal_hook::flag::register(SIGWINCH, Arc::clone(&signals.resize))?;
        Ok(signals)
    }
}

/// Espera máxima entre comprobaciones de las banderas.
const WAIT_MS: u16 = 250;
/// Tras un Esc final, cuánto se espera al resto de una posible secuencia antes de darlo por Esc.
const ESC_MS: u16 = 30;
/// Lecturas como mucho para completar una secuencia; lo que siga incompleto se descarta. Sin este
/// límite, bytes continuos que nunca la cierran retendrían la TUI sin mirar sus banderas.
const ESC_READS: usize = 4;
/// Longitud máxima de una secuencia CSI: las de P1 ocupan menos de 8 bytes.
const MAX_CSI: usize = 32;

#[derive(Default)]
pub struct Input {
    decoder: Decoder,
    keys: VecDeque<Key>,
}

enum Ready {
    Data,
    Hangup,
    Nothing,
}

impl Input {
    pub fn next(&mut self, signals: &Signals) -> Event {
        if let Some(key) = self.keys.pop_front() {
            return Event::Key(key);
        }
        if signals.terminate.load(Ordering::SeqCst) {
            return Event::Terminate;
        }
        if signals.resize.swap(false, Ordering::SeqCst) {
            return Event::Resize;
        }
        match wait(WAIT_MS) {
            Ready::Nothing => return Event::Timeout,
            Ready::Hangup => return Event::Hangup,
            Ready::Data => {}
        }
        if !self.read() {
            return Event::Hangup;
        }
        // Un Esc al final puede ser una tecla o el inicio de una secuencia que aún no ha llegado.
        for _ in 0..ESC_READS {
            if !self.decoder.waiting() || signals.terminate.load(Ordering::SeqCst) {
                break;
            }
            match wait(ESC_MS) {
                Ready::Data if self.read() => {}
                Ready::Data | Ready::Hangup => return Event::Hangup,
                Ready::Nothing => break,
            }
        }
        self.keys.extend(self.decoder.flush());
        self.keys.pop_front().map_or(Event::Timeout, Event::Key)
    }

    /// Descarta lo tecleado mientras no se leía (plan de P2, §2.11): la entrada pendiente del
    /// terminal y las teclas ya decodificadas o a medias. Así nada de lo pulsado durante `apply`
    /// actúa sobre su resultado.
    pub fn discard(&mut self) {
        let _ = nix::sys::termios::tcflush(io::stdin(), nix::sys::termios::FlushArg::TCIFLUSH);
        self.keys.clear();
        self.decoder = Decoder::default();
    }

    /// Lee lo disponible y lo decodifica. `false` si la entrada terminó.
    fn read(&mut self) -> bool {
        let mut buf = [0u8; 256];
        match nix::unistd::read(io::stdin().as_raw_fd(), &mut buf) {
            Ok(0) => false,
            Ok(n) => {
                self.keys.extend(self.decoder.feed(&buf[..n]));
                true
            }
            Err(Errno::EINTR | Errno::EAGAIN) => true,
            Err(_) => false,
        }
    }
}

/// Un error al escribir en el terminal que significa que ya no existe: con el PTY cortado, la
/// escritura y las consultas devuelven EIO.
pub fn session_lost(e: &io::Error) -> bool {
    e.raw_os_error() == Some(Errno::EIO as i32)
}

fn wait(timeout_ms: u16) -> Ready {
    let stdin = io::stdin();
    let mut fds = [PollFd::new(stdin.as_fd(), PollFlags::POLLIN)];
    match poll(&mut fds, PollTimeout::from(timeout_ms)) {
        Ok(0) | Err(Errno::EINTR) => Ready::Nothing,
        Ok(_) => {
            let revents = fds[0].revents().unwrap_or(PollFlags::empty());
            if revents.contains(PollFlags::POLLIN) {
                Ready::Data
            } else if revents
                .intersects(PollFlags::POLLHUP | PollFlags::POLLERR | PollFlags::POLLNVAL)
            {
                Ready::Hangup
            } else {
                Ready::Nothing
            }
        }
        Err(_) => Ready::Hangup,
    }
}

/// Bytes del terminal a teclas. Lo incompleto (una secuencia o un carácter UTF-8 a medias) queda
/// pendiente hasta el siguiente `feed`, o hasta `flush`.
#[derive(Default)]
pub struct Decoder {
    pending: Vec<u8>,
}

enum Parsed {
    /// Bytes consumidos y la tecla, si la secuencia es una de las que se usan.
    Done(usize, Option<Key>),
    Incomplete,
}

impl Decoder {
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<Key> {
        self.pending.extend_from_slice(bytes);
        self.decode(false)
    }

    /// Sin más bytes: un Esc pendiente es la tecla Esc y el resto incompleto se descarta.
    pub fn flush(&mut self) -> Vec<Key> {
        self.decode(true)
    }

    pub fn waiting(&self) -> bool {
        !self.pending.is_empty()
    }

    fn decode(&mut self, flush: bool) -> Vec<Key> {
        let mut keys = Vec::new();
        let mut i = 0;
        while i < self.pending.len() {
            match parse(&self.pending[i..]) {
                Parsed::Done(n, key) => {
                    keys.extend(key);
                    i += n;
                }
                Parsed::Incomplete if flush && self.pending[i] == 0x1b => {
                    keys.push(Key::Esc);
                    i += 1;
                }
                Parsed::Incomplete if flush => i = self.pending.len(),
                Parsed::Incomplete => break,
            }
        }
        self.pending.drain(..i);
        keys
    }
}

fn parse(b: &[u8]) -> Parsed {
    match b[0] {
        0x1b => match b.get(1) {
            None => Parsed::Incomplete,
            Some(b'[') => csi(b),
            Some(b'O') => ss3(b),
            // Alt+tecla: se toma como Esc y la tecla se decodifica después.
            Some(_) => Parsed::Done(1, Some(Key::Esc)),
        },
        b'\r' | b'\n' => Parsed::Done(1, Some(Key::Enter)),
        b'\t' => Parsed::Done(1, Some(Key::Tab)),
        0x7f | 0x08 => Parsed::Done(1, Some(Key::Backspace)),
        0x03 => Parsed::Done(1, Some(Key::Interrupt)),
        c if c < 0x20 => Parsed::Done(1, None),
        c => {
            let len = match c {
                0x00..=0x7f => 1,
                0xc0..=0xdf => 2,
                0xe0..=0xef => 3,
                0xf0..=0xf7 => 4,
                _ => return Parsed::Done(1, None),
            };
            if b.len() < len {
                return Parsed::Incomplete;
            }
            let key = std::str::from_utf8(&b[..len])
                .ok()
                .and_then(|s| s.chars().next())
                .map(Key::Char);
            Parsed::Done(if key.is_some() { len } else { 1 }, key)
        }
    }
}

/// `ESC [ parámetros final`. La consola Linux usa además `ESC [ [ A`…`E` para F1–F5.
fn csi(b: &[u8]) -> Parsed {
    if b.get(2) == Some(&b'[') {
        return match b.get(3) {
            None => Parsed::Incomplete,
            Some(b'A') => Parsed::Done(4, Some(Key::Help)),
            Some(b'E') => Parsed::Done(4, Some(Key::Refresh)),
            Some(_) => Parsed::Done(4, None),
        };
    }
    let Some(end) = b[2..].iter().position(|c| !(0x20..=0x3f).contains(c)) else {
        // Sin byte final: incompleta, salvo que ya sea más larga que cualquier tecla.
        return if b.len() > MAX_CSI {
            Parsed::Done(b.len(), None)
        } else {
            Parsed::Incomplete
        };
    };
    let end = end + 2;
    let key = match (&b[2..end], b[end]) {
        (b"", b'A') => Some(Key::Up),
        (b"", b'B') => Some(Key::Down),
        (b"", b'C') => Some(Key::Right),
        (b"", b'D') => Some(Key::Left),
        (b"", b'Z') => Some(Key::BackTab),
        (b"5", b'~') => Some(Key::PageUp),
        (b"6", b'~') => Some(Key::PageDown),
        (b"11", b'~') => Some(Key::Help),
        (b"15", b'~') => Some(Key::Refresh),
        _ => None,
    };
    Parsed::Done(end + 1, key)
}

/// `ESC O x` (modo de cursor de aplicación y F1 de xterm).
fn ss3(b: &[u8]) -> Parsed {
    match b.get(2) {
        None => Parsed::Incomplete,
        Some(b'A') => Parsed::Done(3, Some(Key::Up)),
        Some(b'B') => Parsed::Done(3, Some(Key::Down)),
        Some(b'C') => Parsed::Done(3, Some(Key::Right)),
        Some(b'D') => Parsed::Done(3, Some(Key::Left)),
        Some(b'P') => Parsed::Done(3, Some(Key::Help)),
        Some(_) => Parsed::Done(3, None),
    }
}

#[cfg(test)]
mod tests {
    use super::{Decoder, Key};

    #[test]
    fn the_keys_of_the_tui_are_decoded() {
        let cases: [(&[u8], &[Key]); 18] = [
            (b"\x1b[A\x1b[B", &[Key::Up, Key::Down]),
            (b"\x1bOA\x1bOB", &[Key::Up, Key::Down]),
            (b"\x1b[D\x1b[C", &[Key::Left, Key::Right]),
            (b"\x1bOD\x1bOC", &[Key::Left, Key::Right]),
            (b"\t\x1b[Z", &[Key::Tab, Key::BackTab]),
            (b"\x1b[5~\x1b[6~", &[Key::PageUp, Key::PageDown]),
            (b"\x1bOP\x1b[11~\x1b[[A", &[Key::Help, Key::Help, Key::Help]),
            (b"\x1b[15~\x1b[[E", &[Key::Refresh, Key::Refresh]),
            (b"\r\n", &[Key::Enter, Key::Enter]),
            (b"\x7f\x08", &[Key::Backspace, Key::Backspace]),
            (b"\x03", &[Key::Interrupt]),
            (
                b"qj? ",
                &[
                    Key::Char('q'),
                    Key::Char('j'),
                    Key::Char('?'),
                    Key::Char(' '),
                ],
            ),
            ("ñ".as_bytes(), &[Key::Char('ñ')]),
            // Teclas que la TUI no usa: se consumen sin efecto.
            (b"\x1b[1;5A\x1b[1;2C\x00", &[]),
            (b"\x1b[200~", &[]),
            (b"\x1bOQ", &[]),
            // Alt+q: Esc y la tecla.
            (b"\x1bq", &[Key::Esc, Key::Char('q')]),
            (b"\xff", &[]),
        ];
        for (bytes, expected) in cases {
            let mut decoder = Decoder::default();
            assert_eq!(decoder.feed(bytes), expected, "{bytes:?}");
            assert!(!decoder.waiting(), "{bytes:?}");
        }
    }

    #[test]
    fn an_escape_at_the_end_waits_for_the_rest_of_the_sequence() {
        let mut decoder = Decoder::default();
        assert_eq!(decoder.feed(b"\x1b"), []);
        assert!(decoder.waiting());
        assert_eq!(decoder.feed(b"[A"), [Key::Up]);

        // Sin más bytes, es la tecla Esc.
        assert_eq!(decoder.feed(b"\x1b"), []);
        assert_eq!(decoder.flush(), [Key::Esc]);
        assert!(!decoder.waiting());

        // Una secuencia y un carácter UTF-8 partidos entre lecturas.
        assert_eq!(decoder.feed(b"\x1b[1"), []);
        assert_eq!(decoder.feed(b"5~"), [Key::Refresh]);
        assert_eq!(decoder.feed(b"\x1b["), []);
        assert_eq!(decoder.feed(b"Z"), [Key::BackTab]);
        assert_eq!(decoder.feed(&"ñ".as_bytes()[..1]), []);
        assert_eq!(decoder.feed(&"ñ".as_bytes()[1..]), [Key::Char('ñ')]);
        // Lo incompleto que no empieza por Esc se descarta al vaciar.
        assert_eq!(decoder.feed(&"ñ".as_bytes()[..1]), []);
        assert_eq!(decoder.flush(), []);
        assert!(!decoder.waiting());
    }

    #[test]
    fn an_overlong_sequence_is_discarded_instead_of_waiting_forever() {
        // Parámetros CSI sin byte final.
        let mut decoder = Decoder::default();
        assert_eq!(decoder.feed(b"\x1b["), []);
        assert_eq!(decoder.feed(&[b'1'; 30]), []);
        assert!(decoder.waiting(), "32 bytes: aún puede ser una tecla");
        assert_eq!(decoder.feed(b"1"), []);
        assert!(
            !decoder.waiting(),
            "más larga que cualquier tecla: descartada"
        );
        assert_eq!(decoder.feed(b"q"), [Key::Char('q')]);
    }
}
