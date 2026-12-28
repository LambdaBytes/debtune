//! Utilidades compartidas por los tests de integración. Aquí, el harness de pseudo-terminal de las
//! pruebas de la TUI (`tui_pty.rs` y `tui_ssh.rs`): arranca un programa en un PTY, le manda teclas,
//! señales y cambios de tamaño, lee lo que dibuja sobre una pantalla virtual y comprueba la
//! restauración del terminal. En `board`, los fixtures del inventario.
// Cada crate de test usa una parte del harness.
#![allow(dead_code)]

pub mod board;
pub mod network;

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use nix::fcntl::{FcntlArg, FdFlag, fcntl};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::pty::{Winsize, openpty};
use nix::sys::signal::{Signal, kill};
use nix::sys::termios::{Termios, tcgetattr};
use nix::unistd::Pid;

pub const ENTER_ALTERNATE: &str = "\x1b[?1049h";
pub const LEAVE_ALTERNATE: &str = "\x1b[?1049l";
pub const HIDE_CURSOR: &str = "\x1b[?25l";
pub const SHOW_CURSOR: &str = "\x1b[?25h";
pub const LIMIT: Duration = Duration::from_secs(10);

pub struct Tui {
    pub child: Child,
    pub master: Option<File>,
    slave: OwnedFd,
    initial: Termios,
    output: Vec<u8>,
}

fn winsize(cols: u16, rows: u16) -> Winsize {
    Winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    }
}

/// Arranca `program` con el esclavo como stdin, stdout y stderr y un entorno mínimo (más `env`).
/// Con `controlling`, el esclavo es además su terminal de control (sesión nueva), como en una
/// sesión real: el resize le llega como SIGWINCH y el corte como SIGHUP. Sin él, el corte solo se
/// ve como fin de la entrada.
pub fn spawn(
    program: &str,
    args: &[&str],
    (cols, rows): (u16, u16),
    controlling: bool,
    env: &[(&str, &str)],
) -> Tui {
    let pty = openpty(&winsize(cols, rows), None).unwrap_or_else(|e| panic!("openpty: {e}"));
    // openpty no marca los descriptores con FD_CLOEXEC: sin esto el hijo heredaría el master y
    // cerrarlo aquí no cortaría la sesión.
    for fd in [&pty.master, &pty.slave] {
        fcntl(fd.as_raw_fd(), FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))
            .unwrap_or_else(|e| panic!("FD_CLOEXEC: {e}"));
    }
    let initial = tcgetattr(&pty.slave).unwrap_or_else(|e| panic!("tcgetattr: {e}"));
    let slave = || {
        let fd = pty.slave.try_clone();
        Stdio::from(fd.unwrap_or_else(|e| panic!("dup del esclavo: {e}")))
    };
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("TERM", "xterm-256color")
        .env("COLORTERM", "truecolor")
        .env("LANG", "C.UTF-8")
        .envs(env.iter().copied())
        .stdin(slave())
        .stdout(slave())
        .stderr(slave());
    if controlling {
        // SAFETY: entre fork y exec solo se llaman setsid e ioctl, seguras tras fork.
        unsafe {
            command.pre_exec(|| {
                nix::unistd::setsid()?;
                if nix::libc::ioctl(0, nix::libc::TIOCSCTTY, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    let child = command.spawn().unwrap_or_else(|e| panic!("{program}: {e}"));
    Tui {
        child,
        master: Some(File::from(pty.master)),
        slave: pty.slave,
        initial,
        output: Vec::new(),
    }
}

impl Tui {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.output).into_owned()
    }

    /// Lo que se ve ahora: la salida aplicada a una pantalla virtual.
    pub fn screen(&self) -> String {
        screen(&self.text()).join("\n")
    }

    /// Lee lo que haya durante como mucho `wait`.
    pub fn pump(&mut self, wait: Duration) {
        let Some(master) = self.master.as_mut() else {
            std::thread::sleep(wait);
            return;
        };
        let mut fds = [PollFd::new(master.as_fd(), PollFlags::POLLIN)];
        let timeout = PollTimeout::try_from(wait).unwrap_or(PollTimeout::ZERO);
        if poll(&mut fds, timeout).unwrap_or(0) > 0 {
            let mut buf = [0u8; 65536];
            // EIO cuando el esclavo ya no tiene a nadie: no hay más salida.
            if let Ok(n) = master.read(&mut buf) {
                self.output.extend_from_slice(&buf[..n]);
            }
        }
    }

    /// Espera a que `needle` se vea en pantalla.
    pub fn wait_for(&mut self, needle: &str) {
        self.wait_for_within(needle, LIMIT);
    }

    /// Como `wait_for`, con el plazo `limit`.
    pub fn wait_for_within(&mut self, needle: &str, limit: Duration) {
        let deadline = Instant::now() + limit;
        while Instant::now() < deadline {
            if self.screen().contains(needle) {
                return;
            }
            self.pump(Duration::from_millis(50));
        }
        panic!("no se ve {needle:?}; pantalla:\n{}", self.screen());
    }

    pub fn send(&mut self, bytes: &str) {
        let Some(master) = self.master.as_mut() else {
            panic!("sin master");
        };
        master
            .write_all(bytes.as_bytes())
            .unwrap_or_else(|e| panic!("escribir {bytes:?}: {e}"));
    }

    /// Como `send`, pero sin fallar si el proceso ya terminó.
    pub fn try_send(&mut self, bytes: &str) {
        if let Some(master) = self.master.as_mut() {
            let _ = master.write_all(bytes.as_bytes());
        }
    }

    pub fn signal(&self, signal: Signal) {
        let pid = Pid::from_raw(i32::try_from(self.child.id()).unwrap_or(i32::MAX));
        kill(pid, signal).unwrap_or_else(|e| panic!("kill {signal}: {e}"));
    }

    pub fn resize(&self, cols: u16, rows: u16) {
        let Some(master) = self.master.as_ref() else {
            panic!("sin master");
        };
        let size = winsize(cols, rows);
        // SAFETY: TIOCSWINSZ lee un `winsize` válido del puntero.
        let rc = unsafe { nix::libc::ioctl(master.as_raw_fd(), nix::libc::TIOCSWINSZ, &size) };
        assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
    }

    /// Espera la salida del proceso leyendo lo que escriba; falla si no termina a tiempo.
    pub fn exit(&mut self) -> ExitStatus {
        self.exit_within(LIMIT)
    }

    /// Como `exit`, con el plazo `limit`.
    pub fn exit_within(&mut self, limit: Duration) -> ExitStatus {
        let deadline = Instant::now() + limit;
        loop {
            let status = self.child.try_wait();
            if let Some(status) = status.unwrap_or_else(|e| panic!("try_wait: {e}")) {
                // Lo que quede por leer puede llegar en varias lecturas.
                loop {
                    let before = self.output.len();
                    self.pump(Duration::from_millis(100));
                    if self.output.len() == before {
                        return status;
                    }
                }
            }
            assert!(
                Instant::now() < deadline,
                "la TUI no terminó en {limit:?}:\n{}",
                self.text()
            );
            self.pump(Duration::from_millis(50));
        }
    }

    /// `termios` es el del inicio y la salida termina fuera de la pantalla alternativa y con el
    /// cursor visible.
    pub fn assert_restored(&self) {
        let now = tcgetattr(&self.slave).unwrap_or_else(|e| panic!("tcgetattr: {e}"));
        assert_eq!(now.local_flags, self.initial.local_flags, "lflag");
        assert_eq!(now.input_flags, self.initial.input_flags, "iflag");
        assert_eq!(now.output_flags, self.initial.output_flags, "oflag");
        assert_eq!(now.control_flags, self.initial.control_flags, "cflag");
        let text = self.text();
        if let Some(entered) = text.rfind(ENTER_ALTERNATE) {
            let left = text.rfind(LEAVE_ALTERNATE).unwrap_or(0);
            assert!(
                left > entered,
                "no sale de la pantalla alternativa:\n{text:?}"
            );
        }
        if let Some(hidden) = text.rfind(HIDE_CURSOR) {
            let shown = text.rfind(SHOW_CURSOR).unwrap_or(0);
            assert!(shown > hidden, "el cursor queda oculto:\n{text:?}");
        }
    }
}

/// Pantalla virtual mínima para lo que emiten ratatui y crossterm: texto en la posición del
/// cursor, `ESC [ f ; c H` lo mueve y `ESC [ 2 J` borra; el resto de secuencias (colores, modos
/// privados) no cambia el texto visible. ratatui solo reescribe las celdas que cambian, así que
/// buscar un texto en el flujo de bytes no basta.
pub fn screen(stream: &str) -> Vec<String> {
    const ROWS: usize = 64;
    const COLS: usize = 256;
    let mut grid = vec![vec![' '; COLS]; ROWS];
    let (mut row, mut col) = (0usize, 0usize);
    let mut chars = stream.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\x1b' => {
                if chars.peek() != Some(&'[') {
                    chars.next();
                    continue;
                }
                chars.next();
                let mut params = String::new();
                let mut fin = ' ';
                for p in chars.by_ref() {
                    if ('\x40'..='\x7e').contains(&p) {
                        fin = p;
                        break;
                    }
                    params.push(p);
                }
                match fin {
                    'H' => {
                        let mut it = params.split(';').map(|n| n.parse::<usize>().unwrap_or(1));
                        row = it.next().unwrap_or(1).saturating_sub(1).min(ROWS - 1);
                        col = it.next().unwrap_or(1).saturating_sub(1).min(COLS - 1);
                    }
                    'J' if params == "2" => grid = vec![vec![' '; COLS]; ROWS],
                    _ => {}
                }
            }
            '\r' => col = 0,
            '\n' => row = (row + 1).min(ROWS - 1),
            c if c >= ' ' => {
                if col < COLS {
                    grid[row][col] = c;
                }
                col += 1;
            }
            _ => {}
        }
    }
    grid.into_iter()
        .map(|r| r.into_iter().collect::<String>().trim_end().to_owned())
        .collect()
}

impl Drop for Tui {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
