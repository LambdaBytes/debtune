//! Prueba de humo de la matriz de dependencias de Debian 13 (M1): cada crate se ejercita una vez
//! con su API real, en el mismo build. No prueba comportamiento de DebTune.

use std::sync::atomic::{AtomicBool, Ordering};

use ratatui::{Terminal, backend::TestBackend, widgets::Paragraph};

#[test]
fn ratatui_renders_on_test_backend() {
    let mut terminal = Terminal::new(TestBackend::new(10, 1)).unwrap();
    terminal
        .draw(|frame| frame.render_widget(Paragraph::new("DebTune"), frame.area()))
        .unwrap();
    let row: String = terminal.backend().buffer().content[..7]
        .iter()
        .map(|cell| cell.symbol())
        .collect();
    assert_eq!(row, "DebTune");
}

#[test]
fn ratatui_uses_the_same_crossterm_as_debtune() {
    // Solo compila si ratatui y la dependencia directa resuelven al mismo crate crossterm.
    let key: ratatui::crossterm::event::KeyCode = crossterm::event::KeyCode::Char('q');
    assert_eq!(key, crossterm::event::KeyCode::Char('q'));
}

#[test]
fn yaml_rust2_loads_a_mapping() {
    let docs = yaml_rust2::YamlLoader::load_from_str("hostname: gw-01\n").unwrap();
    assert_eq!(docs[0]["hostname"].as_str(), Some("gw-01"));
}

#[derive(Debug, serde::Deserialize)]
#[allow(dead_code)] // Solo se deserializa para comprobar la ruta del error.
struct Outer {
    system: Inner,
}

#[derive(Debug, serde::Deserialize)]
#[allow(dead_code)]
struct Inner {
    port: u16,
}

#[test]
fn serde_path_to_error_reports_the_json_path() {
    let mut de = serde_json::Deserializer::from_str(r#"{"system": {"port": "x"}}"#);
    let err = serde_path_to_error::deserialize::<_, Outer>(&mut de).unwrap_err();
    assert_eq!(err.path().to_string(), "system.port");
}

#[test]
fn nix_statvfs_uname_and_getifaddrs() {
    let fs = nix::sys::statvfs::statvfs("/").unwrap();
    assert!(fs.blocks() > 0);
    assert_eq!(nix::sys::utsname::uname().unwrap().sysname(), "Linux");
    // El loopback existe también en un contenedor con --network=none.
    let names: Vec<String> = nix::ifaddrs::getifaddrs()
        .unwrap()
        .map(|ifa| ifa.interface_name)
        .collect();
    assert!(names.iter().any(|name| name == "lo"), "{names:?}");
}

static USR1_SEEN: AtomicBool = AtomicBool::new(false);

extern "C" fn on_usr1(_: nix::libc::c_int) {
    USR1_SEEN.store(true, Ordering::SeqCst);
}

#[test]
fn nix_sigaction_runs_a_flag_handler() {
    use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, raise, sigaction};
    let action = SigAction::new(
        SigHandler::Handler(on_usr1),
        SaFlags::empty(),
        SigSet::empty(),
    );
    // SAFETY: el handler solo escribe un AtomicBool, operación segura en un handler de señal.
    unsafe { sigaction(Signal::SIGUSR1, &action) }.unwrap();
    raise(Signal::SIGUSR1).unwrap();
    assert!(USR1_SEEN.load(Ordering::SeqCst));
}

nix::ioctl_read_bad!(get_winsize, nix::libc::TIOCGWINSZ, nix::libc::winsize);

#[test]
fn nix_openpty_with_window_size_and_termios() {
    let size = nix::libc::winsize {
        ws_row: 24,
        ws_col: 80,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let pty = nix::pty::openpty(Some(&size), None).unwrap();
    let mut read = nix::libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: el descriptor es el esclavo abierto por openpty y `read` es un winsize válido.
    unsafe { get_winsize(std::os::fd::AsRawFd::as_raw_fd(&pty.slave), &mut read) }.unwrap();
    assert_eq!((read.ws_row, read.ws_col), (24, 80));
    let termios = nix::sys::termios::tcgetattr(&pty.slave).unwrap();
    assert!(
        termios
            .local_flags
            .contains(nix::sys::termios::LocalFlags::ICANON)
    );
    assert!(nix::unistd::getpgid(None).is_ok());
}
