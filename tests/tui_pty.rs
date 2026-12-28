//! La TUI en un pseudo-terminal real (02 §9 prueba 11): arranque,
//! teclas y resize; salida por `q`, Ctrl+C, SIGINT, SIGTERM, SIGHUP y corte de la sesión; fallos
//! provocados (feature `test-faults`). En cada salida ordenada, `termios` vuelve a ser el del
//! inicio y la salida deja la pantalla alternativa y muestra el cursor.

mod common;

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::{ENTER_ALTERNATE, Tui};
use nix::sys::signal::Signal;

/// La TUI (`debtune` sin subcomando) en un PTY de `cols`×`rows`.
fn spawn(cols: u16, rows: u16, controlling: bool, env: &[(&str, &str)]) -> Tui {
    common::spawn(
        env!("CARGO_BIN_EXE_debtune"),
        &[],
        (cols, rows),
        controlling,
        env,
    )
}

#[test]
fn q_quits_at_80x24_and_restores_the_terminal() {
    let mut tui = spawn(80, 24, true, &[]);
    tui.wait_for("READ ONLY");
    assert!(tui.text().contains(ENTER_ALTERNATE));
    assert!(tui.screen().contains(" MENU "), "una columna: el menú");
    tui.send("q");
    assert_eq!(tui.exit().code(), Some(0));
    tui.assert_restored();
}

#[test]
fn keys_navigate_and_open_help_at_100x32() {
    let mut tui = spawn(100, 32, true, &[]);
    tui.wait_for(" OVERVIEW ");
    tui.send("\x1b[B");
    tui.wait_for(" NETWORKING ");
    tui.send("?");
    tui.wait_for(" HELP / ABOUT ");
    tui.send("\x1b[A");
    tui.wait_for(" DIAGNOSTICS ");
    tui.send("q");
    assert_eq!(tui.exit().code(), Some(0));
    tui.assert_restored();
}

/// Sin root (plan de P2, §2.11): el hostname se edita en System, Review plan muestra el plan de la
/// edición como informativo, y `q` con la edición pendiente pregunta antes de salir. Nada cambia en
/// el sistema.
#[test]
fn without_root_an_edit_is_reviewed_and_quitting_asks_first() {
    let before = std::fs::read("/etc/hostname").ok();
    let mut tui = spawn(80, 24, true, &[]);
    tui.wait_for(" MENU ");
    tui.send("\x1b[B\x1b[B\x1b[B\r");
    tui.wait_for(" SYSTEM ");
    tui.send("\t\r");
    tui.wait_for("Enter Accept");
    tui.send(&"\x7f".repeat(64));
    tui.send("pty-edit\r");
    tui.wait_for("EDITED");
    tui.wait_for("PENDING CHANGES");
    tui.send("p");
    tui.wait_for("DebTune / Review plan");
    tui.wait_for("CHANGES");
    tui.send("\x1b[6~");
    tui.wait_for("the plan is informative");
    tui.send("\x1b");
    tui.wait_for(" SYSTEM ");
    tui.send("q");
    tui.wait_for("Discard the changes");
    tui.send("y");
    assert_eq!(tui.exit().code(), Some(0));
    tui.assert_restored();
    assert_eq!(std::fs::read("/etc/hostname").ok(), before);
}

/// Una tecla sin otra acción también quita el aviso de la pantalla, no solo del estado: tras un
/// hostname mal escrito, ↑, que en la edición no hace nada.
#[test]
fn a_key_without_an_action_clears_the_notice_on_screen() {
    let mut tui = spawn(80, 24, true, &[]);
    tui.wait_for(" MENU ");
    tui.send("\x1b[B\x1b[B\x1b[B\r");
    tui.wait_for(" SYSTEM ");
    tui.send("\t\r");
    tui.wait_for("Enter Accept");
    tui.send(&"\x7f".repeat(64));
    tui.send("bad_name\r");
    tui.wait_for("is not a hostname");
    tui.send("\x1b[A");
    let deadline = Instant::now() + Duration::from_secs(5);
    while tui.screen().contains("is not a hostname") && Instant::now() < deadline {
        tui.pump(Duration::from_millis(50));
    }
    assert!(
        !tui.screen().contains("is not a hostname"),
        "{}",
        tui.screen()
    );
    tui.send("\x03");
    assert_eq!(tui.exit().code(), Some(0));
    tui.assert_restored();
}

#[test]
fn a_resize_redraws_with_the_other_layout() {
    let mut tui = spawn(80, 24, true, &[]);
    tui.wait_for(" MENU ");
    assert!(!tui.screen().contains(" OVERVIEW "), "a 80x24 solo el menú");
    tui.resize(100, 32);
    tui.wait_for(" OVERVIEW ");
    tui.resize(60, 18);
    tui.wait_for("Terminal too small: 60x18");
    tui.send("q");
    assert_eq!(tui.exit().code(), Some(0));
    tui.assert_restored();
}

#[test]
fn ctrl_c_quits_in_raw_mode() {
    let mut tui = spawn(80, 24, true, &[]);
    tui.wait_for("READ ONLY");
    tui.send("\x03");
    assert_eq!(tui.exit().code(), Some(0));
    tui.assert_restored();
}

#[test]
fn sigint_sigterm_and_sighup_quit_through_the_guard() {
    for signal in [Signal::SIGINT, Signal::SIGTERM, Signal::SIGHUP] {
        let mut tui = spawn(80, 24, true, &[]);
        tui.wait_for("READ ONLY");
        tui.signal(signal);
        assert_eq!(tui.exit().code(), Some(0), "{signal}");
        tui.assert_restored();
    }
}

#[test]
fn a_lost_session_ends_the_tui_without_spinning() {
    // Con terminal de control llega SIGHUP; sin él, solo el fin de la entrada (el lector de
    // crossterm 0.27 giraría sin salir).
    for controlling in [true, false] {
        let mut tui = spawn(80, 24, controlling, &[]);
        tui.wait_for("READ ONLY");
        tui.master = None;
        let status = tui.exit();
        assert_eq!(status.code(), Some(0), "controlling={controlling}");
    }
}

#[test]
fn a_session_lost_while_redrawing_still_exits_0() {
    // El corte llega mientras la TUI escribe un redibujado, no mientras espera. Sin
    // terminal de control no hay SIGHUP: solo el EIO de la escritura.
    for attempt in 0..20 {
        let mut tui = spawn(100, 32, false, &[]);
        tui.wait_for("READ ONLY");
        tui.send("\x1b[Bt\x1b[Bt\x1b[Bt");
        tui.master = None;
        assert_eq!(tui.exit().code(), Some(0), "intento {attempt}");
    }
}

#[test]
fn an_endless_escape_sequence_does_not_delay_termination() {
    // Bytes de una secuencia que nunca se cierra, cada 10 ms (menos que la espera de
    // 30 ms tras un Esc), mientras llega SIGTERM.
    let mut tui = spawn(80, 24, true, &[]);
    tui.wait_for("READ ONLY");
    tui.send("\x1b[");
    tui.signal(Signal::SIGTERM);
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(3) {
        if tui.child.try_wait().ok().flatten().is_some() {
            break;
        }
        tui.try_send("1");
        std::thread::sleep(Duration::from_millis(10));
    }
    let elapsed = start.elapsed();
    assert_eq!(tui.exit().code(), Some(0));
    assert!(
        elapsed < Duration::from_millis(1500),
        "tardó {elapsed:?} en atender SIGTERM"
    );
    tui.assert_restored();
}

#[test]
fn the_tui_needs_a_terminal() {
    let out = Command::new(env!("CARGO_BIN_EXE_debtune"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(4));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "debtune: the TUI needs a terminal; `debtune inventory` shows the same data as text\n"
    );
    assert!(out.stdout.is_empty());
}

#[cfg(feature = "test-faults")]
#[test]
fn faults_while_starting_or_running_restore_the_terminal() {
    for (fault, code) in [
        ("after-raw-error", 4),
        ("after-raw-panic", 101),
        ("after-alternate-error", 4),
        ("after-alternate-panic", 101),
        ("loop-error", 4),
        ("loop-panic", 101),
    ] {
        let mut tui = spawn(80, 24, true, &[("DEBTUNE_TEST_FAULT", fault)]);
        assert_eq!(tui.exit().code(), Some(code), "{fault}");
        tui.assert_restored();
        let text = tui.text();
        let point = fault.rsplit_once('-').unwrap().0;
        let message = text
            .rfind(&format!("test fault at {point}"))
            .unwrap_or_else(|| panic!("{fault}: sin mensaje:\n{text:?}"));
        // El mensaje queda visible: se escribe después de salir de la pantalla alternativa.
        if let Some(left) = text.rfind(common::LEAVE_ALTERNATE) {
            assert!(
                message > left,
                "{fault}: mensaje dentro de la pantalla alternativa"
            );
        }
        if fault.starts_with("after-raw") {
            assert!(!text.contains(ENTER_ALTERNATE), "{fault}");
        }
    }
}

#[cfg(not(feature = "test-faults"))]
#[test]
fn without_the_feature_the_fault_trigger_does_nothing() {
    let mut tui = spawn(80, 24, true, &[("DEBTUNE_TEST_FAULT", "loop-panic")]);
    tui.wait_for("READ ONLY");
    tui.send("q");
    assert_eq!(tui.exit().code(), Some(0));
    tui.assert_restored();
}
