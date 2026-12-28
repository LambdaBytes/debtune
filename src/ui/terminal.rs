//! Terminal en modo TUI y su restauración (02 §9 prueba 11, 01 §6).
//!
//! Orden de inicio: los handlers de señales (`input::Signals`, solo banderas) y el panic hook se
//! instalan antes del primer cambio del terminal; después, cada paso (raw mode, pantalla
//! alternativa, cursor oculto) se anota antes de darlo. `restore` deshace solo lo anotado, en orden
//! inverso y una sola vez: la llaman la guarda al soltarse (salida normal, error, señal) y el panic
//! hook antes del mensaje del panic, que así queda visible fuera de la pantalla alternativa.

use std::io;
use std::panic;
use std::sync::Once;
use std::sync::atomic::{AtomicBool, Ordering};

use crossterm::{cursor, execute, terminal};

static RAW: AtomicBool = AtomicBool::new(false);
static ALTERNATE: AtomicBool = AtomicBool::new(false);
static CURSOR_HIDDEN: AtomicBool = AtomicBool::new(false);

/// Deshace lo aplicado. Los errores se ignoran: si el terminal ya no existe (corte de SSH) no hay
/// nada que restaurar ni otro canal por el que decirlo, y cada paso se intenta igualmente.
pub fn restore() {
    let mut out = io::stdout();
    if CURSOR_HIDDEN.swap(false, Ordering::SeqCst) {
        let _ = execute!(out, cursor::Show);
    }
    if ALTERNATE.swap(false, Ordering::SeqCst) {
        let _ = execute!(out, terminal::LeaveAlternateScreen);
    }
    if RAW.swap(false, Ordering::SeqCst) {
        let _ = terminal::disable_raw_mode();
    }
}

/// Mientras vive, el terminal está en modo TUI; al soltarse, se restaura.
pub struct Guard(());

impl Guard {
    pub fn enter() -> io::Result<Guard> {
        install_panic_hook();
        // Desde aquí, cualquier `?` suelta la guarda y deshace lo ya aplicado.
        let guard = Guard(());
        RAW.store(true, Ordering::SeqCst);
        terminal::enable_raw_mode()?;
        fault("after-raw")?;
        ALTERNATE.store(true, Ordering::SeqCst);
        execute!(io::stdout(), terminal::EnterAlternateScreen)?;
        fault("after-alternate")?;
        CURSOR_HIDDEN.store(true, Ordering::SeqCst);
        execute!(io::stdout(), cursor::Hide)?;
        Ok(guard)
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        restore();
    }
}

fn install_panic_hook() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let previous = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            restore();
            previous(info);
        }));
    });
}

/// Fallo provocado para las pruebas de restauración (feature `test-faults`, desactivada por
/// defecto): `DEBTUNE_TEST_FAULT=<punto>-error` devuelve un error y `<punto>-panic` provoca un
/// panic. Sin la feature no hace nada.
#[cfg(feature = "test-faults")]
pub fn fault(point: &str) -> io::Result<()> {
    match std::env::var("DEBTUNE_TEST_FAULT") {
        Ok(v) if v == format!("{point}-error") => {
            Err(io::Error::other(format!("test fault at {point}")))
        }
        Ok(v) if v == format!("{point}-panic") => panic!("test fault at {point}"),
        _ => Ok(()),
    }
}

#[cfg(not(feature = "test-faults"))]
pub fn fault(_point: &str) -> io::Result<()> {
    Ok(())
}
