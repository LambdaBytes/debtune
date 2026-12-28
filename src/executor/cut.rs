//! Puntos de corte del executor (plan de P2, §2.9): dónde se simula que DebTune muere a mitad de
//! una transacción, para probar la recuperación.
//!
//! En las pruebas unitarias, `arm_at` programa un punto en el hilo actual y `at` devuelve `Cut`
//! al llegar, que sale del executor sin limpiar nada (como al morir). En los builds con la feature
//! `test-faults` (la batería en VM de P3-3c, plan de P3, §2.8):
//!
//! - `DEBTUNE_TEST_CUT=<punto>` hace `std::process::abort()` en ese punto; con
//!   `DEBTUNE_TEST_CUT_TIMES=<fichero>`, solo mientras el número del fichero sea mayor que 0, que
//!   baja antes de abortar (un proceso que muere N veces y después no);
//! - `DEBTUNE_TEST_PAUSE=<punto>` para el proceso con `SIGSTOP` en ese punto, con lo que tenga
//!   tomado (un `apply` colgado con el bloqueo);
//! - `DEBTUNE_TEST_HOLD=<punto>` espera en ese punto a que exista `DEBTUNE_TEST_HOLD_FILE` (una
//!   barrera que ordena dos procesos).
//!
//! En un build normal, `at` no hace nada.

use std::fmt;

/// Un punto del executor; `usize` es el índice del efecto.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Point {
    AfterPublish,
    BeforeEffect(usize),
    AfterEffect(usize),
    AfterDone(usize),
    BeforeVerify,
    BeforeFinal,
    AfterFinal,
    BeforeIndex,
    BeforeRestore(usize),
    AfterRestore(usize),
    AfterRestored(usize),
    /// Antes de reactivar la tanda de red `usize` de la reversión (0, la primera).
    BeforeReactivate(usize),
    /// Antes de reactivar la tanda de red `usize` de `APPLY` (0, la primera).
    BeforeActivate(usize),
    /// Antes de guardar `awaiting_confirmation`.
    BeforeAwait,
    /// Antes y después de la carga de un perfil de Netplan (plan de P3, §2.10), con el índice de su
    /// YAML.
    BeforeLoad(usize),
    AfterLoad(usize),
}

impl fmt::Display for Point {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Point::AfterPublish => f.write_str("after-publish"),
            Point::BeforeEffect(i) => write!(f, "before-effect-{i}"),
            Point::AfterEffect(i) => write!(f, "after-effect-{i}"),
            Point::AfterDone(i) => write!(f, "after-done-{i}"),
            Point::BeforeVerify => f.write_str("before-verify"),
            Point::BeforeFinal => f.write_str("before-final"),
            Point::AfterFinal => f.write_str("after-final"),
            Point::BeforeIndex => f.write_str("before-index"),
            Point::BeforeRestore(i) => write!(f, "before-restore-{i}"),
            Point::AfterRestore(i) => write!(f, "after-restore-{i}"),
            Point::AfterRestored(i) => write!(f, "after-restored-{i}"),
            Point::BeforeReactivate(b) => write!(f, "before-reactivate-{b}"),
            Point::BeforeActivate(b) => write!(f, "before-activate-{b}"),
            Point::BeforeAwait => f.write_str("before-await"),
            Point::BeforeLoad(i) => write!(f, "before-load-{i}"),
            Point::AfterLoad(i) => write!(f, "after-load-{i}"),
        }
    }
}

/// El executor se cortó en `Point`, sin limpiar nada.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cut(pub Point);

#[cfg(test)]
thread_local! {
    static ARMED: std::cell::Cell<Option<Point>> = const { std::cell::Cell::new(None) };
}

/// Programa un corte en `point` para el hilo actual (`None`: ninguno).
#[cfg(test)]
pub(crate) fn arm_at(point: Option<Point>) {
    ARMED.with(|a| a.set(point));
}

#[cfg(test)]
pub(crate) fn at(point: Point) -> Result<(), Cut> {
    ARMED.with(|a| {
        if a.get() == Some(point) {
            a.set(None);
            Err(Cut(point))
        } else {
            Ok(())
        }
    })
}

/// Lo que queda de un contador de cortes: un entero, con o sin salto de línea.
#[cfg(any(test, feature = "test-faults"))]
fn remaining(text: &str) -> Option<u32> {
    text.trim().parse().ok()
}

/// Si el corte de `DEBTUNE_TEST_CUT` actúa esta vez: siempre sin contador; con él, si queda
/// alguno, que se descuenta (con `fsync`, porque el proceso aborta justo después). Un contador
/// que no se lee también corta: así se ve el error de la prueba.
#[cfg(all(not(test), feature = "test-faults"))]
fn take(counter: Option<std::ffi::OsString>) -> bool {
    use std::io::Write;
    let Some(path) = counter else {
        return true;
    };
    let Some(left) = std::fs::read_to_string(&path)
        .ok()
        .and_then(|t| remaining(&t))
    else {
        return true;
    };
    if left == 0 {
        return false;
    }
    if let Ok(mut f) = std::fs::File::create(&path) {
        let _ = writeln!(f, "{}", left - 1);
        let _ = f.sync_all();
    }
    true
}

#[cfg(all(not(test), feature = "test-faults"))]
pub(crate) fn at(point: Point) -> Result<(), Cut> {
    let name = point.to_string();
    let here = |var: &str| std::env::var(var).is_ok_and(|v| v == name);
    if here("DEBTUNE_TEST_HOLD") {
        if let Some(file) = std::env::var_os("DEBTUNE_TEST_HOLD_FILE") {
            while !std::path::Path::new(&file).exists() {
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        }
    }
    if here("DEBTUNE_TEST_PAUSE") {
        let _ = nix::sys::signal::raise(nix::sys::signal::Signal::SIGSTOP);
    }
    if here("DEBTUNE_TEST_CUT") && take(std::env::var_os("DEBTUNE_TEST_CUT_TIMES")) {
        std::process::abort();
    }
    Ok(())
}

#[cfg(all(not(test), not(feature = "test-faults")))]
#[inline(always)]
pub(crate) fn at(_point: Point) -> Result<(), Cut> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::remaining;

    #[test]
    fn a_cut_counter_is_a_number_of_times_left() {
        assert_eq!(remaining("5\n"), Some(5));
        assert_eq!(remaining("0"), Some(0));
        assert_eq!(remaining("-1"), None);
        assert_eq!(remaining("x"), None);
    }
}
