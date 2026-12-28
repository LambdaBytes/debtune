//! Fallos provocados en las llamadas al sistema de `fsops`, solo en los tests unitarios.
//!
//! Cada envoltorio de `fsops` llama a `hit` con su operación antes de la llamada real. Un test
//! cuenta cuántas llamadas de cada operación hace un procedimiento (`count`) y después hace
//! fallar la n-ésima (`fail_nth`) para comprobar que el procedimiento deja el sistema como debe.
//! El estado es por hilo, así que los tests no se pisan entre sí.

use std::cell::RefCell;
use std::collections::HashMap;

use nix::errno::Errno;

pub(crate) use super::Op;

#[derive(Default)]
struct Plan {
    counts: HashMap<Op, u32>,
    fail: Option<(Op, u32, Errno)>,
}

thread_local! {
    static PLAN: RefCell<Plan> = RefCell::new(Plan::default());
}

/// Empieza a contar desde cero, sin fallos programados.
pub(crate) fn reset() {
    PLAN.with(|p| *p.borrow_mut() = Plan::default());
}

/// La llamada número `n` (desde 1) de `op` falla con `errno`; las demás siguen.
pub(crate) fn fail_nth(op: Op, n: u32, errno: Errno) {
    PLAN.with(|p| {
        let mut p = p.borrow_mut();
        p.counts.clear();
        p.fail = Some((op, n, errno));
    });
}

/// Llamadas de `op` desde el último `reset` o `fail_nth`.
pub(crate) fn count(op: Op) -> u32 {
    PLAN.with(|p| p.borrow().counts.get(&op).copied().unwrap_or(0))
}

pub(super) fn hit(op: Op) -> Result<(), Errno> {
    PLAN.with(|p| {
        let mut p = p.borrow_mut();
        let n = {
            let c = p.counts.entry(op).or_insert(0);
            *c += 1;
            *c
        };
        match p.fail {
            Some((f, at, errno)) if f == op && at == n => Err(errno),
            _ => Ok(()),
        }
    })
}
