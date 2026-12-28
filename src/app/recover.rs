//! `debtune recover <id>` (plan de P3, §2.3 y §2.8): la recuperación de una transacción de red,
//! que ejecuta el temporizador transitorio armado en `ARM` a la hora límite. Es interna (no está
//! en la ayuda) e idempotente: decide bajo el bloqueo de DA-06 y sobre lo guardado.
//!
//! - Transacción que no existe (`ARM` no llegó a publicarla) o final: nada.
//! - `awaiting_confirmation` antes de la hora límite (temporizador adelantado): se rearma.
//! - Si no (plazo vencido, o `armed`, `applying`, `verifying` o `rolling_back` de un proceso que
//!   murió): la reversión de red, que termina en un estado final; un conflicto, en `failed`.
//!
//! Sale con error mientras la transacción no llegue a un estado final ni quede rearmada: la
//! unidad del temporizador lo relanza (`Restart=on-failure`).

use std::time::Duration;

use super::apply::{LIVE, error, lock_error, privileged};
use super::{ApplyResult, ErrorResponse};
use crate::adapters::Actions;
use crate::executor::{self, Ctx, Progress};
use crate::fsops::{Mounts, Root};
use crate::lock::{self, LiveLock, LockError};
use crate::model::{ErrorCode, TransactionState};
use crate::state::{Holder, NetworkRecord, Operation, Store, Transaction, TransactionId};

/// Lo que se espera el bloqueo con el plazo vencido antes de mirar quién lo tiene (§2.8). En las
/// pruebas, 1 s: así distinguen esta espera de la que llega hasta la hora límite.
const EXPIRED_WAIT: Duration = if cfg!(test) {
    Duration::from_secs(1)
} else {
    Duration::from_secs(5)
};

/// El prefijo de las unidades del temporizador. Al rearmar, `debtune-recover-<id>-<ms>`, con la
/// hora de `CLOCK_MONOTONIC`: la anterior es la que ejecuta este `recover`, y el nombre no depende
/// de haber guardado cuál se armó.
pub use crate::executor::TIMER_PREFIX;

/// Lo que hizo `recover`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recovered {
    /// Nada que hacer, con el motivo.
    Nothing(String),
    /// La transacción espera confirmación y no ha vencido: otro temporizador para lo que falta.
    Rearmed { unit: String, after_ms: u64 },
    /// La reversión, con su resultado.
    Reverted(Box<ApplyResult>),
}

/// La transacción `id` tal como está guardada, leída sin el bloqueo (solo lee): `None` si no se
/// publicó.
fn peek(root: &Root, id: &TransactionId) -> Result<Option<Transaction>, ErrorResponse> {
    let damaged = |e: crate::state::StateError| {
        error(
            None,
            format!("the state in /var/lib/debtune is damaged: {e}"),
        )
    };
    let Some(store) = Store::open_existing(root).map_err(damaged)? else {
        return Ok(None);
    };
    if !store.transactions().map_err(damaged)?.contains(id) {
        return Ok(None);
    }
    store.load(id).map(Some).map_err(damaged)
}

/// Lo que falta hasta la hora límite; `None` si ha vencido o es de otro arranque (la
/// recuperación de arranque ya revirtió o lo hará).
fn remaining(actions: &dyn Actions, net: &NetworkRecord) -> Result<Option<u64>, ErrorResponse> {
    let clock = |e: String| error(None, format!("cannot read the clock of the deadline: {e}"));
    if actions.boot_id().map_err(clock)? != net.boot_id {
        return Ok(None);
    }
    let now = actions.now_mono().map_err(clock)?;
    Ok(net.deadline_mono.checked_sub(now).filter(|left| *left > 0))
}

/// Toma el bloqueo como pide §2.8: antes de la hora límite, quien lo tenga es el `apply` de esta
/// transacción, que acaba antes de `ARM` + 60 s, así que se espera hasta la hora límite; vencida,
/// 5 s más, y después, si el titular anotado es su `apply` o su `confirm` y lo tiene ahora, se le
/// manda `SIGKILL`, que también acaba con uno detenido con `SIGSTOP`, y se vuelve a esperar. Si no
/// se puede saber quién es, error: systemd vuelve a ejecutar `recover`. `None` si, mientras
/// esperaba, la transacción llegó a un estado final o desapareció: no hay nada que hacer.
fn take_lock(
    root: &Root,
    actions: &dyn Actions,
    id: &TransactionId,
    net: &NetworkRecord,
) -> Result<Option<LiveLock>, ErrorResponse> {
    let wait = |limit: Duration| match lock::acquire_wait(root, Some(limit)) {
        Ok(lock) => Ok(Some(lock)),
        Err(LockError::Held) => Ok(None),
        Err(e) => Err(lock_error(e)),
    };
    if let Some(left) = remaining(actions, net)? {
        if let Some(lock) = wait(Duration::from_millis(left))? {
            return Ok(Some(lock));
        }
    }
    if let Some(lock) = wait(EXPIRED_WAIT)? {
        return Ok(Some(lock));
    }
    // Se relee lo guardado: si entretanto llegó a un estado final, no hay a quién parar (quien
    // la cerró puede seguir vivo mostrando el resultado). Y el titular, que
    // `confirm` anota al tomar el bloqueo.
    let Some(tx) = peek(root, id)? else {
        return Ok(None);
    };
    if tx.is_final() {
        return Ok(None);
    }
    let holder = tx.network.and_then(|n| n.holder);
    let not_ours = |what: String| {
        error(
            Some(ErrorCode::TargetLocked),
            format!(
                "transaction {id} is past its deadline and the lock is held by {what}: recover \
                 runs again"
            ),
        )
    };
    match holder {
        Some(Holder {
            pid,
            starttime,
            boot_id,
            operation: op @ (Operation::Apply | Operation::Confirm),
        }) => {
            // Solo el de este arranque: tras un reinicio, otro proceso puede tener el mismo `pid`
            // y el mismo `starttime`.
            let boot = actions
                .boot_id()
                .map_err(|e| error(None, format!("cannot read the boot id: {e}")))?;
            if boot != boot_id {
                return Err(not_ours(format!(
                    "a process of this boot, and its {} process was of an earlier one",
                    operation(op)
                )));
            }
            // Y solo si es quien lo tiene ahora: uno anotado que ya lo soltó puede seguir vivo
            // con otro proceso con el bloqueo.
            let holders = lock::holders(root)
                .map_err(|e| error(None, format!("cannot tell who holds the lock: {e}")))?;
            if !holders.contains(&pid) {
                return Err(not_ours(format!(
                    "a process that is not its {} process {pid}",
                    operation(op)
                )));
            }
            // Lo mismo otra vez con él parado: así no puede soltar el bloqueo ni cerrar la
            // transacción entre la comprobación y el `SIGKILL`.
            let still = || -> Result<bool, String> {
                let pending = peek(root, id)
                    .map_err(|e| e.error.message)?
                    .is_some_and(|tx| !tx.is_final());
                Ok(pending && lock::holders(root)?.contains(&pid))
            };
            let killed = actions.kill_holder(pid, starttime, &still).map_err(|e| {
                error(
                    None,
                    format!(
                        "cannot stop the {} process {pid} of transaction {id}: {e}",
                        operation(op)
                    ),
                )
            })?;
            match wait(EXPIRED_WAIT)? {
                Some(lock) => Ok(Some(lock)),
                // Parado, ya no lo tenía o la había cerrado: nada que hacer si es final.
                None if !killed && peek(root, id)?.is_none_or(|tx| tx.is_final()) => Ok(None),
                None if killed => Err(not_ours(format!(
                    "another process after stopping its {} process {pid}",
                    operation(op)
                ))),
                None => Err(not_ours(
                    "a process that is not its apply or confirm".to_owned(),
                )),
            }
        }
        _ => Err(not_ours(
            "a process that is not its apply or confirm".to_owned(),
        )),
    }
}

fn operation(op: Operation) -> &'static str {
    match op {
        Operation::Apply => "apply",
        Operation::Confirm => "confirm",
        Operation::Recover => "recover",
    }
}

/// `recover <id>` sobre `root`, sin comprobar root (las pruebas usan un árbol temporal).
pub fn recover_at(
    root: Root,
    actions: &dyn Actions,
    mounts: Mounts,
    id: &str,
) -> Result<Recovered, ErrorResponse> {
    let Some(id) = TransactionId::parse(id) else {
        return Err(error(
            Some(ErrorCode::Unsupported),
            format!("{id:?} is not a transaction id"),
        ));
    };
    let nothing = |why: &str| Ok(Recovered::Nothing(format!("transaction {id} {why}")));
    let Some(seen) = peek(&root, &id)? else {
        return nothing("was not published: nothing was applied");
    };
    if seen.is_final() {
        return nothing("already has a final state");
    }
    let Some(net) = &seen.network else {
        return Err(error(
            Some(ErrorCode::Unsupported),
            format!("transaction {id} has no network changes: use debtune rollback {id}"),
        ));
    };
    let Some(lock) = take_lock(&root, actions, &id, net)? else {
        return nothing("reached a final state while recover waited for the lock");
    };
    let store =
        Store::open(&root).map_err(|e| error(None, format!("cannot open the state: {e}")))?;
    let warnings = executor::clean(&root, &store)
        .map_err(|e| error(None, format!("cannot clean up the state: {e}")))?;
    let damaged = |e: crate::state::StateError| {
        error(
            None,
            format!("the state in /var/lib/debtune is damaged: {e}"),
        )
    };
    store.sync_index().map_err(damaged)?;
    // Lo que decide es lo guardado bajo el bloqueo.
    let mut tx = store.load(&id).map_err(damaged)?;
    if tx.is_final() {
        return nothing("already has a final state");
    }
    let Some(net) = tx.network.clone() else {
        return Err(damaged(crate::state::StateError::Corrupt {
            path: format!("transactions/{id}").into(),
            reason: "it lost its network record".to_owned(),
        }));
    };
    let left = remaining(actions, &net)?;
    let why = match (tx.state(), left) {
        (Some(TransactionState::AwaitingConfirmation), Some(after_ms)) => {
            let now = actions
                .now_mono()
                .map_err(|e| error(None, format!("cannot read the clock: {e}")))?;
            let unit = format!("{TIMER_PREFIX}{id}-{now}");
            actions
                .arm_timer(&unit, after_ms, id.as_str())
                .map_err(|e| {
                    error(
                        Some(ErrorCode::RollbackUnavailable),
                        format!("cannot arm the recovery of transaction {id} again: {e}"),
                    )
                })?;
            if let Some(n) = tx.network.as_mut() {
                n.timer = Some(unit.clone());
            }
            // Sin guardarlo, el temporizador nuevo igual encuentra la transacción y decide; solo
            // el estado final pararía el anterior, que ya corrió.
            let _ = store.save(&tx);
            return Ok(Recovered::Rearmed { unit, after_ms });
        }
        (Some(TransactionState::AwaitingConfirmation), None) => {
            "its deadline passed without debtune confirm".to_owned()
        }
        (state, _) => format!(
            "the process applying it stopped in {}",
            state.map_or("an unknown state", TransactionState::as_str)
        ),
    };
    let me = crate::procfs::this_process().map_err(|e| error(None, e))?;
    let boot_id = actions
        .boot_id()
        .map_err(|e| error(None, format!("cannot read the boot id: {e}")))?;
    if let Some(n) = tx.network.as_mut() {
        n.holder = Some(Holder {
            pid: me.0,
            starttime: me.1,
            boot_id,
            operation: Operation::Recover,
        });
    }
    // El titular es informativo: sin guardarlo, la reversión sigue.
    let _ = store.save(&tx);
    let no_progress = |_: Progress<'_>| {};
    let ctx = Ctx {
        root: &root,
        store: &store,
        actions,
        mounts: &mounts,
        progress: &no_progress,
        lock: Some(&lock),
    };
    let run = executor::recover(&ctx, tx, &why)
        .map_err(|cut| error(None, format!("interrupted at {}", cut.0)))?;
    Ok(Recovered::Reverted(Box::new(ApplyResult::from_run(
        run,
        "config.recover",
        warnings,
    ))))
}

/// Lo que hizo `recover --boot` o `--verify`: qué pasó con cada transacción y si ya no queda nada
/// por hacer (si no, sale con error y su unidad lo relanza).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootRecovery {
    pub lines: Vec<String>,
    pub done: bool,
}

/// Los gestores de red que `recover --boot` no adelanta.
const MANAGERS: [&str; 2] = ["systemd-networkd.service", "NetworkManager.service"];
/// Los `ActiveState` de un gestor en marcha o arrancando.
const RUNNING: [&str; 4] = ["active", "activating", "reloading", "deactivating"];
/// Lo que se espera el bloqueo al arrancar: nadie más escribe aún.
const BOOT_WAIT: Duration = Duration::from_secs(30);

/// El bloqueo, el estado limpio y las transacciones de red sin estado final, para `--boot` y
/// `--verify`.
fn pending(root: &Root) -> Result<(LiveLock, Store, Vec<String>, Vec<Transaction>), ErrorResponse> {
    let lock = lock::acquire_wait(root, Some(BOOT_WAIT)).map_err(lock_error)?;
    let store =
        Store::open(root).map_err(|e| error(None, format!("cannot open the state: {e}")))?;
    let warnings = executor::clean(root, &store)
        .map_err(|e| error(None, format!("cannot clean up the state: {e}")))?;
    let damaged = |e: crate::state::StateError| {
        error(
            None,
            format!("the state in /var/lib/debtune is damaged: {e}"),
        )
    };
    store.sync_index().map_err(damaged)?;
    let network = store
        .unfinished()
        .map_err(damaged)?
        .into_iter()
        .filter(|t| t.network.is_some())
        .collect();
    Ok((lock, store, warnings, network))
}

/// `recover --boot` sobre `root` (plan de P3, §2.8, D17): antes de los gestores de red, restaura
/// los ficheros de cada transacción de red sin estado final, sin reactivar. Si un gestor ya está
/// en marcha o arrancando (un reintento que llega tarde), no toca nada: restaurar con él leyendo
/// podría dejarle ver una tanda sí y otra no; la reversión por tandas la hace `--verify`.
///
pub fn recover_boot_at(
    root: Root,
    actions: &dyn Actions,
    mounts: Mounts,
) -> Result<BootRecovery, ErrorResponse> {
    for unit in MANAGERS {
        let state = actions
            .unit_state(unit)
            .map_err(|e| error(None, format!("cannot tell whether {unit} runs: {e}")))?;
        if RUNNING.contains(&state.as_str()) {
            return Ok(BootRecovery {
                lines: vec![format!(
                    "{unit} is {state}: debtune recover --verify rolls back what is unfinished"
                )],
                done: true,
            });
        }
    }
    let (lock, store, mut lines, network) = pending(&root)?;
    let no_progress = |_: Progress<'_>| {};
    let ctx = Ctx {
        root: &root,
        store: &store,
        actions,
        mounts: &mounts,
        progress: &no_progress,
        lock: Some(&lock),
    };
    let mut done = true;
    for tx in network {
        let id = tx.transaction_id.clone();
        match executor::restore_at_boot(&ctx, tx) {
            Ok(Ok(())) => lines.push(format!("restored the network files of transaction {id}")),
            Ok(Err(why)) => {
                done = false;
                lines.push(format!("transaction {id}: {why}"));
            }
            Err(cut) => return Err(error(None, format!("interrupted at {}", cut.0))),
        }
    }
    Ok(BootRecovery { lines, done })
}

/// `recover --verify` sobre `root` (plan de P3, §2.8, D17): con los gestores ya en marcha, la
/// reversión completa por tandas de cada transacción de red sin estado final, que la cierra en
/// `rolled_back`, `failed` o `unknown` tras verificar lo efectivo.
pub fn recover_verify_at(
    root: Root,
    actions: &dyn Actions,
    mounts: Mounts,
) -> Result<(BootRecovery, Vec<ApplyResult>), ErrorResponse> {
    let (lock, store, warnings, network) = pending(&root)?;
    let no_progress = |_: Progress<'_>| {};
    let ctx = Ctx {
        root: &root,
        store: &store,
        actions,
        mounts: &mounts,
        progress: &no_progress,
        lock: Some(&lock),
    };
    let mut results = Vec::new();
    for tx in network {
        let run = executor::recover(&ctx, tx, "the system restarted before it was confirmed")
            .map_err(|cut| error(None, format!("interrupted at {}", cut.0)))?;
        results.push(ApplyResult::from_run(run, "config.recover", Vec::new()));
    }
    let done = results.iter().all(|r| crate::state::is_final(r.state));
    Ok((
        BootRecovery {
            lines: warnings,
            done,
        },
        results,
    ))
}

/// `debtune recover --boot` en el sistema vivo.
pub fn recover_boot() -> Result<BootRecovery, ErrorResponse> {
    privileged()?;
    let root = Root::live()
        .map_err(|e| error(None, format!("cannot open the root of the target: {e}")))?;
    recover_boot_at(root, &LIVE, Mounts::read())
}

/// `debtune recover --verify` en el sistema vivo.
pub fn recover_verify() -> Result<(BootRecovery, Vec<ApplyResult>), ErrorResponse> {
    privileged()?;
    let root = Root::live()
        .map_err(|e| error(None, format!("cannot open the root of the target: {e}")))?;
    recover_verify_at(root, &LIVE, Mounts::read())
}

/// `debtune recover <id>` en el sistema vivo.
pub fn recover(id: &str) -> Result<Recovered, ErrorResponse> {
    privileged()?;
    let root = Root::live()
        .map_err(|e| error(None, format!("cannot open the root of the target: {e}")))?;
    recover_at(root, &LIVE, Mounts::read(), id)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{Recovered, TIMER_PREFIX, recover_at};
    use crate::adapters::hostname::tests::no_mounts;
    use crate::executor::tests::Sys;
    use crate::executor::tests::network::{AWAITING, SimNet, before, network_tx, sim_applied};
    use crate::fsops::tests::TempRoot;
    use crate::lock::tests::holder;
    use crate::model::{ErrorCode, TransactionState};
    use crate::state::{Holder, Operation, Store, TransactionId};

    fn with_net(t: &TempRoot, net: SimNet) -> Sys {
        let sys = Sys::new(t, "old");
        *sys.net.borrow_mut() = Some(net);
        sys
    }

    fn run(t: &TempRoot, sys: &Sys, id: &TransactionId) -> Recovered {
        recover_at(t.root(), sys, no_mounts(), id.as_str())
            .unwrap_or_else(|e| panic!("{}", e.error.message))
    }

    fn reverted(r: Recovered) -> TransactionState {
        match r {
            Recovered::Reverted(result) => {
                assert_eq!(result.operation, "config.recover");
                result.state
            }
            other => panic!("no revirtió: {other:?}"),
        }
    }

    fn saved(t: &TempRoot, id: &TransactionId) -> crate::state::Transaction {
        Store::open(&t.root()).unwrap().load(id).unwrap()
    }

    #[test]
    fn before_its_deadline_a_waiting_transaction_is_armed_again() {
        let (t, id) = network_tx("recover-rearm", &AWAITING, true);
        let sys = with_net(&t, sim_applied());
        sys.clock.set(1_000_000 + 30_000);
        let r = run(&t, &sys, &id);
        let unit = format!("{TIMER_PREFIX}{id}-1030000");
        assert_eq!(
            r,
            Recovered::Rearmed {
                unit: unit.clone(),
                after_ms: 150_000
            }
        );
        assert_eq!(sys.calls(), [format!("systemd-run {unit} 150000 {id}")]);
        let tx = saved(&t, &id);
        assert_eq!(tx.state(), Some(TransactionState::AwaitingConfirmation));
        assert_eq!(tx.network.unwrap().timer, Some(unit));
    }

    #[test]
    fn after_its_deadline_or_after_a_reboot_it_is_rolled_back() {
        let (t, id) = network_tx("recover-expired", &AWAITING, true);
        let sys = with_net(&t, sim_applied());
        sys.clock.set(1_000_000 + 180_000);
        assert_eq!(reverted(run(&t, &sys, &id)), TransactionState::RolledBack);
        let tx = saved(&t, &id);
        assert_eq!(
            tx.outcome.unwrap().error.as_deref(),
            Some("its deadline passed without debtune confirm")
        );
        assert_eq!(
            tx.network.unwrap().holder.map(|h| h.operation),
            Some(Operation::Recover)
        );
        // Idempotente: ya es final.
        assert!(matches!(run(&t, &sys, &id), Recovered::Nothing(_)));

        // Otro arranque: el plazo de `CLOCK_MONOTONIC` no vale y ha vencido.
        let (t, id) = network_tx("recover-reboot", &AWAITING, true);
        let sys = with_net(&t, sim_applied());
        *sys.boot.borrow_mut() = "boot-b".to_owned();
        assert_eq!(reverted(run(&t, &sys, &id)), TransactionState::RolledBack);
    }

    #[test]
    fn an_apply_that_died_is_rolled_back_before_the_deadline() {
        let (t, id) = network_tx("recover-dead-apply", &[TransactionState::Applying], true);
        let sys = with_net(&t, sim_applied());
        assert_eq!(reverted(run(&t, &sys, &id)), TransactionState::RolledBack);
        let tx = saved(&t, &id);
        assert_eq!(
            tx.outcome.unwrap().error.as_deref(),
            Some("the process applying it stopped in applying")
        );
    }

    #[test]
    fn what_is_not_a_published_network_transaction_is_left_alone() {
        let (t, _) = network_tx("recover-unknown", &AWAITING, true);
        let sys = with_net(&t, sim_applied());
        let other = TransactionId::parse("20201105T093012Z-0001").unwrap();
        assert!(matches!(run(&t, &sys, &other), Recovered::Nothing(_)));
        let bad = recover_at(t.root(), &sys, no_mounts(), "x").map(|_| ());
        assert_eq!(
            bad.map_err(|e| e.error.code),
            Err(Some(ErrorCode::Unsupported))
        );
        assert!(sys.calls().is_empty());
    }

    #[test]
    fn before_the_deadline_it_waits_for_the_apply_that_holds_the_lock() {
        let (t, id) = network_tx("recover-waits", &AWAITING, true);
        let sys = with_net(&t, SimNet::new(before()));
        let mut child = holder(&t);
        let start = Instant::now();
        // Lo suelta después de la espera del plazo vencido: solo se consigue esperando hasta la
        // hora límite.
        let killer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(1500));
            child.kill().unwrap();
            child.wait().unwrap();
        });
        let r = run(&t, &sys, &id);
        killer.join().unwrap();
        assert!(start.elapsed() >= Duration::from_millis(1500));
        // Al soltarlo, decide sobre lo guardado: espera confirmación y no ha vencido.
        assert!(matches!(r, Recovered::Rearmed { .. }), "{r:?}");
    }

    #[test]
    fn after_the_deadline_it_kills_a_stopped_apply_of_its_transaction() {
        let (t, id) = network_tx("recover-kills", &AWAITING, true);
        let sys = with_net(&t, sim_applied());
        sys.clock.set(1_000_000 + 180_000);
        let mut child = holder(&t);
        let pid = child.id() as i32;
        let starttime = crate::procfs::stat(pid).unwrap().starttime;
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(pid),
            nix::sys::signal::Signal::SIGSTOP,
        )
        .unwrap();
        let store = Store::open(&t.root()).unwrap();
        let mut tx = store.load(&id).unwrap();
        tx.network.as_mut().unwrap().holder = Some(Holder {
            pid,
            starttime,
            boot_id: "boot-a".to_owned(),
            operation: Operation::Apply,
        });
        store.save(&tx).unwrap();
        assert_eq!(reverted(run(&t, &sys, &id)), TransactionState::RolledBack);
        assert!(sys.calls().contains(&format!("kill {pid}")));
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));
    }

    /// Anota `pid` como el `apply` titular de la transacción, en el arranque `boot`.
    fn record_holder(t: &TempRoot, id: &TransactionId, pid: i32, boot: &str) {
        let store = Store::open(&t.root()).unwrap();
        let mut tx = store.load(id).unwrap();
        tx.network.as_mut().unwrap().holder = Some(Holder {
            pid,
            starttime: crate::procfs::stat(pid).unwrap().starttime,
            boot_id: boot.to_owned(),
            operation: Operation::Apply,
        });
        store.save(&tx).unwrap();
    }

    fn sleeper() -> std::process::Child {
        std::process::Command::new("/usr/bin/sleep")
            .arg("30")
            .stdin(std::process::Stdio::null())
            .spawn()
            .unwrap()
    }

    #[test]
    fn a_holder_of_an_earlier_boot_is_not_killed() {
        let (t, id) = network_tx("recover-old-boot", &AWAITING, true);
        let sys = with_net(&t, sim_applied());
        sys.clock.set(1_000_000 + 180_000);
        let mut child = holder(&t);
        // Mismo `pid` y `starttime`, pero anotado en otro arranque: es otro proceso.
        record_holder(&t, &id, child.id() as i32, "boot-old");
        let r = recover_at(t.root(), &sys, no_mounts(), id.as_str()).map(|_| ());
        assert_eq!(
            r.map_err(|e| e.error.code),
            Err(Some(ErrorCode::TargetLocked))
        );
        assert!(!sys.calls().iter().any(|c| c.starts_with("kill")));
        assert_eq!(child.try_wait().unwrap(), None, "lo mató");
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn a_recorded_holder_that_no_longer_holds_the_lock_is_not_killed() {
        let (t, id) = network_tx("recover-old-holder", &AWAITING, true);
        let sys = with_net(&t, sim_applied());
        sys.clock.set(1_000_000 + 180_000);
        // El `apply` anotado sigue vivo (mostrando su resultado), pero el bloqueo es de otro.
        let mut shown = sleeper();
        record_holder(&t, &id, shown.id() as i32, "boot-a");
        let mut other = holder(&t);
        let r = recover_at(t.root(), &sys, no_mounts(), id.as_str()).map(|_| ());
        assert_eq!(
            r.map_err(|e| e.error.code),
            Err(Some(ErrorCode::TargetLocked))
        );
        assert!(!sys.calls().iter().any(|c| c.starts_with("kill")));
        assert_eq!(shown.try_wait().unwrap(), None, "lo mató");
        for c in [&mut shown, &mut other] {
            c.kill().unwrap();
            c.wait().unwrap();
        }
    }

    #[test]
    fn a_transaction_closed_while_recover_waits_needs_nothing() {
        let (t, id) = network_tx("recover-closed", &AWAITING, true);
        let sys = with_net(&t, sim_applied());
        sys.clock.set(1_000_000 + 180_000);
        let mut shown = sleeper();
        record_holder(&t, &id, shown.id() as i32, "boot-a");
        let mut other = holder(&t);
        // Otro proceso la cierra mientras `recover` espera el bloqueo: después de leerla sin
        // cerrar y antes de releerla al vencer la espera. Se cierra cuando `recover` lee la hora
        // para esperar, en su hilo: desde otro hilo con un retraso, un guardado lento llegaba
        // después de la espera y la prueba fallaba.
        let path = t.path().to_owned();
        let closer_id = id.clone();
        *sys.on_mono.borrow_mut() = Some(Box::new(move || {
            let root = crate::fsops::Root::open(&path, nix::unistd::geteuid()).unwrap();
            let store = Store::open(&root).unwrap();
            let mut tx = store.load(&closer_id).unwrap();
            store
                .transition(&mut tx, TransactionState::Committed)
                .unwrap();
        }));
        let r = run(&t, &sys, &id);
        assert!(sys.on_mono.borrow().is_none(), "recover no leyó la hora");
        assert_eq!(
            r,
            Recovered::Nothing(format!(
                "transaction {id} reached a final state while recover waited for the lock"
            ))
        );
        assert!(sys.calls().is_empty(), "{:?}", sys.calls());
        assert_eq!(shown.try_wait().unwrap(), None, "lo mató");
        for c in [&mut shown, &mut other] {
            c.kill().unwrap();
            c.wait().unwrap();
        }
    }

    #[test]
    fn at_boot_with_the_managers_stopped_the_files_are_restored_and_verify_rolls_back() {
        use crate::executor::tests::network::{LAN, LAN_BEFORE, WAN, WAN_BEFORE, file};
        let (t, id) = network_tx("recover-boot", &AWAITING, true);
        let sys = with_net(&t, sim_applied());
        // Otro arranque: el temporizador ya no existe.
        *sys.boot.borrow_mut() = "boot-b".to_owned();
        let r = super::recover_boot_at(t.root(), &sys, no_mounts()).unwrap();
        assert!(r.done, "{:?}", r.lines);
        assert_eq!(file(&t, WAN), WAN_BEFORE);
        assert_eq!(file(&t, LAN), LAN_BEFORE);
        assert!(!sys.calls().iter().any(|c| c.starts_with("networkctl")));
        assert_eq!(saved(&t, &id).state(), Some(TransactionState::RollingBack));
        let (r, results) = super::recover_verify_at(t.root(), &sys, no_mounts()).unwrap();
        assert!(r.done);
        assert_eq!(
            results.iter().map(|r| r.state).collect::<Vec<_>>(),
            [TransactionState::RolledBack]
        );
        // El temporizador de otro arranque ya no existe: no se intenta parar.
        assert!(
            !sys.calls().iter().any(|c| c.starts_with("systemctl stop")),
            "{:?}",
            sys.calls()
        );
        assert!(!Store::open(&t.root()).unwrap().network_pending().unwrap());
        // Ya no queda nada: las dos salen bien sin hacer nada.
        assert!(
            super::recover_boot_at(t.root(), &sys, no_mounts())
                .unwrap()
                .done
        );
        assert!(
            super::recover_verify_at(t.root(), &sys, no_mounts())
                .unwrap()
                .1
                .is_empty()
        );
    }

    #[test]
    fn at_boot_with_a_manager_already_running_nothing_is_touched() {
        use crate::executor::tests::network::{WAN, WAN_AFTER, file};
        let (t, id) = network_tx("recover-boot-late", &AWAITING, true);
        let sys = with_net(&t, sim_applied());
        sys.units.borrow_mut().insert(
            "systemd-networkd.service".to_owned(),
            "activating".to_owned(),
        );
        let r = super::recover_boot_at(t.root(), &sys, no_mounts()).unwrap();
        assert!(r.done);
        assert!(r.lines[0].contains("recover --verify"), "{:?}", r.lines);
        assert_eq!(file(&t, WAN), WAN_AFTER);
        assert_eq!(
            saved(&t, &id).state(),
            Some(TransactionState::AwaitingConfirmation)
        );
    }

    #[test]
    fn verify_ends_each_network_transaction_in_a_final_state() {
        // Lo efectivo no se puede leer: `unknown`, que también es final.
        let (t, _) = network_tx("recover-verify-unknown", &AWAITING, true);
        let mut net = sim_applied();
        net.unreadable = Some("ip failed".to_owned());
        let sys = with_net(&t, net);
        let (r, results) = super::recover_verify_at(t.root(), &sys, no_mounts()).unwrap();
        assert!(r.done);
        assert_eq!(results[0].state, TransactionState::Unknown);
        // Una activación que falla: `failed`.
        let (t, _) = network_tx("recover-verify-failed", &AWAITING, true);
        let mut net = sim_applied();
        net.fail = Some("reload".to_owned());
        let sys = with_net(&t, net);
        let (r, results) = super::recover_verify_at(t.root(), &sys, no_mounts()).unwrap();
        assert!(r.done);
        assert_eq!(results[0].state, TransactionState::Failed);
    }

    #[test]
    fn after_the_deadline_a_holder_that_is_not_its_apply_is_not_killed() {
        let (t, id) = network_tx("recover-not-ours", &AWAITING, true);
        let sys = with_net(&t, sim_applied());
        sys.clock.set(1_000_000 + 180_000);
        let mut child = holder(&t);
        let r = recover_at(t.root(), &sys, no_mounts(), id.as_str()).map(|_| ());
        assert_eq!(
            r.map_err(|e| e.error.code),
            Err(Some(ErrorCode::TargetLocked))
        );
        assert_eq!(child.try_wait().unwrap(), None, "lo mató");
        child.kill().unwrap();
        child.wait().unwrap();
        let tx = saved(&t, &id);
        assert_eq!(tx.state(), Some(TransactionState::AwaitingConfirmation));
    }
}
