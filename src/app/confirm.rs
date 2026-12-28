//! `config.confirm`, `debtune confirm <id>` (glosario §5 y DA-02; plan de P3, §2.3 y §2.8): da por
//! bueno un cambio de red en `awaiting_confirmation` desde una sesión nueva, antes de su hora
//! límite. Decide bajo el bloqueo de DA-06 y sobre lo guardado, como `recover`, y guarda
//! `committed` antes de desarmar el temporizador.
//!
//! Condiciones de acceso (§2.8): con el mismo `boot_id` y antes de la hora límite en
//! `CLOCK_MONOTONIC`; desde una conexión de `sshd` que empezó después de que terminara `APPLY` y,
//! si el cambio afectaba al acceso remoto, que entra por una dirección de una interfaz cambiada; o
//! desde una consola local. Lo que no se puede leer no vale: la recuperación revierte.

use std::net::IpAddr;

use super::apply::{LIVE, error, lock_error, privileged};
use super::{ApplyResult, ErrorResponse};
use crate::adapters::Actions;
use crate::executor::{self, Ctx, Progress};
use crate::fsops::{Mounts, Root};
use crate::lock;
use crate::model::{ErrorCode, TransactionState, Verification};
use crate::procfs::Session;
use crate::state::{
    Check, CheckResult, Holder, NetworkRecord, Operation, Stage, Store, Transaction, TransactionId,
};

/// Cómo confirmar un cambio de red en espera (plan de P3, §2.8), con las condiciones de acceso de
/// `refusal`: desde una sesión nueva, que entre por una interfaz cambiada si el cambio afecta al
/// acceso remoto, o desde la consola. Lo comparten la CLI y la TUI (plan de P3, §2.11).
pub fn confirm_instruction(id: &str, deadline: &str) -> String {
    format!(
        "run sudo debtune confirm {id} before {deadline} from a new SSH connection (through a \
         changed interface if the change affects remote access) or from the local console; if \
         not, the change is rolled back then"
    )
}

/// Por qué la sesión no puede confirmar, o `None` si puede.
fn refusal(actions: &dyn Actions, net: &NetworkRecord) -> Option<String> {
    let session = match actions.session() {
        Ok(s) => s,
        Err(why) => return Some(format!("the session that confirms cannot be told: {why}")),
    };
    let (started, local) = match session {
        Session::Console => return None,
        Session::Ssh { started_ms, local } => (started_ms, local),
    };
    let Some(applied) = net.applied_boot else {
        return Some("when APPLY finished is not recorded".to_owned());
    };
    // Una conexión multiplexada sobre una anterior da la hora de su maestra (P3-0, §1.5).
    if started <= applied {
        return Some(
            "this SSH connection started before the change was applied: open a new one (ssh -o \
             ControlPath=none …) and confirm from it"
                .to_owned(),
        );
    }
    if !net.remote {
        return None;
    }
    let changed: Vec<IpAddr> = match actions.network().and_then(|s| s.effective) {
        Ok(effective) => net
            .interfaces
            .iter()
            .filter_map(|i| effective.links.get(&i.name))
            .flat_map(|l| l.addresses.iter().map(|a| IpAddr::V4(a.address)))
            .collect(),
        Err(e) => {
            return Some(format!(
                "the addresses of the changed interfaces cannot be read: {e}"
            ));
        }
    };
    if changed.contains(&local) {
        None
    } else {
        let names: Vec<&str> = net.interfaces.iter().map(|i| i.name.as_str()).collect();
        Some(format!(
            "this SSH connection enters through {local}, not through {}, which the change \
             affects: confirm from a connection to one of their addresses",
            names.join(", ")
        ))
    }
}

/// `confirm <id>` sobre `root`, sin comprobar root (las pruebas usan un árbol temporal).
pub fn confirm_at(
    root: Root,
    actions: &dyn Actions,
    mounts: Mounts,
    id: &str,
) -> Result<ApplyResult, ErrorResponse> {
    let unsupported = |message: String| error(Some(ErrorCode::Unsupported), message);
    let Some(id) = TransactionId::parse(id) else {
        return Err(unsupported(format!("{id:?} is not a transaction id")));
    };
    let lock = lock::acquire(&root).map_err(lock_error)?;
    let only = "only a network transaction awaiting confirmation can be confirmed";
    let damaged = |e: crate::state::StateError| {
        error(
            None,
            format!("the state in /var/lib/debtune is damaged: {e}"),
        )
    };
    let store = Store::open_existing(&root)
        .map_err(|e| error(None, format!("cannot open the state: {e}")))?
        .ok_or_else(|| unsupported(format!("transaction {id} does not exist; {only}")))?;
    let warnings = executor::clean(&root, &store)
        .map_err(|e| error(None, format!("cannot clean up the state: {e}")))?;
    store.sync_index().map_err(damaged)?;
    if !store.transactions().map_err(damaged)?.contains(&id) {
        return Err(unsupported(format!(
            "transaction {id} does not exist; {only}"
        )));
    }
    let mut tx: Transaction = store.load(&id).map_err(damaged)?;
    let Some(net) = tx.network.clone() else {
        return Err(unsupported(format!(
            "transaction {id} has no network changes; {only}"
        )));
    };
    if tx.state() != Some(TransactionState::AwaitingConfirmation) {
        let state = tx.state().map_or("unknown", TransactionState::as_str);
        return Err(unsupported(format!("transaction {id} is {state}; {only}")));
    }
    let clock = |e: String| error(None, format!("cannot read the clock of the deadline: {e}"));
    let boot = actions.boot_id().map_err(clock)?;
    // El titular, para que `recover` pueda pararlo si se queda colgado tras la hora límite.
    let (pid, starttime) = crate::procfs::this_process().map_err(|e| error(None, e))?;
    if let Some(n) = tx.network.as_mut() {
        n.holder = Some(Holder {
            pid,
            starttime,
            boot_id: boot.clone(),
            operation: Operation::Confirm,
        });
    }
    store.save(&tx).map_err(|e| {
        error(
            None,
            format!("cannot record that transaction {id} is being confirmed: {e}"),
        )
    })?;
    let refused = |why: String| {
        error(
            Some(ErrorCode::ApprovalRequired),
            format!("transaction {id} cannot be confirmed: {why}"),
        )
    };
    // Otro arranque: la recuperación de arranque ya revirtió o lo hará.
    let expired = boot != net.boot_id || actions.now_mono().map_err(clock)? >= net.deadline_mono;
    if expired {
        return Err(refused(format!(
            "its deadline passed at {}: its recovery rolls it back",
            net.deadline
        )));
    }
    if let Some(why) = refusal(actions, &net) {
        return Err(refused(format!(
            "{why}, before {}; if not, its recovery rolls it back",
            net.deadline
        )));
    }
    // Leer la sesión y la red lleva su tiempo: el plazo se mira otra vez justo antes de guardar
    // `committed`.
    if actions.now_mono().map_err(clock)? >= net.deadline_mono {
        return Err(refused(format!(
            "its deadline passed at {} while the session was checked: its recovery rolls it back",
            net.deadline
        )));
    }
    let checks = net
        .interfaces
        .iter()
        .map(|i| Check {
            field: crate::adapters::FieldId::network(&i.id, crate::adapters::NetKey::MatchName)
                .path(),
            stage: Stage::Apply,
            check: Verification::ManagementConnection,
            result: CheckResult::Passed,
            detail: None,
        })
        .collect();
    let no_progress = |_: Progress<'_>| {};
    let ctx = Ctx {
        root: &root,
        store: &store,
        actions,
        mounts: &mounts,
        progress: &no_progress,
        lock: Some(&lock),
    };
    let run = executor::confirm(&ctx, tx, checks)
        .map_err(|cut| error(None, format!("interrupted at {}", cut.0)))?;
    Ok(ApplyResult::from_run(run, "config.confirm", warnings))
}

/// `debtune confirm <id>` en el sistema vivo.
pub fn confirm(id: &str) -> Result<ApplyResult, ErrorResponse> {
    privileged()?;
    let root = Root::live()
        .map_err(|e| error(None, format!("cannot open the root of the target: {e}")))?;
    confirm_at(root, &LIVE, Mounts::read(), id)
}

#[cfg(test)]
mod tests {
    use super::confirm_at;
    use crate::adapters::hostname::tests::no_mounts;
    use crate::executor::tests::Sys;
    use crate::executor::tests::network::{AWAITING, network_tx, sim_applied};
    use crate::fsops::fault::{self, Op};
    use crate::fsops::tests::TempRoot;
    use crate::lock::tests::holder;
    use crate::model::{ErrorCode, TransactionState, Verification};
    use crate::procfs::Session;
    use crate::state::{CheckResult, Operation, Store, TransactionId};

    fn awaiting(name: &str) -> (TempRoot, TransactionId, Sys) {
        let (t, id) = network_tx(name, &AWAITING, true);
        let sys = Sys::new(&t, "old");
        *sys.net.borrow_mut() = Some(sim_applied());
        (t, id, sys)
    }

    fn code(t: &TempRoot, sys: &Sys, id: &TransactionId) -> Option<ErrorCode> {
        match confirm_at(t.root(), sys, no_mounts(), id.as_str()) {
            Ok(r) => panic!("confirmó: {:?}", r.state),
            Err(e) => e.error.code,
        }
    }

    fn state(t: &TempRoot, id: &TransactionId) -> Option<TransactionState> {
        Store::open(&t.root()).unwrap().load(id).unwrap().state()
    }

    fn ssh(started_ms: u64, local: &str) -> Result<Session, String> {
        Ok(Session::Ssh {
            started_ms,
            local: local.parse().unwrap(),
        })
    }

    #[test]
    fn from_the_console_before_the_deadline_it_commits_and_then_disarms() {
        let (t, id, sys) = awaiting("confirm-console");
        let r = confirm_at(t.root(), &sys, no_mounts(), id.as_str())
            .unwrap_or_else(|e| panic!("{}", e.error.message));
        assert_eq!(r.state, TransactionState::Committed);
        assert_eq!(r.operation, "config.confirm");
        assert!(r.verified);
        assert_eq!(r.deadline, None);
        assert_eq!(
            sys.calls(),
            [format!("systemctl stop debtune-recover-{id}.timer")]
        );
        let store = Store::open(&t.root()).unwrap();
        let tx = store.load(&id).unwrap();
        let management: Vec<CheckResult> = tx
            .outcome
            .as_ref()
            .unwrap()
            .checks
            .iter()
            .filter(|c| c.check == Verification::ManagementConnection)
            .map(|c| c.result)
            .collect();
        assert_eq!(management, [CheckResult::Passed; 2]);
        assert!(!store.network_pending().unwrap());
        assert!(store.unfinished().unwrap().is_empty());
        assert!(!t.exists(&format!("var/lib/debtune/transactions/{id}/reserve")));
    }

    #[test]
    fn a_new_ssh_connection_through_a_changed_interface_confirms() {
        let (t, id, sys) = awaiting("confirm-ssh");
        // `APPLY` terminó a los 5000 ms de `CLOCK_BOOTTIME`; esta conexión empezó después y entra
        // por la dirección de `lan0`.
        *sys.session.borrow_mut() = ssh(6_000, "198.51.100.5");
        let r = confirm_at(t.root(), &sys, no_mounts(), id.as_str())
            .unwrap_or_else(|e| panic!("{}", e.error.message));
        assert_eq!(r.state, TransactionState::Committed);
    }

    #[test]
    fn a_connection_that_is_not_new_or_enters_elsewhere_is_refused_and_the_change_waits() {
        let (t, id, sys) = awaiting("confirm-old");
        *sys.session.borrow_mut() = ssh(4_000, "198.51.100.5");
        assert_eq!(code(&t, &sys, &id), Some(ErrorCode::ApprovalRequired));
        // Por otra dirección, con un cambio que afecta al acceso remoto.
        *sys.session.borrow_mut() = ssh(6_000, "10.9.9.9");
        assert_eq!(code(&t, &sys, &id), Some(ErrorCode::ApprovalRequired));
        // Lo que no se puede leer no vale.
        *sys.session.borrow_mut() = Err("cannot list /proc/1000/fd".to_owned());
        assert_eq!(code(&t, &sys, &id), Some(ErrorCode::ApprovalRequired));
        assert_eq!(state(&t, &id), Some(TransactionState::AwaitingConfirmation));
        assert!(sys.calls().is_empty(), "desarmó: {:?}", sys.calls());
        // `confirm` queda anotado como el titular.
        let tx = Store::open(&t.root()).unwrap().load(&id).unwrap();
        let holder = tx.network.unwrap().holder.unwrap();
        assert_eq!(holder.operation, Operation::Confirm);
        assert_eq!(holder.boot_id, "boot-a");
    }

    #[test]
    fn a_deadline_that_passes_while_the_session_is_checked_is_refused() {
        let (t, id, sys) = awaiting("confirm-slow");
        // Quedan 10 s, y leer las direcciones de las interfaces cambiadas tarda 11.
        sys.clock.set(1_000_000 + 170_000);
        sys.read_ms.set(11_000);
        *sys.session.borrow_mut() = ssh(6_000, "198.51.100.5");
        assert_eq!(code(&t, &sys, &id), Some(ErrorCode::ApprovalRequired));
        assert_eq!(state(&t, &id), Some(TransactionState::AwaitingConfirmation));
        assert!(sys.calls().is_empty(), "{:?}", sys.calls());
    }

    #[test]
    fn after_the_deadline_or_a_reboot_it_is_refused() {
        let (t, id, sys) = awaiting("confirm-late");
        sys.clock.set(1_000_000 + 180_000);
        assert_eq!(code(&t, &sys, &id), Some(ErrorCode::ApprovalRequired));
        let (t, id, sys) = awaiting("confirm-reboot");
        *sys.boot.borrow_mut() = "boot-b".to_owned();
        assert_eq!(code(&t, &sys, &id), Some(ErrorCode::ApprovalRequired));
        assert_eq!(state(&t, &id), Some(TransactionState::AwaitingConfirmation));
    }

    #[test]
    fn it_takes_the_lock_without_waiting_and_only_confirms_what_awaits() {
        let (t, id, sys) = awaiting("confirm-locked");
        let mut child = holder(&t);
        assert_eq!(code(&t, &sys, &id), Some(ErrorCode::TargetLocked));
        child.kill().unwrap();
        child.wait().unwrap();
        let (t, id) = network_tx("confirm-applying", &[TransactionState::Applying], true);
        let sys = Sys::new(&t, "old");
        assert_eq!(code(&t, &sys, &id), Some(ErrorCode::Unsupported));
        let other = TransactionId::parse("20201105T093012Z-0001").unwrap();
        assert_eq!(code(&t, &sys, &other), Some(ErrorCode::Unsupported));
    }

    #[test]
    fn if_committed_cannot_be_saved_the_timer_stays_armed() {
        // Cuántos `rename` hace un `confirm` entero: el penúltimo es el de `committed` (el último,
        // el del índice).
        let (t, id, sys) = awaiting("confirm-count");
        fault::reset();
        confirm_at(t.root(), &sys, no_mounts(), id.as_str()).unwrap();
        let renames = fault::count(Op::Rename);
        let (t, id, sys) = awaiting("confirm-unsaved");
        fault::fail_nth(Op::Rename, renames - 1, nix::errno::Errno::EIO);
        let r = confirm_at(t.root(), &sys, no_mounts(), id.as_str());
        fault::reset();
        let r = r.unwrap_or_else(|e| panic!("{}", e.error.message));
        // Lo guardado manda: sigue esperando, y el temporizador la revertirá si nadie confirma.
        assert_eq!(r.state, TransactionState::AwaitingConfirmation);
        assert_eq!(state(&t, &id), Some(TransactionState::AwaitingConfirmation));
        assert!(
            !sys.calls().iter().any(|c| c.starts_with("systemctl stop")),
            "{:?}",
            sys.calls()
        );
    }
}
