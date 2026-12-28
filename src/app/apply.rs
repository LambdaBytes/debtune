//! `config.apply` y `config.rollback` (glosario §5; plan de P2, §2.4 y §2.9).
//!
//! `apply` se abre en una `ApplySession` (el bloqueo, la limpieza y el plan mostrado, pasos 3 y 4)
//! y se ejecuta con el `plan_id` que se autorizó (pasos 6 a 9). La CLI pide la autorización entre
//! los dos; la TUI (P2-5) usará la misma sesión. `rollback` recupera la transacción interrumpida
//! que reserva el target (DA-06).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::plan::{complete, confirm_within, with_network};
use super::query::{off_platform, systemd_running};
use super::{ErrorDetail, ErrorResponse, RecipeSource};
use crate::adapters::{Actions, FieldId, LiveEffects};
use crate::executor::{self, ArmError, Ctx, Run};
use crate::fsops::{Mounts, Root};
use crate::inventory::Sources;
use crate::lock::{self, LiveLock, LockError};
use crate::model::recipe::{self, Recipe};
use crate::model::{API_VERSION, ErrorCode, PlanStatus, TransactionState};
use crate::planner::{self, Completed, Input, NetworkEdit, Plan, Planned};
use crate::state::{Change, Conflict, FieldResult, Store, Transaction, TransactionId};

pub use crate::executor::Progress;

#[cfg(test)]
mod tests;

/// Caducidad de un plan mostrado (DA-08, decisión D6): 15 minutos, provisional.
pub const PLAN_TTL: Duration = Duration::from_secs(15 * 60);

/// La pregunta de la autorización: solo `apply` exacto autoriza (01 §6).
pub const APPLY_PROMPT: &str = "Type apply to authorize this plan: ";

/// Aviso de `apply` sin systemd como init (decisión D8; plan de P2, §2.10): `apply` no se bloquea
/// por `read_only`, pero solo está probado con systemd en ejecución.
pub const NO_SYSTEMD: &str = "this system does not run systemd: apply is only proven with systemd \
                              running, and the capabilities stay read_only here";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyRequest {
    pub recipe: RecipeSource,
    /// Campos cuya deriva se resuelve (DA-03).
    pub resolve_drift: Vec<String>,
    /// Completar la receta con lo gestionado que no declara, bajo el bloqueo (plan de P2,
    /// §2.11). La TUI lo pide; la CLI no.
    #[serde(default)]
    pub keep_managed: bool,
    /// El plazo para confirmar un cambio de red, en segundos (`--confirm-within`, plan de P3,
    /// §2.8); sin él, el de omisión.
    #[serde(default)]
    pub confirm_within: Option<u32>,
    /// Lo que el usuario cambió en la red en la TUI (plan de P3, §2.11): la sección `network` se
    /// arma bajo el bloqueo (`with_network`). La CLI no lo usa.
    #[serde(default)]
    pub network_edits: Vec<NetworkEdit>,
}

/// El resultado de `apply` o `rollback` (03 D3), construido siempre desde la transacción guardada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyResult {
    pub api_version: u32,
    /// `config.apply`, `config.rollback`, `config.confirm` o `config.recover`.
    pub operation: String,
    pub transaction_id: String,
    pub state: TransactionState,
    /// Efectos hechos (o, en `rollback`, restaurados).
    pub changed: usize,
    /// Cierto solo en `committed`.
    pub verified: bool,
    pub rollback: RollbackInfo,
    pub warnings: Vec<String>,
    pub reboot_required: bool,
    pub fields: Vec<FieldOutcome>,
    pub conflicts: Vec<Conflict>,
    /// En `awaiting_confirmation`, la hora límite (UTC) para `debtune confirm` desde una sesión
    /// nueva; si no, `None` (plan de P3, §2.8).
    pub deadline: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackInfo {
    /// Si hubo reversión.
    pub needed: bool,
    /// Si la transacción todavía se puede revertir con `debtune rollback`: en la v1, falso en todo
    /// estado final (DA-06).
    pub available: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldOutcome {
    pub field: String,
    pub change: Change,
    pub result: Option<FieldResult>,
}

impl ApplyResult {
    pub(super) fn from_run(run: Run, operation: &str, mut warnings: Vec<String>) -> ApplyResult {
        let tx = run.transaction;
        warnings.extend(run.warnings);
        let state = tx.state().unwrap_or(TransactionState::Unknown);
        let rolled = tx
            .history
            .iter()
            .any(|h| h.state == TransactionState::RollingBack);
        let changed = tx
            .effects
            .iter()
            .filter(|e| {
                use crate::state::EffectStatus;
                match operation {
                    "config.rollback" | "config.recover" => e.status == EffectStatus::Restored,
                    _ => e.status == EffectStatus::Done,
                }
            })
            .count();
        let outcome = tx.outcome.clone().unwrap_or_default();
        if let Some(error) = &outcome.error {
            warnings.push(error.clone());
        }
        ApplyResult {
            api_version: API_VERSION,
            operation: operation.to_owned(),
            transaction_id: tx.transaction_id.to_string(),
            state,
            changed,
            verified: state == TransactionState::Committed,
            rollback: RollbackInfo {
                needed: rolled,
                available: !tx.is_final(),
            },
            warnings,
            reboot_required: false,
            fields: tx
                .fields
                .iter()
                .map(|f| FieldOutcome {
                    field: f.field.clone(),
                    change: f.change,
                    result: f.result,
                })
                .collect(),
            conflicts: outcome.conflicts,
            deadline: tx
                .network
                .as_ref()
                .filter(|_| state == TransactionState::AwaitingConfirmation)
                .map(|n| n.deadline.clone()),
        }
    }
}

pub(super) fn error(code: Option<ErrorCode>, message: String) -> ErrorResponse {
    ErrorResponse::new(ErrorDetail {
        code,
        message,
        path: None,
        line: None,
        column: None,
    })
}

pub(super) fn lock_error(e: LockError) -> ErrorResponse {
    match e {
        LockError::Held => error(
            Some(ErrorCode::TargetLocked),
            "another DebTune process holds the lock of the target".to_owned(),
        ),
        other => error(None, other.to_string()),
    }
}

/// Un `apply` abierto (§2.9, pasos 3 y 4): el bloqueo tomado, el estado limpio y el plan calculado.
/// Mientras exista, ningún otro DebTune escribe en el target.
pub struct ApplySession<'a> {
    root: Root,
    store: Store,
    _lock: LiveLock,
    actions: &'a dyn Actions,
    mounts: Mounts,
    recipe: Recipe,
    bytes: Vec<u8>,
    fields: Vec<FieldId>,
    keep_managed: bool,
    confirm_within: u32,
    /// Lo que la sección de red de la TUI tomó de lo configurado y los destinos decididos, para el
    /// recálculo de `execute` (plan de P3, §2.11).
    completed: BTreeMap<String, Completed>,
    planned: Planned,
    id: TransactionId,
    shown: Instant,
    warnings: Vec<String>,
}

/// Lo que da abrir `apply`: una sesión que autorizar, o un plan sin transacción (`blocked` o
/// `no_changes`) y los avisos de la limpieza.
pub enum Opened<'a> {
    Session(Box<ApplySession<'a>>),
    Plan {
        plan: Box<Plan>,
        warnings: Vec<String>,
    },
}

fn resolve_fields(names: &[String]) -> Result<Vec<FieldId>, ErrorResponse> {
    names
        .iter()
        .map(|f| {
            FieldId::parse(f).ok_or_else(|| {
                error(
                    None,
                    format!(
                        "{f:?} is not a field: use one of {}, or network.interfaces.<id>.<field>",
                        super::FIELDS.join(", ")
                    ),
                )
            })
        })
        .collect()
}

impl<'a> ApplySession<'a> {
    /// Pasos 3 y 4 de §2.9 sobre `root`, sin comprobar root ni TTY (`apply_open` lo hace en el
    /// sistema vivo; las pruebas usan un árbol temporal con su uid).
    pub fn open_at(
        root: Root,
        actions: &'a dyn Actions,
        mounts: Mounts,
        request: &ApplyRequest,
    ) -> Result<Opened<'a>, ErrorResponse> {
        let mut fields = resolve_fields(&request.resolve_drift)?;
        let confirm_within = confirm_within(request.confirm_within)?;
        let bytes = request.recipe.bytes()?;
        let recipe = recipe::parse(&bytes)?;
        let lock = lock::acquire(&root).map_err(lock_error)?;
        let store =
            Store::open(&root).map_err(|e| error(None, format!("cannot open the state: {e}")))?;
        // Una transacción de paquetes cuyo trabajador murió se cierra aquí, antes de planificar.
        super::upgrade::reconcile(&root, &store, actions.effects().tools())?;
        // Y una de servicios cuya orden ya no tiene nada en systemd (plan de P4, P4-4).
        super::services::reconcile(&store, &super::services::LiveSystem::bare(&root))?;
        let mut warnings = executor::clean(&root, &store)
            .map_err(|e| error(None, format!("cannot clean up the state: {e}")))?;
        let managed = store.sync_index().map_err(|e| {
            error(
                None,
                format!("the state in /var/lib/debtune is damaged: {e}"),
            )
        })?;
        // Bajo el bloqueo y con el índice al día: nadie puede gestionar otro campo entre esta
        // lectura y la transacción (plan de P2, §2.11).
        let (recipe, bytes) = if request.keep_managed {
            complete(recipe, &managed)?
        } else {
            (recipe, bytes)
        };
        // La sección de red de la TUI, igual: bajo el bloqueo y con el índice al día (plan de P3,
        // §2.11, decisión 2).
        let (recipe, bytes, completed) = with_network(
            &root,
            actions.effects(),
            Some(&managed),
            (recipe, bytes),
            request.keep_managed,
            &request.network_edits,
            &mut fields,
        )?;
        let planned = planner::plan(&Input {
            root: &root,
            effects: actions.effects(),
            mounts: &mounts,
            recipe: &recipe,
            recipe_bytes: &bytes,
            resolve_drift: &fields,
            keep_managed: request.keep_managed,
            confirm_within,
            completed: &completed,
            state: None,
        });
        if planned.plan.status != PlanStatus::Planned {
            return Ok(Opened::Plan {
                plan: Box::new(planned.plan),
                warnings,
            });
        }
        let id = store
            .next_id()
            .map_err(|e| error(None, format!("cannot choose a transaction id: {e}")))?;
        match systemd_running(&root) {
            Ok(true) => {}
            Ok(false) => warnings.push(NO_SYSTEMD.to_owned()),
            Err(e) => warnings.push(format!(
                "cannot tell whether this system runs systemd ({e}): apply is only proven with \
                 systemd running"
            )),
        }
        Ok(Opened::Session(Box::new(ApplySession {
            root,
            store,
            _lock: lock,
            actions,
            mounts,
            recipe,
            bytes,
            fields,
            keep_managed: request.keep_managed,
            confirm_within,
            completed,
            planned,
            id,
            shown: Instant::now(),
            warnings,
        })))
    }

    pub fn plan(&self) -> &Plan {
        &self.planned.plan
    }

    /// El `transaction_id` que tendrá (bajo el bloqueo nadie más crea uno).
    pub fn transaction_id(&self) -> &str {
        self.id.as_str()
    }

    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// No se autorizó (decisión D7): bloqueo previo, no se ha cambiado nada. Suelta el bloqueo.
    pub fn decline(self) -> ErrorResponse {
        error(
            Some(ErrorCode::ApprovalRequired),
            "not authorized: nothing was changed".to_owned(),
        )
    }

    /// Envejece el plan mostrado (pruebas de la caducidad).
    #[cfg(test)]
    pub(crate) fn age(&mut self, by: Duration) {
        if let Some(earlier) = self.shown.checked_sub(by) {
            self.shown = earlier;
        }
    }

    /// Pasos 6 a 9 de §2.9 con el `plan_id` que se autorizó: caducidad, recálculo, `ARM`,
    /// `APPLY`, `VERIFY` y el estado final, o la reversión.
    pub fn execute(
        self,
        authorized: &str,
        progress: &dyn Fn(Progress<'_>),
    ) -> Result<ApplyResult, ErrorResponse> {
        let stale = |why: String| error(Some(ErrorCode::PlanStale), why);
        // Desde antes de `ARM`, que publica la transacción (§2.9).
        let _signals = executor::Signals::block();
        if authorized != self.planned.plan.plan_id {
            return Err(stale(
                "the authorized plan is not the plan shown".to_owned(),
            ));
        }
        if self.shown.elapsed() > PLAN_TTL {
            return Err(stale(format!(
                "expired: more than {} minutes since the plan was shown",
                PLAN_TTL.as_secs() / 60
            )));
        }
        let again = planner::plan(&Input {
            root: &self.root,
            effects: self.actions.effects(),
            mounts: &self.mounts,
            recipe: &self.recipe,
            recipe_bytes: &self.bytes,
            resolve_drift: &self.fields,
            keep_managed: self.keep_managed,
            confirm_within: self.confirm_within,
            completed: &self.completed,
            state: None,
        });
        if again.plan.plan_id != authorized {
            return Err(stale(
                "the system or its sources changed since the plan was shown".to_owned(),
            ));
        }
        if again.plan.status != PlanStatus::Planned {
            let first = again.plan.blocked.first();
            return Err(error(
                first.and_then(|c| c.code),
                first.map_or_else(
                    || "the plan is no longer applicable".to_owned(),
                    |c| c.message.clone(),
                ),
            ));
        }
        let ctx = Ctx {
            root: &self.root,
            store: &self.store,
            actions: self.actions,
            mounts: &self.mounts,
            progress,
            lock: Some(&self._lock),
        };
        let tx = executor::arm(&ctx, self.id.clone(), &again).map_err(|e| match e {
            ArmError::Stale(m) => stale(m),
            ArmError::NoSpace(m) => error(Some(ErrorCode::RollbackUnavailable), m),
            ArmError::Failed(m) => error(None, m),
        })?;
        let run = executor::execute(&ctx, tx, &again)
            .map_err(|cut| error(None, format!("interrupted at {}", cut.0)))?;
        Ok(ApplyResult::from_run(run, "config.apply", self.warnings))
    }
}

/// `debtune rollback ID` sobre `root` (§2.9), sin comprobar root.
pub fn rollback_at(
    root: Root,
    actions: &dyn Actions,
    mounts: Mounts,
    id: &str,
) -> Result<ApplyResult, ErrorResponse> {
    let unsupported = |message: String| error(Some(ErrorCode::Unsupported), message);
    let only = "only the interrupted transaction that reserves the target can be rolled back";
    let Some(id) = TransactionId::parse(id) else {
        return Err(unsupported(format!("{id:?} is not a transaction id")));
    };
    let lock = lock::acquire(&root).map_err(lock_error)?;
    let store = Store::open_existing(&root)
        .map_err(|e| error(None, format!("cannot open the state: {e}")))?
        .ok_or_else(|| unsupported(format!("transaction {id} does not exist; {only}")))?;
    let warnings = executor::clean(&root, &store)
        .map_err(|e| error(None, format!("cannot clean up the state: {e}")))?;
    store.sync_index().map_err(|e| {
        error(
            None,
            format!("the state in /var/lib/debtune is damaged: {e}"),
        )
    })?;
    let unfinished: Vec<Transaction> = store.unfinished().map_err(|e| {
        error(
            None,
            format!("the state in /var/lib/debtune is damaged: {e}"),
        )
    })?;
    let Some(tx) = unfinished.into_iter().find(|t| t.transaction_id == id) else {
        return Err(if store.transactions().is_ok_and(|ids| ids.contains(&id)) {
            unsupported(format!(
                "transaction {id} already has a final state; {only}"
            ))
        } else {
            unsupported(format!("transaction {id} does not exist; {only}"))
        });
    };
    // Los paquetes no se revierten (glosario:152): la cierra el siguiente cambio que escriba.
    if tx.packages.is_some() {
        return Err(unsupported(format!(
            "transaction {id} changes packages, which cannot be rolled back; the next change made \
             with sudo debtune checks dpkg and closes it (see debtune status)"
        )));
    }
    // Ni los servicios (plan de P4-4): sin final, systemd puede tener aún su job.
    if tx.service.is_some() {
        return Err(unsupported(format!(
            "transaction {id} acts on a service, which DebTune does not undo; the next change made \
             with sudo debtune closes it once systemd has no job for it (see debtune status)"
        )));
    }
    let no_progress = |_: Progress<'_>| {};
    let ctx = Ctx {
        root: &root,
        store: &store,
        actions,
        mounts: &mounts,
        progress: &no_progress,
        lock: Some(&lock),
    };
    match executor::rollback(&ctx, tx) {
        Ok(Ok(run)) => Ok(ApplyResult::from_run(run, "config.rollback", warnings)),
        Ok(Err(blocked)) => {
            let objects: Vec<String> = blocked
                .conflicts
                .iter()
                .map(|c| format!("{} ({})", c.object, c.reason))
                .collect();
            Err(error(
                Some(ErrorCode::DriftConflict),
                format!(
                    "another actor changed {}: nothing was touched; leave each one as it was \
                     before or as DebTune left it, and repeat",
                    objects.join(", ")
                ),
            ))
        }
        Err(cut) => Err(error(None, format!("interrupted at {}", cut.0))),
    }
}

/// Bloquea SIGINT, SIGTERM y SIGHUP mientras viva (§2.9): quien autoriza una transacción la
/// mantiene hasta haber mostrado su resultado.
pub fn hold_signals() -> executor::Signals {
    executor::Signals::block()
}

/// Las acciones del sistema vivo.
pub(super) static LIVE: LiveEffects = LiveEffects;

pub(super) fn privileged() -> Result<(), ErrorResponse> {
    if nix::unistd::geteuid().is_root() {
        Ok(())
    } else {
        Err(error(
            Some(ErrorCode::PrivilegeRequired),
            "changing the system needs root: run it with sudo".to_owned(),
        ))
    }
}

/// Dónde lee la persona el plan, las preguntas y el progreso de una orden que autoriza (DA-08):
/// stdout, o stderr con `--json`, que deja stdout solo para el documento.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Stdout,
    Stderr,
}

/// Un terminal en stdin, donde se escribe la autorización, y en `screen`, donde se lee el plan.
pub(super) fn interactive(what: &str, screen: Screen) -> Result<(), ErrorResponse> {
    use nix::fcntl::{FcntlArg, OFlag, fcntl};
    let tty = |fd| nix::unistd::isatty(fd).unwrap_or(false);
    // Un terminal abierto solo para leer pasa `isatty`, y la `std` da por escrito lo que falla con
    // EBADF en stdout y stderr: el plan no se vería.
    let writable = |fd| {
        fcntl(fd, FcntlArg::F_GETFL)
            .is_ok_and(|fl| OFlag::from_bits_truncate(fl) & OFlag::O_ACCMODE != OFlag::O_RDONLY)
    };
    let (fd, name, json) = match screen {
        Screen::Stdout => (1, "stdout", ""),
        Screen::Stderr => (2, "stderr", " (with --json, stdout is only for the result)"),
    };
    if tty(0) && tty(fd) && writable(fd) {
        return Ok(());
    }
    Err(error(
        Some(ErrorCode::ApprovalRequired),
        format!(
            "{what} needs a terminal on stdin and on {name}, where it shows the plan and asks \
             for the authorization{json} (DA-08): nothing was changed"
        ),
    ))
}

/// Solo en Debian 13 empieza un cambio (glosario, DA-01): antes del lock y del estado, para que
/// fuera no se escriba nada. `confirm`, `rollback` y la recuperación no pasan por aquí.
pub(super) fn on_platform(sources: &Sources<'_>) -> Result<(), ErrorResponse> {
    match off_platform(sources) {
        None => Ok(()),
        Some(why) => Err(error(
            Some(ErrorCode::Unsupported),
            format!("{why}: nothing was changed"),
        )),
    }
}

/// `apply` en el sistema vivo: root, TTY (paso 2 de §2.9) y plataforma, y después `open_at`.
pub fn apply_open(
    request: &ApplyRequest,
    screen: Screen,
) -> Result<Opened<'static>, ErrorResponse> {
    // Paso 1: la receta, antes que los privilegios (una receta inválida es exit 3).
    resolve_fields(&request.resolve_drift)?;
    recipe::parse(&request.recipe.bytes()?)?;
    privileged()?;
    interactive("apply", screen)?;
    on_platform(&Sources::live())?;
    let root = Root::live()
        .map_err(|e| error(None, format!("cannot open the root of the target: {e}")))?;
    ApplySession::open_at(root, &LIVE, Mounts::read(), request)
}

/// `debtune rollback ID` en el sistema vivo.
pub fn rollback(id: &str) -> Result<ApplyResult, ErrorResponse> {
    privileged()?;
    let root = Root::live()
        .map_err(|e| error(None, format!("cannot open the root of the target: {e}")))?;
    rollback_at(root, &LIVE, Mounts::read(), id)
}
