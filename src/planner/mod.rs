//! Planner (plan de P2, §2.1 y §2.8): de la receta, lo observado y el índice del estado, el plan
//! inmutable con sus huellas. No escribe nada: el estado se abre con `Store::open_existing` y el
//! índice se calcula con `index_view`.

mod network;

pub(crate) use network::ambiguous;
pub(crate) use network::complete::route as parse_route;
pub use network::complete::{
    Completed, NetworkEdit, Section as NetworkSection, section as network_section,
};
pub use network::view::{
    BackendNotice, FieldView, InterfaceView, Management, RouteView, view as network_view,
};
pub use network::{
    APPLY_SECONDS, Activation, CONFIRM_DEFAULT, CONFIRM_SECONDS, Expected, ExpectedAddresses,
    ExpectedDefault, NetworkTarget, Recovery,
};
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::path::Path;

use nix::errno::Errno;
use serde::Serialize;

use crate::adapters::{
    Cause, Current, Effects, Field, FieldId, NetKey, NetplanPlanned, PlannedEffect, Proposal,
    hostname, locale, timezone,
};
use crate::fsops::{Identity, Mounts, Root, sha256_hex};
use crate::model::recipe::Recipe;
use crate::model::{
    API_VERSION, ErrorCode, PlanStatus, Precondition, Reversibility, RiskLevel, RiskReason, Target,
    TargetKind, TransactionState, Verification,
};
use crate::state::{
    Attribution, Change, Check, CheckResult, Conflict, Description, Displaced, EffectRecord,
    EffectStatus, FieldRecord, FieldResult, HistoryEntry, Holder, Inode, Listed, MAX_DETAIL,
    MAX_LISTED, MAX_MARKS, MAX_RESIDUES, Managed, ManagerWritten, Mark, MarkKind, NetworkRecord,
    Operation, Outcome, PackagePhase, PlanRecord, Prediction, Previous, RESERVE_BYTES, Residue,
    Role, STATE_VERSION, ServiceAction, ServicePhase, ServiceRecord, Source, Stage, StateError,
    Store, TargetRecord, Transaction, TransactionId, Value, to_json,
};

/// Qué hace un cambio (plan de P2, §2.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// Escribe el deseado.
    Set,
    /// No escribe; registra el actual como último aplicado.
    Adopt,
    /// Saca el campo del índice.
    Unmanage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChangeEntry {
    pub id: FieldId,
    pub kind: ChangeKind,
    pub before: Option<Value>,
    pub before_effective: Option<Value>,
    pub after: Option<Value>,
    pub owned_files: Vec<String>,
    pub reversibility: Reversibility,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EffectEntry {
    pub object: String,
    pub before: Description,
    pub after: Option<Description>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct DriftEntry {
    pub field: FieldId,
    pub desired: Option<Value>,
    pub last_applied: Option<Value>,
    pub current: Option<Value>,
    pub current_effective: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SpaceEntry {
    pub path: String,
    pub required: u64,
    pub available: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Risk {
    pub level: RiskLevel,
    pub reasons: Vec<RiskReason>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Permissions {
    pub requires_root: bool,
    pub requires_explicit_confirmation: bool,
}

/// El plan (03 D2; plan de P2, §2.8): todas las claves siempre presentes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Plan {
    pub api_version: u32,
    pub plan_id: String,
    pub target: Target,
    pub recipe_fingerprint: String,
    pub observed_revision: String,
    pub status: PlanStatus,
    pub blocked: Vec<Cause>,
    pub risk: Risk,
    pub changes: Vec<ChangeEntry>,
    pub effects: Vec<EffectEntry>,
    /// `None` si el estado existe pero no se puede leer (sin root): deriva sin calcular.
    pub drift: Option<Vec<DriftEntry>>,
    pub space: Vec<SpaceEntry>,
    pub preconditions: Vec<Precondition>,
    pub verification: Vec<Verification>,
    pub permissions: Permissions,
    /// Cómo se reactiva cada interfaz cuya configuración cambia (plan de P3, §2.7): vacío sin
    /// cambios de red.
    pub activation: Vec<Activation>,
    /// Los plazos de la reversión automática (plan de P3, §2.8): `None` sin `set` de red.
    pub recovery: Option<Recovery>,
    pub warnings: Vec<String>,
}

/// El plan y, para `apply`, los efectos con lo que escribirían.
pub struct Planned {
    pub plan: Plan,
    pub effects: Vec<PlannedEffect>,
    /// El campo de cada efecto, en el mismo orden que `effects`.
    pub owners: Vec<FieldId>,
    /// Las interfaces de red que cambian sus efectos (plan de P3, §2.8).
    pub network: Vec<NetworkTarget>,
}

/// Una transacción sin estado final: con la hora límite de las que esperan confirmación (plan de
/// P3, §2.8) y la fase de su trabajador si es de paquetes, que no se revierte (plan de P4, P4-3).
type Unfinished = (
    TransactionId,
    Option<TransactionState>,
    Option<String>,
    Option<PackagePhase>,
    Option<ServiceRef>,
);

/// Lo que se sabe del estado del target (plan de P2, §2.8).
pub enum StateView {
    /// No hay `/var/lib/debtune`: ningún campo está gestionado.
    Absent,
    /// Existe pero no se puede abrir (sin root): el plan es informativo.
    Unreadable(String),
    /// Una transacción está dañada: el plan queda bloqueado.
    Damaged(String),
    Ready {
        index: Managed,
        /// Con la hora límite de las que esperan confirmación (plan de P3, §2.8).
        unfinished: Vec<Unfinished>,
    },
}

fn denied(e: &StateError) -> bool {
    matches!(e, StateError::Fs(fs) if matches!(fs.errno(), Some(Errno::EACCES | Errno::EPERM)))
}

fn missing(e: &StateError) -> bool {
    matches!(e, StateError::Fs(fs) if fs.errno() == Some(Errno::ENOENT))
}

/// Por qué un cambio de red no se aplica sin la reversión de arranque armada (DA-02): el motivo
/// del plan, que Networking también da (plan de P3, §2.11).
pub(crate) fn rollback_unavailable(why: &str) -> String {
    format!(
        "the network change cannot be rolled back after a reboot: {why} (see the debtune-recover \
         units)"
    )
}

/// Lee el estado sin escribir nada.
pub fn read_state(root: &Root) -> StateView {
    let store = match Store::open_existing(root) {
        Ok(None) => return StateView::Absent,
        // Sin `/var/lib` tampoco hay estado (un árbol de pruebas o una imagen mínima).
        Err(e) if missing(&e) => return StateView::Absent,
        Ok(Some(store)) => store,
        Err(e) if denied(&e) => return StateView::Unreadable(e.to_string()),
        Err(e) => return StateView::Damaged(e.to_string()),
    };
    let read = store.unfinished().and_then(|unfinished| {
        let index = store.index_view()?;
        Ok((unfinished, index))
    });
    match read {
        Ok((unfinished, index)) => StateView::Ready {
            index,
            unfinished: unfinished
                .into_iter()
                .map(|t| {
                    let state = t.state();
                    let deadline = t
                        .network
                        .filter(|_| state == Some(TransactionState::AwaitingConfirmation))
                        .map(|n| n.deadline);
                    let phase = t.packages.as_ref().map(|p| p.phase);
                    let service = t.service.as_ref().map(ServiceRef::of);
                    (t.transaction_id, state, deadline, phase, service)
                })
                .collect(),
        },
        // Con el almacén ya abierto, una transacción que no se puede leer, también por permisos,
        // es una fuente de verdad ilegible: bloquea (§2.8).
        Err(e) => StateView::Damaged(e.to_string()),
    }
}

/// Lo observado de cada dominio que se usa.
pub struct Observation {
    hostname: Option<hostname::Observed>,
    timezone: Option<timezone::Observed>,
    locale: Option<locale::Observed>,
}

impl Observation {
    /// Observa los dominios de `fields`.
    pub fn of(
        root: &Root,
        effects: &dyn Effects,
        mounts: &Mounts,
        fields: &[Field],
    ) -> Observation {
        Observation {
            hostname: fields
                .contains(&Field::Hostname)
                .then(|| hostname::observe(root, effects, mounts)),
            timezone: fields
                .contains(&Field::Timezone)
                .then(|| timezone::observe(root, mounts)),
            locale: (fields.contains(&Field::LocaleDefault)
                || fields.contains(&Field::LocaleGenerate))
            .then(|| locale::observe(root, effects, mounts)),
        }
    }

    /// El valor actual de un campo; desconocido si su dominio no se observó. En
    /// `system.locale.generate` depende de con qué lista se compara (`reference`, la deseada o la
    /// última aplicada): los de esa lista que están activos y compilados (§2.8).
    pub fn current(&self, field: Field, reference: Option<&Value>) -> Current {
        match field {
            Field::Hostname => self.hostname.as_ref().map(hostname::Observed::current),
            Field::Timezone => self.timezone.as_ref().map(timezone::Observed::current),
            Field::LocaleDefault => self.locale.as_ref().map(locale::Observed::current_default),
            Field::LocaleGenerate => match (&self.locale, reference) {
                (Some(o), Some(Value::List(names))) => Some(Current {
                    value: o.present(names).map(Value::List),
                    effective: None,
                }),
                _ => None,
            },
        }
        .unwrap_or_default()
    }

    /// Lo que no se pudo leer para el valor actual de `field`.
    pub(crate) fn unreadable(&self, field: Field) -> Vec<String> {
        match field {
            Field::Hostname => self.hostname.as_ref().map(hostname::Observed::unreadable),
            Field::Timezone => self.timezone.as_ref().map(timezone::Observed::unreadable),
            Field::LocaleDefault | Field::LocaleGenerate => {
                self.locale.as_ref().map(|l| l.unreadable(field))
            }
        }
        .unwrap_or_default()
    }

    fn described(&self) -> Vec<(String, Description)> {
        let mut out = Vec::new();
        if let Some(h) = &self.hostname {
            out.extend(h.described());
        }
        if let Some(t) = &self.timezone {
            out.extend(t.described());
        }
        if let Some(l) = &self.locale {
            out.extend(l.described());
        }
        out
    }
}

/// El valor que pide la receta para un campo.
pub fn desired(recipe: &Recipe, field: Field) -> Option<Value> {
    let system = recipe.system.as_ref()?;
    match field {
        Field::Hostname => system.hostname.clone().map(Value::Text),
        Field::Timezone => system.timezone.clone().map(Value::Text),
        Field::LocaleDefault => system
            .locale
            .as_ref()
            .and_then(|l| l.default.clone())
            .map(Value::Text),
        Field::LocaleGenerate => {
            system
                .locale
                .as_ref()
                .and_then(|l| l.generate.clone())
                .map(|mut v| {
                    // En el orden de la receta, sin repetidos (§2.8).
                    let mut seen = std::collections::HashSet::new();
                    v.retain(|x| seen.insert(x.clone()));
                    Value::List(v)
                })
        }
    }
}

/// Hay deriva si algún valor actual difiere del último aplicado, o este es desconocido (DA-03).
pub fn drifted(last: Option<&Value>, current: &Current, field: Field) -> bool {
    let Some(last) = last else {
        return true;
    };
    current.value.as_ref() != Some(last)
        || (field == Field::Hostname && current.effective.as_ref() != Some(last))
}

/// `sha256:` y la sha256 del JSON canónico (claves ordenadas, sin espacios) de `value`.
pub(crate) fn digest<T: Serialize>(value: &T) -> String {
    // serde_json ordena las claves de sus mapas (sin la feature `preserve_order`), así que el
    // texto de un `Value` es canónico.
    let text = serde_json::to_value(value)
        .and_then(|v| serde_json::to_string(&v))
        .unwrap_or_default();
    format!("sha256:{}", sha256_hex(text.as_bytes()))
}

/// La propuesta del adaptador de un campo con su valor deseado.
/// `generated` son los locales que la receta pide generar: el predeterminado tiene que estar
/// entre ellos o ya compilado (§2.2).
fn propose(
    field: Field,
    obs: &Observation,
    root: &Root,
    desired: &Value,
    generated: &[String],
) -> Proposal {
    match (field, desired) {
        (Field::Hostname, Value::Text(name)) => obs
            .hostname
            .as_ref()
            .map(|o| hostname::propose(o, root, name))
            .unwrap_or_default(),
        (Field::Timezone, Value::Text(zone)) => obs
            .timezone
            .as_ref()
            .map(|o| timezone::propose(o, root, zone))
            .unwrap_or_default(),
        (Field::LocaleDefault, Value::Text(name)) => obs
            .locale
            .as_ref()
            .map(|o| locale::propose_default(o, root, name, generated))
            .unwrap_or_default(),
        (Field::LocaleGenerate, Value::List(names)) => obs
            .locale
            .as_ref()
            .map(|o| locale::propose_generate(o, root, names))
            .unwrap_or_default(),
        // `desired` da a cada campo su tipo: otra combinación es un error de este módulo.
        _ => Proposal {
            causes: vec![Cause::new(
                None,
                Some(field),
                format!("internal error: {field} has a value of another type"),
            )],
            ..Proposal::default()
        },
    }
}

/// Lo que recibe el planner.
pub struct Input<'a> {
    pub root: &'a Root,
    pub effects: &'a dyn Effects,
    pub mounts: &'a Mounts,
    pub recipe: &'a Recipe,
    pub recipe_bytes: &'a [u8],
    pub resolve_drift: &'a [FieldId],
    /// La receta completada de la TUI (plan de P2, §2.11): lo gestionado de la red que no declara
    /// no deja de gestionarse (plan de P3, §2.8).
    pub keep_managed: bool,
    /// El plazo para confirmar un cambio de red, en segundos, dentro de
    /// `network::CONFIRM_SECONDS` (lo comprueba `app`).
    pub confirm_within: u32,
    /// De la sección `network` que arma `app` con las ediciones de la TUI (plan de P3, §2.11), por
    /// `id`: lo que salió de lo configurado y los destinos de `routes` decididos. Vacío en la CLI.
    pub completed: &'a BTreeMap<String, Completed>,
    /// El estado ya leído con el que `app` completó la receta sin bloqueo (`plan_at`): el plan usa
    /// esa misma lectura, así no mezcla dos estados. `None`: lo lee el planner (bajo el bloqueo de
    /// `apply`, o sin receta que completar).
    pub state: Option<&'a StateView>,
}

/// El orden de los cambios y de los efectos del plan: el de `Field::ALL`, salvo que los locales que
/// se generan van antes que el predeterminado, que así nunca nombra uno sin compilar (plan de P2,
/// §2.9, P2-3b).
const PLAN_ORDER: [Field; 4] = [
    Field::Hostname,
    Field::Timezone,
    Field::LocaleGenerate,
    Field::LocaleDefault,
];

/// Las partes del plan que se autorizan, y solo ellas, entran en `plan_id` (§2.8, 50.4).
#[derive(Serialize)]
struct Authorized<'a> {
    target: &'a Target,
    recipe_fingerprint: &'a str,
    observed_revision: &'a str,
    changes: &'a [ChangeEntry],
    effects: &'a [EffectEntry],
    risk: &'a Risk,
    preconditions: &'a [Precondition],
    verification: &'a [Verification],
    permissions: &'a Permissions,
    activation: &'a [Activation],
    recovery: &'a Option<Recovery>,
}

pub fn plan(input: &Input<'_>) -> Planned {
    let read;
    let state = match input.state {
        Some(state) => state,
        None => {
            read = read_state(input.root);
            &read
        }
    };
    let index = match state {
        StateView::Ready { index, .. } => Some(index.clone()),
        StateView::Absent => Some(Managed::default()),
        StateView::Unreadable(_) | StateView::Damaged(_) => None,
    };
    let declared: Vec<Field> = Field::ALL
        .into_iter()
        .filter(|f| desired(input.recipe, *f).is_some())
        .collect();
    let managed: Vec<Field> = index
        .as_ref()
        .map(|m| {
            Field::ALL
                .into_iter()
                .filter(|f| m.fields.contains_key(f.as_str()))
                .collect()
        })
        .unwrap_or_default();
    let involved: Vec<Field> = Field::ALL
        .into_iter()
        .filter(|f| declared.contains(f) || managed.contains(f))
        .collect();
    let obs = Observation::of(input.root, input.effects, input.mounts, &involved);

    let mut blocked = Vec::new();
    let mut warnings = Vec::new();
    let mut changes = Vec::new();
    let mut planned_effects: Vec<PlannedEffect> = Vec::new();
    let mut owners: Vec<FieldId> = Vec::new();
    let mut sources = Vec::new();
    let mut verification: Vec<Verification> = Vec::new();
    let mut drift: Option<Vec<DriftEntry>> = index.as_ref().map(|_| Vec::new());

    match state {
        StateView::Unreadable(why) => warnings.push(format!(
            "the state in /var/lib/debtune cannot be read ({why}): drift is unknown and this \
             plan is informative; apply recomputes it as root"
        )),
        StateView::Damaged(why) => blocked.push(Cause::new(
            None,
            None,
            format!("the state in /var/lib/debtune is damaged: {why}"),
        )),
        StateView::Ready { unfinished, .. } => {
            for (id, st, deadline, phase, service) in unfinished {
                let st = st.map_or("unknown".to_owned(), |s| s.to_string());
                // Una que espera confirmación se cierra con `debtune confirm` o al vencer.
                let close = match (deadline, phase) {
                    // Los servicios no se deshacen: la cierra el siguiente cambio, sin jobs suyos.
                    _ if service.is_some() => format!(
                        "{}; see debtune status",
                        service
                            .as_ref()
                            .map(ServiceRef::closing)
                            .unwrap_or_default()
                    ),
                    (Some(deadline), _) => format!(
                        "debtune confirm {id} from a new session before {deadline}, or its \
                         recovery rolls it back then"
                    ),
                    // Los paquetes no se revierten: la cierra el siguiente cambio, al acabar su
                    // trabajador.
                    (None, Some(phase)) => {
                        format!(
                            "it changes packages and its worker was {phase}; see debtune status"
                        )
                    }
                    (None, None) => format!("see debtune status and debtune rollback {id}"),
                };
                blocked.push(Cause::new(
                    Some(ErrorCode::TargetLocked),
                    None,
                    format!("transaction {id} is {st} and reserves the target: {close}"),
                ));
            }
        }
        StateView::Absent => {}
    }
    let net = network::plan(&network::Context {
        recipe: input.recipe,
        effects: input.effects,
        root: input.root,
        index: index.as_ref(),
        resolve_drift: input.resolve_drift,
        keep_managed: input.keep_managed,
        completed: input.completed,
        mounts: input.mounts,
    });
    blocked.extend(net.causes);
    warnings.extend(net.warnings);
    // `rollback_armed` (plan de P3, §2.8): sin la reversión de arranque, un cambio de red no se
    // aplica (DA-02).
    if !net.targets.is_empty() {
        if let Some(why) = input.effects.recovery_problem() {
            blocked.push(Cause::new(
                Some(ErrorCode::RollbackUnavailable),
                None,
                rollback_unavailable(&why),
            ));
        }
    }

    for field in PLAN_ORDER {
        let last = index
            .as_ref()
            .and_then(|m| m.fields.get(field.as_str()))
            .map(|f| f.value.clone());
        let Some(want) = desired(input.recipe, field) else {
            // Una clave gestionada que la receta ya no declara deja de gestionarse.
            if let Some(last) = last {
                changes.push(ChangeEntry {
                    id: field.into(),
                    kind: ChangeKind::Unmanage,
                    before: last,
                    before_effective: None,
                    after: None,
                    owned_files: Vec::new(),
                    reversibility: Reversibility::Reversible,
                });
            }
            continue;
        };
        // El actual frente a lo deseado, para el cambio, y frente a lo último aplicado, para la
        // deriva (en `generate` son listas distintas).
        let current = obs.current(field, Some(&want));
        let applied_current = obs.current(field, last.as_ref().and_then(Option::as_ref));
        let generated = match desired(input.recipe, Field::LocaleGenerate) {
            Some(Value::List(names)) => names,
            _ => Vec::new(),
        };
        let proposal = propose(field, &obs, input.root, &want, &generated);
        sources.extend(proposal.sources.iter().cloned());
        warnings.extend(proposal.warnings.iter().cloned());
        // La deriva se calcula y se muestra aunque el adaptador tenga otras causas (57.5).
        let is_drifted = match (&index, &last) {
            (Some(_), Some(last)) => drifted(last.as_ref(), &applied_current, field),
            _ => false,
        };
        if is_drifted {
            if let Some(d) = drift.as_mut() {
                d.push(DriftEntry {
                    field: field.into(),
                    desired: Some(want.clone()),
                    last_applied: last.clone().flatten(),
                    current: applied_current.value.clone(),
                    current_effective: applied_current.effective.clone(),
                });
            }
            if !input.resolve_drift.iter().any(|f| *f == field) {
                blocked.push(Cause::new(
                    Some(ErrorCode::DriftConflict),
                    Some(field),
                    format!(
                        "{field} was changed outside DebTune since it was last applied; \
                         resolve it with --resolve-drift {field}"
                    ),
                ));
                blocked.extend(proposal.causes);
                continue;
            }
        }
        if !proposal.causes.is_empty() {
            blocked.extend(proposal.causes);
            continue;
        }
        // `generate` se compara contra cada lista: si la receta deja de pedir un locale ya
        // aplicado, sin nada que escribir ni deriva, su `adopt` registra la lista nueva; si no, el
        // índice seguiría con el locale que ya no se pide. Ampliarla o reordenarla no.
        let narrowed = match (&last, &want) {
            (Some(Some(Value::List(applied))), Value::List(wanted)) => {
                applied.iter().any(|name| !wanted.contains(name))
            }
            _ => false,
        };
        let kind = if !proposal.effects.is_empty() {
            Some(ChangeKind::Set)
        } else if is_drifted || (index.is_some() && last.is_none()) || narrowed {
            // Deriva resuelta con el deseado igual al actual, o un campo declarado por primera
            // vez que ya coincide (decisión del usuario del 9-11-2026).
            Some(ChangeKind::Adopt)
        } else {
            None
        };
        let Some(kind) = kind else { continue };
        if kind == ChangeKind::Set {
            for v in &proposal.verification {
                if !verification.contains(v) {
                    verification.push(*v);
                }
            }
        }
        let after = match kind {
            ChangeKind::Adopt => current.value.clone(),
            _ => Some(want.clone()),
        };
        changes.push(ChangeEntry {
            id: field.into(),
            kind,
            before: current.value.clone(),
            before_effective: current.effective.clone(),
            after,
            owned_files: proposal.owned_files.clone(),
            reversibility: Reversibility::Reversible,
        });
        owners.extend(proposal.effects.iter().map(|_| FieldId::from(field)));
        planned_effects.extend(proposal.effects);
    }

    for v in net.verification {
        if !verification.contains(&v) {
            verification.push(v);
        }
    }
    verification.sort_by_key(|v| Verification::ALL.iter().position(|a| a == v));
    let hostname_changes = planned_effects
        .iter()
        .any(|e| e.object == hostname::HOSTNAME || e.object == hostname::KERNEL);
    let mut reasons = net.reasons;
    if hostname_changes {
        reasons.push(RiskReason::HostnameChangeAffectsServices);
    }
    reasons.sort_by_key(|r| RiskReason::ALL.iter().position(|a| a == r));
    // Un cambio de red siempre tiene un motivo de red, y es `high` (D14).
    let network_risk = reasons
        .iter()
        .any(|r| *r != RiskReason::HostnameChangeAffectsServices);
    let risk = Risk {
        level: if network_risk {
            RiskLevel::High
        } else {
            RiskLevel::Low
        },
        reasons,
    };
    // Los cambios y efectos de red van después de los de sistema. Los `.network` y keyfiles
    // editados se preparan como los de sistema.
    changes.extend(net.changes);
    planned_effects.extend(net.planned);
    owners.extend(net.owners);
    let network_set = changes
        .iter()
        .any(|c| c.kind == ChangeKind::Set && c.id.system().is_none());
    let recovery = network_set.then_some(Recovery {
        apply_seconds: network::APPLY_SECONDS,
        confirm_seconds: input.confirm_within,
    });
    if let Some(d) = drift.as_mut() {
        d.extend(net.drift);
    }
    let mut effects: Vec<EffectEntry> = planned_effects
        .iter()
        .map(|e| EffectEntry {
            object: e.object.clone(),
            before: e.before.clone(),
            after: e.after.clone(),
        })
        .collect();
    effects.extend(net.effects);
    // Espacio para la transacción y la reversión (§2.2, §2.5), si hay algo que aplicar.
    let space = if changes.is_empty() {
        Vec::new()
    } else {
        if let StateView::Unreadable(_) = state {
            warnings.push(
                "the free space for the state is measured on /var/lib, because \
                 /var/lib/debtune cannot be opened without root"
                    .to_owned(),
            );
        }
        let record = record_size(&changes, &planned_effects, &owners, &net.targets);
        // Lo efectivo de las interfaces no tiene un tope propio: el registro tiene que caber
        // holgado en la reserva, como el mayor de P2 (plan de P3, §2.8).
        if !net.targets.is_empty() && record.saturating_mul(10) > RESERVE_BYTES {
            blocked.push(Cause::new(
                Some(ErrorCode::RollbackUnavailable),
                None,
                format!(
                    "the record of this transaction would take {record} bytes, more than a tenth \
                     of the {RESERVE_BYTES} bytes reserved to roll it back"
                ),
            ));
        }
        match space_needed(input.root, state, record, &planned_effects) {
            Ok(entries) => {
                blocked.extend(space_causes(&entries));
                entries
            }
            Err(cause) => {
                blocked.push(cause);
                Vec::new()
            }
        }
    };
    let status = if !blocked.is_empty() {
        PlanStatus::Blocked
    } else if changes.is_empty() {
        PlanStatus::NoChanges
    } else {
        PlanStatus::Planned
    };
    let target = Target {
        kind: TargetKind::Live,
        root: input.root.path().to_path_buf(),
    };
    let recipe_fingerprint = format!("sha256:{}", sha256_hex(input.recipe_bytes));
    let observed_revision = match &net.observed {
        Some(network) => digest(&(obs.described(), &sources, network)),
        None => digest(&(obs.described(), &sources)),
    };
    let preconditions = Precondition::ALL.to_vec();
    let permissions = Permissions {
        requires_root: true,
        requires_explicit_confirmation: true,
    };
    let plan_id = digest(&Authorized {
        target: &target,
        recipe_fingerprint: &recipe_fingerprint,
        observed_revision: &observed_revision,
        changes: &changes,
        effects: &effects,
        risk: &risk,
        preconditions: &preconditions,
        verification: &verification,
        permissions: &permissions,
        activation: &net.activation,
        recovery: &recovery,
    });
    Planned {
        plan: Plan {
            api_version: API_VERSION,
            plan_id,
            target,
            recipe_fingerprint,
            observed_revision,
            status,
            blocked,
            risk,
            changes,
            effects,
            drift,
            space,
            preconditions,
            verification,
            permissions,
            activation: net.activation,
            recovery,
            warnings,
        },
        effects: planned_effects,
        owners,
        network: net.targets,
    }
}

/// Tamaño de un fichero descrito; 0 si no es un fichero.
fn file_size(d: &Description) -> u64 {
    match d {
        Description::File { size, .. } => *size,
        _ => 0,
    }
}

/// Lo que ocupa un objeto en su directorio: el contenido de un fichero o el destino de un enlace,
/// que en un enlace largo también ocupa un bloque.
fn object_size(d: &Description) -> u64 {
    match d {
        Description::File { size, .. } => *size,
        Description::Symlink { target } => target.len() as u64,
        _ => 0,
    }
}

/// El historial más largo de una transacción de la v1 (el de la prueba de la reserva de `state`).
const LONGEST_HISTORY: [TransactionState; 8] = [
    TransactionState::Armed,
    TransactionState::Applying,
    TransactionState::Verifying,
    TransactionState::RollingBack,
    TransactionState::RolledBack,
    TransactionState::RollingBack,
    TransactionState::Failed,
    TransactionState::Unknown,
];

/// El papel más largo de un efecto de un perfil de Netplan (plan de P3, §2.10): cada listado,
/// marca, residuo y desplazado hasta su tope, y los residuos con el más largo de sus nombres
/// (`<connection.id>-<uuid>-<N>.nmconnection`).
fn longest_role(netplan: &NetplanPlanned, identity: Identity) -> Role {
    let NetplanPlanned::ManagerWritten {
        predictions,
        connection_id,
    } = netplan
    else {
        return Role::Input;
    };
    let file = Description::File {
        sha256: "0".repeat(64),
        size: u64::MAX,
        mode: u32::MAX,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let residue = format!(
        "{connection_id}-{}-{MAX_RESIDUES}.nmconnection",
        "0".repeat(36)
    );
    let listed = || {
        vec![
            Listed {
                name_sha256: "0".repeat(64),
                identity: Some(identity),
            };
            MAX_LISTED
        ]
    };
    let inode = Some(Inode {
        dev: u64::MAX,
        ino: u64::MAX,
    });
    Role::ManagerWritten(Box::new(ManagerWritten {
        predicted: predictions
            .iter()
            .map(|(p, _)| (*p, "0".repeat(64)))
            .collect(),
        armed: listed(),
        inode,
        marks: vec![
            Mark {
                kind: MarkKind::RollbackLoad,
                sec: i64::MIN,
                nsec: u32::MAX,
                inode,
            };
            MAX_MARKS
        ],
        snapshot: Some(listed()),
        attribution: Some(Attribution {
            description: Description::File {
                sha256: "0".repeat(64),
                size: u64::MAX,
                mode: u32::MAX,
                uid: u32::MAX,
                gid: u32::MAX,
            },
            inode,
        }),
        residues: vec![
            Residue {
                name: residue,
                sha256: "0".repeat(64),
                moved: false,
            };
            MAX_RESIDUES
        ],
        displaced: vec![
            Displaced {
                source: Source::Undo,
                source_inode: inode,
                expected: file.clone(),
                description: Some(file),
            };
            MAX_MARKS
        ],
    }))
}

/// Lo que ocupará `transaction.json` en su forma más larga: el registro que escribiría
/// `Store::arm` con los campos y efectos de este plan, el historial más largo posible y los
/// estados de campo y de efecto más largos, en el mismo formato. Si no se puede calcular, lo
/// máximo, que bloquea: no se presupone que quepa.
fn record_size(
    changes: &[ChangeEntry],
    effects: &[PlannedEffect],
    owners: &[FieldId],
    network: &[NetworkTarget],
) -> u64 {
    let Some(transaction_id) = TransactionId::parse("20261105T093012Z-ffff") else {
        return u64::MAX;
    };
    let identity = Identity {
        dev: u64::MAX,
        ino: u64::MAX,
        btime_sec: u64::MAX,
        btime_nsec: u32::MAX,
    };
    let tx = Transaction {
        state_version: STATE_VERSION,
        transaction_id,
        target: TargetRecord {
            kind: TargetKind::Live,
        },
        plan: PlanRecord {
            plan_id: format!("sha256:{}", "0".repeat(64)),
        },
        history: LONGEST_HISTORY
            .iter()
            .map(|state| HistoryEntry {
                state: *state,
                at: "2026-11-05T09:30:12Z".to_owned(),
            })
            .collect(),
        fields: changes
            .iter()
            .map(|c| FieldRecord {
                field: c.id.path(),
                change: match c.kind {
                    ChangeKind::Unmanage => Change::Unmanage,
                    ChangeKind::Adopt => Change::Adopt,
                    ChangeKind::Set => Change::Set,
                },
                previous: Previous {
                    persisted: c.before.clone(),
                    // Lo más largo: en la zona, los offsets de enero y julio (§2.9).
                    effective: Some(
                        c.before_effective
                            .clone()
                            .unwrap_or_else(|| Value::Text("+1345+1345ABCDEF".repeat(2))),
                    ),
                    resolvable: Some(false),
                },
                written: c.after.clone(),
                result: Some(FieldResult::Restored),
            })
            .collect(),
        effects: effects
            .iter()
            .zip(owners)
            .map(|(e, field)| EffectRecord {
                field: field.path(),
                object: e.object.clone(),
                before: e.before.clone(),
                // Un «después» que se conoce al prepararlo (el archivo de locales) es un fichero.
                after: e.after.clone().unwrap_or_else(|| Description::File {
                    sha256: "0".repeat(64),
                    size: u64::MAX,
                    mode: u32::MAX,
                    uid: u32::MAX,
                    gid: u32::MAX,
                }),
                status: EffectStatus::Restoring,
                restore_copy: Some(identity),
                prep: Some(identity),
                role: e.netplan.as_ref().map(|n| longest_role(n, identity)),
            })
            .collect(),
        // El `outcome` más largo: un conflicto por efecto y cada verificación de cada campo, al
        // aplicar y al revertir, con los textos en su máximo.
        outcome: Some(Outcome {
            conflicts: effects
                .iter()
                .map(|e| Conflict {
                    object: e.object.clone(),
                    reason: "x".repeat(MAX_DETAIL),
                })
                .collect(),
            checks: changes
                .iter()
                .flat_map(|c| {
                    [Stage::Apply, Stage::Rollback]
                        .into_iter()
                        .flat_map(move |stage| {
                            let checks = c.id.system().map_or(&[][..], Field::verifications);
                            checks.iter().map(move |v| Check {
                                field: c.id.path(),
                                stage,
                                check: *v,
                                result: CheckResult::Unavailable,
                                detail: Some("x".repeat(MAX_DETAIL)),
                            })
                        })
                })
                // Y cada verificación de red de cada interfaz, al aplicar y al revertir, más la
                // de `confirm`.
                .chain(network.iter().flat_map(|n| {
                    [Stage::Apply, Stage::Rollback]
                        .into_iter()
                        .flat_map(move |stage| {
                            [
                                Verification::ConfiguredAddress,
                                Verification::ConfiguredRoutes,
                                Verification::ConfiguredDns,
                                Verification::ManagementConnection,
                            ]
                            .into_iter()
                            .map(move |v| Check {
                                field: FieldId::network(&n.record.id, NetKey::MatchName).path(),
                                stage,
                                check: v,
                                result: CheckResult::Unavailable,
                                detail: Some("x".repeat(MAX_DETAIL)),
                            })
                        })
                }))
                .collect(),
            error: Some("x".repeat(MAX_DETAIL)),
        }),
        // El registro de red con los textos y números en su forma más larga (plan de P3, §2.8).
        network: (!network.is_empty()).then(|| NetworkRecord {
            boot_id: "0".repeat(36),
            deadline_mono: u64::MAX,
            deadline: "2026-11-05T09:30:12Z".to_owned(),
            timer: Some(format!(
                "debtune-recover-20261105T093012Z-ffff-{}",
                u64::MAX
            )),
            applied_boot: Some(u64::MAX),
            remote: true,
            holder: Some(Holder {
                pid: i32::MAX,
                starttime: u64::MAX,
                boot_id: "0".repeat(36),
                operation: Operation::Recover,
            }),
            interfaces: network.iter().map(|n| n.record.clone()).collect(),
        }),
        packages: None,
        service: None,
    };
    to_json(&tx).map_or(u64::MAX, |b| b.len() as u64)
}

/// Lo que `record_size` estima para `planned` (pruebas del executor).
#[cfg(test)]
pub(crate) fn record_estimate(planned: &Planned) -> u64 {
    record_size(
        &planned.plan.changes,
        &planned.effects,
        &planned.owners,
        &planned.network,
    )
}

/// Directorios que crea la transacción: `<id>.partial/` y `snapshots/`, más
/// `/var/lib/debtune` y `transactions/` si aún no existen (o no se sabe, sin root).
fn state_dirs(state: &StateView) -> u64 {
    match state {
        StateView::Ready { .. } | StateView::Damaged(_) => 2,
        StateView::Absent | StateView::Unreadable(_) => 4,
    }
}

/// Dónde crea `Store::arm` la reserva, `transaction.json` y los snapshots (dentro de
/// `transactions/`), o el directorio existente más cercano si aún no hay estado o no se puede
/// abrir sin root (plan informativo; `apply` lo mide como root).
fn state_space_dir(state: &StateView) -> &'static str {
    match state {
        StateView::Ready { .. } | StateView::Damaged(_) => "var/lib/debtune/transactions",
        StateView::Absent | StateView::Unreadable(_) => "var/lib",
    }
}

/// Lo que ocupa preparar y aplicar la transacción en cada sistema de ficheros (§2.2, §2.5), en
/// bloques enteros por fichero: junto a cada objeto, su copia de restauración (el «antes») y el
/// temporal de lo nuevo; junto al estado, la reserva, `transaction.json` y su temporal (`record`
/// bytes cada uno: al guardar coexisten el anterior y el nuevo), los snapshots de antes y después
/// y los directorios que se crean (`state_dirs`). Un
/// directorio cuyo espacio no se puede consultar bloquea con `ROLLBACK_UNAVAILABLE`: no se puede
/// asegurar la reversión.
fn space_needed(
    root: &Root,
    state: &StateView,
    record: u64,
    effects: &[PlannedEffect],
) -> Result<Vec<SpaceEntry>, Cause> {
    let state_rel = state_space_dir(state);
    // Por directorio: los tamaños de los ficheros que se crearían y los bloques de más: uno por
    // cada entrada nueva (fichero, enlace o directorio), porque el directorio que la recibe puede
    // crecer un bloque, y el primero de cada directorio nuevo.
    let mut needs: Vec<(String, Vec<u64>, u64)> = Vec::new();
    let mut state_files = vec![RESERVE_BYTES, record, record];
    // La reserva, transaction.json y su temporal.
    let mut state_entries = 3u64;
    for e in effects {
        let new_content = e.content.as_ref().map_or(0, |c| c.len() as u64);
        // Snapshots: el contenido de los ficheros de antes y de después (un enlace va en el
        // registro).
        state_files.extend([file_size(&e.before), new_content]);
        state_entries += u64::from(matches!(e.before, Description::File { .. }))
            + u64::from(e.content.is_some());
        // Un YAML que escribe NetworkManager (plan de P3, §2.10): sus cuatro predicciones en
        // `ARM`, y al revertir lo atribuido, lo desplazado y hasta `MAX_RESIDUES` residuos, cada
        // uno con los bytes de una normalización.
        let mut retained = None;
        if let Some(NetplanPlanned::ManagerWritten { predictions, .. }) = &e.netplan {
            // Lo atribuido y lo desplazado pueden ser cualquiera de los YAML conocidos, también los
            // de una propagación.
            let yaml = predictions
                .iter()
                .filter(|(p, _)| {
                    matches!(
                        p,
                        Prediction::PropagatedBefore | Prediction::PropagatedAfter
                    )
                })
                .map(|(_, b)| b.len() as u64)
                .fold(file_size(&e.before).max(new_content), u64::max);
            let residue = predictions
                .iter()
                .filter(|(p, _)| {
                    matches!(
                        p,
                        Prediction::NormalizedBefore | Prediction::NormalizedAfter
                    )
                })
                .map(|(_, b)| b.len() as u64)
                .max()
                .unwrap_or(0);
            // Lo atribuido y, por cada publicación, lo desplazado.
            state_files.extend(predictions.iter().map(|(_, b)| b.len() as u64));
            state_files.push(yaml);
            state_files.extend(std::iter::repeat_n(yaml, MAX_MARKS));
            state_files.extend(std::iter::repeat_n(residue, MAX_RESIDUES));
            state_entries +=
                predictions.len() as u64 + 1 + MAX_MARKS as u64 + MAX_RESIDUES as u64 + 1;
            retained = Some(yaml);
        }
        if let Some(parent) = Path::new(&e.object)
            .parent()
            .filter(|_| e.object.starts_with('/'))
        {
            // Copia de restauración del «antes» y temporal del «después», ficheros o enlaces.
            let old = object_size(&e.before);
            let new = e
                .content
                .as_ref()
                .map(|c| c.len() as u64)
                .unwrap_or_else(|| e.after.as_ref().map_or(0, object_size));
            let entries = u64::from(e.before != Description::Absent)
                + u64::from(
                    e.content.is_some() || matches!(e.after, Some(Description::Symlink { .. })),
                );
            let rel = parent.to_string_lossy().trim_start_matches('/').to_owned();
            let mut files = vec![old, new, e.extra];
            // Lo desplazado de cada publicación de un YAML de Netplan se queda en su directorio
            // hasta el estado final.
            let kept = retained.map_or(0, |_| MAX_MARKS);
            files.extend(std::iter::repeat_n(retained.unwrap_or(0), kept));
            needs.push((rel, files, entries + kept as u64));
        }
    }
    // Cada directorio nuevo: su entrada en el padre y su primer bloque.
    let dirs = state_dirs(state);
    needs.push((state_rel.to_owned(), state_files, state_entries + 2 * dirs));

    let mut entries: Vec<(u64, SpaceEntry)> = Vec::new();
    for (rel, files, extra) in needs {
        let shown = format!("/{rel}");
        let space = root
            .dir(Path::new(&rel))
            .and_then(|d| d.space())
            .map_err(|e| {
                Cause::new(
                    Some(ErrorCode::RollbackUnavailable),
                    None,
                    format!("the free space of {shown} cannot be checked: {e}"),
                )
            })?;
        let bytes = files.iter().fold(extra * space.block, |sum, f| {
            sum.saturating_add(space.allocated(*f))
        });
        match entries.iter_mut().find(|(d, _)| *d == space.dev) {
            Some((_, entry)) => entry.required = entry.required.saturating_add(bytes),
            None => entries.push((
                space.dev,
                SpaceEntry {
                    path: shown,
                    required: bytes,
                    available: space.available,
                },
            )),
        }
    }
    Ok(entries.into_iter().map(|(_, e)| e).collect())
}

/// `ROLLBACK_UNAVAILABLE` por cada sistema de ficheros sin sitio (glosario §9).
fn space_causes(entries: &[SpaceEntry]) -> Vec<Cause> {
    entries
        .iter()
        .filter(|e| e.available < e.required)
        .map(|e| {
            Cause::new(
                Some(ErrorCode::RollbackUnavailable),
                None,
                format!(
                    "the file system of {} has {} bytes free and the transaction and its \
                     rollback need {}",
                    e.path, e.available, e.required
                ),
            )
        })
        .collect()
}

/// Un campo del índice, como lo muestra `status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct ManagedEntry {
    pub field: FieldId,
    /// `None`: valor desconocido (glosario DA-03).
    pub value: Option<Value>,
    pub transaction_id: String,
}

/// La transacción que reserva el target (DA-06).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct TransactionRef {
    pub transaction_id: String,
    pub state: Option<TransactionState>,
    /// En `awaiting_confirmation`, la hora límite (UTC) para `debtune confirm` (plan de P3,
    /// §2.8); si no, `None`.
    pub deadline: Option<String>,
    /// En una de paquetes, hasta dónde llegó su trabajador (plan de P4, P4-3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<PackagePhase>,
    /// En una de servicios, su acción y hasta dónde llegó (plan de P4, P4-4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<ServiceRef>,
}

/// Una transacción de servicios sin final: no se deshace, y la cierra el siguiente cambio cuando
/// systemd ya no tiene jobs suyos (plan de P4, P4-4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct ServiceRef {
    pub action: ServiceAction,
    pub unit: String,
    pub phase: ServicePhase,
    /// Su orden siguió en systemd tras su plazo o su señal.
    pub waiting: bool,
}

impl ServiceRef {
    fn of(record: &ServiceRecord) -> ServiceRef {
        ServiceRef {
            action: record.action,
            unit: record.unit.clone(),
            phase: record.phase,
            waiting: record.waiting,
        }
    }

    /// Hasta dónde llegó y quién la cierra.
    pub fn closing(&self) -> String {
        let at = match (self.waiting, self.phase) {
            (true, _) => "systemd was still running its job",
            (false, ServicePhase::Acting) => "it was acting",
            (false, ServicePhase::Verifying) => "it was checking the result",
        };
        format!(
            "{} {}: {at}; DebTune does not undo it: once systemd has no job for it, the next \
             change made with sudo debtune closes it",
            self.action, self.unit
        )
    }
}

/// Lo que `status` cuenta del estado (plan de P2, §2.8): `None` en las tres partes si el estado
/// existe pero no se puede leer o está dañado, con el motivo en `warnings`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StateStatus {
    pub managed: Option<Vec<ManagedEntry>>,
    pub drift: Option<Vec<DriftEntry>>,
    pub transaction: Option<TransactionRef>,
    /// La última transacción con estado final (plan de P2, §2.9): su resultado sigue aquí aunque
    /// la salida de `apply` se haya perdido.
    pub last_transaction: Option<TransactionRef>,
    pub warnings: Vec<String>,
}

/// El estado del target para `status`, sin escribir nada: lo gestionado, la deriva frente a lo
/// observado (con el deseado de `desired`, la receta del sistema si la hay) y la transacción que
/// reserva el target.
pub fn status_state(
    root: &Root,
    effects: &dyn Effects,
    mounts: &Mounts,
    desired_recipe: Option<&Recipe>,
) -> StateStatus {
    let (index, unfinished) = match read_state(root) {
        StateView::Absent => {
            return StateStatus {
                managed: Some(Vec::new()),
                drift: Some(Vec::new()),
                ..StateStatus::default()
            };
        }
        StateView::Unreadable(why) => {
            return StateStatus {
                warnings: vec![format!(
                    "the state in /var/lib/debtune cannot be read ({why}): run as root to see \
                     what DebTune manages"
                )],
                ..StateStatus::default()
            };
        }
        StateView::Damaged(why) => {
            return StateStatus {
                warnings: vec![format!("the state in /var/lib/debtune is damaged: {why}")],
                ..StateStatus::default()
            };
        }
        StateView::Ready { index, unfinished } => (index, unfinished),
    };
    let managed: Vec<Field> = Field::ALL
        .into_iter()
        .filter(|f| index.fields.contains_key(f.as_str()))
        .collect();
    let obs = Observation::of(root, effects, mounts, &managed);
    let mut drift = Vec::new();
    let mut entries = Vec::new();
    let mut warnings = Vec::new();
    for field in managed {
        let Some(m) = index.fields.get(field.as_str()) else {
            continue;
        };
        entries.push(ManagedEntry {
            field: field.into(),
            value: m.value.clone(),
            transaction_id: m.transaction_id.to_string(),
        });
        // Un valor actual que no se pudo leer es desconocido, y `status` dice por qué.
        warnings.extend(obs.unreadable(field).into_iter().map(|e| {
            format!(
                "the current value of {} cannot be read: {e}",
                field.as_str()
            )
        }));
        let current = obs.current(field, m.value.as_ref());
        if drifted(m.value.as_ref(), &current, field) {
            drift.push(DriftEntry {
                field: field.into(),
                desired: desired_recipe.and_then(|r| desired(r, field)),
                last_applied: m.value.clone(),
                current: current.value,
                current_effective: current.effective,
            });
        }
    }
    // Los campos de red del índice, después de los de sistema (03, `managed` y `drift`).
    let network = network::status(root, effects, &index, desired_recipe);
    entries.extend(network.managed);
    drift.extend(network.drift);
    warnings.extend(network.warnings);
    // Una preparación sin publicar (la deja un corte, o un `arm` que falló y no la pudo retirar)
    // no es una transacción y no aplicó nada: la retira el siguiente `apply` o dice por qué no
    // (`executor::clean`; la unidad de arranque solo corre con un cambio de red pendiente). Sin
    // este aviso `status` no la deja ver. También puede ser la de un `apply` en curso: `status`
    // no toma el bloqueo, y mirar quién lo tiene (`lock::holders`) crea `/run/debtune`, así que
    // el aviso lo dice en vez de comprobarlo.
    match Store::open_existing(root)
        .and_then(|s| s.map_or_else(|| Ok(Vec::new()), |s| s.partials()))
    {
        Ok(partials) => warnings.extend(partials.into_iter().map(|(id, _)| {
            format!(
                "the preparation of transaction {id} was not published, so nothing was applied; \
                 unless a debtune apply is running, the next apply removes it or says why it \
                 cannot"
            )
        })),
        Err(e) => warnings.push(format!(
            "the preparations left in /var/lib/debtune cannot be listed: {e}"
        )),
    }
    let last_transaction = index.last_transaction.as_ref().map(|id| TransactionRef {
        deadline: None,
        phase: None,
        service: None,
        transaction_id: id.to_string(),
        state: Store::open_existing(root)
            .ok()
            .flatten()
            .and_then(|s| s.load(id).ok())
            .and_then(|tx| tx.state()),
    });
    StateStatus {
        managed: Some(entries),
        drift: Some(drift),
        transaction: unfinished
            .into_iter()
            .next()
            .map(|(id, state, deadline, phase, service)| TransactionRef {
                transaction_id: id.to_string(),
                state,
                deadline,
                phase,
                service,
            }),
        last_transaction,
        warnings,
    }
}
