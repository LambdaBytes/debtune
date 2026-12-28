//! La pantalla Review plan (01 §4.6; plan de P2, §2.11): el plan de las ediciones, la deriva que
//! hay que resolver, los botones y, como root, la aplicación: `RiskModal` `advisory` y
//! `high-risk` (plan de P3, §2.11, decisión 5), `TaskProgress` y el resultado. Sin efectos: el plan
//! y la transacción los lleva la sesión (`mod.rs`) con `app`.

use super::net::{NetAt, NetDecision, NetDrift};
use crate::app::{ApplyResult, Field, Plan};
use crate::model::{Reversibility, RiskLevel};

/// Lo más largo que se escribe en una entrada del modal `high-risk`: más que un nombre de
/// interfaz (15 bytes en Linux).
pub const MAX_NAME: usize = 64;

/// Un botón de la pantalla, en el orden en que se recorren con `Tab`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Button {
    /// Resolver la deriva de un campo tomando su valor actual (DA-03).
    Adopt(Field),
    /// Resolver la deriva de un campo manteniendo el deseado.
    Overwrite(Field),
    /// Lo mismo con una hoja de red o un destino de `routes` (decisión 4).
    AdoptNet(NetAt),
    OverwriteNet(NetAt),
    Cancel,
    Diff,
    /// `Apply & verify...`: solo con sesión (root, D11) y un plan que se puede aplicar.
    Apply,
}

impl Button {
    pub fn label(self) -> String {
        match self {
            Button::Adopt(_) | Button::AdoptNet(_) => "Adopt current".to_owned(),
            Button::Overwrite(_) | Button::OverwriteNet(_) => "Overwrite".to_owned(),
            Button::Cancel => "Cancel".to_owned(),
            Button::Diff => "View technical diff".to_owned(),
            Button::Apply => "Apply & verify...".to_owned(),
        }
    }
}

/// La `ApplySession` abierta para este plan (D11), como la ve la pantalla: la transacción que
/// tendrá y cuándo caduca el plan (segundos desde 1970, UTC).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub transaction_id: String,
    pub expires_at: u64,
}

/// Lo que pasa tras pulsar `Apply & verify...`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Run {
    /// El modal `advisory` (glosario §13): `apply` dice si el foco está en `Apply` (empieza en
    /// `Back`, así que el `Enter` que lo abrió no acepta).
    Advisory { apply: bool },
    /// El modal `high-risk` (decisión 5): el nombre de cada interfaz que se reactiva (`names`), lo
    /// escrito en su entrada (`typed`) y el foco: cada entrada, después `Back` (`names.len()`,
    /// donde empieza) y `Apply`. `visible`: el modal se vio entero en el último dibujo.
    HighRisk {
        names: Vec<String>,
        typed: Vec<String>,
        focus: usize,
        visible: bool,
    },
    /// `TaskProgress`: la transacción y los pasos vistos.
    Applying {
        transaction: String,
        steps: Vec<String>,
    },
    /// El resultado guardado de la transacción.
    Done(Box<ApplyResult>),
    /// `execute` se negó antes de publicar nada (caducado, cambiado, `ARM`): no se cambió nada.
    Refused(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Review {
    /// El plan, o el mensaje del error que impidió calcularlo.
    pub plan: Result<Plan, String>,
    /// Los avisos de abrir `apply` (la limpieza, `NO_SYSTEMD`), además de los del plan.
    pub warnings: Vec<String>,
    pub session: Option<Session>,
    pub run: Option<Run>,
    /// Campos cuya deriva el usuario ya resolvió (`--resolve-drift`).
    pub resolve: Vec<Field>,
    /// La deriva de red que se resuelve aquí, y lo ya decidido sobre ella (van en `NetworkEdit`).
    pub net_drift: Vec<NetDrift>,
    pub net_resolve: Vec<NetDecision>,
    /// Por qué se deshizo la adopción de red que se pidió antes de este plan.
    pub undone: Option<String>,
    /// Posición en `buttons()`.
    pub focus: usize,
    /// Si se ven los efectos (`View technical diff`).
    pub diff: bool,
    pub scroll: u16,
    /// El foco se movió desde el último dibujo: `view::prepare` lleva la vista a su botón.
    pub reveal: bool,
}

impl Review {
    pub fn new(plan: Result<Plan, String>, resolve: Vec<Field>) -> Review {
        let mut review = Review {
            plan,
            warnings: Vec::new(),
            session: None,
            run: None,
            resolve,
            net_drift: Vec::new(),
            net_resolve: Vec::new(),
            undone: None,
            focus: 0,
            diff: false,
            scroll: 0,
            reveal: false,
        };
        // El foco empieza en `Cancel` (01 §4.6).
        review.focus = review
            .buttons()
            .iter()
            .position(|b| *b == Button::Cancel)
            .unwrap_or(0);
        review
    }

    /// Los botones: resolver cada deriva aún sin resolver, en el orden del plan, `Cancel` y, si hay
    /// plan, el diff. En la red, `Adopt current` solo para un valor que la receta puede declarar.
    pub fn buttons(&self) -> Vec<Button> {
        let mut out = Vec::new();
        if let Ok(plan) = &self.plan {
            for (entry, d) in plan.drift.iter().flatten().enumerate() {
                if let Some(field) = d.field.system() {
                    if !self.resolve.contains(&field) {
                        out.push(Button::Adopt(field));
                        out.push(Button::Overwrite(field));
                    }
                    continue;
                }
                for n in self.unresolved(entry) {
                    if n.adoptable {
                        out.push(Button::AdoptNet(n.at.clone()));
                    }
                    out.push(Button::OverwriteNet(n.at.clone()));
                }
            }
        }
        out.push(Button::Cancel);
        if self.plan.is_ok() {
            out.push(Button::Diff);
        }
        if self.can_apply() {
            out.push(Button::Apply);
        }
        out
    }

    /// La deriva de red de la entrada `entry` de `plan.drift` que aún no se decidió.
    pub fn unresolved(&self, entry: usize) -> impl Iterator<Item = &NetDrift> {
        self.net_drift
            .iter()
            .filter(move |n| n.entry == entry && !self.net_resolve.iter().any(|d| d.at == n.at))
    }

    /// Si se puede aplicar desde aquí: con sesión, un plan `planned` y lo que cubren los modales
    /// `advisory` y `high-risk` (fail-closed).
    pub fn can_apply(&self) -> bool {
        let Ok(plan) = &self.plan else {
            return false;
        };
        self.session.is_some()
            && plan.status == crate::model::PlanStatus::Planned
            && self.blocked_by_risk().is_none()
    }

    /// Por qué un plan no se aplica desde la TUI aunque se pueda planificar (fail-closed): un
    /// cambio `irreversible` o `unsupported` necesita el modal `irreversible`, que la TUI no tiene,
    /// y el modal `high-risk` solo cubre un plan con la reversión automática y la reactivación de
    /// cada interfaz que dice. Lo `conditional` no bloquea (decisión 4).
    pub fn blocked_by_risk(&self) -> Option<&'static str> {
        let plan = self.plan.as_ref().ok()?;
        if plan.changes.iter().any(|c| {
            matches!(
                c.reversibility,
                Reversibility::Irreversible | Reversibility::Unsupported
            )
        }) {
            Some(
                "this plan has a change that cannot be undone: it needs a confirmation the \
                 terminal interface does not have yet",
            )
        } else if plan.risk.level == RiskLevel::High
            && (plan.recovery.is_none() || plan.activation.is_empty())
        {
            Some(
                "this plan is high risk without an automatic rollback: the terminal interface \
                 does not apply it",
            )
        } else {
            None
        }
    }

    /// Si aplicar pasa por el modal `high-risk` (decisión 5).
    pub fn needs_high_risk(&self) -> bool {
        self.plan
            .as_ref()
            .is_ok_and(|p| p.risk.level == RiskLevel::High)
    }

    /// El modal `high-risk` para este plan: una entrada vacía por interfaz que se reactiva, y el
    /// foco en `Back`.
    pub fn high_risk(&self) -> Run {
        let mut names: Vec<String> = Vec::new();
        for a in self.plan.iter().flat_map(|p| &p.activation) {
            if !names.contains(&a.interface) {
                names.push(a.interface.clone());
            }
        }
        Run::HighRisk {
            typed: vec![String::new(); names.len()],
            focus: names.len(),
            names,
            visible: false,
        }
    }

    /// Si aplicar pasa por el modal `advisory`: `low` con motivos o avisos (glosario §13).
    pub fn needs_advisory(&self) -> bool {
        self.plan.as_ref().is_ok_and(|p| {
            !p.risk.reasons.is_empty() || !p.warnings.is_empty() || !self.warnings.is_empty()
        })
    }

    pub fn focused(&self) -> Button {
        let buttons = self.buttons();
        buttons.get(self.focus).cloned().unwrap_or(Button::Cancel)
    }

    /// Mueve el foco `delta` botones, dando la vuelta.
    pub fn move_focus(&mut self, delta: isize) {
        let n = self.buttons().len();
        if n == 0 {
            return;
        }
        let n = isize::try_from(n).unwrap_or(1);
        let at = isize::try_from(self.focus).unwrap_or(0);
        self.focus = usize::try_from((at + delta).rem_euclid(n)).unwrap_or(0);
        self.reveal = true;
    }

    /// Los nombres de los campos resueltos, para `PlanRequest`.
    pub fn resolve_names(&self) -> Vec<String> {
        self.resolve.iter().map(|f| f.as_str().to_owned()).collect()
    }
}

/// Por qué `Apply` del modal `high-risk` no aplica con el modal cortado.
pub const ENLARGE: &str = "enlarge the terminal to see it all";

/// Por qué `Apply` del modal `high-risk` no aplica, o `Ok` si aplica: cada nombre escrito
/// igual byte a byte y el modal entero a la vista. Lo usan las teclas y el dibujo.
pub fn ready(names: &[String], typed: &[String], visible: bool) -> Result<(), &'static str> {
    if !visible {
        Err(ENLARGE)
    } else if names != typed {
        Err("type each interface name exactly")
    } else {
        Ok(())
    }
}
