//! Services como root (plan de P4, P4-4, S2): las acciones que se ofrecen sobre una unidad, su
//! Review plan con el modal `irreversible` (glosario §13) y lo que queda. Sin efectos: la sesión
//! (`mod.rs`) lleva el hilo que abre la acción con `app` y la aplica.

use super::review::{ENLARGE, Session};
use crate::app::{ServiceAction, ServicePlan, ServiceResult, ServiceUnit, Services};
use crate::model::{PlanStatus, RiskLevel};

/// Las unidades en el orden de la pantalla: primero las fallidas, después el resto.
pub fn rows(s: &Services) -> Vec<&ServiceUnit> {
    s.failed()
        .chain(s.units.iter().filter(|u| u.active_state != "failed"))
        .collect()
}

/// Las acciones que se ofrecen sobre `u` con lo que leyó el inventario: las que no serían
/// `no_changes` ni se bloquean solo por su estado. El plan vuelve a leer la unidad y decide.
pub fn actions(u: &ServiceUnit) -> Vec<ServiceAction> {
    if u.load_state != "loaded" {
        return Vec::new();
    }
    let mut out = Vec::new();
    if u.active_state != "active" {
        out.push(ServiceAction::Start);
    }
    if !matches!(u.active_state.as_str(), "inactive" | "failed") {
        out.extend([
            ServiceAction::Stop,
            ServiceAction::Restart,
            ServiceAction::Reload,
        ]);
    }
    match u.unit_file_state.as_deref() {
        Some("disabled") => out.push(ServiceAction::Enable),
        Some("enabled") => out.push(ServiceAction::Disable),
        _ => {}
    }
    out
}

/// El nombre de la acción en su botón.
pub fn label(action: ServiceAction) -> &'static str {
    match action {
        ServiceAction::Start => "Start",
        ServiceAction::Stop => "Stop",
        ServiceAction::Restart => "Restart",
        ServiceAction::Reload => "Reload",
        ServiceAction::Enable => "Enable",
        ServiceAction::Disable => "Disable",
    }
}

/// Lo que hace, junto a su botón: `enable` y `disable` no arrancan ni paran nada (sin `--now`).
pub fn what(action: ServiceAction) -> &'static str {
    match action {
        ServiceAction::Start => "start it now",
        ServiceAction::Stop => "stop it now",
        ServiceAction::Restart => "stop it and start it again",
        ServiceAction::Reload => "ask it to reload its configuration",
        ServiceAction::Enable => "start it at boot; nothing starts now",
        ServiceAction::Disable => "do not start it at boot; nothing stops now",
    }
}

/// Si el plan solo se aplica por CLI: uno `high`, que para, deshabilita o reinicia una unidad de
/// acceso, nunca se aplica en la TUI (decisión 2 del usuario; glosario §13).
pub fn cli_only(plan: &ServicePlan) -> bool {
    plan.status == PlanStatus::Planned && plan.risk.level == RiskLevel::High
}

/// Las acciones sobre una unidad, encima de Services. El foco empieza en `Back`, al final: el
/// `Enter` que lo abrió no elige ninguna.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Menu {
    pub unit: ServiceUnit,
    pub actions: Vec<ServiceAction>,
    /// En `actions`, o `actions.len()` para `Back`.
    pub focus: usize,
}

impl Menu {
    pub fn new(unit: ServiceUnit) -> Menu {
        let actions = actions(&unit);
        let focus = actions.len();
        Menu {
            unit,
            actions,
            focus,
        }
    }

    /// Mueve el foco `delta` botones, dando la vuelta.
    pub fn move_focus(&mut self, delta: isize) {
        let n = isize::try_from(self.actions.len() + 1).unwrap_or(1);
        let at = isize::try_from(self.focus).unwrap_or(0);
        self.focus = usize::try_from((at + delta).rem_euclid(n)).unwrap_or(0);
    }

    /// La acción que tiene el foco; `None` en `Back`.
    pub fn focused(&self) -> Option<ServiceAction> {
        self.actions.get(self.focus).copied()
    }
}

/// Un botón de Review plan de una acción, en el orden en que se recorren con `Tab`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Button {
    Cancel,
    /// `Apply & verify...`: solo con la sesión abierta y un plan que la TUI aplica.
    Apply,
}

/// Lo que pasa tras pulsar `Apply & verify...`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Run {
    /// El modal `irreversible`: `apply`, si el foco está en `Apply` (empieza en `Back`);
    /// `visible`, si el modal se vio entero en el último dibujo.
    Confirm { apply: bool, visible: bool },
    /// La acción en marcha en su hilo. `leaving`: la TUI sale en cuanto acabe.
    Running { transaction: String, leaving: bool },
    /// El resultado de la transacción.
    Done(Box<ServiceResult>),
    /// `execute` se negó antes de `ARM`: no se cambió nada.
    Refused(String),
    /// Su hilo acabó sin dar el resultado; queda en el estado.
    Lost(String),
}

/// Review plan de una acción sobre una unidad.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceReview {
    pub action: ServiceAction,
    pub unit: String,
    /// El plan, o el mensaje del error que impidió calcularlo; `None` mientras se calcula.
    pub plan: Option<Result<ServicePlan, String>>,
    /// La sesión abierta para este plan: solo con uno que la TUI aplica.
    pub session: Option<Session>,
    pub run: Option<Run>,
    /// Posición en `buttons()`.
    pub focus: usize,
    pub scroll: u16,
    /// El foco se movió desde el último dibujo: `view::prepare` lleva la vista a su botón.
    pub reveal: bool,
}

impl ServiceReview {
    /// Mientras se calcula el plan de `action` sobre `unit`.
    pub fn planning(action: ServiceAction, unit: String) -> ServiceReview {
        ServiceReview {
            action,
            unit,
            plan: None,
            session: None,
            run: None,
            focus: 0,
            scroll: 0,
            reveal: false,
        }
    }

    /// Cancelar y, si se puede aplicar, aplicar (01 §4.6). El foco empieza en `Cancel`.
    pub fn buttons(&self) -> Vec<Button> {
        let mut out = vec![Button::Cancel];
        if self.can_apply() {
            out.push(Button::Apply);
        }
        out
    }

    pub fn can_apply(&self) -> bool {
        self.session.is_some()
            && matches!(&self.plan, Some(Ok(p)) if p.status == PlanStatus::Planned && !cli_only(p))
    }

    pub fn focused(&self) -> Button {
        self.buttons()
            .get(self.focus)
            .copied()
            .unwrap_or(Button::Cancel)
    }

    /// Mueve el foco `delta` botones, dando la vuelta.
    pub fn move_focus(&mut self, delta: isize) {
        let n = isize::try_from(self.buttons().len()).unwrap_or(1);
        let at = isize::try_from(self.focus).unwrap_or(0);
        self.focus = usize::try_from((at + delta).rem_euclid(n)).unwrap_or(0);
        self.reveal = true;
    }

    /// Por qué `Apply` del modal no aplica, o `Ok` si aplica: el modal entero a la vista. Lo usan
    /// las teclas y el dibujo.
    pub fn ready(&self) -> Result<(), &'static str> {
        match &self.run {
            Some(Run::Confirm { visible: true, .. }) => Ok(()),
            Some(Run::Confirm { .. }) => Err(ENLARGE),
            _ => Err("there is nothing to apply"),
        }
    }
}
