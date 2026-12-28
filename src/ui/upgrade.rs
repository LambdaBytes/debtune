//! Review plan de los paquetes (plan de P4, P4-3, objetivo C): el plan de `updates apply --mode`
//! que abre System Updates como root, el modal `irreversible` (glosario §13) y lo que dice el
//! trabajador hasta el resultado. Sin efectos: la sesión (`mod.rs`) lleva el hilo que planifica y
//! aplica con `app`.

use super::review::{ENLARGE, Session};
use crate::app::{ActionKind, UpdatesPlan, UpgradeMode, UpgradeResult};
use crate::model::PlanStatus;

/// Lo más largo que se escribe en la entrada del modal: más que el nombre de un modo.
pub const MAX_MODE: usize = 32;

/// Los botones de System Updates (01 §4.5), solo como root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdatesButton {
    /// `updates check --refresh`.
    Refresh,
    /// `updates apply --mode`, hasta la autorización.
    Review(UpgradeMode),
}

impl UpdatesButton {
    pub const ALL: [UpdatesButton; 3] = [
        UpdatesButton::Refresh,
        UpdatesButton::Review(UpgradeMode::Upgrade),
        UpdatesButton::Review(UpgradeMode::FullUpgrade),
    ];

    pub fn label(self) -> &'static str {
        match self {
            UpdatesButton::Refresh => "Refresh APT",
            UpdatesButton::Review(UpgradeMode::Upgrade) => "Review upgrade plan",
            UpdatesButton::Review(UpgradeMode::FullUpgrade) => "Review full-upgrade plan",
        }
    }
}

/// El nombre de un modo, como se escribe en `--mode` y en el modal.
pub fn mode_word(mode: UpgradeMode) -> &'static str {
    match mode {
        UpgradeMode::Upgrade => "upgrade",
        UpgradeMode::FullUpgrade => "full-upgrade",
    }
}

/// Un botón de la pantalla, en el orden en que se recorren con `Tab`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Button {
    Cancel,
    /// `Apply & verify...`: solo con la sesión abierta y un plan `planned`.
    Apply,
}

/// Lo que pasa tras pulsar `Apply & verify...`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Run {
    /// El modal `irreversible`: lo escrito en su entrada, la casilla de las bajas y el foco: la
    /// entrada, la casilla (solo con bajas), `Back` (donde empieza) y `Apply`. `visible`: el modal
    /// se vio entero en el último dibujo.
    Confirm {
        typed: String,
        remove: bool,
        focus: usize,
        visible: bool,
    },
    /// Lo que dice el trabajador: sus pasos y la última línea de progreso de dpkg.
    Running {
        transaction: String,
        steps: Vec<String>,
        progress: Option<String>,
    },
    /// El resultado de la transacción.
    Done(Box<UpgradeResult>),
    /// `execute` se negó antes de `ARM`: no se cambió nada.
    Refused(String),
    /// La pantalla dejó de seguir la transacción sin su resultado; el trabajador la cierra igual.
    Lost(String),
}

/// Un foco del modal `irreversible`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    Entry,
    Check,
    Back,
    Apply,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upgrade {
    pub mode: UpgradeMode,
    /// El plan, o el mensaje del error que impidió calcularlo; `None` mientras se calcula.
    pub plan: Option<Result<UpdatesPlan, String>>,
    /// La sesión abierta para este plan: solo con un plan que se puede autorizar.
    pub session: Option<Session>,
    pub run: Option<Run>,
    /// Posición en `buttons()`.
    pub focus: usize,
    pub scroll: u16,
    /// El foco se movió desde el último dibujo: `view::prepare` lleva la vista a su botón.
    pub reveal: bool,
}

impl Upgrade {
    /// Mientras se calcula el plan de `mode`.
    pub fn planning(mode: UpgradeMode) -> Upgrade {
        Upgrade {
            mode,
            plan: None,
            session: None,
            run: None,
            focus: 0,
            scroll: 0,
            reveal: false,
        }
    }

    /// Cancelar y, con la sesión y un plan `planned`, aplicar (01 §4.6). El foco empieza en
    /// `Cancel`.
    pub fn buttons(&self) -> Vec<Button> {
        let mut out = vec![Button::Cancel];
        if self.can_apply() {
            out.push(Button::Apply);
        }
        out
    }

    pub fn can_apply(&self) -> bool {
        self.session.is_some()
            && matches!(&self.plan, Some(Ok(p)) if p.status == PlanStatus::Planned)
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

    /// Cuántas bajas tiene el plan: con alguna, el modal pide también la casilla (03 APT-02).
    pub fn removals(&self) -> usize {
        match &self.plan {
            Some(Ok(p)) => p
                .actions
                .iter()
                .filter(|a| a.action == ActionKind::Remove)
                .count(),
            _ => 0,
        }
    }

    /// Los focos del modal, en el orden de `Tab`.
    pub fn slots(&self) -> Vec<Slot> {
        let mut out = vec![Slot::Entry];
        if self.removals() > 0 {
            out.push(Slot::Check);
        }
        out.extend([Slot::Back, Slot::Apply]);
        out
    }

    /// El modal `irreversible` vacío, con el foco en `Back`: el `Enter` que lo abrió no aplica.
    pub fn confirm(&self) -> Run {
        Run::Confirm {
            typed: String::new(),
            remove: false,
            focus: self.slots().len() - 2,
            visible: false,
        }
    }

    /// Si su trabajador ya dijo algo: solo habla después de recibir `go`, así que desde ahí salir
    /// de la TUI no lo para. Antes, `execute` aún comprueba el plan y arma la transacción.
    pub fn started(&self) -> bool {
        matches!(
            &self.run,
            Some(Run::Running { steps, progress, .. }) if !steps.is_empty() || progress.is_some()
        )
    }

    /// Por qué `Apply` del modal no aplica, o `Ok` si aplica: el modo escrito igual, la casilla de
    /// las bajas marcada si las hay y el modal entero a la vista. Lo usan las teclas y el dibujo.
    pub fn ready(&self) -> Result<(), &'static str> {
        let Some(Run::Confirm {
            typed,
            remove,
            visible,
            ..
        }) = &self.run
        else {
            return Err("there is nothing to apply");
        };
        if !visible {
            Err(ENLARGE)
        } else if typed != mode_word(self.mode) {
            Err("type the mode exactly")
        } else if self.removals() > 0 && !remove {
            Err("check the removals")
        } else {
            Ok(())
        }
    }
}

/// Si una línea del trabajador es progreso de dpkg (`PCT% texto`), que sustituye a la anterior.
pub fn is_progress(line: &str) -> bool {
    line.split_once("% ")
        .is_some_and(|(pct, _)| !pct.is_empty() && pct.bytes().all(|b| b.is_ascii_digit()))
}
