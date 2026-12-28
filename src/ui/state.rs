//! Estado de la TUI y su respuesta a las teclas (01 §3 y §6). Sin efectos: la sesión (`mod.rs`)
//! ejecuta lo que pide cada `Action`.

use super::edit::{self, Catalogs, Choice, Editable, Mode};
use super::input::Key;
use super::net::{self, NetAt, NetDecision, Removed};
use super::review::{self, Button, MAX_NAME, Review, Run, Session};
use super::services::{self as svc, Menu, ServiceReview};
use super::theme::ThemeName;
use super::upgrade::{self, MAX_MODE, Slot, UpdatesButton, Upgrade};
use crate::app::{
    ApplyResult, Edits, ErrorResponse, Field, InterfaceView, InventoryResponse, LocaleChoice,
    NetKey, NetworkEdit, Plan, Progress, ServicePlan, ServiceResult, ServiceUnit, TransactionState,
    UpdatesPlan, UpdatesResponse, UpgradeMode, UpgradeResult, Value, accepts,
};

/// Pantallas en el orden del menú (01 §3, sin las que aún no tienen datos ni acciones). SSH &
/// Access es de solo lectura (DA-01); System Updates y Services escriben como root (plan de P4,
/// P4-3 y P4-4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Screen {
    Overview,
    Networking,
    Localization,
    System,
    Ssh,
    Services,
    Updates,
    Diagnostics,
    Help,
}

impl Screen {
    pub const ALL: [Screen; 9] = [
        Screen::Overview,
        Screen::Networking,
        Screen::Localization,
        Screen::System,
        Screen::Ssh,
        Screen::Services,
        Screen::Updates,
        Screen::Diagnostics,
        Screen::Help,
    ];

    /// Los campos que se editan en la pantalla (plan de P2, §2.11), en el orden del foco.
    pub fn fields(self) -> &'static [Field] {
        match self {
            Screen::Localization => &[Field::LocaleDefault, Field::LocaleGenerate, Field::Timezone],
            Screen::System => &[Field::Hostname],
            _ => &[],
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Screen::Overview => "Overview",
            Screen::Networking => "Networking",
            Screen::Localization => "Localization",
            Screen::System => "System",
            Screen::Ssh => "SSH & Access",
            Screen::Services => "Services",
            Screen::Updates => "System Updates",
            Screen::Diagnostics => "Diagnostics",
            Screen::Help => "Help / About",
        }
    }
}

/// Datos de la última lectura. Una lectura correcta sustituye la respuesta entera,
/// sin mezclar valores anteriores; una fallida conserva la anterior marcada como `Stale`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Data {
    /// No hay ninguna lectura correcta: el mensaje del error.
    Missing(String),
    Fresh(InventoryResponse),
    Stale {
        response: InventoryResponse,
        error: String,
    },
}

impl Data {
    pub fn response(&self) -> Option<&InventoryResponse> {
        match self {
            Data::Missing(_) => None,
            Data::Fresh(response) | Data::Stale { response, .. } => Some(response),
        }
    }
}

/// Lo que pide `r` a la lectura de APT (`State::updates_on_refresh`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdatesRefresh {
    /// Fuera de System Updates: solo el inventario.
    Elsewhere,
    /// Una lectura en curso: nada más que el aviso.
    Busy,
    /// El inventario y otra lectura.
    Read,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    None,
    Redraw,
    Refresh,
    Quit,
    /// Leer los catálogos de locales y zonas (`catalogs_loaded`).
    LoadCatalogs,
    /// Calcular el plan de las ediciones (`reviewed` o, como root, `reviewed_with` con sesión).
    Review,
    /// Aplicar el plan de la sesión abierta (`applying`, `progressed` y `executed`).
    Execute,
    /// `updates check --refresh` (`updates_refreshed`).
    RefreshApt,
    /// Abrir `updates apply` en ese modo (`upgrade_opened`).
    ReviewUpgrade(UpgradeMode),
    /// Autorizar el plan de paquetes abierto (`upgrade_applying`, `upgrade_progressed` y
    /// `upgrade_executed`).
    ExecuteUpgrade,
    /// Abrir la acción de `service` sobre su unidad (`service_opened`).
    ReviewService,
    /// Autorizar la acción abierta (`service_applying` y `service_executed`).
    ExecuteService,
}

/// El aviso de `r` en System Updates mientras lee APT.
const STILL_READING: &str = "Still reading the package lists.";

/// Un mensaje para la línea de estado, hasta la siguiente tecla; el de `review::ENLARGE`, también
/// hasta que el modal se ve entero (`view::prepare`), y el de `STILL_READING`, hasta que acaba la
/// lectura de APT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    Warn(String),
    Error(String),
}

#[derive(Debug, Clone)]
pub struct State {
    pub selected: usize,
    /// En la disposición de una columna, si se ve la pantalla (`true`) o el menú.
    pub open: bool,
    /// Si la disposición actual es la de dos columnas; la fija la vista al dibujar.
    pub wide: bool,
    pub scroll: u16,
    pub data: Data,
    /// Lo que Networking muestra de cada interfaz (`app::networking`), leído con el inventario;
    /// `None` hasta la primera lectura.
    pub networking: Option<Result<Vec<InterfaceView>, String>>,
    pub theme: ThemeName,
    /// El usuario cambió el tema en esta sesión; no se guarda (DA-11).
    pub theme_changed: bool,
    /// Si corre como root: `ADMIN` en vez de `READ ONLY` (01 §6).
    pub admin: bool,
    /// Lo que el usuario cambió y aún no se aplicó (`PENDING CHANGES`).
    pub edits: Edits,
    /// Lo editado en Networking, por interfaz (plan de P3, §2.11): solo valores; las decisiones
    /// sobre la deriva van en Review plan.
    pub net: Vec<NetworkEdit>,
    /// En una pantalla con campos, el que tiene el foco (`targets()`), o el botón `Review plan`
    /// (`targets().len()`). `None`: el foco está en el menú.
    pub focus: Option<usize>,
    pub mode: Mode,
    pub catalogs: Option<Catalogs>,
    pub notice: Option<Notice>,
    /// La pantalla Review plan, encima de las demás mientras está abierta.
    pub review: Option<Review>,
    /// La última lectura de APT (`app::updates_check`) de System Updates; `None` hasta la primera.
    pub updates: Option<Result<UpdatesResponse, String>>,
    /// Si hay una lectura de APT en curso: solo una a la vez.
    pub updates_reading: bool,
    /// Si la lectura en curso empieza por refrescar las listas (`Refresh APT`).
    pub updates_refreshing: bool,
    /// Por qué el último `Refresh APT` acabó sin lectura (`APT_LOCKED`, `TARGET_LOCKED`, o
    /// `apt-get update` sin parar): va en System Updates, porque en la línea de estado no cabe.
    pub updates_refused: Option<String>,
    /// Review plan de los paquetes, encima de las demás mientras está abierta.
    pub upgrade: Option<Upgrade>,
    /// Las acciones sobre una unidad, encima de Services.
    pub service_menu: Option<Menu>,
    /// Review plan de una acción sobre una unidad, encima de las demás mientras está abierta.
    pub service: Option<ServiceReview>,
    /// La lista que se abre cuando lleguen los catálogos.
    pending_pick: Option<Field>,
    /// La adopción de red que se acaba de pedir y lo que quitó: si el plan con ella no se puede
    /// calcular, se deshace.
    adopting: Option<(NetAt, Option<Removed>)>,
    /// Se deshizo una adopción: hay que volver a calcular el plan sin ella.
    again: bool,
    /// Por qué se deshizo, para el Review plan que se calcula sin ella.
    undone: Option<String>,
    /// El tamaño del terminal en el último dibujo: el modal `high-risk` solo aplica
    /// con el que se vio.
    pub drawn: (u16, u16),
}

impl State {
    pub fn new(read: Result<InventoryResponse, ErrorResponse>, theme: ThemeName) -> State {
        State {
            selected: 0,
            open: false,
            wide: false,
            scroll: 0,
            data: match read {
                Ok(response) => Data::Fresh(response),
                Err(e) => Data::Missing(e.error.message),
            },
            theme,
            theme_changed: false,
            admin: false,
            edits: Edits::default(),
            net: Vec::new(),
            focus: None,
            mode: Mode::Navigate,
            catalogs: None,
            notice: None,
            review: None,
            updates: None,
            updates_reading: false,
            updates_refreshing: false,
            updates_refused: None,
            upgrade: None,
            service_menu: None,
            service: None,
            pending_pick: None,
            networking: None,
            adopting: None,
            again: false,
            undone: None,
            drawn: (0, 0),
        }
    }

    /// Lo que se lee de cada interfaz; vacío si no se pudo leer.
    pub fn views(&self) -> &[InterfaceView] {
        match &self.networking {
            Some(Ok(views)) => views,
            _ => &[],
        }
    }

    fn view(&self, name: &str) -> Option<&InterfaceView> {
        self.views().iter().find(|v| v.name == name)
    }

    /// Las interfaces que se editan, en el orden en que Networking las muestra (el del inventario).
    pub fn editable_views(&self) -> Vec<&InterfaceView> {
        let Some(network) = self.data.response().and_then(|r| r.network.as_ref()) else {
            return Vec::new();
        };
        network
            .interfaces
            .iter()
            .filter_map(|i| self.view(&i.name))
            .filter(|v| net::editable(v))
            .collect()
    }

    /// Lo que se edita en la pantalla, en el orden del foco: sus campos o, en Networking, las filas
    /// de cada interfaz que se edita.
    pub fn targets(&self) -> Vec<Editable> {
        if self.screen() != Screen::Networking {
            return self
                .screen()
                .fields()
                .iter()
                .map(|f| Editable::System(*f))
                .collect();
        }
        self.editable_views()
            .into_iter()
            .flat_map(|v| {
                net::rows(&self.net, v)
                    .into_iter()
                    .map(|key| Editable::Network {
                        interface: v.name.clone(),
                        key,
                    })
            })
            .collect()
    }

    /// Si hay algo editado sin aplicar (`PENDING CHANGES`).
    pub fn pending(&self) -> bool {
        !self.edits.is_empty() || !self.net.is_empty()
    }

    /// Las ediciones de red con lo decidido en Review plan, para `PlanRequest` y `ApplyRequest`.
    pub fn network_edits(&self) -> Vec<NetworkEdit> {
        let decisions = self.review.as_ref().map_or(&[][..], |r| &r.net_resolve);
        net::with_decisions(&self.net, decisions, self.views())
    }

    /// Si hay que volver a calcular el plan porque se deshizo una adopción.
    pub fn take_again(&mut self) -> bool {
        std::mem::take(&mut self.again)
    }

    pub fn screen(&self) -> Screen {
        Screen::ALL[self.selected]
    }

    /// Qué se ve en el cuerpo: el menú solo en la disposición de una columna antes de abrir.
    pub fn menu_only(&self) -> bool {
        !self.wide && !self.open
    }

    /// La lectura de `app::networking`: sustituye la anterior, también si falla.
    pub fn networked(&mut self, read: Result<Vec<InterfaceView>, ErrorResponse>) {
        self.networking = Some(read.map_err(|e| e.error.message));
    }

    pub fn refreshed(&mut self, read: Result<InventoryResponse, ErrorResponse>) {
        // La unidad de Services con el foco lo conserva aunque cambie de sitio; si ya no está, nadie.
        let focused = self.focused_service().map(|u| u.id.clone());
        let previous = std::mem::replace(&mut self.data, Data::Missing(String::new()));
        self.data = match (read, previous) {
            (Ok(response), _) => Data::Fresh(response),
            (Err(e), Data::Fresh(response) | Data::Stale { response, .. }) => Data::Stale {
                response,
                error: e.error.message,
            },
            (Err(e), Data::Missing(_)) => Data::Missing(e.error.message),
        };
        if let Some(id) = focused {
            self.focus = self.service_rows().iter().position(|u| u.id == id);
        }
    }

    /// Si la sesión debe empezar la primera lectura de APT: System Updates se ve, aún no hay
    /// ninguna y no hay otra en curso.
    pub fn wants_updates(&self) -> bool {
        self.screen() == Screen::Updates
            && !self.menu_only()
            && self.updates.is_none()
            && !self.updates_reading
    }

    /// Qué hace `r` con APT: en System Updates, leer otra vez, o, con una lectura en curso, decirlo
    /// y nada más; en otra pantalla, nada.
    pub fn updates_on_refresh(&mut self) -> UpdatesRefresh {
        if self.screen() != Screen::Updates || self.menu_only() {
            return UpdatesRefresh::Elsewhere;
        }
        if self.updates_reading {
            self.notice = Some(Notice::Warn(STILL_READING.to_owned()));
            return UpdatesRefresh::Busy;
        }
        UpdatesRefresh::Read
    }

    /// El resultado de la lectura de APT en curso; quita el aviso de que aún leía, y solo ese.
    pub fn updates_read(&mut self, read: Result<UpdatesResponse, String>) {
        self.updates = Some(read);
        self.updates_reading = false;
        if matches!(&self.notice, Some(Notice::Warn(m)) if m == STILL_READING) {
            self.notice = None;
        }
    }

    /// El resultado de `Refresh APT`: si llegó a leer, como una lectura, con lo que dijo el
    /// refresco; si no, por qué, y la lectura anterior se queda.
    pub fn updates_refreshed(&mut self, read: Result<UpdatesResponse, String>) {
        self.updates_refreshing = false;
        match read {
            Ok(read) => {
                self.updates_refused = None;
                self.updates_read(Ok(read));
            }
            Err(why) => {
                self.updates_reading = false;
                self.updates_refused = Some(why);
                self.notice = Some(Notice::Error(
                    "Refresh APT failed: System Updates says why.".to_owned(),
                ));
            }
        }
    }

    /// Los botones de System Updates: solo como root y con la pantalla a la vista (01 §4.5).
    pub fn updates_buttons(&self) -> &'static [UpdatesButton] {
        if self.admin && self.screen() == Screen::Updates && !self.menu_only() {
            &UpdatesButton::ALL
        } else {
            &[]
        }
    }

    /// El botón de System Updates que tiene el foco.
    pub fn focused_updates_button(&self) -> Option<UpdatesButton> {
        self.focus
            .and_then(|at| self.updates_buttons().get(at).copied())
    }

    /// `Enter` sobre un botón de System Updates. Con APT leyéndose o refrescándose, solo el aviso:
    /// el refresco tiene el bloqueo de DebTune, y un plan calculado mientras sería de otras listas.
    fn press_updates(&mut self, button: UpdatesButton) -> Action {
        if self.updates_reading {
            self.notice = Some(Notice::Warn(STILL_READING.to_owned()));
            return Action::Redraw;
        }
        match button {
            UpdatesButton::Refresh => Action::RefreshApt,
            UpdatesButton::Review(mode) => {
                self.upgrade = Some(Upgrade::planning(mode));
                Action::ReviewUpgrade(mode)
            }
        }
    }

    /// El plan de `updates apply` que se pidió, con su sesión si se puede autorizar, o por qué no
    /// se calculó.
    pub fn upgrade_opened(&mut self, opened: Result<(UpdatesPlan, Option<Session>), String>) {
        let Some(up) = self.upgrade.as_mut() else {
            return;
        };
        match opened {
            Ok((plan, session)) => {
                up.plan = Some(Ok(plan));
                up.session = session;
            }
            Err(why) => up.plan = Some(Err(why)),
        }
        up.focus = 0;
    }

    /// Empieza la ejecución: la sesión ya no está, la consume `execute`.
    pub fn upgrade_applying(&mut self) {
        if let Some(up) = self.upgrade.as_mut() {
            let transaction = up
                .session
                .take()
                .map(|s| s.transaction_id)
                .unwrap_or_default();
            up.run = Some(upgrade::Run::Running {
                transaction,
                steps: Vec::new(),
                progress: None,
            });
            up.scroll = 0;
        }
    }

    /// Una línea del trabajador: un paso, o el progreso de dpkg, que sustituye al anterior.
    pub fn upgrade_progressed(&mut self, line: String) {
        if let Some(Upgrade {
            run: Some(upgrade::Run::Running {
                steps, progress, ..
            }),
            ..
        }) = self.upgrade.as_mut()
        {
            if upgrade::is_progress(&line) {
                *progress = Some(line);
            } else {
                steps.push(line);
            }
        }
    }

    /// El resultado de `execute`: el de la transacción, o el rechazo antes de `ARM`.
    pub fn upgrade_executed(&mut self, result: Result<UpgradeResult, String>) {
        if let Some(up) = self.upgrade.as_mut() {
            up.session = None;
            up.scroll = 0;
            up.run = Some(match result {
                Ok(result) => upgrade::Run::Done(Box::new(result)),
                Err(why) => upgrade::Run::Refused(why),
            });
        }
    }

    /// El hilo que planifica y aplica acabó: lo que se esperaba de él ya no llega, y su sesión, si
    /// la tenía, ya no se puede autorizar.
    pub fn upgrade_stopped(&mut self) {
        let Some(up) = self.upgrade.as_mut() else {
            return;
        };
        if up.plan.is_none() {
            up.plan = Some(Err("the plan stopped before it was computed".to_owned()));
        }
        match &up.run {
            Some(upgrade::Run::Running { transaction, .. }) => {
                up.run = Some(upgrade::Run::Lost(format!(
                    "this screen stopped following transaction {transaction} before its result: \
                     its worker goes on and closes it; debtune status shows it"
                )));
            }
            Some(upgrade::Run::Confirm { .. }) => up.run = None,
            _ => {}
        }
        up.session = None;
        up.focus = 0;
    }

    /// Las unidades de Services que reciben el foco, en su orden: solo como root y con la pantalla
    /// a la vista (plan de P4, P4-4, S2).
    pub fn service_rows(&self) -> Vec<&ServiceUnit> {
        if !self.admin || self.screen() != Screen::Services || self.menu_only() {
            return Vec::new();
        }
        self.data
            .response()
            .and_then(|r| r.services.as_ref())
            .map(svc::rows)
            .unwrap_or_default()
    }

    /// La unidad de Services que tiene el foco.
    pub fn focused_service(&self) -> Option<&ServiceUnit> {
        self.focus
            .and_then(|at| self.service_rows().get(at).copied())
    }

    /// `Enter` sobre una unidad: sus acciones, con el foco en `Back`.
    fn open_actions(&mut self) -> Action {
        let Some(unit) = self.focused_service().cloned() else {
            return Action::None;
        };
        self.service_menu = Some(Menu::new(unit));
        Action::Redraw
    }

    /// Las teclas de las acciones sobre una unidad: `Enter` sobre una abre su Review plan, que aún
    /// no aplica nada.
    fn menu_key(&mut self, key: Key) -> Action {
        let Some(menu) = self.service_menu.as_mut() else {
            return Action::None;
        };
        match key {
            Key::Tab | Key::Down | Key::Char('j') => menu.move_focus(1),
            Key::BackTab | Key::Up | Key::Char('k') => menu.move_focus(-1),
            Key::Esc => self.service_menu = None,
            Key::Char('q') => return self.quit(),
            Key::Enter => {
                let chosen = menu.focused().map(|a| (a, menu.unit.id.clone()));
                self.service_menu = None;
                if let Some((action, unit)) = chosen {
                    self.service = Some(ServiceReview::planning(action, unit));
                    return Action::ReviewService;
                }
            }
            _ => return Action::None,
        }
        Action::Redraw
    }

    /// El plan de la acción que se pidió, con su sesión si la TUI la aplica, o por qué no se
    /// calculó.
    pub fn service_opened(&mut self, opened: Result<(ServicePlan, Option<Session>), String>) {
        let Some(sr) = self.service.as_mut() else {
            return;
        };
        match opened {
            Ok((plan, session)) => {
                sr.plan = Some(Ok(plan));
                sr.session = session;
            }
            Err(why) => sr.plan = Some(Err(why)),
        }
        sr.focus = 0;
    }

    /// Empieza la ejecución: la sesión ya no está, la consume `execute` en su hilo.
    pub fn service_applying(&mut self) {
        if let Some(sr) = self.service.as_mut() {
            let transaction = sr
                .session
                .take()
                .map(|s| s.transaction_id)
                .unwrap_or_default();
            sr.run = Some(svc::Run::Running {
                transaction,
                leaving: false,
            });
            sr.scroll = 0;
        }
    }

    /// El resultado de `execute`: el de la transacción, o el rechazo antes de `ARM`.
    pub fn service_executed(&mut self, result: Result<ServiceResult, String>) {
        if let Some(sr) = self.service.as_mut() {
            sr.session = None;
            sr.scroll = 0;
            sr.run = Some(match result {
                Ok(result) => svc::Run::Done(Box::new(result)),
                Err(why) => svc::Run::Refused(why),
            });
        }
    }

    /// El hilo de la acción acabó: lo que se esperaba de él ya no llega, y su sesión, si la tenía,
    /// ya no se puede autorizar.
    pub fn service_stopped(&mut self) {
        let Some(sr) = self.service.as_mut() else {
            return;
        };
        if sr.plan.is_none() {
            sr.plan = Some(Err("the plan stopped before it was computed".to_owned()));
        }
        match &sr.run {
            Some(svc::Run::Running { transaction, .. }) => {
                sr.run = Some(svc::Run::Lost(format!(
                    "this screen stopped following transaction {transaction} before its result: \
                     debtune status shows it"
                )));
            }
            Some(svc::Run::Confirm { .. }) => sr.run = None,
            _ => {}
        }
        sr.session = None;
        sr.focus = 0;
    }

    /// La TUI sale con la acción en marcha: lo dice mientras espera a que acabe.
    pub fn service_leaving(&mut self) {
        if let Some(svc::Run::Running { leaving, .. }) =
            self.service.as_mut().and_then(|s| s.run.as_mut())
        {
            *leaving = true;
        }
    }

    /// Si la sesión debe leer ya los catálogos: Localization se ve y aún no los tiene (los
    /// nombres legibles de D12).
    pub fn wants_catalogs(&self) -> bool {
        self.catalogs.is_none() && self.screen() == Screen::Localization && !self.menu_only()
    }

    /// Los catálogos leídos; si se esperaban para abrir una lista, se abre.
    pub fn catalogs_loaded(
        &mut self,
        locales: Result<Option<Vec<LocaleChoice>>, ErrorResponse>,
        zones: Result<Option<Vec<String>>, ErrorResponse>,
    ) {
        self.catalogs = Some(Catalogs {
            locales: locales.map_err(|e| e.error.message),
            zones: zones.map_err(|e| e.error.message),
        });
        if let Some(field) = self.pending_pick.take() {
            self.open_pick(field);
        }
    }

    /// El plan de las ediciones, o su error. Conserva la deriva ya resuelta si Review plan
    /// estaba abierta.
    pub fn reviewed(&mut self, plan: Result<Plan, ErrorResponse>) {
        self.reviewed_with(plan, Vec::new(), None);
    }

    /// Como `reviewed`, con los avisos de abrir `apply` y, si se abrió, la sesión (D11).
    /// Si el plan con la adopción de red que se acaba de pedir no se pudo calcular (p. ej., la
    /// receta no pasa `check`), la adopción se deshace, se dice por qué y hay que volver a pedir el
    /// plan (`take_again`): así el usuario puede sobrescribir.
    pub fn reviewed_with(
        &mut self,
        plan: Result<Plan, ErrorResponse>,
        warnings: Vec<String>,
        session: Option<Session>,
    ) {
        let (resolve, mut net_resolve) = self
            .review
            .take()
            .map(|r| (r.resolve, r.net_resolve))
            .unwrap_or_default();
        // La causa de la adopción deshecha va en el Review plan siguiente: en la línea de estado
        // no cabe.
        let undone = self.undone.take();
        if let (Err(e), Some((at, removed))) = (&plan, self.adopting.take()) {
            net_resolve.retain(|d| d.at != at);
            if let Some(removed) = removed {
                net::restore(&mut self.net, &at.interface, removed);
            }
            let what = at.text(super::view::net_label);
            self.notice = Some(Notice::Warn(format!(
                "Adopt current was undone for {what}: Review plan says why"
            )));
            self.undone = Some(format!(
                "Adopt current was undone for {what}: the plan with it cannot be computed: {}",
                e.error.message
            ));
            self.again = true;
        }
        let mut review = Review::new(plan.map_err(|e| e.error.message), resolve);
        review.undone = undone;
        review.net_resolve = net_resolve;
        if let Ok(plan) = &review.plan {
            review.net_drift = net::drift(plan, self.views());
        }
        review.warnings = warnings;
        review.session = session;
        // Con `Apply & verify...` el foco sigue en `Cancel` (01 §4.6).
        review.focus = review
            .buttons()
            .iter()
            .position(|b| *b == Button::Cancel)
            .unwrap_or(0);
        self.review = Some(review);
    }

    /// Empieza la ejecución: la sesión ya no está, la consume `execute`.
    pub fn applying(&mut self) {
        if let Some(review) = self.review.as_mut() {
            let transaction = review
                .session
                .take()
                .map(|s| s.transaction_id)
                .unwrap_or_default();
            review.run = Some(Run::Applying {
                transaction,
                steps: Vec::new(),
            });
        }
    }

    /// Un paso de la transacción, para `TaskProgress` (glosario §7). Sin barra: solo
    /// `COMMITTED`, al final, es éxito.
    pub fn progressed(&mut self, p: Progress<'_>) {
        let line = match p {
            Progress::Effect {
                index,
                total,
                object,
            } => format!("APPLYING {}/{total} {object}", index + 1),
            Progress::Verifying => "VERIFYING what was written".to_owned(),
            Progress::RollingBack => "ROLLING BACK what was done".to_owned(),
            Progress::Restore { object } => format!("ROLLING BACK {object}"),
            Progress::Finished(state) => state_label(state),
        };
        if let Some(Review {
            run: Some(Run::Applying { steps, .. }),
            ..
        }) = self.review.as_mut()
        {
            steps.push(line);
        }
    }

    /// El resultado de `execute`: la transacción guardada, o el rechazo antes de cambiar nada.
    /// Con `committed`, lo editado ya está aplicado, y con `awaiting_confirmation` ya está escrito
    /// (se confirma o se revierte solo): el borrador queda vacío.
    pub fn executed(&mut self, result: Result<ApplyResult, ErrorResponse>) {
        let Some(review) = self.review.as_mut() else {
            return;
        };
        review.session = None;
        review.run = Some(match result {
            Ok(result) => {
                if matches!(
                    result.state,
                    TransactionState::Committed | TransactionState::AwaitingConfirmation
                ) {
                    self.edits = Edits::default();
                    self.net.clear();
                }
                Run::Done(Box::new(result))
            }
            Err(e) => Run::Refused(match e.error.code {
                Some(code) => format!("{code}: {}", e.error.message),
                None => e.error.message,
            }),
        });
    }

    /// Los campos con la deriva resuelta en Review plan, para `PlanRequest`.
    pub fn resolve_drift(&self) -> Vec<String> {
        self.review
            .as_ref()
            .map(Review::resolve_names)
            .unwrap_or_default()
    }

    pub fn key(&mut self, key: Key) -> Action {
        // Ctrl+C siempre sale, en cualquier modo: es la salida que no pregunta.
        if key == Key::Interrupt {
            return Action::Quit;
        }
        self.notice = None;
        match &self.mode {
            Mode::ConfirmQuit => return self.confirm_key(key),
            _ if self.service.is_some() => return self.service_key(key),
            _ if self.service_menu.is_some() => return self.menu_key(key),
            _ if self.upgrade.is_some() => return self.upgrade_key(key),
            _ if self.review.is_some() => return self.review_key(key),
            Mode::Text { .. } => return self.text_key(key),
            Mode::Pick { .. } => return self.pick_key(key),
            Mode::Navigate => {}
        }
        let editable = (!self.targets().is_empty()
            || !self.updates_buttons().is_empty()
            || !self.service_rows().is_empty())
            && !self.menu_only();
        match key {
            Key::Char('q') => self.quit(),
            Key::Char('p') => Action::Review,
            Key::Tab if editable => self.move_focus(1, true),
            Key::BackTab if editable => self.move_focus(-1, true),
            Key::Up | Key::Char('k') if self.focus.is_some() => self.move_focus(-1, false),
            Key::Down | Key::Char('j') if self.focus.is_some() => self.move_focus(1, false),
            Key::Enter if self.focus.is_some() => self.activate(),
            // Sí o no se alterna también con `Space`.
            Key::Char(' ') if self.focused_toggle() => self.activate(),
            Key::Esc if self.focus.is_some() => {
                self.focus = None;
                Action::Redraw
            }
            Key::Char('r') | Key::Refresh => Action::Refresh,
            Key::Char('t') => {
                self.theme = self.theme.next();
                self.theme_changed = true;
                Action::Redraw
            }
            Key::Char('?') | Key::Help => {
                self.select(Screen::ALL.len() - 1);
                self.open = true;
                Action::Redraw
            }
            Key::Up | Key::Char('k') => self.vertical(-1),
            Key::Down | Key::Char('j') => self.vertical(1),
            Key::PageUp => self.scroll_by(-10),
            Key::PageDown => self.scroll_by(10),
            Key::Enter if self.menu_only() => {
                self.open = true;
                Action::Redraw
            }
            Key::Esc | Key::Backspace if !self.wide && self.open => {
                self.open = false;
                self.scroll = 0;
                Action::Redraw
            }
            _ => Action::None,
        }
    }

    /// Flechas: mueven la selección del menú, salvo con una pantalla abierta a una columna, donde
    /// desplazan su contenido.
    fn vertical(&mut self, delta: i32) -> Action {
        if !self.wide && self.open {
            return self.scroll_by(delta);
        }
        let last = Screen::ALL.len() - 1;
        let next = if delta < 0 {
            self.selected.saturating_sub(1)
        } else {
            (self.selected + 1).min(last)
        };
        if next == self.selected {
            return Action::None;
        }
        self.select(next);
        Action::Redraw
    }

    fn select(&mut self, index: usize) {
        self.selected = index;
        self.scroll = 0;
        self.focus = None;
    }

    /// `q`: con ediciones sin aplicar, primero se pregunta (01 §6).
    fn quit(&mut self) -> Action {
        if !self.pending() {
            Action::Quit
        } else {
            self.mode = Mode::ConfirmQuit;
            Action::Redraw
        }
    }

    fn confirm_key(&mut self, key: Key) -> Action {
        match key {
            Key::Char('y') => Action::Quit,
            Key::Char('n') | Key::Esc => {
                self.mode = Mode::Navigate;
                Action::Redraw
            }
            _ => Action::None,
        }
    }

    /// Mueve el foco entre los campos y el botón `Review plan`, entre los botones de System
    /// Updates o entre las unidades de Services: con `wrap`, dando la vuelta (`Tab`); si no, sin
    /// pasar de los extremos (flechas).
    fn move_focus(&mut self, delta: isize, wrap: bool) -> Action {
        let n = match (self.updates_buttons().len(), self.service_rows().len()) {
            (0, 0) => self.targets().len() + 1,
            (0, rows) => rows,
            (n, _) => n,
        };
        let n = isize::try_from(n).unwrap_or(1);
        let next = match self.focus {
            None if delta < 0 => n - 1,
            None => 0,
            Some(at) => {
                let at = isize::try_from(at).unwrap_or(0) + delta;
                if wrap {
                    at.rem_euclid(n)
                } else {
                    at.clamp(0, n - 1)
                }
            }
        };
        let next = usize::try_from(next).unwrap_or(0);
        if self.focus == Some(next) {
            return Action::None;
        }
        self.focus = Some(next);
        Action::Redraw
    }

    /// Lo que tiene el foco, si es un campo o una fila.
    pub fn focused_target(&self) -> Option<Editable> {
        self.focus.and_then(|at| self.targets().get(at).cloned())
    }

    /// Si el foco está en una fila de sí o no (las opciones de DHCP).
    fn focused_toggle(&self) -> bool {
        matches!(
            self.focused_target(),
            Some(Editable::Network {
                key: NetKey::AcceptDefaultRoute | NetKey::UseDns,
                ..
            })
        )
    }

    /// `Enter` sobre el foco: editar el campo, abrir Review plan, pulsar un botón de System Updates
    /// o abrir las acciones sobre una unidad.
    fn activate(&mut self) -> Action {
        if let Some(button) = self.focused_updates_button() {
            return self.press_updates(button);
        }
        if self.screen() == Screen::Services {
            return self.open_actions();
        }
        match self.focused_target() {
            Some(Editable::System(field)) => self.edit(field),
            Some(Editable::Network { interface, key }) => self.edit_network(&interface, key),
            None => Action::Review,
        }
    }

    /// Una fila de red: sí o no se alterna, un método se elige de su lista y lo demás se escribe.
    fn edit_network(&mut self, interface: &str, key: NetKey) -> Action {
        let Some(view) = self.view(interface).cloned() else {
            return Action::None;
        };
        let target = Editable::Network {
            interface: interface.to_owned(),
            key,
        };
        match key {
            NetKey::AcceptDefaultRoute | NetKey::UseDns => {
                let on = net::shown(&self.net, &view, key) == Some(Value::Bool(true));
                net::store(&mut self.net, &view, key, Value::Bool(!on));
            }
            NetKey::Ipv4Method | NetKey::DnsMethod => {
                let current = edit::as_text(net::shown(&self.net, &view, key).as_ref());
                let cursor = net::choices(key)
                    .iter()
                    .position(|c| c.value == current)
                    .unwrap_or(0);
                self.mode = Mode::Pick {
                    target,
                    filter: String::new(),
                    cursor,
                    chosen: Vec::new(),
                };
            }
            _ => self.open_text(target),
        }
        Action::Redraw
    }

    fn edit(&mut self, field: Field) -> Action {
        if field == Field::Hostname {
            self.open_text(Editable::System(field));
            return Action::Redraw;
        }
        if self.catalogs.is_none() {
            self.pending_pick = Some(field);
            return Action::LoadCatalogs;
        }
        self.open_pick(field);
        Action::Redraw
    }

    fn open_text(&mut self, target: Editable) {
        let value = match &target {
            Editable::System(field) => edit::shown(&self.edits, self.data.response(), *field),
            Editable::Network { interface, key } => self
                .view(interface)
                .and_then(|v| net::shown(&self.net, v, *key)),
        };
        let text = edit::as_text(value.as_ref());
        let cursor = text.chars().count();
        self.mode = Mode::Text {
            target,
            text,
            cursor,
        };
    }

    /// La lista de `field`; sin catálogo, el campo de texto con el motivo (D13).
    fn open_pick(&mut self, field: Field) {
        let catalogs = self.catalogs.clone().unwrap_or(Catalogs {
            locales: Ok(None),
            zones: Ok(None),
        });
        match edit::choices(&catalogs, field) {
            Ok(all) => {
                let current = edit::shown(&self.edits, self.data.response(), field);
                let (cursor, chosen) = match current {
                    Some(Value::List(names)) => (0, names),
                    Some(Value::Text(name)) => (
                        all.iter().position(|c| c.value == name).unwrap_or(0),
                        Vec::new(),
                    ),
                    // Un booleano es de una interfaz de red, que la TUI aún no edita (P3-5).
                    Some(Value::Bool(_)) | None => (0, Vec::new()),
                };
                self.mode = Mode::Pick {
                    target: Editable::System(field),
                    filter: String::new(),
                    cursor,
                    chosen,
                };
            }
            Err(why) => {
                self.notice = Some(Notice::Warn(why));
                self.open_text(Editable::System(field));
            }
        }
    }

    /// Acepta `value` para `target` y, con `step`, mueve el foco (`Tab`, `Shift+Tab`).
    fn accept(&mut self, target: &Editable, value: Value, step: isize) -> Action {
        match target {
            Editable::System(field) => {
                edit::store(&mut self.edits, self.data.response(), *field, value);
            }
            Editable::Network { interface, key } => {
                if let Some(view) = self.view(interface).cloned() {
                    net::store(&mut self.net, &view, *key, value);
                }
            }
        }
        self.mode = Mode::Navigate;
        if step != 0 {
            self.move_focus(step, true);
        }
        Action::Redraw
    }

    fn text_key(&mut self, key: Key) -> Action {
        let Mode::Text {
            target,
            mut text,
            mut cursor,
        } = self.mode.clone()
        else {
            return Action::None;
        };
        let limit = match target {
            Editable::System(_) => edit::MAX_TEXT,
            Editable::Network { .. } => net::MAX_TEXT,
        };
        let step = match key {
            Key::Enter => 0,
            Key::Tab => 1,
            Key::BackTab => -1,
            Key::Esc => {
                self.mode = Mode::Navigate;
                return Action::Redraw;
            }
            Key::Char(c) if text.chars().count() < limit => {
                let at = byte_index(&text, cursor);
                text.insert(at, c);
                cursor += 1;
                return self.set_text(target, text, cursor);
            }
            // Se avisa: cortar en silencio dejaría un prefijo válido (una lista sin sus últimos).
            Key::Char(_) => {
                self.notice = Some(Notice::Warn(format!(
                    "the text cannot be longer than {limit} characters"
                )));
                return Action::Redraw;
            }
            Key::Backspace if cursor > 0 => {
                let at = byte_index(&text, cursor - 1);
                text.remove(at);
                return self.set_text(target, text, cursor - 1);
            }
            Key::Left if cursor > 0 => return self.set_text(target, text, cursor - 1),
            Key::Right if cursor < text.chars().count() => {
                return self.set_text(target, text, cursor + 1);
            }
            _ => return Action::None,
        };
        let parsed = match &target {
            Editable::System(field) => edit::parse(*field, &text),
            Editable::Network { key, .. } => net::parse(*key, &text),
        };
        match parsed {
            Ok(value) => self.accept(&target, value, step),
            Err(why) => {
                self.notice = Some(Notice::Error(why));
                Action::Redraw
            }
        }
    }

    fn set_text(&mut self, target: Editable, text: String, cursor: usize) -> Action {
        self.mode = Mode::Text {
            target,
            text,
            cursor,
        };
        Action::Redraw
    }

    /// Lo que se elige en la lista de `target`: el catálogo de un campo, o los métodos de red.
    pub fn choices(&self, target: &Editable) -> Vec<Choice> {
        match target {
            Editable::System(field) => self
                .catalogs
                .as_ref()
                .and_then(|c| edit::choices(c, *field).ok())
                .unwrap_or_default(),
            Editable::Network { key, .. } => net::choices(*key),
        }
    }

    fn pick_key(&mut self, key: Key) -> Action {
        let Mode::Pick {
            target,
            mut filter,
            cursor,
            mut chosen,
        } = self.mode.clone()
        else {
            return Action::None;
        };
        if matches!(target, Editable::System(_)) && self.catalogs.is_none() {
            return Action::None;
        }
        let generate = target == Editable::System(Field::LocaleGenerate);
        let all = self.choices(&target);
        let list = edit::filtered(all.clone(), &filter);
        let last = list.len().saturating_sub(1);
        let step = match key {
            Key::Enter => 0,
            Key::Tab => 1,
            Key::BackTab => -1,
            Key::Esc => {
                self.mode = Mode::Navigate;
                return Action::Redraw;
            }
            Key::Char(' ') if generate => {
                if let Some(c) = list.get(cursor) {
                    if let Some(at) = chosen.iter().position(|n| *n == c.value) {
                        chosen.remove(at);
                    } else {
                        chosen.push(c.value.clone());
                    }
                }
                return self.set_pick(target, filter, cursor, chosen);
            }
            Key::Char(c) if filter.chars().count() < edit::MAX_TEXT => {
                filter.push(c);
                return self.set_pick(target, filter, 0, chosen);
            }
            Key::Backspace if !filter.is_empty() => {
                filter.pop();
                return self.set_pick(target, filter, 0, chosen);
            }
            Key::Up => return self.set_pick(target, filter, cursor.saturating_sub(1), chosen),
            Key::Down => return self.set_pick(target, filter, (cursor + 1).min(last), chosen),
            Key::PageUp => {
                return self.set_pick(target, filter, cursor.saturating_sub(10), chosen);
            }
            Key::PageDown => {
                return self.set_pick(target, filter, (cursor + 10).min(last), chosen);
            }
            _ => return Action::None,
        };
        let value = if generate {
            Value::List(edit::ordered(&all, &chosen))
        } else if let Some(c) = list.get(cursor) {
            Value::Text(c.value.clone())
        } else {
            self.notice = Some(Notice::Warn(format!("nothing matches {filter:?}")));
            return Action::Redraw;
        };
        self.accept(&target, value, step)
    }

    fn set_pick(
        &mut self,
        target: Editable,
        filter: String,
        cursor: usize,
        chosen: Vec<String>,
    ) -> Action {
        self.mode = Mode::Pick {
            target,
            filter,
            cursor,
            chosen,
        };
        Action::Redraw
    }

    fn review_key(&mut self, key: Key) -> Action {
        let Some(review) = self.review.as_mut() else {
            return Action::None;
        };
        match &mut review.run {
            Some(Run::Advisory { apply }) => {
                return match key {
                    Key::Tab | Key::BackTab | Key::Left | Key::Right => {
                        *apply = !*apply;
                        Action::Redraw
                    }
                    Key::Enter if *apply => Action::Execute,
                    Key::Enter | Key::Esc => {
                        review.run = None;
                        Action::Redraw
                    }
                    _ => Action::None,
                };
            }
            // El modal `high-risk` (decisión 5): `Enter` no hace nada en ningún sitio, y
            // solo `Space` sobre `Apply` aplica, con cada nombre escrito igual byte a byte, espacios
            // incluidos, y el modal entero a la vista.
            Some(Run::HighRisk {
                names,
                typed,
                focus,
                visible,
            }) => {
                let n = names.len();
                return match key {
                    Key::Tab => {
                        *focus = (*focus + 1) % (n + 2);
                        Action::Redraw
                    }
                    Key::BackTab => {
                        *focus = (*focus + n + 1) % (n + 2);
                        Action::Redraw
                    }
                    Key::Esc => {
                        review.run = None;
                        Action::Redraw
                    }
                    Key::Char(' ') if *focus == n => {
                        review.run = None;
                        Action::Redraw
                    }
                    Key::Char(' ') if *focus == n + 1 => {
                        match review::ready(names, typed, *visible) {
                            Ok(()) => Action::Execute,
                            Err(why) => {
                                self.notice = Some(Notice::Warn(why.to_owned()));
                                Action::Redraw
                            }
                        }
                    }
                    Key::Char(c) => match typed.get_mut(*focus) {
                        Some(entry) if entry.chars().count() < MAX_NAME => {
                            entry.push(c);
                            Action::Redraw
                        }
                        _ => Action::None,
                    },
                    Key::Backspace => match typed.get_mut(*focus).and_then(String::pop) {
                        Some(_) => Action::Redraw,
                        None => Action::None,
                    },
                    _ => Action::None,
                };
            }
            // Mientras se aplica no se leen teclas; lo tecleado se descarta al terminar.
            Some(Run::Applying { .. }) => return Action::None,
            Some(Run::Done(_)) => {
                return match key {
                    Key::Enter | Key::Esc => {
                        self.review = None;
                        Action::Refresh
                    }
                    Key::Char('q') => self.quit(),
                    // Un resultado largo (avisos, conflictos) se recorre entero.
                    Key::Up | Key::Down | Key::PageUp | Key::PageDown => {
                        review.scroll = match key {
                            Key::Up => review.scroll.saturating_sub(1),
                            Key::Down => review.scroll.saturating_add(1),
                            Key::PageUp => review.scroll.saturating_sub(10),
                            _ => review.scroll.saturating_add(10),
                        };
                        Action::Redraw
                    }
                    _ => Action::None,
                };
            }
            Some(Run::Refused(_)) => {
                return match key {
                    Key::Enter | Key::Esc => {
                        review.run = None;
                        Action::Redraw
                    }
                    // Volver a aplicar exige una revisión nueva, con su propia sesión.
                    Key::Char('p') => Action::Review,
                    _ => Action::None,
                };
            }
            None => {}
        }
        match key {
            Key::Char('p') => return Action::Review,
            Key::Tab | Key::Right => review.move_focus(1),
            Key::BackTab | Key::Left => review.move_focus(-1),
            Key::Up | Key::Char('k') => review.scroll = review.scroll.saturating_sub(1),
            Key::Down | Key::Char('j') => review.scroll = review.scroll.saturating_add(1),
            Key::PageUp => review.scroll = review.scroll.saturating_sub(10),
            Key::PageDown => review.scroll = review.scroll.saturating_add(10),
            Key::Esc => self.review = None,
            Key::Char('q') => return self.quit(),
            Key::Enter => {
                let button = review.focused();
                return self.press(button);
            }
            _ => return Action::None,
        }
        Action::Redraw
    }

    /// Las teclas del Review plan de los paquetes. Mientras se calcula el plan o mientras aplica su
    /// trabajador, solo `q`: salir no para al trabajador, que cierra la transacción él mismo.
    fn upgrade_key(&mut self, key: Key) -> Action {
        let Some(up) = self.upgrade.as_mut() else {
            return Action::None;
        };
        if up.plan.is_none() {
            return match key {
                Key::Char('q') => self.quit(),
                Key::Esc => {
                    self.notice = Some(Notice::Warn(
                        "The plan is still being computed; q quits.".to_owned(),
                    ));
                    Action::Redraw
                }
                _ => Action::None,
            };
        }
        let slots = up.slots();
        let slot = match &up.run {
            Some(upgrade::Run::Confirm { focus, .. }) => slots.get(*focus).copied(),
            _ => None,
        };
        match &mut up.run {
            Some(upgrade::Run::Confirm {
                typed,
                remove,
                focus,
                ..
            }) => {
                let n = slots.len();
                return match (key, slot) {
                    (Key::Tab, _) => {
                        *focus = (*focus + 1) % n;
                        Action::Redraw
                    }
                    (Key::BackTab, _) => {
                        *focus = (*focus + n - 1) % n;
                        Action::Redraw
                    }
                    (Key::Esc, _) | (Key::Char(' '), Some(Slot::Back)) => {
                        up.run = None;
                        Action::Redraw
                    }
                    (Key::Char(' '), Some(Slot::Check)) => {
                        *remove = !*remove;
                        Action::Redraw
                    }
                    (Key::Char(' '), Some(Slot::Apply)) => match up.ready() {
                        Ok(()) => Action::ExecuteUpgrade,
                        Err(why) => {
                            self.notice = Some(Notice::Warn(why.to_owned()));
                            Action::Redraw
                        }
                    },
                    // Un espacio también se escribe: el modo no lo lleva, y no casaría. `Enter` no
                    // hace nada en el modal (glosario §13).
                    (Key::Char(c), Some(Slot::Entry)) if typed.chars().count() < MAX_MODE => {
                        typed.push(c);
                        Action::Redraw
                    }
                    (Key::Backspace, Some(Slot::Entry)) => match typed.pop() {
                        Some(_) => Action::Redraw,
                        None => Action::None,
                    },
                    _ => Action::None,
                };
            }
            // Hasta que habla el trabajador no se sabe si recibió `go`: salir podría cancelar lo
            // autorizado o dejarlo en marcha. Solo el aviso.
            Some(upgrade::Run::Running { .. }) => {
                return match key {
                    Key::Char('q') if up.started() => self.quit(),
                    Key::Char('q') => {
                        self.notice = Some(Notice::Warn(
                            "APT is about to start: wait; leaving now may cancel the upgrade or \
                             leave it running."
                                .to_owned(),
                        ));
                        Action::Redraw
                    }
                    _ => Action::None,
                };
            }
            Some(upgrade::Run::Done(_) | upgrade::Run::Refused(_) | upgrade::Run::Lost(_)) => {
                let changed = !matches!(up.run, Some(upgrade::Run::Refused(_)));
                return match key {
                    // Tras una transacción, System Updates lee APT otra vez.
                    Key::Enter | Key::Esc => {
                        self.upgrade = None;
                        if changed {
                            Action::Refresh
                        } else {
                            Action::Redraw
                        }
                    }
                    Key::Char('q') => self.quit(),
                    Key::Up | Key::Down | Key::PageUp | Key::PageDown => {
                        up.scroll = scrolled(up.scroll, key);
                        Action::Redraw
                    }
                    _ => Action::None,
                };
            }
            None => {}
        }
        match key {
            Key::Tab | Key::Right => up.move_focus(1),
            Key::BackTab | Key::Left => up.move_focus(-1),
            Key::Up | Key::Char('k') => up.scroll = up.scroll.saturating_sub(1),
            Key::Down | Key::Char('j') => up.scroll = up.scroll.saturating_add(1),
            Key::PageUp => up.scroll = up.scroll.saturating_sub(10),
            Key::PageDown => up.scroll = up.scroll.saturating_add(10),
            Key::Esc => self.upgrade = None,
            Key::Char('q') => return self.quit(),
            Key::Enter => match up.focused() {
                upgrade::Button::Cancel => self.upgrade = None,
                upgrade::Button::Apply => up.run = Some(up.confirm()),
            },
            _ => return Action::None,
        }
        Action::Redraw
    }

    /// Las teclas del Review plan de una acción sobre una unidad. Mientras se calcula el plan, solo
    /// `q`. Mientras se aplica, ninguna: `Ctrl+C` sale de la TUI, que antes espera a que acabe.
    fn service_key(&mut self, key: Key) -> Action {
        let Some(sr) = self.service.as_mut() else {
            return Action::None;
        };
        if sr.plan.is_none() {
            return match key {
                Key::Char('q') => self.quit(),
                Key::Esc => {
                    self.notice = Some(Notice::Warn(
                        "The plan is still being computed; q quits.".to_owned(),
                    ));
                    Action::Redraw
                }
                _ => Action::None,
            };
        }
        let ready = sr.ready();
        match &mut sr.run {
            // El modal `irreversible` de los servicios (glosario §13): sin nada que escribir, el
            // foco empieza en `Back`, `Enter` no hace nada y solo `Space` sobre `Apply` aplica,
            // con el modal entero a la vista.
            Some(svc::Run::Confirm { apply, .. }) => {
                return match key {
                    Key::Tab | Key::BackTab | Key::Left | Key::Right => {
                        *apply = !*apply;
                        Action::Redraw
                    }
                    Key::Esc => {
                        sr.run = None;
                        Action::Redraw
                    }
                    Key::Char(' ') if !*apply => {
                        sr.run = None;
                        Action::Redraw
                    }
                    Key::Char(' ') => match ready {
                        Ok(()) => Action::ExecuteService,
                        Err(why) => {
                            self.notice = Some(Notice::Warn(why.to_owned()));
                            Action::Redraw
                        }
                    },
                    _ => Action::None,
                };
            }
            Some(svc::Run::Running { .. }) => return Action::None,
            Some(svc::Run::Done(_) | svc::Run::Refused(_) | svc::Run::Lost(_)) => {
                let changed = !matches!(sr.run, Some(svc::Run::Refused(_)));
                return match key {
                    // Tras una transacción, Services lee el sistema otra vez.
                    Key::Enter | Key::Esc => {
                        self.service = None;
                        if changed {
                            Action::Refresh
                        } else {
                            Action::Redraw
                        }
                    }
                    Key::Char('q') => self.quit(),
                    Key::Up | Key::Down | Key::PageUp | Key::PageDown => {
                        sr.scroll = scrolled(sr.scroll, key);
                        Action::Redraw
                    }
                    _ => Action::None,
                };
            }
            None => {}
        }
        match key {
            Key::Tab | Key::Right => sr.move_focus(1),
            Key::BackTab | Key::Left => sr.move_focus(-1),
            Key::Up | Key::Char('k') => sr.scroll = sr.scroll.saturating_sub(1),
            Key::Down | Key::Char('j') => sr.scroll = sr.scroll.saturating_add(1),
            Key::PageUp => sr.scroll = sr.scroll.saturating_sub(10),
            Key::PageDown => sr.scroll = sr.scroll.saturating_add(10),
            Key::Esc => self.service = None,
            Key::Char('q') => return self.quit(),
            Key::Enter => match sr.focused() {
                svc::Button::Cancel => self.service = None,
                svc::Button::Apply => {
                    sr.run = Some(svc::Run::Confirm {
                        apply: false,
                        visible: false,
                    });
                }
            },
            _ => return Action::None,
        }
        Action::Redraw
    }

    /// `Enter` sobre un botón de Review plan.
    fn press(&mut self, button: Button) -> Action {
        let Some(review) = self.review.as_mut() else {
            return Action::None;
        };
        match button {
            Button::Cancel => self.review = None,
            Button::Apply if review.needs_high_risk() => {
                let run = review.high_risk();
                review.run = Some(run);
            }
            Button::Apply if review.needs_advisory() => {
                review.run = Some(Run::Advisory { apply: false });
            }
            Button::Apply => return Action::Execute,
            Button::Diff => {
                review.diff = !review.diff;
                review.scroll = 0;
            }
            Button::Overwrite(field) => {
                review.resolve.push(field);
                return Action::Review;
            }
            Button::Adopt(field) => {
                let current = review
                    .plan
                    .as_ref()
                    .ok()
                    .and_then(|p| p.drift.as_ref())
                    .and_then(|d| d.iter().find(|e| e.field == field))
                    .and_then(|e| e.current.clone());
                let Some(current) = current else {
                    self.notice = Some(Notice::Warn(format!(
                        "the current {field} cannot be read: it cannot be adopted"
                    )));
                    return Action::Redraw;
                };
                // Solo un valor que la receta admite; y se declara aunque coincida con lo que hay,
                // porque si no `keep_managed` repondría el deseado: sería sobrescribir.
                let valid = match &current {
                    Value::Text(text) => accepts(field, text),
                    Value::List(names) => names.iter().all(|n| accepts(field, n)),
                    Value::Bool(_) => false,
                };
                if !valid {
                    self.notice = Some(Notice::Warn(format!(
                        "the current {field} ({}) is not a value a recipe accepts: it cannot be \
                         adopted; overwrite it or edit it",
                        edit::as_text(Some(&current))
                    )));
                    return Action::Redraw;
                }
                review.resolve.push(field);
                edit::set(&mut self.edits, field, Some(current));
                return Action::Review;
            }
            // Adoptar quita la edición de esa hoja o destino; si el plan con la adopción no se
            // calcula, `reviewed_with` la deshace.
            Button::AdoptNet(at) => {
                review.net_resolve.push(NetDecision {
                    at: at.clone(),
                    adopt: true,
                });
                let removed = net::unset(&mut self.net, &at);
                self.adopting = Some((at, removed));
                return Action::Review;
            }
            Button::OverwriteNet(at) => {
                review.net_resolve.push(NetDecision { at, adopt: false });
                return Action::Review;
            }
        }
        Action::Redraw
    }

    fn scroll_by(&mut self, delta: i32) -> Action {
        let next = if delta < 0 {
            self.scroll
                .saturating_sub(delta.unsigned_abs().try_into().unwrap_or(u16::MAX))
        } else {
            self.scroll
                .saturating_add(delta.unsigned_abs().try_into().unwrap_or(u16::MAX))
        };
        if next == self.scroll {
            return Action::None;
        }
        self.scroll = next;
        Action::Redraw
    }

    /// La vista limita el desplazamiento a lo que tiene la pantalla.
    pub fn clamp_scroll(&mut self, max: u16) {
        self.scroll = self.scroll.min(max);
    }
}

/// Un error para la pantalla, con su código delante si lo tiene.
pub fn coded(e: ErrorResponse) -> String {
    match e.error.code {
        Some(code) => format!("{code}: {}", e.error.message),
        None => e.error.message,
    }
}

/// El desplazamiento de un resultado tras una flecha o una página.
fn scrolled(scroll: u16, key: Key) -> u16 {
    match key {
        Key::Up => scroll.saturating_sub(1),
        Key::Down => scroll.saturating_add(1),
        Key::PageUp => scroll.saturating_sub(10),
        Key::PageDown => scroll.saturating_add(10),
        _ => scroll,
    }
}

/// El índice en bytes del carácter `chars` de `text` (o su final).
fn byte_index(text: &str, chars: usize) -> usize {
    text.char_indices()
        .nth(chars)
        .map_or(text.len(), |(i, _)| i)
}

/// Un estado de transacción para la TUI (glosario §2): `rolled_back` → `ROLLED BACK`.
pub fn state_label(state: TransactionState) -> String {
    state.as_str().replace('_', " ").to_uppercase()
}
