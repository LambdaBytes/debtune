//! TUI (01; 02 §3.1 y §7): `debtune` sin subcomando abre Overview. Obtiene sus datos y sus planes
//! de `app`, igual que la CLI. Edita en System, Localization y Networking, revisa el plan de lo
//! editado y, como root, lo aplica con la misma `ApplySession` que `debtune apply` (plan de P2,
//! §2.11; plan de P3, §2.11). Como root, System Updates refresca las listas y aplica un modo de APT
//! como `debtune updates apply` (plan de P4, P4-3), y Services actúa sobre una unidad como
//! `debtune services` (plan de P4, P4-4).

mod edit;
mod input;
mod net;
mod review;
mod services;
mod state;
mod swirl;
mod terminal;
#[cfg(test)]
mod tests;
mod theme;
mod upgrade;
mod view;

use std::cell::RefCell;
use std::io::{self, IsTerminal};
use std::mem::ManuallyDrop;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ratatui::Terminal;
use ratatui::backend::{Backend, CrosstermBackend};

use crate::app::{
    self, ApplyRequest, ApplySession, ErrorResponse, Opened, PlanRequest, Progress, STOP_APT,
    ServiceAction, ServiceOpened, ServicePlan, ServiceResult, Sources, UpdatesPlan,
    UpdatesResponse, UpgradeMode, UpgradeOpened, UpgradeResult,
};
use input::{Event, Input, Signals, session_lost};
use review::Run;
use state::{Action, State, UpdatesRefresh, coded};
pub use theme::ThemeName;
use theme::{Env, Theme};

/// Abre la TUI hasta que el usuario sale, llega una señal de terminación o se corta la sesión.
pub fn run(theme: Option<ThemeName>) -> io::Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(io::Error::other(
            "the TUI needs a terminal; `debtune inventory` shows the same data as text",
        ));
    }
    let env = Env::from_process();
    // Antes de tocar el terminal: las señales solo ponen banderas.
    let signals = Signals::register()?;
    let mut state = State::new(
        app::inventory(&Sources::live()),
        theme::initial(theme, &env),
    );
    state.admin = nix::unistd::geteuid().is_root();
    state.networked(app::networking());
    let _guard = terminal::Guard::enter()?;
    // No se suelta: el `Drop` de ratatui 0.28 (`src/terminal/terminal.rs:91-97`) vuelve a mostrar
    // el cursor y, si falla, usa `eprintln!`, que hace panic cuando el terminal ya no existe
    // (corte de la sesión). El cursor lo restaura la guarda.
    let mut screen = ManuallyDrop::new(Terminal::new(CrosstermBackend::new(io::stdout()))?);
    let mut input = Input::default();
    // La `ApplySession` del plan que muestra Review plan (D11): solo como root y solo mientras
    // Review plan la muestra. Soltarla suelta el bloqueo de DA-06.
    let mut session: Option<Box<ApplySession<'static>>> = None;
    // La lectura de APT en curso (plan de P4, P4-1), o su refresco: va en un hilo, porque tarda
    // segundos, y el bucle sigue atendiendo teclas, señales y el corte de la sesión.
    let mut apt = AptRead {
        rx: None,
        stop: None,
    };
    // El hilo de Review plan de los paquetes: solo mientras se ve.
    let mut job: Option<UpgradeJob> = None;
    // El hilo de Review plan de una acción sobre una unidad: solo mientras se ve. Declarado el
    // último, se suelta el primero, con el terminal aún en modo TUI: si se autorizó, cualquier
    // salida de aquí espera a que acabe (`ServiceJob::drop`).
    let mut service: Option<ServiceJob> = None;
    // El terminal ya no existe: no se dibuja.
    let mut lost = false;
    let mut dirty = true;
    loop {
        if state.review.as_ref().is_none_or(|r| r.session.is_none()) {
            session = None;
        }
        if state.upgrade.is_none() {
            if let Some(job) = job.take() {
                job.close();
            }
        }
        if state.service.is_none() {
            if let Some(job) = service.take() {
                job.close();
            }
        }
        if state.wants_catalogs() {
            load_catalogs(&mut state);
            dirty = true;
        }
        if state.wants_updates() {
            read_updates(&mut apt, &mut state);
            dirty = true;
        }
        if let Some(rx) = &apt.rx {
            let read = match rx.try_recv() {
                Ok(read) => Some(read.map_err(coded)),
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Disconnected) => {
                    Some(Err("the read of the package lists stopped".to_owned()))
                }
            };
            if let Some(read) = read {
                apt.rx = None;
                apt.stop = None;
                if state.updates_refreshing {
                    state.updates_refreshed(read);
                } else {
                    state.updates_read(read);
                }
                dirty = true;
            }
        }
        if let Some(running) = &mut job {
            if running.poll(&mut state) {
                dirty = true;
            }
        }
        if let Some(running) = &mut service {
            if running.poll(&mut state) {
                dirty = true;
            }
        }
        if dirty {
            match redraw(&mut *screen, &mut state, &env) {
                Ok(()) => {}
                // La sesión se cortó mientras se dibujaba: misma salida que un corte en la espera.
                Err(e) if session_lost(&e) => {
                    lost = true;
                    break;
                }
                Err(e) => return Err(e),
            }
            terminal::fault("loop")?;
            dirty = false;
        }
        let event = input.next(&signals);
        // Toda tecla borra el aviso (`State::key`): aunque no haga nada más, se ve sin él.
        if matches!(event, Event::Key(_)) && state.notice.is_some() {
            dirty = true;
        }
        match event {
            Event::Key(key) => match state.key(key) {
                Action::Quit => break,
                Action::Refresh => {
                    // Con una lectura de APT en curso, `r` en System Updates solo lo dice, sin
                    // esperar al inventario.
                    match state.updates_on_refresh() {
                        UpdatesRefresh::Busy => {}
                        refresh => {
                            state.refreshed(app::inventory(&Sources::live()));
                            state.networked(app::networking());
                            if refresh == UpdatesRefresh::Read {
                                read_updates(&mut apt, &mut state);
                            }
                        }
                    }
                    dirty = true;
                }
                Action::LoadCatalogs => {
                    load_catalogs(&mut state);
                    dirty = true;
                }
                Action::Review => {
                    // Antes de abrir otra sesión: su bloqueo impediría abrir la nueva.
                    drop(session.take());
                    session = open_review(&mut state, &|r| app::apply_open(r, app::Screen::Stdout));
                    // Una adopción de red con la que no se calcula el plan se deshizo: el plan
                    // otra vez, sin ella.
                    if state.take_again() {
                        drop(session.take());
                        session =
                            open_review(&mut state, &|r| app::apply_open(r, app::Screen::Stdout));
                    }
                    dirty = true;
                }
                Action::Execute => {
                    if applies(&state, &screen) {
                        if let Some(open) = session.take() {
                            execute(open, &mut state, &mut *screen, &env, &mut input);
                        }
                    }
                    dirty = true;
                }
                Action::RefreshApt => {
                    refresh_updates(&mut apt, &mut state);
                    dirty = true;
                }
                Action::ReviewUpgrade(mode) => {
                    if let Some(old) = job.take() {
                        old.close();
                    }
                    match UpgradeJob::start(mode) {
                        Ok(started) => job = Some(started),
                        Err(e) => state.upgrade_opened(Err(format!("cannot plan: {e}"))),
                    }
                    dirty = true;
                }
                Action::ExecuteUpgrade => {
                    if applies(&state, &screen) {
                        match job.as_mut().and_then(|j| j.go.take()) {
                            Some(go) if go.send(()).is_ok() => state.upgrade_applying(),
                            _ => state.upgrade_executed(Err(
                                "the plan is no longer open: nothing was changed; review it again"
                                    .to_owned(),
                            )),
                        }
                    }
                    dirty = true;
                }
                Action::ReviewService => {
                    if let Some(old) = service.take() {
                        old.close();
                    }
                    if let Some(asked) = &state.service {
                        match ServiceJob::start(asked.action, asked.unit.clone()) {
                            Ok(started) => service = Some(started),
                            Err(e) => state.service_opened(Err(format!("cannot plan: {e}"))),
                        }
                    }
                    dirty = true;
                }
                Action::ExecuteService => {
                    if applies(&state, &screen) {
                        if service.as_mut().is_some_and(ServiceJob::authorize) {
                            state.service_applying();
                        } else {
                            state.service_executed(Err(
                                "the plan is no longer open: nothing was changed; review it again"
                                    .to_owned(),
                            ));
                        }
                    }
                    dirty = true;
                }
                Action::Redraw => dirty = true,
                Action::None => {}
            },
            Event::Resize => dirty = true,
            Event::Terminate => break,
            Event::Hangup => {
                lost = true;
                break;
            }
            Event::Timeout => {}
        }
    }
    // La acción autorizada acaba antes de salir (`ServiceJob::drop`); con el terminal ahí, la
    // pantalla lo dice mientras.
    if service.as_ref().is_some_and(ServiceJob::running) && !lost {
        state.service_leaving();
        let _ = redraw(&mut *screen, &mut state, &env);
    }
    Ok(())
}

/// La lectura de APT en curso, o su refresco, que `stop` para. Al soltarse, en cualquier salida de
/// `run`, sus órdenes se matan y se recogen. Se espera al hilo como mucho medio segundo en una
/// lectura y, en un refresco, lo que tarda `finish` en parar `apt-get update` (dos `GRACE` de 2 s):
/// si no, seguiría vivo con el bloqueo de DebTune.
struct AptRead {
    rx: Option<Receiver<Result<UpdatesResponse, ErrorResponse>>>,
    stop: Option<Arc<AtomicBool>>,
}

impl Drop for AptRead {
    fn drop(&mut self) {
        if let Some(rx) = self.rx.take() {
            STOP_APT.store(true, Ordering::SeqCst);
            if let Some(stop) = &self.stop {
                stop.store(true, Ordering::SeqCst);
            }
            let wait = if self.stop.is_some() { 10_000 } else { 500 };
            let _ = rx.recv_timeout(Duration::from_millis(wait));
        }
    }
}

/// Empieza una lectura de APT en un hilo y la marca en curso; sin hilo, el error queda como
/// resultado.
fn read_updates(apt: &mut AptRead, state: &mut State) {
    let (tx, rx) = mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("apt".to_owned())
        .spawn(move || {
            let _ = tx.send(app::updates_check(&Sources::live()));
        });
    match spawned {
        Ok(_) => {
            state.updates_reading = true;
            apt.rx = Some(rx);
        }
        Err(e) => state.updates_read(Err(format!("cannot read the package lists: {e}"))),
    }
}

/// `Refresh APT`: `updates check --refresh` en un hilo, que para el `stop` de `apt` al salir de la
/// TUI. Mientras dura, tiene el bloqueo de DebTune.
fn refresh_updates(apt: &mut AptRead, state: &mut State) {
    let (tx, rx) = mpsc::channel();
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    let spawned = std::thread::Builder::new()
        .name("apt".to_owned())
        .spawn(move || {
            let _ = tx.send(app::updates_refresh_until(&Sources::live(), &flag));
        });
    match spawned {
        Ok(_) => {
            state.updates_reading = true;
            state.updates_refreshing = true;
            state.updates_refused = None;
            apt.rx = Some(rx);
            apt.stop = Some(stop);
        }
        Err(e) => state.updates_refreshed(Err(format!("cannot refresh the package lists: {e}"))),
    }
}

/// Lo que dice el hilo de Review plan de los paquetes.
enum JobEvent {
    Opened(Box<Result<(UpdatesPlan, Option<review::Session>), ErrorResponse>>),
    Progress(String),
    Done(Result<UpgradeResult, ErrorResponse>),
}

/// El hilo de Review plan de los paquetes: abre `updates apply` (el bloqueo de DebTune, el plan y
/// su transacción), espera la autorización y aplica. `UpgradeSession` no cambia de hilo: su estado
/// lleva un reloj que no es `Send`. Soltar `go` sin enviar es no autorizar: el hilo suelta la
/// sesión, y con ella el bloqueo, sin cambiar nada.
struct UpgradeJob {
    events: Receiver<JobEvent>,
    go: Option<Sender<()>>,
    thread: JoinHandle<()>,
    /// El hilo acabó y el estado ya lo sabe.
    ended: bool,
}

impl UpgradeJob {
    fn start(mode: UpgradeMode) -> std::io::Result<UpgradeJob> {
        let (tx, events) = mpsc::channel();
        let (go, authorized) = mpsc::channel::<()>();
        let thread = std::thread::Builder::new()
            .name("upgrade".to_owned())
            .spawn(move || {
                let sources = Sources::live();
                let session = match app::updates_apply_open(&sources, mode, app::Screen::Stdout) {
                    Ok(UpgradeOpened::Session(session)) => session,
                    Ok(UpgradeOpened::Plan(plan)) => {
                        let _ = tx.send(JobEvent::Opened(Box::new(Ok((*plan, None)))));
                        return;
                    }
                    Err(e) => {
                        let _ = tx.send(JobEvent::Opened(Box::new(Err(e))));
                        return;
                    }
                };
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                let shown = review::Session {
                    transaction_id: session.transaction_id().to_owned(),
                    expires_at: now.saturating_add(app::PLAN_TTL.as_secs()),
                };
                let opened = Box::new(Ok((session.plan().clone(), Some(shown))));
                if tx.send(JobEvent::Opened(opened)).is_err() || authorized.recv().is_err() {
                    return;
                }
                let progress = |line: &str| {
                    let _ = tx.send(JobEvent::Progress(line.to_owned()));
                };
                let _ = tx.send(JobEvent::Done(session.execute(&sources, &progress)));
            })?;
        Ok(UpgradeJob {
            events,
            go: Some(go),
            thread,
            ended: false,
        })
    }

    /// Pasa al estado lo que dijo el hilo; `true` si dijo algo. Todo lo pendiente de una vez: el
    /// progreso de dpkg puede llegar más deprisa que los dibujos.
    fn poll(&mut self, state: &mut State) -> bool {
        if self.ended {
            return false;
        }
        let mut said = false;
        loop {
            match self.events.try_recv() {
                Ok(JobEvent::Opened(opened)) => state.upgrade_opened((*opened).map_err(coded)),
                Ok(JobEvent::Progress(line)) => state.upgrade_progressed(line),
                Ok(JobEvent::Done(result)) => state.upgrade_executed(result.map_err(coded)),
                Err(TryRecvError::Empty) => return said,
                Err(TryRecvError::Disconnected) => {
                    self.ended = true;
                    state.upgrade_stopped();
                    return true;
                }
            }
            said = true;
        }
    }

    /// Sin autorizar, si aún no se autorizó, y esperando al hilo: solo se cierra cuando ya no
    /// planifica ni aplica (`State::upgrade_key`), así que acaba enseguida y suelta el bloqueo
    /// antes de que se pueda pedir otra cosa.
    fn close(self) {
        drop(self.go);
        let _ = self.thread.join();
    }
}

/// Lo que dice el hilo de Review plan de una acción sobre una unidad.
enum ServiceEvent {
    Opened(Box<Result<(ServicePlan, Option<review::Session>), ErrorResponse>>),
    Done(Box<Result<ServiceResult, ErrorResponse>>),
}

/// El hilo de Review plan de una acción sobre una unidad: abre la acción (el bloqueo de DebTune,
/// el plan y su transacción), espera la autorización y la aplica. `ServiceSession` no cambia de
/// hilo, como `UpgradeSession`, y `systemctl` muere con el hilo que lo lanzó (`PDEATHSIG`). Soltar
/// `go` sin enviar es no autorizar: el hilo suelta la sesión, y con ella el bloqueo, sin cambiar
/// nada. Una vez autorizada, soltar el trabajo espera a que acabe: el hilo guarda el resultado.
struct ServiceJob {
    events: Receiver<ServiceEvent>,
    go: Option<Sender<()>>,
    thread: Option<JoinHandle<()>>,
    /// Se envió `go`.
    authorized: bool,
    /// El hilo acabó y el estado ya lo sabe.
    ended: bool,
}

impl ServiceJob {
    fn start(action: ServiceAction, unit: String) -> io::Result<ServiceJob> {
        ServiceJob::spawn(move |tx, authorized| {
            let sources = Sources::live();
            let session = match app::services_open(&sources, action, &unit, app::Screen::Stdout) {
                Ok(ServiceOpened::Session(session)) if !services::cli_only(session.plan()) => {
                    session
                }
                // Un plan que solo se aplica por CLI se muestra sin sesión: se suelta aquí.
                Ok(ServiceOpened::Session(session)) => {
                    let plan = session.plan().clone();
                    let _ = tx.send(ServiceEvent::Opened(Box::new(Ok((plan, None)))));
                    return;
                }
                Ok(ServiceOpened::Plan(plan)) => {
                    let _ = tx.send(ServiceEvent::Opened(Box::new(Ok((*plan, None)))));
                    return;
                }
                Err(e) => {
                    let _ = tx.send(ServiceEvent::Opened(Box::new(Err(e))));
                    return;
                }
            };
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let shown = review::Session {
                transaction_id: session.transaction_id().to_owned(),
                expires_at: now.saturating_add(app::PLAN_TTL.as_secs()),
            };
            let opened = Box::new(Ok((session.plan().clone(), Some(shown))));
            if tx.send(ServiceEvent::Opened(opened)).is_err() || authorized.recv().is_err() {
                return;
            }
            // Como en la CLI: SIGINT, SIGTERM y SIGHUP bloqueadas en este hilo, y en `systemctl` y
            // las lecturas que lanza, que heredan la máscara; las banderas las recibe el principal.
            let _held = app::hold_signals();
            let _ = tx.send(ServiceEvent::Done(Box::new(session.execute(&sources))));
        })
    }

    /// `work` en su hilo, con lo que dice y la autorización.
    fn spawn(
        work: impl FnOnce(Sender<ServiceEvent>, Receiver<()>) + Send + 'static,
    ) -> io::Result<ServiceJob> {
        let (tx, events) = mpsc::channel();
        let (go, authorized) = mpsc::channel::<()>();
        let thread = std::thread::Builder::new()
            .name("service".to_owned())
            .spawn(move || work(tx, authorized))?;
        Ok(ServiceJob {
            events,
            go: Some(go),
            thread: Some(thread),
            authorized: false,
            ended: false,
        })
    }

    /// Envía `go`; `false` si el hilo ya no lo espera.
    fn authorize(&mut self) -> bool {
        self.authorized = self.go.take().is_some_and(|go| go.send(()).is_ok());
        self.authorized
    }

    /// Si la acción autorizada sigue en su hilo.
    fn running(&self) -> bool {
        self.authorized && !self.ended
    }

    /// Ya sin calcular el plan (`State::service_key`): sin autorizar, el hilo solo espera `go` y
    /// acaba enseguida, así que se le espera y suelta el bloqueo antes de que se pida otra cosa.
    fn close(mut self) {
        drop(self.go.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }

    /// Pasa al estado lo que dijo el hilo; `true` si dijo algo.
    fn poll(&mut self, state: &mut State) -> bool {
        if self.ended {
            return false;
        }
        let mut said = false;
        loop {
            match self.events.try_recv() {
                Ok(ServiceEvent::Opened(opened)) => state.service_opened((*opened).map_err(coded)),
                Ok(ServiceEvent::Done(result)) => state.service_executed((*result).map_err(coded)),
                Err(TryRecvError::Empty) => return said,
                Err(TryRecvError::Disconnected) => {
                    self.ended = true;
                    state.service_stopped();
                    return true;
                }
            }
            said = true;
        }
    }
}

impl Drop for ServiceJob {
    /// Sin autorizar, el hilo deja de esperar `go` y no se le espera: aún no cambió nada, y si sigue
    /// calculando el plan, el proceso puede acabar con él. Autorizada, se espera a que acabe, en
    /// cualquier salida de `run`, y lo tecleado mientras, que el bucle ya no lee, no llega a la shell.
    fn drop(&mut self) {
        drop(self.go.take());
        if let Some(thread) = self.thread.take().filter(|_| self.authorized) {
            let _ = thread.join();
            let _ = nix::sys::termios::tcflush(io::stdin(), nix::sys::termios::FlushArg::TCIFLUSH);
        }
    }
}

/// Si `Execute`, `ExecuteUpgrade` o `ExecuteService` aplican ya. Los modales `high-risk` e `irreversible` solo
/// aplican con el tamaño con el que se vieron enteros: `Input` entrega las teclas en cola antes que
/// un `resize` pendiente (`input.rs`, `next`). Si el tamaño cambió, no se aplica, y el bucle vuelve
/// a dibujar.
fn applies<B: Backend>(state: &State, screen: &Terminal<B>) -> bool {
    let modal = matches!(
        state.review.as_ref().and_then(|r| r.run.as_ref()),
        Some(Run::HighRisk { .. })
    ) || matches!(
        state.upgrade.as_ref().and_then(|u| u.run.as_ref()),
        Some(upgrade::Run::Confirm { .. })
    ) || matches!(
        state.service.as_ref().and_then(|s| s.run.as_ref()),
        Some(services::Run::Confirm { .. })
    );
    !modal
        || screen
            .size()
            .is_ok_and(|s| (s.width, s.height) == state.drawn)
}

/// Ajusta el estado al tamaño y dibuja. El tamaño es el del frame que se dibuja: `Terminal::draw`
/// lo vuelve a consultar (`autoresize`), y otra consulta antes podría dar otro, así que el modal
/// `high-risk` se mediría con un tamaño que no se vio.
fn redraw<B: Backend>(screen: &mut Terminal<B>, state: &mut State, env: &Env) -> io::Result<()> {
    let theme = Theme::resolve(state.theme, env);
    screen.draw(|frame| {
        view::prepare(state, frame.area(), &theme);
        view::draw(frame, state, &theme);
    })?;
    Ok(())
}

/// Review plan de las ediciones. Como root, con la `ApplySession` que abre `open` (D11; en la TUI,
/// `app::apply_open`): el bloqueo, la limpieza, el plan y el `transaction_id`; sin root, el plan
/// informativo de `app::plan`.
fn open_review<'a>(
    state: &mut State,
    open: &dyn Fn(&ApplyRequest) -> Result<Opened<'a>, ErrorResponse>,
) -> Option<Box<ApplySession<'a>>> {
    let resolve_drift = state.resolve_drift();
    let network_edits = state.network_edits();
    if !state.admin {
        state.reviewed(app::plan(&PlanRequest {
            recipe: state.edits.recipe(),
            resolve_drift,
            keep_managed: true,
            confirm_within: None,
            network_edits,
        }));
        return None;
    }
    let opened = open(&ApplyRequest {
        recipe: state.edits.recipe(),
        resolve_drift,
        keep_managed: true,
        confirm_within: None,
        network_edits,
    });
    match opened {
        Ok(Opened::Session(open)) => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            state.reviewed_with(
                Ok(open.plan().clone()),
                open.warnings().to_vec(),
                Some(review::Session {
                    transaction_id: open.transaction_id().to_owned(),
                    expires_at: now.saturating_add(app::PLAN_TTL.as_secs()),
                }),
            );
            Some(open)
        }
        Ok(Opened::Plan { plan, warnings }) => {
            state.reviewed_with(Ok(*plan), warnings, None);
            None
        }
        Err(e) => {
            state.reviewed(Err(e));
            None
        }
    }
}

/// Aplica el plan autorizado: el `plan_id` que se mostró (DA-08). SIGINT, SIGTERM y SIGHUP quedan
/// bloqueadas hasta haber dibujado el resultado, como en `debtune apply`; una pendiente se atiende
/// después y la TUI sale. Lo tecleado mientras se aplicaba se descarta antes de dibujar el
/// resultado: así no actúa sobre él, y lo que se pulse después de verlo sí. Si la sesión se corta,
/// los errores al dibujar se ignoran: el resultado queda en el estado (`debtune status`).
fn execute<B: Backend>(
    open: Box<ApplySession<'_>>,
    state: &mut State,
    screen: &mut Terminal<B>,
    env: &Env,
    input: &mut Input,
) {
    let held = app::hold_signals();
    let plan_id = open.plan().plan_id.clone();
    state.applying();
    let _ = redraw(screen, state, env);
    let shared = RefCell::new((state, screen));
    let progress = |p: Progress<'_>| {
        let mut guard = shared.borrow_mut();
        let (state, screen) = &mut *guard;
        state.progressed(p);
        let _ = redraw(screen, state, env);
    };
    let result = open.execute(&plan_id, &progress);
    input.discard();
    let (state, screen) = shared.into_inner();
    state.executed(result);
    let _ = redraw(screen, state, env);
    drop(held);
}

fn load_catalogs(state: &mut State) {
    let live = Sources::live();
    state.catalogs_loaded(app::locale_catalog(&live), app::zone_catalog(&live));
}
