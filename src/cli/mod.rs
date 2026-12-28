//! Línea de órdenes (02 §7). Solo llama a `app`; la salida de texto se construye desde sus
//! respuestas. Sin subcomando abre la TUI (`ui`).

mod args;
pub mod exit;
mod text;

use std::fmt;
use std::io::{self, Write};
use std::process::ExitCode;

use clap::error::ErrorKind;
use clap::{CommandFactory, Parser};
use serde::Serialize;

use crate::app::{
    self, ApplyRequest, ApplyResult, ErrorResponse, FieldId, Opened, Plan, PlanRequest, Progress,
    RecipeSource, Recovered, Sources, TransactionState, ValidateRequest,
};
use crate::model::{ErrorCode, PlanStatus};
use crate::ui::{self, ThemeName};
use args::{
    Cli, Command, ServiceArg, ServiceTarget, ServicesCommand, ThemeArg, UpdatesCommand, UpgradeArg,
};
use exit::Outcome;

/// Punto de entrada: clap termina el proceso con exit 2 ante un uso incorrecto (DA-10).
pub fn run() -> ExitCode {
    let cli = Cli::parse();
    match &cli.command {
        Some(Command::Plan { resolve_drift, .. }) => fields("plan", resolve_drift),
        Some(Command::Apply { resolve_drift, .. }) => fields("apply", resolve_drift),
        _ => {}
    }
    match cli.command {
        None => tui(cli.theme),
        Some(Command::Validate { file }) => validate(ValidateRequest { file }),
        Some(Command::Plan {
            file,
            json,
            resolve_drift,
            confirm_within,
        }) => plan(
            PlanRequest {
                recipe: RecipeSource::File(file),
                resolve_drift,
                keep_managed: false,
                confirm_within: Some(confirm_within),
                network_edits: Vec::new(),
            },
            json,
        ),
        Some(Command::Apply {
            file,
            json,
            resolve_drift,
            confirm_within,
        }) => apply(
            ApplyRequest {
                recipe: RecipeSource::File(file),
                resolve_drift,
                keep_managed: false,
                confirm_within: Some(confirm_within),
                network_edits: Vec::new(),
            },
            json,
        ),
        Some(Command::Rollback { id, json }) => rollback(&id, json),
        Some(Command::Confirm { id, json }) => confirm(&id, json),
        Some(Command::Recover {
            id: Some(id),
            boot: false,
            verify: false,
        }) => recover(&id),
        Some(Command::Recover { boot: true, .. }) => recover_boot(),
        Some(Command::Recover { .. }) => recover_verify(),
        Some(Command::Inventory { json }) => query(
            app::inventory(&Sources::live()),
            json,
            "inventory",
            text::inventory,
        ),
        Some(Command::Status { json }) => {
            query(app::status(&Sources::live()), json, "status", text::status)
        }
        Some(Command::Updates {
            command: UpdatesCommand::Check { json, refresh },
        }) => query(
            if refresh {
                app::updates_refresh(&Sources::live())
            } else {
                app::updates_check(&Sources::live())
            },
            json,
            "updates check",
            text::updates,
        ),
        Some(Command::Updates {
            command: UpdatesCommand::Plan { mode, json },
        }) => updates_plan(mode, json),
        Some(Command::Updates {
            command: UpdatesCommand::Apply { mode, json },
        }) => updates_apply(mode, json),
        Some(Command::Updates {
            command: UpdatesCommand::Gate { id, mark },
        }) => updates_gate(&id, mark),
        Some(Command::Updates {
            command: UpdatesCommand::Worker { id, lock_fd, go_fd },
        }) => updates_worker(&id, lock_fd, go_fd),
        Some(Command::Services { command }) => services(command),
    }
}

fn service_action(action: ServiceArg) -> app::ServiceAction {
    match action {
        ServiceArg::Start => app::ServiceAction::Start,
        ServiceArg::Stop => app::ServiceAction::Stop,
        ServiceArg::Restart => app::ServiceAction::Restart,
        ServiceArg::Reload => app::ServiceAction::Reload,
        ServiceArg::Enable => app::ServiceAction::Enable,
        ServiceArg::Disable => app::ServiceAction::Disable,
    }
}

/// `debtune services` (plan de P4, P4-4).
fn services(command: ServicesCommand) -> ExitCode {
    let (action, target) = match command {
        ServicesCommand::Plan { action, target } => {
            let sources = Sources::live();
            return match app::services_plan_live(&sources, service_action(action), &target.unit) {
                Ok(plan) => deliver_services_plan(&plan, target.json),
                Err(e) => refused(&e, target.json, "services plan"),
            };
        }
        ServicesCommand::Start(t) => (app::ServiceAction::Start, t),
        ServicesCommand::Stop(t) => (app::ServiceAction::Stop, t),
        ServicesCommand::Restart(t) => (app::ServiceAction::Restart, t),
        ServicesCommand::Reload(t) => (app::ServiceAction::Reload, t),
        ServicesCommand::Enable(t) => (app::ServiceAction::Enable, t),
        ServicesCommand::Disable(t) => (app::ServiceAction::Disable, t),
    };
    services_act(action, &target)
}

/// `services plan`: exit 0 con el plan `planned` o `no_changes`, 4 `blocked` (DA-10).
fn deliver_services_plan(plan: &app::ServicePlan, json: bool) -> ExitCode {
    let outcome = if plan.status == PlanStatus::Blocked {
        Outcome::Blocked
    } else {
        Outcome::NoChanges
    };
    let exit = ExitCode::from(outcome.exit_code());
    if json {
        print_json(plan, exit)
    } else {
        print(
            format_args!("{}", text::services_plan(plan).trim_end()),
            exit,
        )
    }
}

/// Una acción de `services` (DA-08 v1): el plan, `apply` y, para una unidad de acceso desde la
/// consola, su nombre; después la orden y su comprobación. Antes de `ARM` no se cambia nada.
fn services_act(action: app::ServiceAction, target: &ServiceTarget) -> ExitCode {
    let command = format!("services {action}");
    let json = target.json;
    let screen = screen(json);
    let sources = Sources::live();
    let session = match app::services_open(&sources, action, &target.unit, screen) {
        Ok(app::ServiceOpened::Session(session)) => session,
        Ok(app::ServiceOpened::Plan(plan)) => return deliver_services_plan(&plan, json),
        Err(e) => return refused(&e, json, &command),
    };
    // Sin el plan a la vista no se autoriza (DA-08).
    let shown = show(
        screen,
        format_args!("{}", text::services_plan(session.plan()).trim_end()),
    ) && show(
        screen,
        format_args!(
            "{}",
            text::row_line("Transaction", session.transaction_id())
        ),
    );
    if !shown || !ask(screen, app::APPLY_PROMPT, "apply") {
        return refused(&session.decline(), json, &command);
    }
    if session.plan().confirm_unit {
        let unit = session.plan().unit.clone();
        let shown = show(
            screen,
            format_args!(
                "{}",
                text::row_line(
                    "Access",
                    format_args!("{unit} gives access to this machine")
                )
            ),
        );
        if !shown || !ask(screen, app::UNIT_PROMPT, &unit) {
            return refused(&session.decline(), json, &command);
        }
    }
    // Hasta haber mostrado el resultado: un SSH que se corta no deja la orden a medias.
    let _signals = app::hold_signals();
    match session.execute(&sources) {
        Ok(result) => {
            let outcome = result.state.map_or(Outcome::InterventionRequired, |s| {
                transaction_outcome(s, false)
            });
            let exit = ExitCode::from(outcome.exit_code());
            if json {
                let _ = print_json(&result, exit);
                exit
            } else {
                say(format_args!("{}", text::service_result(&result).trim_end()));
                exit
            }
        }
        Err(e) => refused(&e, json, &command),
    }
}

/// Un campo de `--resolve-drift` que no existe es un error de uso, como cualquier valor que
/// clap rechaza. Lo comprueba aquí `FieldId::parse`, el mismo que usa `app`: `args.rs` no puede
/// depender del crate (lo incluye `build.rs`) y las rutas de red no son una lista fija.
fn fields(command: &str, names: &[String]) {
    if let Some(name) = names.iter().find(|n| FieldId::parse(n).is_none()) {
        // Con el uso del subcomando, como los errores que da clap.
        let mut cli = Cli::command();
        cli.build();
        let mut sub = cli.find_subcommand(command).cloned().unwrap_or(cli);
        sub.error(
            ErrorKind::InvalidValue,
            format!(
                "{name:?} is not a field for --resolve-drift: use one of {}, or \
                     network.interfaces.<id>.<field>",
                app::FIELDS.join(", ")
            ),
        )
        .exit();
    }
}

/// La TUI. Si no puede arrancar (p. ej. no hay terminal), es un bloqueo previo (DA-10): no ha
/// cambiado nada. Salir con `q`, Ctrl+C, una señal o el corte de la sesión devuelve 0.
fn tui(theme: Option<ThemeArg>) -> ExitCode {
    let theme = theme.map(|t| match t {
        ThemeArg::Dark => ThemeName::Dark,
        ThemeArg::Light => ThemeName::Light,
        ThemeArg::Terminal => ThemeName::Terminal,
    });
    match ui::run(theme) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            stderr(format_args!("debtune: {e}"));
            ExitCode::from(Outcome::Blocked.exit_code())
        }
    }
}

fn validate(request: ValidateRequest) -> ExitCode {
    match app::validate(&request) {
        Ok(response) => print(
            format_args!(
                "{}: valid for schema_version {} (its form only: debtune plan checks it against \
                 this system)",
                request.file.display(),
                response.schema_version
            ),
            ExitCode::SUCCESS,
        ),
        Err(e) => report(&request.file.display(), &e),
    }
}

/// El resultado de un plan (DA-10): `planned` y `no_changes` son 0; `blocked`, validación fallida
/// si alguna causa es un valor de la receta que no existe en el target, y si no, bloqueo previo.
fn plan_outcome(plan: &Plan) -> Option<Outcome> {
    (plan.status == PlanStatus::Blocked).then(|| {
        if plan
            .blocked
            .iter()
            .any(|c| c.code == Some(ErrorCode::InvalidRecipe))
        {
            Outcome::ValidationFailed
        } else {
            Outcome::Blocked
        }
    })
}

/// `debtune plan`: el plan sale también cuando es `blocked`, en JSON o en texto. Un error antes de
/// planificar (receta ilegible o inválida) sale como en `validate`.
fn plan(request: PlanRequest, json: bool) -> ExitCode {
    match app::plan(&request) {
        Ok(p) => {
            let exit =
                plan_outcome(&p).map_or(ExitCode::SUCCESS, |o| ExitCode::from(o.exit_code()));
            if json {
                print_json(&p, exit)
            } else {
                print(format_args!("{}", text::plan(&p).trim_end()), exit)
            }
        }
        Err(e) if json => print_json(
            &e,
            ExitCode::from(Outcome::before_change(e.error.code).exit_code()),
        ),
        Err(e) => report(&request.recipe, &e),
    }
}

/// El resultado de una transacción (DA-10). En `rollback`, `rolled_back` es el resultado esperado
/// (0); en `apply`, un fallo (6). Una transacción sin estado final (su estado final no se pudo
/// guardar, o una reversión de red que el apagado deja a las unidades de arranque) requiere
/// intervención.
fn transaction_outcome(state: TransactionState, rollback: bool) -> Outcome {
    match state {
        TransactionState::Committed => Outcome::Committed,
        TransactionState::RolledBack if rollback => Outcome::Committed,
        TransactionState::RolledBack | TransactionState::Failed => Outcome::Failed,
        TransactionState::AwaitingConfirmation => Outcome::AwaitingConfirmation,
        _ => Outcome::InterventionRequired,
    }
}

/// Un error antes de cambiar nada, en JSON o en texto.
fn refused(e: &ErrorResponse, json: bool, command: &str) -> ExitCode {
    let exit = ExitCode::from(Outcome::before_change(e.error.code).exit_code());
    if json {
        print_json(e, exit)
    } else {
        let code = e.error.code.map_or_else(String::new, |c| format!("{c}: "));
        stderr(format_args!(
            "debtune: {command}: {code}{}",
            e.error.message
        ));
        exit
    }
}

/// Escribe en el terminal sin detenerse si ya no se puede (la sesión se cortó): la transacción
/// sigue y su resultado queda en el estado (plan de P2, §2.9).
fn say(line: fmt::Arguments<'_>) {
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

/// Dónde lee la persona el plan, las preguntas y el progreso: con `--json`, stderr, y stdout
/// queda solo para el documento.
fn screen(json: bool) -> app::Screen {
    if json {
        app::Screen::Stderr
    } else {
        app::Screen::Stdout
    }
}

/// Una línea para la persona en `screen`; `false` si no se pudo escribir: un terminal abierto
/// solo para leer pasa `isatty`.
fn show(screen: app::Screen, line: fmt::Arguments<'_>) -> bool {
    match screen {
        app::Screen::Stdout => {
            let mut out = io::stdout().lock();
            writeln!(out, "{line}").and_then(|()| out.flush()).is_ok()
        }
        app::Screen::Stderr => writeln!(io::stderr().lock(), "{line}").is_ok(),
    }
}

/// `debtune apply` (plan de P2, §2.9): el plan, la autorización escribiendo `apply` y la
/// transacción. Antes de `ARM` no se cambia nada.
fn apply(request: ApplyRequest, json: bool) -> ExitCode {
    let screen = screen(json);
    let session = match app::apply_open(&request, screen) {
        Ok(Opened::Session(session)) => session,
        Ok(Opened::Plan { plan, warnings }) => {
            for w in &warnings {
                stderr(format_args!("debtune: apply: {w}"));
            }
            let exit =
                plan_outcome(&plan).map_or(ExitCode::SUCCESS, |o| ExitCode::from(o.exit_code()));
            return if json {
                print_json(&plan, exit)
            } else {
                print(format_args!("{}", text::plan(&plan).trim_end()), exit)
            };
        }
        Err(e) if e.error.code.is_some() || json => return refused(&e, json, "apply"),
        Err(e) => return report(&request.recipe, &e),
    };
    // Sin el plan a la vista no se autoriza (DA-08).
    let shown = show(
        screen,
        format_args!("{}", text::plan(session.plan()).trim_end()),
    ) && show(
        screen,
        format_args!(
            "{}",
            text::row_line("Transaction", session.transaction_id())
        ),
    ) && session
        .warnings()
        .iter()
        .all(|w| show(screen, format_args!("{}", text::row_line("Warning", w))));
    if !shown || !ask(screen, app::APPLY_PROMPT, "apply") {
        return refused(&session.decline(), json, "apply");
    }
    // Hasta haber mostrado el resultado (§2.9 del plan de P2).
    let _signals = app::hold_signals();
    let plan_id = session.plan().plan_id.clone();
    // Ya autorizada, un terminal que se pierde no corta la transacción.
    let progress = |p: Progress<'_>| {
        if let Some(line) = text::progress(p) {
            let _ = show(screen, format_args!("{line}"));
        }
    };
    match session.execute(&plan_id, &progress) {
        Ok(result) => deliver(&result, json, false),
        Err(e) => refused(&e, json, "apply"),
    }
}

/// `debtune rollback ID` (DA-06).
fn rollback(id: &str, json: bool) -> ExitCode {
    let _signals = app::hold_signals();
    match app::rollback(id) {
        Ok(result) => deliver(&result, json, true),
        Err(e) => refused(&e, json, "rollback"),
    }
}

/// `debtune confirm ID` (glosario §5, DA-02).
fn confirm(id: &str, json: bool) -> ExitCode {
    let _signals = app::hold_signals();
    match app::confirm(id) {
        Ok(result) => deliver(&result, json, false),
        Err(e) => refused(&e, json, "confirm"),
    }
}

/// `debtune recover ID` (plan de P3, §2.8), que ejecuta el temporizador: su salida va al journal.
/// Sale bien con la transacción final o rearmada, y con error mientras no lo esté, para que su
/// unidad lo relance (`Restart=on-failure`).
fn recover(id: &str) -> ExitCode {
    let _signals = app::hold_signals();
    match app::recover(id) {
        Ok(Recovered::Nothing(why)) => print(format_args!("{why}"), ExitCode::SUCCESS),
        Ok(Recovered::Rearmed { unit, after_ms }) => print(
            format_args!(
                "transaction {id} awaits confirmation: {unit} rolls it back in {} s unless \
                 debtune confirm {id}",
                after_ms.div_ceil(1000)
            ),
            ExitCode::SUCCESS,
        ),
        Ok(Recovered::Reverted(result)) => {
            say(format_args!("{}", text::apply_result(&result).trim_end()));
            if crate::state::is_final(result.state) {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(Outcome::InterventionRequired.exit_code())
            }
        }
        Err(e) => refused(&e, false, "recover"),
    }
}

/// `debtune recover --boot` (plan de P3, §2.8): con error mientras quede algo sin restaurar, para
/// que su unidad lo relance.
fn recover_boot() -> ExitCode {
    let _signals = app::hold_signals();
    match app::recover_boot() {
        Ok(r) => boot_lines(&r),
        Err(e) => refused(&e, false, "recover --boot"),
    }
}

/// `debtune recover --verify`: con error mientras alguna transacción no llegue a estado final.
fn recover_verify() -> ExitCode {
    let _signals = app::hold_signals();
    match app::recover_verify() {
        Ok((r, results)) => {
            for result in &results {
                say(format_args!("{}", text::apply_result(result).trim_end()));
            }
            boot_lines(&r)
        }
        Err(e) => refused(&e, false, "recover --verify"),
    }
}

fn boot_lines(r: &app::BootRecovery) -> ExitCode {
    for line in &r.lines {
        say(format_args!("{line}"));
    }
    if r.done {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(Outcome::InterventionRequired.exit_code())
    }
}

fn deliver(result: &ApplyResult, json: bool, rollback: bool) -> ExitCode {
    let exit = ExitCode::from(transaction_outcome(result.state, rollback).exit_code());
    if json {
        // La salida puede haberse perdido: el resultado sigue en el estado, y el exit code manda.
        let _ = print_json(result, exit);
        exit
    } else {
        say(format_args!("{}", text::apply_result(result).trim_end()));
        exit
    }
}

/// `updates plan`: exit 0 con el plan `planned` o `no_changes`, 4 `blocked` o sin plan (DA-10). El
/// plan bloqueado se entrega igual, con sus causas.
fn updates_plan(mode: UpgradeArg, json: bool) -> ExitCode {
    let plan = match app::updates_plan(&Sources::live(), upgrade_mode(mode)) {
        Ok(plan) => plan,
        Err(e) => {
            return query::<app::UpdatesPlan>(Err(e), json, "updates plan", text::updates_plan);
        }
    };
    deliver_updates_plan(&plan, json)
}

fn upgrade_mode(mode: UpgradeArg) -> app::UpgradeMode {
    match mode {
        UpgradeArg::Upgrade => app::UpgradeMode::Upgrade,
        UpgradeArg::FullUpgrade => app::UpgradeMode::FullUpgrade,
    }
}

/// Un plan de paquetes sin nada que autorizar: 0 `planned` o `no_changes`, 4 `blocked` (DA-10).
fn deliver_updates_plan(plan: &app::UpdatesPlan, json: bool) -> ExitCode {
    let outcome = if plan.status == PlanStatus::Blocked {
        Outcome::Blocked
    } else {
        Outcome::NoChanges
    };
    let exit = ExitCode::from(outcome.exit_code());
    if json {
        print_json(plan, exit)
    } else {
        print(
            format_args!("{}", text::updates_plan(plan).trim_end()),
            exit,
        )
    }
}

/// `updates apply` (DA-08 v1): el plan, `apply` y, con bajas, `remove`; después lo que dice el
/// trabajador hasta el resultado. Antes de `ARM` no se cambia nada.
fn updates_apply(mode: UpgradeArg, json: bool) -> ExitCode {
    let screen = screen(json);
    let sources = Sources::live();
    let session = match app::updates_apply_open(&sources, upgrade_mode(mode), screen) {
        Ok(app::UpgradeOpened::Session(session)) => session,
        Ok(app::UpgradeOpened::Plan(plan)) => return deliver_updates_plan(&plan, json),
        Err(e) => return refused(&e, json, "updates apply"),
    };
    // Sin el plan a la vista no se autoriza (DA-08).
    let shown = show(
        screen,
        format_args!("{}", text::updates_plan(session.plan()).trim_end()),
    ) && show(
        screen,
        format_args!(
            "{}",
            text::row_line("Transaction", session.transaction_id())
        ),
    ) && show(
        screen,
        format_args!("{}", text::row_line("Note", app::HOOKS_NOTE)),
    );
    if !shown || !ask(screen, app::APPLY_PROMPT, "apply") {
        return refused(&session.decline(), json, "updates apply");
    }
    let removals = session.removals().len();
    if removals > 0 {
        let shown = show(
            screen,
            format_args!(
                "{}",
                text::row_line(
                    "Removals",
                    format_args!("{removals} packages, listed above as Remove")
                )
            ),
        );
        if !shown || !ask(screen, app::REMOVE_PROMPT, "remove") {
            return refused(&session.decline(), json, "updates apply");
        }
    }
    let progress = |line: &str| {
        let _ = show(screen, format_args!("{}", text::row_line("APT", line)));
    };
    match session.execute(&sources, &progress) {
        Ok(result) => {
            let exit = ExitCode::from(transaction_outcome(result.state, false).exit_code());
            if json {
                // La salida puede haberse perdido: el resultado sigue en el estado.
                let _ = print_json(&result, exit);
                exit
            } else {
                say(format_args!("{}", text::upgrade_result(&result).trim_end()));
                exit
            }
        }
        Err(e) => refused(&e, json, "updates apply"),
    }
}

/// Pregunta en `screen` y lee la respuesta de stdin: autoriza solo `word` exacto, y nunca si la
/// pregunta no se pudo escribir.
fn ask(screen: app::Screen, prompt: &str, word: &str) -> bool {
    let asked = match screen {
        app::Screen::Stdout => {
            let mut out = io::stdout().lock();
            write!(out, "{prompt}").and_then(|()| out.flush()).is_ok()
        }
        app::Screen::Stderr => write!(io::stderr().lock(), "{prompt}").is_ok(),
    };
    if !asked {
        return false;
    }
    let mut answer = String::new();
    io::stdin().read_line(&mut answer).is_ok() && answer.trim_end_matches(['\n', '\r']) == word
}

/// `updates gate ID`, que ejecuta APT antes de dpkg: 0 aprueba; 4 veta y APT no llama a dpkg. Su
/// stderr es el de `apt-get`.
fn updates_gate(id: &str, mark: bool) -> ExitCode {
    match app::updates_gate(id, mark) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            stderr(format_args!("debtune: updates gate: {e}"));
            ExitCode::from(Outcome::Blocked.exit_code())
        }
    }
}

/// `updates worker ID`, que lanza `updates apply`: su stdout es el progreso que lee el visor, y su
/// exit, el del estado final.
fn updates_worker(id: &str, lock_fd: i32, go_fd: i32) -> ExitCode {
    match app::updates_worker(id, lock_fd, go_fd) {
        Ok(state) => ExitCode::from(transaction_outcome(state, false).exit_code()),
        Err(e) => {
            say(format_args!("debtune: updates worker: {e}"));
            ExitCode::from(Outcome::Blocked.exit_code())
        }
    }
}

/// Entrega una consulta: con `--json`, la respuesta serializada; si no, su texto. Si no se pudo
/// recoger nada es bloqueo previo (DA-10); con `--json` el error sale también en stdout, como
/// `ErrorResponse`, para que quien espera JSON lo reciba.
fn query<T: Serialize>(
    result: Result<T, ErrorResponse>,
    json: bool,
    command: &str,
    text: fn(&T) -> String,
) -> ExitCode {
    match result {
        Ok(response) if json => print_json(&response, ExitCode::SUCCESS),
        Ok(response) => print(
            format_args!("{}", text(&response).trim_end()),
            ExitCode::SUCCESS,
        ),
        Err(e) => {
            let exit = ExitCode::from(Outcome::before_change(e.error.code).exit_code());
            if json {
                print_json(&e, exit)
            } else {
                stderr(format_args!("debtune: {command}: {}", e.error.message));
                exit
            }
        }
    }
}

fn print_json<T: Serialize>(value: &T, exit: ExitCode) -> ExitCode {
    match serde_json::to_string_pretty(value) {
        Ok(json) => print(format_args!("{json}"), exit),
        Err(e) => {
            stderr(format_args!("debtune: cannot serialize the response: {e}"));
            ExitCode::from(Outcome::Blocked.exit_code())
        }
    }
}

/// Escribe el resultado en stdout y devuelve `exit`. Si no se puede (p. ej. el lector cerró la
/// tubería), lo dice en stderr y sale con bloqueo previo: la consulta no llegó a entregarse.
/// `println!` haría panic (exit 101, que DA-10 excluye).
fn print(line: fmt::Arguments<'_>, exit: ExitCode) -> ExitCode {
    match writeln!(io::stdout().lock(), "{line}") {
        Ok(()) => exit,
        Err(e) => {
            stderr(format_args!("debtune: cannot write the output: {e}"));
            ExitCode::from(Outcome::Blocked.exit_code())
        }
    }
}

/// `debtune: FILE[:LINE:COLUMN]: [CODE: ][PATH: ]MESSAGE` en stderr.
fn report(file: &dyn fmt::Display, e: &ErrorResponse) -> ExitCode {
    let detail = &e.error;
    let mut text = format!("debtune: {file}");
    if let (Some(line), Some(column)) = (detail.line, detail.column) {
        text.push_str(&format!(":{line}:{column}"));
    }
    if let Some(code) = detail.code {
        text.push_str(&format!(": {code}"));
    }
    if let Some(path) = &detail.path {
        text.push_str(&format!(": {path}"));
    }
    text.push_str(&format!(": {}", detail.message));
    stderr(format_args!("{text}"));
    ExitCode::from(Outcome::before_change(detail.code).exit_code())
}

fn stderr(line: fmt::Arguments<'_>) {
    // Si stderr tampoco se puede escribir no queda otro canal; el exit code sigue informando.
    let _ = writeln!(io::stderr().lock(), "{line}");
}
