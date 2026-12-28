//! Dibujo de la TUI (01 §3–§7): AppShell (cabecera, cuerpo, línea de estado y pie),
//! NavigationList, las pantallas, los campos que se editan y Review plan (plan de P2, §2.11; plan
//! de P3, §2.11), también el de los paquetes (plan de P4, P4-3) y el de una acción sobre un servicio
//! (plan de P4, P4-4). Todo sale de las respuestas de `app`; lo que falta se muestra como
//! `Unavailable` (01 §4.1), nunca como un valor.

use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::Modifier;
use ratatui::symbols::border;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};

use super::edit::{self, Editable, Mode};
use super::net::{self, NetWhat};
use super::review::{self, Button, Review, Run};
use super::services::{self as svc, Menu, ServiceReview};
use super::state::{Data, Notice, Screen, State, state_label};
use super::swirl;
use super::theme::Theme;
use super::upgrade::{self, Slot, Upgrade, mode_word};
use crate::app::{
    self, ApplyResult, BackendNotice, ChangeKind, Description, Field, FieldId, FieldView,
    InterfaceView, InventoryResponse, Management, NetKey, Network, Plan, SSH_CONFIG_SCOPE,
    ServiceUnit, TransactionState, Value,
};
use crate::app::{
    ActionKind, AptSource, Expiry, IndexState, PackageAction, RefreshStatus, Simulation,
    UpdatesPlan, UpgradeResult,
};
use crate::app::{LinkChange, ServicePlan, ServiceResult, UnitState};
use crate::model::{Capability, CollectionStatus, LinkState, NetworkBackend, PlanStatus};

/// Tamaño mínimo (01 §7); por debajo, solo el mensaje de tamaño.
pub const MIN: (u16, u16) = (70, 20);
/// Desde aquí, dos columnas (01 §7).
pub const WIDE: (u16, u16) = (100, 32);
const NAV_WIDTH: u16 = 24;
const UNAVAILABLE: &str = "Unavailable";
const LABEL: usize = 14;
const GAUGE: u64 = 15;
const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

const ASCII_BORDER: border::Set = border::Set {
    top_left: "+",
    top_right: "+",
    bottom_left: "+",
    bottom_right: "+",
    vertical_left: "|",
    vertical_right: "|",
    horizontal_top: "-",
    horizontal_bottom: "-",
};

/// Ajusta el estado al tamaño antes de dibujar: disposición y límite del desplazamiento.
/// El límite se mide en filas de pantalla, después de ajustar las líneas al ancho del panel: el
/// desplazamiento de `Paragraph` es en esas filas.
pub fn prepare(state: &mut State, area: Rect, theme: &Theme) {
    state.drawn = (area.width, area.height);
    state.wide = area.width >= WIDE.0 && area.height >= WIDE.1;
    // Al pasar a una columna con un campo con el foco o en edición, la pantalla sigue abierta: las
    // teclas no pueden ir a un campo que no se ve.
    let editing = matches!(state.mode, Mode::Text { .. } | Mode::Pick { .. });
    if !state.wide && (editing || state.focus.is_some()) {
        state.open = true;
    }
    let height = usize::from(area.height.saturating_sub(6));
    let body = Rect::new(
        area.x,
        area.y + 2,
        area.width,
        area.height.saturating_sub(4),
    );
    // Review plan de una acción sobre un servicio ocupa todo el cuerpo; su modal aplica solo si se
    // ve entero con este tamaño.
    if let Some(sr) = &state.service {
        let lines = service_lines(sr, theme);
        let (max, revealed) = overlay_scroll(&lines, area.width, height, sr.scroll, sr.reveal);
        let shown = area.width >= MIN.0
            && area.height >= MIN.1
            && service_confirm_layout(sr, body, theme).is_some_and(|(_, _, fits)| fits);
        if let Some(sr) = state.service.as_mut() {
            if let Some(scroll) = revealed {
                sr.scroll = u16::try_from(scroll).unwrap_or(u16::MAX);
            }
            sr.reveal = false;
            sr.scroll = sr.scroll.min(max);
            if let Some(svc::Run::Confirm { visible, .. }) = sr.run.as_mut() {
                *visible = shown;
            }
        }
        if shown && matches!(&state.notice, Some(Notice::Warn(m)) if m == review::ENLARGE) {
            state.notice = None;
        }
        return;
    }
    // Review plan de los paquetes ocupa todo el cuerpo; su modal aplica solo si se ve entero con
    // este tamaño.
    if let Some(up) = &state.upgrade {
        let lines = upgrade_lines(up, theme);
        let (max, revealed) = overlay_scroll(&lines, area.width, height, up.scroll, up.reveal);
        let shown = area.width >= MIN.0
            && area.height >= MIN.1
            && irreversible_layout(up, body, theme).is_some_and(|(_, _, fits)| fits);
        if let Some(up) = state.upgrade.as_mut() {
            if let Some(scroll) = revealed {
                up.scroll = u16::try_from(scroll).unwrap_or(u16::MAX);
            }
            up.reveal = false;
            up.scroll = up.scroll.min(max);
            if let Some(upgrade::Run::Confirm { visible, .. }) = up.run.as_mut() {
                *visible = shown;
            }
        }
        if shown && matches!(&state.notice, Some(Notice::Warn(m)) if m == review::ENLARGE) {
            state.notice = None;
        }
        return;
    }
    // Review plan ocupa todo el cuerpo.
    if let Some(review) = &state.review {
        let lines = review_lines(state, review, theme);
        let (max, revealed) =
            overlay_scroll(&lines, area.width, height, review.scroll, review.reveal);
        // El modal `high-risk` aplica solo si se ve entero con este tamaño.
        let shown = area.width >= MIN.0
            && area.height >= MIN.1
            && high_risk_layout(review, body, theme).is_some_and(|(_, _, fits)| fits);
        if let Some(review) = state.review.as_mut() {
            if let Some(scroll) = revealed {
                review.scroll = u16::try_from(scroll).unwrap_or(u16::MAX);
            }
            review.reveal = false;
            review.scroll = review.scroll.min(max);
            if let Some(Run::HighRisk { visible, .. }) = review.run.as_mut() {
                *visible = shown;
            }
        }
        // El aviso de tamaño de un Space anterior deja de ser cierto con el modal entero.
        if shown && matches!(&state.notice, Some(Notice::Warn(m)) if m == review::ENLARGE) {
            state.notice = None;
        }
        return;
    }
    // Interior del panel de detalle: sin cabecera, regla, línea de estado, pie ni bordes.
    let width = if state.wide {
        area.width.saturating_sub(NAV_WIDTH)
    } else {
        area.width
    }
    .saturating_sub(2);
    let lines = screen_lines(state, theme);
    let rows = |lines: &[Line<'static>]| {
        Paragraph::new(lines.to_vec())
            .wrap(Wrap { trim: false })
            .line_count(width)
    };
    // En una lista, el desplazamiento sigue al elemento elegido, contando las filas que ocupan de
    // verdad las líneas ajustadas al ancho.
    if let Mode::Pick { cursor, .. } = &state.mode {
        let at = (PICK_HEADER + cursor).min(lines.len().saturating_sub(1));
        let (top, bottom) = (rows(&lines[..at]), rows(&lines[..=at]));
        let scroll = usize::from(state.scroll);
        let scroll = if bottom <= height {
            0
        } else if top < scroll {
            top
        } else if bottom > scroll + height {
            bottom - height
        } else {
            scroll
        };
        state.scroll = u16::try_from(scroll).unwrap_or(u16::MAX);
        return;
    }
    let max = rows(&lines).saturating_sub(height);
    state.clamp_scroll(u16::try_from(max).unwrap_or(u16::MAX));
    // Con el foco en una fila, o editándola, el desplazamiento la deja a la vista (la que lleva el
    // marcador `>`): Networking no cabe entera. Si ya se ve, no se mueve; si es más alta que el
    // panel, se ancla a su principio, el del marcador, en vez de alternar entre principio y final.
    let focused = lines
        .iter()
        .position(|l| l.spans.first().is_some_and(|s| s.content.starts_with("> ")));
    if let (Some(_), Some(at)) = (state.focus, focused) {
        let (top, bottom) = (rows(&lines[..at]), rows(&lines[..=at]));
        let scroll = usize::from(state.scroll);
        let scroll = if top < scroll || bottom - top >= height {
            top
        } else if bottom > scroll + height {
            bottom - height
        } else {
            scroll
        };
        state.scroll = u16::try_from(scroll).unwrap_or(u16::MAX);
    }
}

/// El desplazamiento máximo de un Review plan con `lines`, en un panel de `width` columnas con
/// `height` filas de texto, y, con `reveal` (el foco se movió), el que deja a la vista la fila de
/// su botón (`> [`): Enter no actúa sobre uno que no se ve. Solo entonces, para que subir a leer
/// el plan siga funcionando.
fn overlay_scroll(
    lines: &[Line<'static>],
    width: u16,
    height: usize,
    scroll: u16,
    reveal: bool,
) -> (u16, Option<usize>) {
    let rows = |lines: &[Line<'static>]| {
        Paragraph::new(lines.to_vec())
            .wrap(Wrap { trim: false })
            .line_count(width.saturating_sub(2))
    };
    let max = u16::try_from(rows(lines).saturating_sub(height)).unwrap_or(u16::MAX);
    let focused = lines
        .iter()
        .position(|l| l.spans.iter().any(|s| s.content.starts_with("> [")));
    let revealed = focused.filter(|_| reveal).map(|at| {
        let (top, bottom) = (rows(&lines[..at]), rows(&lines[..=at]));
        let scroll = usize::from(scroll);
        if top < scroll {
            top
        } else if bottom > scroll + height {
            bottom - height
        } else {
            scroll
        }
    });
    (max, revealed)
}

pub fn draw(frame: &mut Frame, state: &State, theme: &Theme) {
    let area = frame.area();
    frame.render_widget(Block::new().style(theme.base()), area);
    if area.width < MIN.0 || area.height < MIN.1 {
        too_small(frame, area, state, theme);
        return;
    }
    let [header, rule, body, status, footer] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(0),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .areas(area);
    frame.render_widget(header_line(state, theme, header.width), header);
    let rule_char = if theme.unicode { "─" } else { "-" };
    frame.render_widget(
        Paragraph::new(rule_char.repeat(usize::from(rule.width))).style(theme.border()),
        rule,
    );
    if let Some(sr) = &state.service {
        // Detrás del modal, como en Review plan, solo su marco atenuado.
        if matches!(sr.run, Some(svc::Run::Confirm { .. })) {
            frame.render_widget(block("REVIEW PLAN", theme), body);
            frame.buffer_mut().set_style(body, theme.hint());
            service_confirm(frame, body, sr, theme);
        } else {
            scrolled(
                frame,
                body,
                "REVIEW PLAN",
                service_lines(sr, theme),
                sr.scroll,
                theme,
            );
        }
    } else if let Some(up) = &state.upgrade {
        // Detrás del modal, como en Review plan, solo su marco atenuado.
        if matches!(up.run, Some(upgrade::Run::Confirm { .. })) {
            frame.render_widget(block("REVIEW PLAN", theme), body);
            frame.buffer_mut().set_style(body, theme.hint());
            irreversible(frame, body, up, theme);
        } else {
            scrolled(
                frame,
                body,
                "REVIEW PLAN",
                upgrade_lines(up, theme),
                up.scroll,
                theme,
            );
        }
    } else if let Some(review) = &state.review {
        // Detrás de un modal, Review plan es solo su marco atenuado: las teclas solo van al modal,
        // y nada de su texto ni de sus botones asoma alrededor como si fuera del modal (#22).
        if modal_open(review) {
            frame.render_widget(block("REVIEW PLAN", theme), body);
            frame.buffer_mut().set_style(body, theme.hint());
        } else {
            let lines = review_lines(state, review, theme);
            scrolled(frame, body, "REVIEW PLAN", lines, review.scroll, theme);
        }
        match review.run {
            Some(Run::Advisory { apply }) => advisory(frame, body, review, apply, theme),
            Some(Run::HighRisk { .. }) => high_risk(frame, body, review, theme),
            _ => {}
        }
    } else if let Some(menu) = &state.service_menu {
        // Detrás de las acciones, como detrás de un modal de Review plan, solo el marco atenuado
        // de Services: nada de la lista asoma como si fuera del modal (#22).
        frame.render_widget(block("SERVICES", theme), body);
        frame.buffer_mut().set_style(body, theme.hint());
        actions_menu(frame, body, menu, theme);
    } else if state.wide {
        let [left, right] =
            Layout::horizontal([Constraint::Length(NAV_WIDTH), Constraint::Min(0)]).areas(body);
        let nav_height = u16::try_from(Screen::ALL.len()).unwrap_or(0) + 2;
        let [nav, below] =
            Layout::vertical([Constraint::Length(nav_height), Constraint::Min(0)]).areas(left);
        navigation(frame, nav, state, theme);
        if state.screen() == Screen::Overview {
            swirl_area(frame, below, theme);
        }
        detail(frame, right, state, theme);
    } else if state.open {
        detail(frame, body, state, theme);
    } else {
        navigation(frame, body, state, theme);
    }
    frame.render_widget(Paragraph::new(status_line(state, theme)), status);
    frame.render_widget(Paragraph::new(footer_line(state, theme)), footer);
}

fn block<'a>(title: &'a str, theme: &Theme) -> Block<'a> {
    Block::new()
        .borders(Borders::ALL)
        .border_set(if theme.unicode {
            border::PLAIN
        } else {
            ASCII_BORDER
        })
        .border_style(theme.border())
        .title(Span::styled(format!(" {title} "), theme.heading()))
        .style(theme.base())
}

/// Por debajo del mínimo solo se informa del tamaño; `READ ONLY` sigue visible, el primero para
/// que no lo corte un ancho estrecho (01 §6).
fn too_small(frame: &mut Frame, area: Rect, state: &State, theme: &Theme) {
    let lines = vec![
        Line::from(vec![
            Span::styled(privilege(state), theme.accent()),
            Span::styled("   DebTune", theme.heading()),
        ]),
        Line::default(),
        Line::styled(
            format!(
                "Terminal too small: {}x{}. DebTune needs at least {}x{}.",
                area.width, area.height, MIN.0, MIN.1
            ),
            theme.warn(),
        ),
        Line::styled(
            "`debtune inventory` shows the same data as text. q quits.",
            theme.base(),
        ),
    ];
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .style(theme.base()),
        area,
    );
}

/// El indicador de privilegio (01 §6): `ADMIN` como root, `READ ONLY` sin root.
fn privilege(state: &State) -> &'static str {
    if state.admin { "ADMIN" } else { "READ ONLY" }
}

/// `DebTune / <pantalla>` a la izquierda; a la derecha el sistema y los indicadores. El de
/// privilegio nunca se oculta (01 §6): si no cabe todo, se quita antes el nombre del sistema.
fn header_line(state: &State, theme: &Theme, width: u16) -> Line<'static> {
    let left = if state.review.is_some() || state.upgrade.is_some() || state.service.is_some() {
        "DebTune / Review plan".to_owned()
    } else if state.menu_only() {
        "DebTune".to_owned()
    } else {
        format!("DebTune / {}", state.screen().title())
    };
    let mut indicators: Vec<Span<'static>> = Vec::new();
    if matches!(state.data, Data::Stale { .. }) {
        indicators.push(Span::styled("STALE", theme.warn()));
    }
    if state.pending() {
        indicators.push(Span::styled("PENDING CHANGES", theme.warn()));
    }
    indicators.push(Span::styled(privilege(state), theme.accent()));
    let os = state.data.response().and_then(os_short);
    let joined = |spans: &[Span<'static>]| -> usize {
        spans.iter().map(|s| s.content.chars().count() + 3).sum()
    };
    let mut right: Vec<Span<'static>> = Vec::new();
    let room = usize::from(width).saturating_sub(left.chars().count() + 1);
    if let Some(os) = os {
        let candidate = os.chars().count() + 3 + joined(&indicators);
        if candidate <= room {
            right.push(Span::styled(os, theme.label()));
        }
    }
    right.extend(indicators);
    let mut spans = vec![Span::styled(left.clone(), theme.heading())];
    let used = left.chars().count()
        + right
            .iter()
            .map(|s| s.content.chars().count())
            .sum::<usize>()
        + 3 * right.len().saturating_sub(1);
    spans.push(Span::styled(
        " ".repeat(usize::from(width).saturating_sub(used)),
        theme.base(),
    ));
    for (i, span) in right.into_iter().enumerate() {
        if i > 0 {
            spans.push(Span::styled("   ", theme.base()));
        }
        spans.push(span);
    }
    Line::from(spans)
}

/// `Debian 13 Trixie` para Debian; si no, el nombre de os-release.
fn os_short(r: &InventoryResponse) -> Option<String> {
    let os = r.system.os.as_ref()?;
    match (os.id.as_deref(), &os.version_id, &os.codename) {
        (Some("debian"), Some(version), Some(codename)) => {
            let mut chars = codename.chars();
            let codename: String = chars
                .next()
                .map(|c| c.to_uppercase().chain(chars).collect())
                .unwrap_or_default();
            Some(format!("Debian {version} {codename}"))
        }
        _ => os.pretty_name.clone().or_else(|| os.id.clone()),
    }
}

fn navigation(frame: &mut Frame, area: Rect, state: &State, theme: &Theme) {
    let inner_width = usize::from(area.width.saturating_sub(2));
    let lines: Vec<Line> = Screen::ALL
        .iter()
        .enumerate()
        .map(|(i, screen)| {
            if i == state.selected {
                let text = format!("> {}", screen.title());
                Line::styled(format!("{text:<inner_width$}"), theme.selected())
            } else {
                Line::styled(format!("  {}", screen.title()), theme.base())
            }
        })
        .collect();
    frame.render_widget(Paragraph::new(lines).block(block("MENU", theme)), area);
}

/// La espiral, o `Debian`, centrada en los dos ejes en `area`, el hueco bajo el menú.
fn swirl_area(frame: &mut Frame, area: Rect, theme: &Theme) {
    let fits = area.height >= swirl::ROWS && area.width >= swirl::COLS;
    let drawing: Vec<Line> = if theme.swirl && fits {
        swirl::lines()
            .map(|l| Line::styled(l, theme.swirl_style()))
            .collect()
    } else {
        vec![Line::styled("Debian", theme.label())]
    };
    let top = usize::from(area.height).saturating_sub(drawing.len()) / 2;
    let mut lines = vec![Line::default(); top];
    lines.extend(drawing);
    frame.render_widget(
        Paragraph::new(lines)
            .alignment(Alignment::Center)
            .style(theme.base()),
        area,
    );
}

fn detail(frame: &mut Frame, area: Rect, state: &State, theme: &Theme) {
    let title = state.screen().title().to_uppercase();
    let lines = screen_lines(state, theme);
    scrolled(frame, area, &title, lines, state.scroll, theme);
}

/// Un panel con borde desplazado `scroll` filas. Si sus líneas, ajustadas al ancho interior, no
/// caben, una barra sobre el borde derecho marca con su pulgar la parte que se ve (01 §2, §7).
fn scrolled(
    frame: &mut Frame,
    area: Rect,
    title: &str,
    lines: Vec<Line<'static>>,
    scroll: u16,
    theme: &Theme,
) {
    let paragraph = Paragraph::new(lines).wrap(Wrap { trim: false });
    let rows = paragraph.line_count(area.width.saturating_sub(2));
    frame.render_widget(
        paragraph.block(block(title, theme)).scroll((scroll, 0)),
        area,
    );
    let height = usize::from(area.height.saturating_sub(2));
    if rows <= height || height < 2 {
        return;
    }
    // El pulgar, proporcional a lo que se ve, toca un extremo solo con el scroll en ese extremo:
    // mientras quede una fila por ver, no lo parece.
    let max = rows - height;
    let len = (height * height / rows).clamp(1, height - 1);
    let room = height - len;
    let start = match usize::from(scroll).min(max) {
        0 => 0,
        s if s == max => room,
        s => ((s * room + max / 2) / max).clamp(1, room.saturating_sub(1).max(1)),
    };
    let (track, thumb) = if theme.unicode {
        ("│", "█")
    } else {
        ("|", "#")
    };
    let x = area.right().saturating_sub(1);
    let buffer = frame.buffer_mut();
    for (i, y) in (area.y + 1..area.bottom().saturating_sub(1)).enumerate() {
        if (start..start + len).contains(&i) {
            buffer.set_string(x, y, thumb, theme.accent());
        } else {
            buffer.set_string(x, y, track, theme.border());
        }
    }
}

fn status_line(state: &State, theme: &Theme) -> Line<'static> {
    if matches!(
        state.review.as_ref().and_then(|r| r.run.as_ref()),
        Some(Run::Applying { .. })
    ) {
        return Line::styled(
            "Applying the plan: keys are ignored until it ends.",
            theme.warn(),
        );
    }
    if let Some(svc::Run::Running { leaving, .. }) =
        state.service.as_ref().and_then(|s| s.run.as_ref())
    {
        return Line::styled(
            if *leaving {
                "Leaving when the action ends: DebTune waits for it and saves its result."
            } else {
                "Applying the action: keys are ignored until it ends."
            },
            theme.warn(),
        );
    }
    if let Some(up) = state
        .upgrade
        .as_ref()
        .filter(|_| state.mode != Mode::ConfirmQuit)
    {
        if up.started() {
            return Line::styled(
                "Applying the packages: q leaves DebTune and the upgrade goes on.",
                theme.warn(),
            );
        }
        if state.notice.is_none() && matches!(up.run, Some(upgrade::Run::Running { .. })) {
            return Line::styled(
                "Starting: DebTune checks the plan again before APT runs.",
                theme.warn(),
            );
        }
    }
    if state.mode == Mode::ConfirmQuit {
        return Line::styled(
            "Discard the changes that are not applied and quit? y quits, n goes back",
            theme.warn(),
        );
    }
    match &state.notice {
        Some(Notice::Warn(text)) => return Line::styled(text.clone(), theme.warn()),
        Some(Notice::Error(text)) => return Line::styled(text.clone(), theme.error()),
        None => {}
    }
    match &state.data {
        Data::Missing(_) => Line::styled("No data could be read; r tries again.", theme.error()),
        Data::Stale { .. } => Line::styled(
            "STALE: refresh failed; showing the previous read (see Diagnostics)",
            theme.warn(),
        ),
        Data::Fresh(_) if theme.shown != theme.chosen => Line::styled(
            format!(
                "The {} theme needs 256 colors; showing terminal colors.",
                theme.chosen.label()
            ),
            theme.hint(),
        ),
        Data::Fresh(_) if state.theme_changed => Line::styled(
            format!(
                "Theme: {} (this session only; not saved)",
                theme.chosen.label()
            ),
            theme.hint(),
        ),
        Data::Fresh(_) => Line::default(),
    }
}

fn footer_line(state: &State, theme: &Theme) -> Line<'static> {
    let arrows = if theme.unicode { "↑↓" } else { "Up/Down" };
    let sideways = if theme.unicode {
        "←→"
    } else {
        "Left/Right"
    };
    let keys: Vec<(&str, &str)> = match &state.mode {
        Mode::ConfirmQuit => vec![("y", "Quit"), ("n", "Back")],
        Mode::Text { .. } => vec![
            ("Enter", "Accept"),
            ("Esc", "Cancel"),
            (sideways, "Move"),
            ("Tab", "Next field"),
        ],
        Mode::Pick { target, .. } => {
            let mut keys = vec![(arrows, "Choose"), ("type", "Filter")];
            if *target == Editable::System(Field::LocaleGenerate) {
                keys.push(("Space", "Select"));
            }
            keys.extend([("Enter", "Accept"), ("Esc", "Cancel")]);
            keys
        }
        Mode::Navigate if state.service.is_some() => service_keys(state, arrows),
        Mode::Navigate if state.service_menu.is_some() => {
            vec![(arrows, "Choose"), ("Enter", "Open"), ("Esc", "Back")]
        }
        Mode::Navigate if state.upgrade.is_some() => upgrade_keys(state, arrows),
        Mode::Navigate if state.review.is_some() => {
            match state.review.as_ref().and_then(|r| r.run.as_ref()) {
                Some(Run::Advisory { .. }) => {
                    vec![("Tab", "Choose"), ("Enter", "Confirm"), ("Esc", "Back")]
                }
                Some(Run::HighRisk { .. }) => vec![
                    ("Tab", "Next"),
                    ("type", "Names"),
                    ("Space", "Apply"),
                    ("Esc", "Back"),
                ],
                Some(Run::Applying { .. }) => Vec::new(),
                Some(Run::Done(_)) => vec![("Enter", "Close"), (arrows, "Scroll"), ("q", "Quit")],
                Some(Run::Refused(_)) => vec![("Enter", "Back"), ("p", "Review again")],
                None => vec![
                    ("Tab", "Next"),
                    ("Enter", "Choose"),
                    (arrows, "Scroll"),
                    ("Esc", "Back"),
                    ("q", "Quit"),
                ],
            }
        }
        Mode::Navigate if state.focused_updates_button().is_some() => vec![
            (arrows, "Button"),
            ("Enter", "Press"),
            ("Tab", "Next"),
            ("Esc", "Menu"),
        ],
        Mode::Navigate if state.focused_service().is_some() => vec![
            (arrows, "Unit"),
            ("Enter", "Actions"),
            ("Tab", "Next"),
            ("Esc", "Menu"),
        ],
        Mode::Navigate if state.focus.is_some() => vec![
            (arrows, "Field"),
            ("Enter", "Edit"),
            ("Tab", "Next"),
            ("p", "Review plan"),
            ("Esc", "Menu"),
        ],
        Mode::Navigate => browse_keys(state, arrows).to_vec(),
    };
    let mut spans = Vec::new();
    for (i, (key, action)) in keys.into_iter().enumerate() {
        if i > 0 {
            spans.push(Span::styled("  ", theme.base()));
        }
        spans.push(Span::styled(key.to_owned(), theme.accent()));
        spans.push(Span::styled(format!(" {action}"), theme.hint()));
    }
    Line::from(spans)
}

/// Las teclas del pie en Review plan de los paquetes.
fn upgrade_keys<'a>(state: &State, arrows: &'a str) -> Vec<(&'a str, &'static str)> {
    let Some(up) = &state.upgrade else {
        return Vec::new();
    };
    match &up.run {
        _ if up.plan.is_none() => vec![("q", "Quit")],
        Some(upgrade::Run::Confirm { .. }) => vec![
            ("Tab", "Next"),
            ("type", "Mode"),
            ("Space", "Select"),
            ("Esc", "Back"),
        ],
        Some(upgrade::Run::Running { .. }) if up.started() => vec![("q", "Leave")],
        Some(upgrade::Run::Running { .. }) => Vec::new(),
        Some(upgrade::Run::Done(_) | upgrade::Run::Lost(_)) => {
            vec![("Enter", "Close"), (arrows, "Scroll"), ("q", "Quit")]
        }
        Some(upgrade::Run::Refused(_)) => vec![("Enter", "Back")],
        None => vec![
            ("Tab", "Next"),
            ("Enter", "Choose"),
            (arrows, "Scroll"),
            ("Esc", "Back"),
            ("q", "Quit"),
        ],
    }
}

/// Las teclas del pie en Review plan de una acción sobre un servicio.
fn service_keys<'a>(state: &State, arrows: &'a str) -> Vec<(&'a str, &'static str)> {
    let Some(sr) = &state.service else {
        return Vec::new();
    };
    match &sr.run {
        _ if sr.plan.is_none() => vec![("q", "Quit")],
        Some(svc::Run::Confirm { .. }) => {
            vec![("Tab", "Next"), ("Space", "Select"), ("Esc", "Back")]
        }
        Some(svc::Run::Running { .. }) => Vec::new(),
        Some(svc::Run::Done(_) | svc::Run::Lost(_)) => {
            vec![("Enter", "Close"), (arrows, "Scroll"), ("q", "Quit")]
        }
        Some(svc::Run::Refused(_)) => vec![("Enter", "Back")],
        None => vec![
            ("Tab", "Next"),
            ("Enter", "Choose"),
            (arrows, "Scroll"),
            ("Esc", "Back"),
            ("q", "Quit"),
        ],
    }
}

/// Las teclas del pie al moverse por el menú y las pantallas.
fn browse_keys<'a>(state: &State, arrows: &'a str) -> [(&'a str, &'static str); 6] {
    if state.wide {
        [
            (arrows, "Navigate"),
            ("PgUp/PgDn", "Scroll"),
            ("r", "Refresh"),
            ("t", "Theme"),
            ("?", "Help"),
            ("q", "Quit"),
        ]
    } else if state.open {
        [
            (arrows, "Scroll"),
            ("Esc", "Back"),
            ("r", "Refresh"),
            ("t", "Theme"),
            ("?", "Help"),
            ("q", "Quit"),
        ]
    } else {
        [
            (arrows, "Navigate"),
            ("Enter", "Open"),
            ("r", "Refresh"),
            ("t", "Theme"),
            ("?", "Help"),
            ("q", "Quit"),
        ]
    }
}

/// Contenido de la pantalla seleccionada.
pub fn screen_lines(state: &State, theme: &Theme) -> Vec<Line<'static>> {
    let screen = state.screen();
    if screen == Screen::Help {
        return help(state, theme);
    }
    if let Mode::Pick {
        target,
        filter,
        cursor,
        chosen,
    } = &state.mode
    {
        return picker_lines(state, target, filter, *cursor, chosen, theme);
    }
    let Some(r) = state.data.response() else {
        let error = match &state.data {
            Data::Missing(error) => error.clone(),
            _ => String::new(),
        };
        return vec![
            Line::styled(error, theme.error()),
            Line::styled(
                "Press r to try again. `debtune inventory` shows the same data as text.",
                theme.base(),
            ),
        ];
    };
    match screen {
        Screen::Overview => overview(state, r, theme),
        Screen::Networking => networking(state, r, theme),
        Screen::Localization => localization(state, r, theme),
        Screen::System => system(state, r, theme),
        Screen::Ssh => ssh_access(r, theme),
        Screen::Services => services(state, r, theme),
        Screen::Updates => updates(state, theme),
        Screen::Diagnostics => diagnostics(&state.data, r, theme),
        Screen::Help => Vec::new(),
    }
}

/// `label` a `LABEL` columnas y, si las llena, un espacio detrás: un nombre de interfaz puede tener
/// 15 caracteres y quedaría pegado a su valor.
fn label_text(label: &str) -> String {
    let width = LABEL.max(label.chars().count() + 1);
    format!("{label:<width$}")
}

fn field(label: &str, value: Option<String>, theme: &Theme) -> Line<'static> {
    let label = Span::styled(label_text(label), theme.label());
    match value {
        Some(value) => Line::from(vec![label, Span::styled(value, theme.base())]),
        None => Line::from(vec![label, Span::styled(UNAVAILABLE, theme.hint())]),
    }
}

/// Separador dentro de una línea; sin UTF-8, ASCII (01 §2.2).
fn dot(theme: &Theme) -> &'static str {
    if theme.unicode { "·" } else { "-" }
}

fn heading(text: &str, theme: &Theme) -> Line<'static> {
    Line::styled(text.to_owned(), theme.heading())
}

fn os_name(r: &InventoryResponse) -> Option<String> {
    let os = r.system.os.as_ref()?;
    os.pretty_name.clone().or_else(|| os.id.clone())
}

fn duration(seconds: u64) -> String {
    let (days, hours, minutes) = (
        seconds / 86_400,
        seconds % 86_400 / 3_600,
        seconds % 3_600 / 60,
    );
    match (days, hours) {
        (0, 0) => format!("{minutes}m"),
        (0, _) => format!("{hours}h {minutes}m"),
        _ => format!("{days}d {hours}h {minutes}m"),
    }
}

#[allow(clippy::cast_precision_loss)] // Una cifra con un decimal para leerla, no para calcular.
fn gib(bytes: u64) -> String {
    format!("{:.1} GiB", bytes as f64 / GIB)
}

/// `usado / total` y una barra de `GAUGE` celdas (ASCII sin Unicode).
fn gauge(label: &str, available: u64, total: u64, theme: &Theme) -> Line<'static> {
    let used = total.saturating_sub(available);
    let filled = if total == 0 {
        0
    } else {
        u64::try_from(
            (u128::from(used) * u128::from(GAUGE) + u128::from(total) / 2) / u128::from(total),
        )
        .unwrap_or(GAUGE)
        .min(GAUGE)
    };
    let (on, off) = if theme.unicode {
        ("█", "░")
    } else {
        ("#", ".")
    };
    let filled = usize::try_from(filled).unwrap_or(0);
    let empty = usize::try_from(GAUGE).unwrap_or(0) - filled;
    Line::from(vec![
        Span::styled(format!("{label:<LABEL$}"), theme.label()),
        Span::styled(
            // Siempre un espacio antes de la barra, también con cifras largas.
            format!("{:<23} ", format!("{} / {} used", gib(used), gib(total))),
            theme.base(),
        ),
        Span::styled(on.repeat(filled), theme.accent()),
        Span::styled(off.repeat(empty), theme.hint()),
    ])
}

fn link(state: Option<LinkState>, theme: &Theme) -> Span<'static> {
    match state {
        None => Span::styled(format!("{UNAVAILABLE:<8}"), theme.hint()),
        Some(state) => {
            let text = format!("{:<8}", state.as_str().to_uppercase());
            let style = match state {
                LinkState::Up => theme.ok(),
                LinkState::Down | LinkState::LowerLayerDown | LinkState::NotPresent => theme.warn(),
                LinkState::Unknown | LinkState::Testing | LinkState::Dormant => theme.base(),
            };
            Span::styled(text, style)
        }
    }
}

fn ipv4(addresses: Option<&[String]>) -> String {
    match addresses {
        None => UNAVAILABLE.to_owned(),
        Some([]) => "no IPv4".to_owned(),
        Some(list) => list.join(", "),
    }
}

/// Valor en mayúsculas para la TUI (glosario §2): `read_only` → `READ ONLY`.
fn capability(c: Capability) -> String {
    c.as_str().replace('_', " ").to_uppercase()
}

fn collection_line(r: &InventoryResponse, from_diagnostics: bool, theme: &Theme) -> Line<'static> {
    let label = Span::styled(format!("{:<LABEL$}", "Collection"), theme.label());
    match r.collection.status {
        CollectionStatus::Complete => Line::from(vec![label, Span::styled("COMPLETE", theme.ok())]),
        CollectionStatus::Partial => Line::from(vec![
            label,
            Span::styled("PARTIAL", theme.warn()),
            Span::styled(
                format!(
                    " {} {} warnings{}",
                    dot(theme),
                    r.collection.warnings.len(),
                    if from_diagnostics {
                        ""
                    } else {
                        " (see Diagnostics)"
                    }
                ),
                theme.base(),
            ),
        ]),
    }
}

fn overview(state: &State, r: &InventoryResponse, theme: &Theme) -> Vec<Line<'static>> {
    let s = &r.system;
    let name = s.hostname.clone().unwrap_or_else(|| UNAVAILABLE.to_owned());
    let uptime = s
        .uptime_seconds
        .map_or_else(|| UNAVAILABLE.to_owned(), duration);
    let model = s
        .hardware
        .as_ref()
        .map_or_else(|| UNAVAILABLE.to_owned(), |h| h.model.clone());
    let arch = s
        .architecture
        .clone()
        .unwrap_or_else(|| UNAVAILABLE.to_owned());
    let mut lines = vec![
        Line::from(vec![
            Span::styled(name, theme.heading()),
            Span::styled(format!(" {} Uptime {uptime}", dot(theme)), theme.base()),
        ]),
        Line::styled(format!("{model} {} {arch}", dot(theme)), theme.label()),
    ];
    lines.extend(health(state, r, theme));
    lines.extend([
        Line::default(),
        heading("SYSTEM", theme),
        field("OS", os_name(r), theme),
        field("Kernel", s.kernel.clone(), theme),
        field(
            "Hardware",
            s.hardware.as_ref().map(|h| h.model.clone()),
            theme,
        ),
        field("Hostname", s.hostname.clone(), theme),
        Line::default(),
        heading("RESOURCES", theme),
    ]);
    lines.push(match s.memory {
        Some(m) => gauge("RAM", m.available_bytes, m.total_bytes, theme),
        None => field("RAM", None, theme),
    });
    lines.push(match s.rootfs {
        Some(f) => gauge("Root FS", f.available_bytes, f.total_bytes, theme),
        None => field("Root FS", None, theme),
    });
    lines.push(Line::default());
    lines.push(heading("NETWORK", theme));
    lines.extend(main_interfaces(r.network.as_ref(), theme));
    lines.push(Line::default());
    lines.push(heading("STATE", theme));
    lines.push(collection_line(r, false, theme));
    lines.push(field(
        "Changes",
        Some("edit Networking, Localization, System; p reviews them".to_owned()),
        theme,
    ));
    lines
}

/// Servicios fallidos, marcador de reinicio y la última lectura de APT de la sesión (02:216), en
/// la primera vista de Overview a 80×24. La TUI no lee APT para esto.
fn health(state: &State, r: &InventoryResponse, theme: &Theme) -> [Line<'static>; 2] {
    let (services, services_style) = match &r.services {
        None => ("unknown".to_owned(), theme.hint()),
        Some(s) => match s.failed().count() {
            0 => ("none failed".to_owned(), theme.base()),
            n => (format!("{n} failed"), theme.warn()),
        },
    };
    let (reboot, reboot_style) = match &r.reboot {
        None => ("unknown", theme.hint()),
        Some(r) if r.marker => ("required", theme.warn()),
        Some(_) => ("no marker", theme.base()),
    };
    let (updates, updates_style) = match &state.updates {
        None => ("not read: see System Updates".to_owned(), theme.hint()),
        Some(Err(_)) => ("read failed: see System Updates".to_owned(), theme.warn()),
        Some(Ok(u)) => {
            let count = |sim: Option<&Simulation>| {
                sim.map_or_else(|| "unknown".to_owned(), |s| s.upgrades.len().to_string())
            };
            let partial = u.collection.status == CollectionStatus::Partial;
            (
                format!(
                    "{} upgradable ({} full) {} read {}{}",
                    count(u.updates.upgrade.as_ref()),
                    count(u.updates.dist_upgrade.as_ref()),
                    dot(theme),
                    short_time(&u.checked_at),
                    if partial { ", partial" } else { "" }
                ),
                if partial { theme.warn() } else { theme.base() },
            )
        }
    };
    [
        Line::from(vec![
            Span::styled("Services ", theme.label()),
            Span::styled(services, services_style),
            Span::styled(format!(" {} Reboot ", dot(theme)), theme.label()),
            Span::styled(reboot, reboot_style),
        ]),
        Line::from(vec![
            Span::styled("Updates ", theme.label()),
            Span::styled(updates, updates_style),
        ]),
    ]
}

/// Las dos primeras interfaces, primero las que están `up`, y `+N more` (01 §4.1).
fn main_interfaces(network: Option<&Network>, theme: &Theme) -> Vec<Line<'static>> {
    let Some(network) = network else {
        return vec![Line::styled(UNAVAILABLE, theme.hint())];
    };
    if network.interfaces.is_empty() {
        return vec![Line::styled("No interfaces", theme.base())];
    }
    let mut order: Vec<_> = network.interfaces.iter().collect();
    order.sort_by_key(|i| (i.link != Some(LinkState::Up), i.name.clone()));
    let mut lines: Vec<Line<'static>> = order
        .iter()
        .take(2)
        .map(|i| {
            Line::from(vec![
                Span::styled(format!("{:<10}", i.name), theme.base()),
                link(i.link, theme),
                Span::styled(
                    format!(
                        " {}  {}",
                        ipv4(i.ipv4.as_deref()),
                        i.mac_current.as_deref().unwrap_or(UNAVAILABLE)
                    ),
                    theme.base(),
                ),
            ])
        })
        .collect();
    if order.len() > 2 {
        lines.push(Line::styled(
            format!("+{} more (see Networking)", order.len() - 2),
            theme.hint(),
        ));
    }
    lines
}

fn networking(state: &State, r: &InventoryResponse, theme: &Theme) -> Vec<Line<'static>> {
    let Some(network) = &r.network else {
        return vec![field("Interfaces", None, theme)];
    };
    let mut lines = vec![field(
        "Interfaces",
        Some(network.interfaces.len().to_string()),
        theme,
    )];
    if let Some(Err(e)) = &state.networking {
        lines.push(Line::styled(
            format!("The configuration of each interface cannot be read: {e}"),
            theme.error(),
        ));
    }
    for i in &network.interfaces {
        lines.push(Line::default());
        lines.push(heading(&i.name, theme));
        let view = state.views().iter().find(|v| v.name == i.name);
        let editable = view.is_some_and(net::editable);
        let mut block = vec![
            Line::from(vec![
                Span::styled(format!("{:<LABEL$}", "Link"), theme.label()),
                link(i.link, theme),
            ]),
            field("MAC", i.mac_current.clone(), theme),
            field("IPv4", Some(ipv4(i.ipv4.as_deref())), theme),
            field("Owner", Some(i.owner.summary()), theme),
        ];
        // Con un solo gestor ya está en «Owner»; con varios, cada señal dice de cuál es.
        let several = i.owner.confidence.is_none();
        for e in &i.owner.evidence {
            let signal = if several {
                format!("{} {}: {}", e.backend, e.kind, e.detail)
            } else {
                format!("{}: {}", e.kind, e.detail)
            };
            block.push(field("", Some(signal), theme));
        }
        match view {
            Some(v) if editable => {
                lines.extend(block.into_iter().map(indented));
                edited_lines(state, v, theme, &mut lines);
            }
            Some(v) => {
                interface_lines(v, theme, &mut block);
                lines.extend(block);
            }
            None => lines.extend(block),
        }
    }
    lines.push(Line::default());
    let edited = net::count(&state.net);
    lines.push(field(
        "Changes",
        Some(if edited == 0 {
            "none".to_owned()
        } else {
            format!("{edited} edited")
        }),
        theme,
    ));
    if !state.editable_views().is_empty() {
        lines.push(review_button(state, state.targets().len(), theme));
        lines.push(Line::styled(
            "Tab moves to the fields, Enter edits one (Space toggles yes or no) and p reviews the \
             plan of the changes.",
            theme.hint(),
        ));
    }
    lines
}

/// El aviso de una interfaz (`BackendNotice`, 01 §5), su capacidad, si DebTune la gestiona, por qué
/// no se podría escribir y si es un perfil de Raspberry Pi OS (plan de P3, §2.11, P3-5a).
fn notice_lines(v: &InterfaceView, theme: &Theme) -> Vec<Line<'static>> {
    let (notice, style) = match v.notice {
        BackendNotice::Owned => ("OWNED", theme.ok()),
        BackendNotice::OtherManaged => ("OTHER-MANAGED", theme.warn()),
        BackendNotice::Ambiguous => ("AMBIGUOUS", theme.error()),
    };
    let mut lines = vec![Line::from(vec![
        Span::styled(format!("{:<LABEL$}", "Notice"), theme.label()),
        Span::styled(notice, style),
        Span::styled(
            format!(" {} {}", dot(theme), capability(v.capability)),
            theme.base(),
        ),
    ])];
    lines.push(match &v.management {
        Management::Managed(id) => field("Managed", Some(format!("YES (id {id})")), theme),
        Management::Unmanaged => field("Managed", Some("NO".to_owned()), theme),
        Management::Unknown(why) => Line::from(vec![
            Span::styled(format!("{:<LABEL$}", "Managed"), theme.label()),
            Span::styled(format!("UNKNOWN {why}"), theme.warn()),
        ]),
    });
    if let Some(cause) = &v.cause {
        lines.push(Line::from(vec![
            Span::styled(format!("{:<LABEL$}", "Not writable"), theme.label()),
            Span::styled(cause.clone(), theme.warn()),
        ]));
    }
    if v.netplan {
        lines.push(field(
            "",
            Some("Raspberry Pi OS: its Netplan checks run when a plan is reviewed".to_owned()),
            theme,
        ));
    }
    lines
}

/// Lo configurado de un campo, con lo que corre si es otra cosa (01 §5: observado frente a
/// configurado) y lo último aplicado si DebTune lo gestiona.
fn field_text(v: &InterfaceView, f: &FieldView, theme: &Theme) -> String {
    let mut text = match &f.configured {
        Some(value) => value_text(Some(value)),
        None if v.configured_read => "not configured".to_owned(),
        None => "configuration not read".to_owned(),
    };
    if let Some(running) = f
        .running
        .as_ref()
        .filter(|r| Some(*r) != f.configured.as_ref())
    {
        text.push_str(&format!(
            " {} running {}",
            dot(theme),
            value_text(Some(running))
        ));
    }
    // Lo último aplicado, si no es lo configurado: deriva, o un valor que no se conoce.
    match &f.managed {
        None => {}
        Some(Some(last)) if f.configured.as_ref() == Some(last) => {
            text.push_str(&format!(" {} MANAGED", dot(theme)));
        }
        Some(last) => text.push_str(&format!(
            " {} MANAGED, last applied {}",
            dot(theme),
            value_text(last.as_ref())
        )),
    }
    text
}

/// Todas las rutas configuradas, con por qué no se podrían escribir.
fn route_lines(v: &InterfaceView, theme: &Theme) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    if !v.configured_read {
        return lines;
    }
    if v.routes.is_empty() {
        // Con un `Problem` de `routes` (un drop-in con `[Route]`, una que no se lee) puede haber
        // rutas que esta lectura no lista.
        let empty = if v.routes_locked.is_some() {
            "none read"
        } else {
            "none configured"
        };
        lines.push(field("Routes", Some(empty.to_owned()), theme));
    }
    for (k, r) in v.routes.iter().enumerate() {
        lines.push(field(
            if k == 0 { "Routes" } else { "" },
            Some(r.text.clone()),
            theme,
        ));
        if let Some(why) = &r.locked {
            lines.push(locked_line(why, theme));
        }
    }
    if let Some(why) = &v.routes_locked {
        lines.push(locked_line(why, theme));
    }
    lines
}

/// Las rutas que corren por la interfaz.
fn running_lines(v: &InterfaceView, theme: &Theme) -> Vec<Line<'static>> {
    match v.running_routes.as_deref() {
        None => vec![field("Running", None, theme)],
        Some([]) => vec![field("Running", Some("none".to_owned()), theme)],
        Some(running) => running
            .iter()
            .enumerate()
            .map(|(k, r)| field(if k == 0 { "Running" } else { "" }, Some(r.clone()), theme))
            .collect(),
    }
}

/// Lo que `app::networking` dice de una interfaz que no se edita (plan de P3, §2.11, P3-5a): su
/// aviso y su capacidad, si DebTune la gestiona, por qué no se podría escribir, y de cada campo lo
/// configurado, con lo que corre si es otra cosa, y todas sus rutas.
fn interface_lines(v: &InterfaceView, theme: &Theme, lines: &mut Vec<Line<'static>>) {
    lines.extend(notice_lines(v, theme));
    let dhcp = v.fields.iter().any(|f| {
        f.key == NetKey::Ipv4Method
            && f.configured.as_ref() == Some(&Value::Text("dhcp".to_owned()))
    });
    for f in &v.fields {
        // Las opciones de DHCP solo dicen algo con DHCP configurado, o si DebTune las gestiona,
        // aunque lo configurado no se haya leído.
        let dhcp_option = matches!(f.key, NetKey::AcceptDefaultRoute | NetKey::UseDns);
        if dhcp_option && !dhcp && f.managed.is_none() {
            continue;
        }
        lines.push(field(
            net_label(f.key),
            Some(field_text(v, f, theme)),
            theme,
        ));
        if let Some(why) = &f.locked {
            lines.push(locked_line(why, theme));
        }
    }
    lines.extend(route_lines(v, theme));
    lines.extend(running_lines(v, theme));
}

/// Una interfaz que se edita (plan de P3, §2.11, P3-5b): las hojas que admite el método que se
/// ve, cada una como fila que se edita salvo las `locked`, y la fila de las rutas nuevas. Lo demás
/// va como en P3-5a, dos columnas a la derecha: las del marcador del foco.
fn edited_lines(state: &State, v: &InterfaceView, theme: &Theme, lines: &mut Vec<Line<'static>>) {
    lines.extend(notice_lines(v, theme).into_iter().map(indented));
    let rows = net::rows(&state.net, v);
    for key in net::visible(&state.net, v) {
        let Some(f) = v.fields.iter().find(|f| f.key == key) else {
            continue;
        };
        if rows.contains(&key) {
            let edited = net::edited(&state.net, &v.name, key);
            let value = match &edited {
                Some(value) => value_text(Some(value)),
                None => field_text(v, f, theme),
            };
            lines.push(net_row(state, v, key, value, edited.is_some(), theme));
            continue;
        }
        lines.push(indented(field(
            net_label(key),
            Some(field_text(v, f, theme)),
            theme,
        )));
        if let Some(why) = &f.locked {
            lines.push(indented(locked_line(why, theme)));
        }
    }
    lines.extend(route_lines(v, theme).into_iter().map(indented));
    if rows.contains(&NetKey::Routes) {
        let edited = net::edited(&state.net, &v.name, NetKey::Routes);
        let value = edited.as_ref().map_or_else(
            || "none (DEST via GW [metric N], comma separated)".to_owned(),
            |routes| value_text(Some(routes)),
        );
        lines.push(net_row(
            state,
            v,
            NetKey::Routes,
            value,
            edited.is_some(),
            theme,
        ));
    }
    lines.extend(running_lines(v, theme).into_iter().map(indented));
}

/// La fila que se edita de una hoja de red, o la de las rutas nuevas (`NetKey::Routes`).
fn net_row(
    state: &State,
    v: &InterfaceView,
    key: NetKey,
    value: String,
    edited: bool,
    theme: &Theme,
) -> Line<'static> {
    let target = Editable::Network {
        interface: v.name.clone(),
        key,
    };
    let label = if key == NetKey::Routes {
        "New routes"
    } else {
        net_label(key)
    };
    let focused = state.focused_target().as_ref() == Some(&target);
    row_line(state, focused, &target, label, Some(value), edited, theme)
}

/// Por qué no se puede escribir algo, bajo su valor.
fn locked_line(why: &str, theme: &Theme) -> Line<'static> {
    Line::from(vec![
        Span::raw(" ".repeat(LABEL)),
        Span::styled(format!("LOCKED {why}"), theme.hint()),
    ])
}

/// La etiqueta de un campo de red en Networking (01 §4.5, sin IPv6 ni nombres: plan de P3, §0).
pub(super) fn net_label(key: NetKey) -> &'static str {
    match key {
        NetKey::MatchName => "Interface",
        NetKey::Ipv4Method => "Address mode",
        NetKey::Ipv4Addresses => "IPv4 address",
        NetKey::Ipv4Gateway => "Gateway",
        NetKey::AcceptDefaultRoute => "DHCP route",
        NetKey::UseDns => "DHCP DNS",
        NetKey::DnsMethod => "DNS mode",
        NetKey::DnsServers => "DNS servers",
        NetKey::DnsSearch => "DNS search",
        NetKey::Routes => "Routes",
    }
}

/// Una línea con dos espacios delante: en las pantallas con campos, a la altura de sus filas.
fn indented(line: Line<'static>) -> Line<'static> {
    let mut spans = vec![Span::raw("  ")];
    spans.extend(line.spans);
    Line::from(spans)
}

/// El valor de un campo como se lee (D12): el locale con su nombre legible, la zona con
/// separadores.
fn field_value(state: &State, field: Field) -> Option<String> {
    let value = edit::shown(&state.edits, state.data.response(), field)?;
    let locales = match &state.catalogs {
        Some(c) => c.locales.as_ref().ok().cloned().flatten(),
        None => None,
    };
    Some(match (field, value) {
        (Field::LocaleDefault, Value::Text(name)) => {
            match locales.and_then(|l| edit::readable(&l, &name)) {
                Some(readable) => format!("{readable}  {name}"),
                None => name,
            }
        }
        (Field::Timezone, Value::Text(zone)) => edit::zone_shown(&zone),
        (_, Value::Text(text)) => text,
        (_, Value::Bool(b)) => b.to_string(),
        (_, Value::List(names)) if names.is_empty() => "none".to_owned(),
        (_, Value::List(names)) => names.join(", "),
    })
}

/// La fila de un campo que se edita (01 §5, `Field`): `>` con el foco, el texto con su cursor
/// mientras se escribe y `EDITED` si difiere de lo que hay.
fn edit_row(state: &State, field: Field, index: usize, theme: &Theme) -> Line<'static> {
    row_line(
        state,
        state.focus == Some(index),
        &Editable::System(field),
        edit::label(field),
        field_value(state, field),
        edit::edited(&state.edits, field).is_some(),
        theme,
    )
}

/// Una fila que se edita, de sistema o de red: `>` con el foco, el texto con su cursor mientras
/// se escribe y `EDITED` si difiere de lo que hay.
fn row_line(
    state: &State,
    focused: bool,
    target: &Editable,
    label: &str,
    value: Option<String>,
    edited: bool,
    theme: &Theme,
) -> Line<'static> {
    let marker = if focused { "> " } else { "  " };
    let mut spans = vec![Span::styled(
        format!("{marker}{label:<LABEL$}"),
        if focused {
            theme.selected()
        } else {
            theme.label()
        },
    )];
    if let Mode::Text {
        target: editing,
        text,
        cursor,
    } = &state.mode
    {
        if editing == target {
            let before: String = text.chars().take(*cursor).collect();
            let at: String = text
                .chars()
                .nth(*cursor)
                .map_or(" ".to_owned(), String::from);
            let after: String = text.chars().skip(cursor + 1).collect();
            spans.push(Span::styled(before, theme.base()));
            spans.push(Span::styled(
                at,
                theme.base().add_modifier(Modifier::REVERSED),
            ));
            spans.push(Span::styled(after, theme.base()));
            return Line::from(spans);
        }
    }
    match value {
        Some(value) => spans.push(Span::styled(value, theme.base())),
        None => spans.push(Span::styled(UNAVAILABLE, theme.hint())),
    }
    if edited {
        spans.push(Span::styled("  EDITED", theme.warn()));
    }
    Line::from(spans)
}

/// El botón `Review plan` de una pantalla con campos; tiene el foco tras el último campo.
fn review_button(state: &State, index: usize, theme: &Theme) -> Line<'static> {
    if state.focus == Some(index) {
        Line::styled("> [ Review plan ]", theme.selected())
    } else {
        Line::styled("  [ Review plan ]", theme.accent())
    }
}

fn edit_hint(theme: &Theme) -> Line<'static> {
    Line::styled(
        "Tab moves to the fields, Enter edits one and p reviews the plan of the changes.",
        theme.hint(),
    )
}

fn localization(state: &State, r: &InventoryResponse, theme: &Theme) -> Vec<Line<'static>> {
    let fields = Screen::Localization.fields();
    let mut lines = vec![heading("LANGUAGE & REGIONAL SETTINGS", theme)];
    for (i, field) in fields.iter().enumerate() {
        lines.push(edit_row(state, *field, i, theme));
    }
    lines.push(review_button(state, fields.len(), theme));
    lines.push(Line::default());
    lines.push(field(
        "Capability",
        Some(format!(
            "locale {}, timezone {}",
            capability(r.capabilities.locale),
            capability(r.capabilities.timezone)
        )),
        theme,
    ));
    lines.push(edit_hint(theme));
    lines
}

fn system(state: &State, r: &InventoryResponse, theme: &Theme) -> Vec<Line<'static>> {
    let s = &r.system;
    let fields = Screen::System.fields();
    let mut lines: Vec<Line<'static>> = fields
        .iter()
        .enumerate()
        .map(|(i, f)| edit_row(state, *f, i, theme))
        .collect();
    lines.extend(
        [
            field("OS", os_name(r), theme),
            field("Kernel", s.kernel.clone(), theme),
            field("Architecture", s.architecture.clone(), theme),
            field(
                "Hardware",
                s.hardware.as_ref().map(|h| h.model.clone()),
                theme,
            ),
            field("Uptime", s.uptime_seconds.map(duration), theme),
            field(
                "Memory",
                s.memory.map(|m| {
                    format!(
                        "{} available of {}",
                        gib(m.available_bytes),
                        gib(m.total_bytes)
                    )
                }),
                theme,
            ),
            field(
                "Root FS",
                s.rootfs.map(|f| {
                    format!(
                        "{} available of {}",
                        gib(f.available_bytes),
                        gib(f.total_bytes)
                    )
                }),
                theme,
            ),
        ]
        .into_iter()
        .map(indented),
    );
    lines.push(review_button(state, fields.len(), theme));
    lines.push(Line::default());
    lines.push(field(
        "Capability",
        Some(format!("hostname {}", capability(r.capabilities.hostname))),
        theme,
    ));
    lines.push(edit_hint(theme));
    lines
}

/// Filas de la lista antes de los elementos: qué se elige y el filtro.
const PICK_HEADER: usize = 2;

/// La lista con filtro de un campo (D13); en `generate`, con selección múltiple. En la red, la de
/// un método.
fn picker_lines(
    state: &State,
    target: &Editable,
    filter: &str,
    cursor: usize,
    chosen: &[String],
    theme: &Theme,
) -> Vec<Line<'static>> {
    let multi = *target == Editable::System(Field::LocaleGenerate);
    let what = match target {
        Editable::System(Field::LocaleDefault) => "the system locale".to_owned(),
        Editable::System(Field::LocaleGenerate) => {
            "the locales to generate (Space selects, several can be chosen)".to_owned()
        }
        Editable::System(Field::Timezone) => "the time zone".to_owned(),
        Editable::System(Field::Hostname) => "the hostname".to_owned(),
        Editable::Network { interface, key } => {
            let what = match key {
                NetKey::DnsMethod => "the DNS mode",
                _ => "the address mode",
            };
            format!("{what} of {interface}")
        }
    };
    let list = edit::filtered(state.choices(target), filter);
    let mut lines = vec![
        Line::styled(format!("Choose {what}"), theme.hint()),
        Line::from(vec![
            Span::styled(format!("{:<LABEL$}", "Filter"), theme.label()),
            Span::styled(filter.to_owned(), theme.base()),
            Span::styled(" ", theme.base().add_modifier(Modifier::REVERSED)),
        ]),
    ];
    if list.is_empty() {
        lines.push(Line::styled("Nothing matches the filter.", theme.warn()));
    }
    for (i, choice) in list.iter().enumerate() {
        let marker = if i == cursor { "> " } else { "  " };
        let check = match (multi, chosen.contains(&choice.value)) {
            (false, _) => "",
            (true, true) => "[x] ",
            (true, false) => "[ ] ",
        };
        let style = if i == cursor {
            theme.selected()
        } else {
            theme.base()
        };
        lines.push(Line::styled(
            format!("{marker}{check}{}", choice.shown),
            style,
        ));
    }
    lines
}

/// Un valor del plan como se lee.
fn value_text(value: Option<&Value>) -> String {
    match value {
        Some(Value::Text(text)) => text.clone(),
        Some(Value::List(names)) if names.is_empty() => "(none)".to_owned(),
        Some(Value::List(names)) => names.join(", "),
        Some(Value::Bool(b)) => b.to_string(),
        None => "unknown".to_owned(),
    }
}

/// Dónde se edita un campo, como en 01 §4.6: `System / Hostname`; los de red, con la interfaz que
/// el índice ata a su `id` (o el `id`, que sin índice es su nombre): `Networking / lan0 / Gateway`.
fn place(views: &[InterfaceView], field: &FieldId) -> String {
    let Some(field) = field.system() else {
        let FieldId::Network { id, key } = field else {
            return field.to_string();
        };
        let name = views
            .iter()
            .find(|v| matches!(&v.management, Management::Managed(m) if m == id))
            .map_or(id.as_str(), |v| v.name.as_str());
        return format!(
            "{} / {name} / {}",
            Screen::Networking.title(),
            net_label(*key)
        );
    };
    let screen = if field == Field::Hostname {
        Screen::System
    } else {
        Screen::Localization
    };
    format!("{} / {}", screen.title(), edit::label(field))
}

fn description(d: &Description) -> String {
    match d {
        Description::Absent => "absent".to_owned(),
        Description::File {
            sha256, size, mode, ..
        } => format!(
            "file, {size} bytes, mode {mode:o}, {}",
            sha256.get(..12).unwrap_or(sha256)
        ),
        Description::Symlink { target } => format!("link to {target}"),
        Description::Value { value } => value.clone(),
    }
}

fn upper(text: &str) -> String {
    text.replace('_', " ").to_uppercase()
}

/// Review plan (01 §4.6): el plan de las ediciones, la deriva y los botones.
fn review_lines(state: &State, review: &Review, theme: &Theme) -> Vec<Line<'static>> {
    match &review.run {
        Some(Run::Applying { transaction, steps }) => {
            return applying_lines(transaction, steps, theme);
        }
        Some(Run::Done(result)) => return result_lines(result, theme),
        Some(Run::Refused(message)) => {
            return vec![
                Line::styled("NOT APPLIED", theme.error()),
                Line::styled(message.clone(), theme.base()),
                Line::default(),
                Line::styled(
                    "Nothing was changed. p reviews the plan again; Enter goes back to it.",
                    theme.hint(),
                ),
            ];
        }
        Some(Run::Advisory { .. } | Run::HighRisk { .. }) | None => {}
    }
    let mut lines = Vec::new();
    if let Some(undone) = &review.undone {
        lines.push(heading("NOT ADOPTED", theme));
        lines.push(Line::styled(undone.clone(), theme.warn()));
        lines.push(Line::default());
    }
    match &review.plan {
        Err(message) => {
            lines.push(Line::styled(
                "The plan could not be computed:",
                theme.error(),
            ));
            lines.push(Line::styled(message.clone(), theme.base()));
        }
        Ok(plan) => plan_lines(plan, review, state.views(), &mut lines, theme),
    }
    lines.push(Line::default());
    lines.push(buttons_line(
        review,
        &[Button::Cancel, Button::Diff, Button::Apply],
        "",
        theme,
    ));
    lines.push(Line::default());
    let note = match (&review.session, review.blocked_by_risk()) {
        _ if !state.admin => {
            "READ ONLY: the plan is informative. Changing the system needs root: run sudo debtune."
        }
        (Some(_), Some(why)) => why,
        (Some(_), None) => {
            "Nothing is written until you confirm. Only COMMITTED, after verification, is success."
        }
        (None, _) => "Nothing can be applied from this plan.",
    };
    lines.push(Line::styled(note, theme.hint()));
    lines
}

/// `HH:MM:SS UTC` de unos segundos desde 1970.
fn utc_time(seconds: u64) -> String {
    let day = seconds % 86_400;
    format!(
        "{:02}:{:02}:{:02} UTC",
        day / 3_600,
        day % 3_600 / 60,
        day % 60
    )
}

/// `TaskProgress` (01 §5): la transacción y los pasos vistos, sin barra que diga éxito.
fn applying_lines(transaction: &str, steps: &[String], theme: &Theme) -> Vec<Line<'static>> {
    let mut lines = vec![
        heading("APPLYING", theme),
        field("Transaction", Some(transaction.to_owned()), theme),
        Line::default(),
    ];
    lines.extend(steps.iter().map(|s| Line::styled(s.clone(), theme.base())));
    lines.push(Line::default());
    lines.push(Line::styled(
        "Keys are ignored until the transaction ends; it ends on its own even if the session \
         is lost.",
        theme.hint(),
    ));
    lines
}

/// El resultado (03 D3): el estado final, cada campo, los conflictos y los avisos. Solo
/// `COMMITTED` es éxito.
fn result_lines(result: &ApplyResult, theme: &Theme) -> Vec<Line<'static>> {
    let style = match result.state {
        TransactionState::Committed => theme.ok(),
        TransactionState::RolledBack | TransactionState::AwaitingConfirmation => theme.warn(),
        _ => theme.error(),
    };
    let mut lines = vec![
        heading("RESULT", theme),
        Line::from(vec![
            Span::styled(format!("{:<LABEL$}", "Transaction"), theme.label()),
            Span::styled(state_label(result.state), style),
            Span::styled(
                format!(" {} {}", dot(theme), result.transaction_id),
                theme.base(),
            ),
        ]),
    ];
    // En espera (plan de P3, §2.8): la hora límite y cómo confirmar, lo mismo que dice la CLI.
    if let Some(deadline) = &result.deadline {
        lines.push(field("Deadline", Some(format!("{deadline} (UTC)")), theme));
        lines.push(Line::styled(
            format!(
                "To keep the change, {}.",
                app::confirm_instruction(&result.transaction_id, deadline)
            ),
            theme.warn(),
        ));
    }
    for f in &result.fields {
        let outcome = f.result.map_or_else(
            || "not applied".to_owned(),
            |r| format!("{r:?}").to_lowercase(),
        );
        // Con el nombre del campo de la receta, que no cabe en la columna de las etiquetas; si llena
        // la suya, con un espacio detrás.
        let width = 24.max(f.field.chars().count() + 1);
        lines.push(Line::from(vec![
            Span::styled(format!("{:<width$}", f.field), theme.label()),
            Span::styled(outcome, theme.base()),
        ]));
    }
    for c in &result.conflicts {
        lines.push(Line::styled(
            format!("CONFLICT {}: {}", c.object, c.reason),
            theme.warn(),
        ));
    }
    for w in &result.warnings {
        lines.push(Line::styled(format!("WARN {w}"), theme.warn()));
    }
    if result.state == TransactionState::RolledBack {
        lines.push(Line::styled("The changes were rolled back.", theme.base()));
    } else if result.rollback.needed {
        lines.push(Line::styled(
            "A rollback was attempted and did not end as rolled back: see debtune status.",
            theme.warn(),
        ));
    }
    lines.push(Line::default());
    lines.push(Line::styled(
        "Enter closes this screen; debtune status shows the transaction.",
        theme.hint(),
    ));
    lines
}

/// El modal `advisory` (glosario §13): motivos, avisos y la transacción.
fn advisory_lines(review: &Review, theme: &Theme) -> Vec<Line<'static>> {
    let mut lines = vec![heading("APPLY THIS PLAN?", theme)];
    if let Some(session) = &review.session {
        lines.push(field(
            "Transaction",
            Some(session.transaction_id.clone()),
            theme,
        ));
    }
    if let Ok(plan) = &review.plan {
        for reason in &plan.risk.reasons {
            lines.push(Line::styled(
                format!("RISK {}", reason.as_str()),
                theme.warn(),
            ));
        }
        for w in plan.warnings.iter().chain(&review.warnings) {
            lines.push(Line::styled(format!("WARN {w}"), theme.warn()));
        }
    }
    lines
}

/// El modal `advisory` encima de Review plan. Su alto cuenta las filas que ocupan las líneas al
/// ajustarse al ancho, y `Back` y `Apply` van en una fila propia, siempre visible aunque el texto
/// no quepa entero.
fn advisory(frame: &mut Frame, body: Rect, review: &Review, apply: bool, theme: &Theme) {
    let lines = advisory_lines(review, theme);
    let width = body.width.saturating_sub(8).min(76);
    let rows = Paragraph::new(lines.clone())
        .wrap(Wrap { trim: false })
        .line_count(width.saturating_sub(2));
    // Las filas del texto, una en blanco, la de los botones y los dos bordes.
    let height = u16::try_from(rows + 4).unwrap_or(u16::MAX).min(body.height);
    let area = Rect::new(
        body.x + (body.width - width) / 2,
        body.y + (body.height - height) / 2,
        width,
        height,
    );
    frame.render_widget(Clear, area);
    let frame_block = block("CONFIRM", theme);
    let inner = frame_block.inner(area);
    frame.render_widget(frame_block, area);
    let [text, buttons] =
        Layout::vertical([Constraint::Min(0), Constraint::Length(1)]).areas(inner);
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .style(theme.base()),
        text,
    );
    let button = |label: &str, focused: bool| {
        Span::styled(
            format!("{}[ {label} ]", if focused { "> " } else { "" }),
            if focused {
                theme.selected()
            } else {
                theme.accent()
            },
        )
    };
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            button("Back", !apply),
            Span::raw("   "),
            button("Apply", apply),
        ])),
        buttons,
    );
}

/// El modal `high-risk` en `body` (decisión 5): su área, su texto y si cabe entero con las
/// entradas, los botones y la fila de las teclas. `None` sin el modal abierto.
fn high_risk_layout(
    review: &Review,
    body: Rect,
    theme: &Theme,
) -> Option<(Rect, Vec<Line<'static>>, bool)> {
    let Some(Run::HighRisk { names, .. }) = &review.run else {
        return None;
    };
    let lines = high_risk_lines(review, theme);
    let width = body.width.saturating_sub(4).min(78);
    let rows = Paragraph::new(lines.clone())
        .wrap(Wrap { trim: false })
        .line_count(width.saturating_sub(2));
    // El texto, una fila por entrada, una en blanco, los botones, las teclas y los dos bordes.
    let needed = rows + names.len() + 5;
    let fits = needed <= usize::from(body.height);
    let height = u16::try_from(needed).unwrap_or(u16::MAX).min(body.height);
    let area = Rect::new(
        body.x + (body.width - width) / 2,
        body.y + (body.height - height) / 2,
        width,
        height,
    );
    Some((area, lines, fits))
}

/// El texto del modal `high-risk`: la transacción, los motivos y los avisos, cómo se reactiva cada
/// interfaz, el plazo de la reversión automática y qué hacer si la sesión se cae, con el mismo
/// texto que la CLI (`app::confirm_instruction`). Lo que pregunta va en el título del marco: así
/// cabe a 80x24 con dos interfaces.
fn high_risk_lines(review: &Review, theme: &Theme) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let id = review
        .session
        .as_ref()
        .map_or_else(String::new, |s| s.transaction_id.clone());
    lines.push(field("Transaction", Some(id.clone()), theme));
    if let Ok(plan) = &review.plan {
        let reasons: Vec<&str> = plan.risk.reasons.iter().map(|r| r.as_str()).collect();
        if !reasons.is_empty() {
            lines.push(Line::styled(
                format!("RISK {}", reasons.join(", ")),
                theme.warn(),
            ));
        }
        for w in plan.warnings.iter().chain(&review.warnings) {
            lines.push(Line::styled(format!("WARN {w}"), theme.warn()));
        }
        for a in &plan.activation {
            lines.push(field(
                &a.interface,
                Some(reactivation(a.backend).to_owned()),
                theme,
            ));
        }
        if let Some(r) = plan.recovery {
            lines.push(field(
                "Rollback",
                Some(format!(
                    "automatic unless confirmed within {} s after it is applied",
                    r.confirm_seconds
                )),
                theme,
            ));
        }
    }
    lines.push(Line::styled(
        format!(
            "If this session is lost, {}.",
            app::confirm_instruction(&id, "that deadline")
        ),
        theme.base(),
    ));
    lines.push(Line::styled(
        "Type the name of each interface to apply the plan:",
        theme.hint(),
    ));
    lines
}

/// Cómo se reactiva una interfaz, en una línea del modal `high-risk`. Las órdenes exactas van en
/// ACTIVATION de Review plan: con NetworkManager y Netplan (Raspberry Pi OS) son tres órdenes
/// largas que a 80x24 no dejarían caber el modal, y `Apply` no aplicaría.
fn reactivation(backend: NetworkBackend) -> &'static str {
    match backend {
        NetworkBackend::SystemdNetworkd => "systemd-networkd reloads and reconfigures it",
        NetworkBackend::NetworkManager => "NetworkManager loads its profile and brings it up",
        _ => "as ACTIVATION in Review plan says",
    }
}

/// El modal `high-risk` encima de Review plan: el texto, una entrada por interfaz, `Back` y
/// `Apply` (atenuado y con el motivo mientras `ready` no se cumple) y la tecla que aplica. Las
/// entradas, los botones y las teclas van en filas propias, siempre a la vista.
fn high_risk(frame: &mut Frame, body: Rect, review: &Review, theme: &Theme) {
    let Some(Run::HighRisk {
        names,
        typed,
        focus,
        visible,
    }) = &review.run
    else {
        return;
    };
    let Some((area, lines, _)) = high_risk_layout(review, body, theme) else {
        return;
    };
    frame.render_widget(Clear, area);
    let frame_block = block("APPLY THIS HIGH-RISK PLAN?", theme);
    let inner = frame_block.inner(area);
    frame.render_widget(frame_block, area);
    let n = u16::try_from(names.len()).unwrap_or(u16::MAX);
    let [text, entries, _, buttons, keys] = Layout::vertical([
        Constraint::Min(0),
        Constraint::Length(n),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .areas(inner);
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .style(theme.base()),
        text,
    );
    let entry_lines: Vec<Line> = names
        .iter()
        .zip(typed)
        .enumerate()
        .map(|(i, (name, typed))| {
            let focused = i == *focus;
            let marker = if focused { "> " } else { "  " };
            let mut spans = vec![
                Span::styled(
                    format!("{marker}{}", label_text(name)),
                    if focused {
                        theme.selected()
                    } else {
                        theme.label()
                    },
                ),
                Span::styled(format!("[{typed}"), theme.base()),
            ];
            if focused {
                spans.push(Span::styled(
                    " ",
                    theme.base().add_modifier(Modifier::REVERSED),
                ));
            }
            spans.push(Span::styled("]", theme.base()));
            if typed == name {
                spans.push(Span::styled(" OK", theme.ok()));
            }
            Line::from(spans)
        })
        .collect();
    frame.render_widget(Paragraph::new(entry_lines), entries);
    let n = names.len();
    let button = |label: &str, focused: bool, active: bool| {
        Span::styled(
            format!("{}[ {label} ]", if focused { "> " } else { "" }),
            match (focused, active) {
                (true, _) => theme.selected(),
                (false, true) => theme.accent(),
                (false, false) => theme.hint(),
            },
        )
    };
    let ready = review::ready(names, typed, *visible);
    let mut spans = vec![
        button("Back", *focus == n, true),
        Span::raw("   "),
        button("Apply", *focus == n + 1, ready.is_ok()),
    ];
    if let Err(why) = ready {
        spans.push(Span::styled(format!("  {why}"), theme.hint()));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), buttons);
    frame.render_widget(
        Paragraph::new(Line::styled(
            "Space on Apply applies; Enter does nothing here; Esc goes back.",
            theme.hint(),
        )),
        keys,
    );
}

fn modal_open(review: &Review) -> bool {
    matches!(
        review.run,
        Some(Run::Advisory { .. } | Run::HighRisk { .. })
    )
}

/// Los botones `wanted` que tiene la pantalla, en una línea, con `>` en el que tiene el foco.
fn buttons_line(review: &Review, wanted: &[Button], indent: &str, theme: &Theme) -> Line<'static> {
    let mut spans = vec![Span::raw(indent.to_owned())];
    for (i, button) in review.buttons().into_iter().enumerate() {
        if !wanted.contains(&button) {
            continue;
        }
        if spans.len() > 1 {
            spans.push(Span::styled("   ", theme.base()));
        }
        let focused = i == review.focus;
        let marker = if focused { "> " } else { "" };
        let label = match button {
            Button::Diff if review.diff => "Hide technical diff".to_owned(),
            other => other.label(),
        };
        let style = if focused {
            theme.selected()
        } else {
            theme.accent()
        };
        spans.push(Span::styled(format!("{marker}[ {label} ]"), style));
    }
    Line::from(spans)
}

fn plan_lines(
    plan: &Plan,
    review: &Review,
    views: &[InterfaceView],
    lines: &mut Vec<Line<'static>>,
    theme: &Theme,
) {
    let status = match plan.status {
        PlanStatus::Planned => theme.ok(),
        PlanStatus::NoChanges => theme.base(),
        _ => theme.warn(),
    };
    lines.push(field(
        "Target",
        Some(format!(
            "{} {}",
            plan.target.kind,
            plan.target.root.display()
        )),
        theme,
    ));
    lines.push(Line::from(vec![
        Span::styled(format!("{:<LABEL$}", "Plan"), theme.label()),
        Span::styled(upper(plan.status.as_str()), status),
        Span::styled(
            format!(
                " {} {}",
                dot(theme),
                plan.plan_id.get(..19).unwrap_or(&plan.plan_id)
            ),
            theme.base(),
        ),
    ]));
    let reasons: Vec<&str> = plan.risk.reasons.iter().map(|r| r.as_str()).collect();
    lines.push(field(
        "Risk",
        Some(if reasons.is_empty() {
            upper(plan.risk.level.as_str())
        } else {
            format!(
                "{} {} {}",
                upper(plan.risk.level.as_str()),
                dot(theme),
                reasons.join(", ")
            )
        }),
        theme,
    ));
    if let Some(session) = &review.session {
        lines.push(field(
            "Transaction",
            Some(session.transaction_id.clone()),
            theme,
        ));
        lines.push(field(
            "Expires",
            Some(format!(
                "{} ({} minutes after it was shown)",
                utc_time(session.expires_at),
                crate::app::PLAN_TTL.as_secs() / 60
            )),
            theme,
        ));
    }
    lines.push(Line::default());
    lines.push(heading("CHANGES", theme));
    if plan.changes.is_empty() {
        lines.push(Line::styled("Nothing to apply.", theme.base()));
    }
    for (i, c) in plan.changes.iter().enumerate() {
        lines.push(Line::styled(
            format!("{}. {}", i + 1, place(views, &c.id)),
            theme.base(),
        ));
        match c.kind {
            ChangeKind::Set => {
                lines.push(Line::styled(
                    format!("   - {}", value_text(c.before.as_ref())),
                    theme.warn(),
                ));
                lines.push(Line::styled(
                    format!("   + {}", value_text(c.after.as_ref())),
                    theme.ok(),
                ));
            }
            ChangeKind::Adopt => lines.push(Line::styled(
                format!(
                    "   = {} (already so; DebTune starts managing it)",
                    value_text(c.after.as_ref())
                ),
                theme.base(),
            )),
            ChangeKind::Unmanage => lines.push(Line::styled(
                format!(
                    "   x stops being managed (last applied: {})",
                    value_text(c.before.as_ref())
                ),
                theme.base(),
            )),
        }
    }
    match &plan.drift {
        None => {}
        Some(drift) if drift.is_empty() => {}
        Some(drift) => {
            lines.push(Line::default());
            lines.push(heading("DRIFT", theme));
            for (entry, d) in drift.iter().enumerate() {
                // Una deriva de red está resuelta cuando se decidió cada hoja o destino suyo.
                let resolved = match d.field.system() {
                    Some(f) => review.resolve.contains(&f),
                    None => {
                        review.net_drift.iter().any(|n| n.entry == entry)
                            && review.unresolved(entry).next().is_none()
                    }
                };
                lines.push(Line::styled(
                    format!(
                        "{}{}",
                        place(views, &d.field),
                        if resolved { " (resolved)" } else { "" }
                    ),
                    theme.warn(),
                ));
                // Sin deseado: el método que se declara la prohíbe y deja de gestionarse.
                let desired = d.desired.as_ref().map_or_else(
                    || "none, it stops being managed".to_owned(),
                    |v| value_text(Some(v)),
                );
                lines.push(Line::styled(
                    format!(
                        "   desired {desired} {} last applied {} {} now {}",
                        dot(theme),
                        value_text(d.last_applied.as_ref()),
                        dot(theme),
                        value_text(d.current.as_ref()),
                    ),
                    theme.base(),
                ));
                if let Some(effective) = &d.current_effective {
                    lines.push(Line::styled(
                        format!("   running {}", value_text(Some(effective))),
                        theme.base(),
                    ));
                }
                if let Some(field) = d.field.system().filter(|f| !review.resolve.contains(f)) {
                    lines.push(buttons_line(
                        review,
                        &[Button::Adopt(field), Button::Overwrite(field)],
                        "   ",
                        theme,
                    ));
                }
                // La de red, por hoja o, en `routes`, destino a destino (decisión 4).
                for n in review.net_drift.iter().filter(|n| n.entry == entry) {
                    let decided = review.net_resolve.iter().find(|x| x.at == n.at);
                    if let NetWhat::Route(destination) = &n.at.what {
                        let decision = match decided {
                            Some(x) if x.adopt => " (adopted)",
                            Some(_) => " (overwritten)",
                            None => "",
                        };
                        lines.push(Line::styled(
                            format!(
                                "   route to {destination}: last applied {} {} now {}{decision}",
                                n.last,
                                dot(theme),
                                n.now
                            ),
                            theme.base(),
                        ));
                    }
                    if decided.is_none() {
                        let mut wanted = Vec::new();
                        if n.adoptable {
                            wanted.push(Button::AdoptNet(n.at.clone()));
                        }
                        wanted.push(Button::OverwriteNet(n.at.clone()));
                        lines.push(buttons_line(review, &wanted, "   ", theme));
                    }
                }
            }
        }
    }
    if !plan.blocked.is_empty() {
        lines.push(Line::default());
        lines.push(heading("BLOCKED", theme));
        for cause in &plan.blocked {
            let code = cause.code.map_or_else(String::new, |c| format!("{c} "));
            lines.push(Line::styled(
                format!("{code}{}", cause.message),
                theme.warn(),
            ));
        }
    }
    // Cómo se reactiva cada interfaz que cambia: las órdenes exactas, que resume el modal
    // `high-risk`.
    if !plan.activation.is_empty() {
        lines.push(Line::default());
        lines.push(heading("ACTIVATION", theme));
        for a in &plan.activation {
            lines.push(Line::styled(
                format!("{} ({})", a.interface, a.backend.as_str()),
                theme.base(),
            ));
            for step in &a.steps {
                lines.push(Line::styled(format!("   {step}"), theme.base()));
            }
        }
    }
    if !plan.warnings.is_empty() || !review.warnings.is_empty() {
        lines.push(Line::default());
        lines.push(heading("WARNINGS", theme));
        for w in plan.warnings.iter().chain(&review.warnings) {
            lines.push(Line::styled(w.clone(), theme.base()));
        }
    }
    lines.push(Line::default());
    let preconditions: Vec<&str> = plan.preconditions.iter().map(|p| p.as_str()).collect();
    lines.push(field("Preflight", Some(preconditions.join(", ")), theme));
    lines.push(field(
        "Changes",
        Some(format!(
            "{} {} effects {}",
            plan.changes.len(),
            dot(theme),
            plan.effects.len()
        )),
        theme,
    ));
    if review.diff {
        lines.push(Line::default());
        lines.push(heading("TECHNICAL DIFF", theme));
        for e in &plan.effects {
            lines.push(Line::styled(e.object.clone(), theme.base()));
            lines.push(Line::styled(
                format!("   - {}", description(&e.before)),
                theme.warn(),
            ));
            lines.push(Line::styled(
                format!(
                    "   + {}",
                    e.after
                        .as_ref()
                        .map_or_else(|| "decided when applying".to_owned(), description)
                ),
                theme.ok(),
            ));
        }
    }
}

/// System Updates (plan de P4, P4-1): lo que APT haría con las listas que ya tiene y, como root,
/// los botones que las refrescan y revisan el plan de cada modo (P4-3). La lectura y el refresco
/// van en un hilo; mientras duran, la pantalla lo dice.
fn updates(state: &State, theme: &Theme) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    if state.updates_reading {
        let ellipsis = if theme.unicode { "…" } else { "..." };
        let what = if state.updates_refreshing {
            "Refreshing"
        } else {
            "Reading"
        };
        lines.push(Line::styled(
            format!("{what} the package lists{ellipsis}"),
            theme.warn(),
        ));
    }
    let buttons = state.updates_buttons();
    for (i, button) in buttons.iter().enumerate() {
        lines.push(if state.focus == Some(i) {
            Line::styled(format!("> [ {} ]", button.label()), theme.selected())
        } else {
            Line::styled(format!("  [ {} ]", button.label()), theme.accent())
        });
    }
    if !buttons.is_empty() {
        lines.push(Line::styled(
            "Tab moves to the buttons and Enter presses one. full-upgrade may also install and \
             remove packages; DebTune never reboots.",
            theme.hint(),
        ));
        if let Some(why) = &state.updates_refused {
            lines.push(Line::styled(
                format!("Refresh APT failed: {why}"),
                theme.error(),
            ));
        }
        lines.push(Line::default());
    }
    let r = match &state.updates {
        None => return lines,
        Some(Err(e)) => {
            lines.push(Line::styled(e.clone(), theme.error()));
            lines.push(Line::styled(
                "Press r to try again. `debtune updates check` shows the same as text.",
                theme.base(),
            ));
            return lines;
        }
        Some(Ok(r)) => r,
    };
    let u = &r.updates;
    lines.push(Line::styled(
        format!(
            "Read at {}. The lists are as apt update left them.",
            short_time(&r.checked_at)
        ),
        theme.hint(),
    ));
    match &r.refresh {
        None => {}
        Some(f) if f.status == RefreshStatus::Done => lines.push(Line::styled(
            "Refreshed just before: apt-get update ended well.",
            theme.ok(),
        )),
        Some(f) => lines.push(Line::styled(
            format!(
                "The refresh failed: {}",
                f.detail
                    .as_deref()
                    .unwrap_or("apt-get update did not end well")
            ),
            theme.warn(),
        )),
    }
    lines.push(Line::default());
    lines.push(heading("SOURCES", theme));
    match &u.sources {
        None => lines.push(Line::styled(UNAVAILABLE, theme.hint())),
        Some(sources) if sources.is_empty() => lines.push(Line::styled("None.", theme.base())),
        Some(sources) => {
            // Con su entrada debajo: dos fuentes pueden tener la misma suite.
            for s in sources {
                lines.push(update_source(s, theme));
                // Sin suite ni codename, la entrada ya es el título.
                let titled = s.suite.is_some() || s.codename.is_some();
                if let (true, Some(entry)) = (titled, &s.entry) {
                    lines.push(Line::styled(format!("  {entry}"), theme.hint()));
                }
            }
        }
    }
    lines.push(Line::default());
    lines.push(heading("SUMMARY", theme));
    lines.push(field("Upgrade", u.upgrade.as_ref().map(counts), theme));
    lines.push(field(
        "Full upgrade",
        u.dist_upgrade.as_ref().map(counts),
        theme,
    ));
    lines.push(field(
        "Held",
        u.held.as_ref().map(|h| {
            if h.is_empty() {
                "none".to_owned()
            } else {
                h.join(", ")
            }
        }),
        theme,
    ));
    lines.push(field(
        "Reboot",
        u.reboot.as_ref().map(|r| match (r.marker, &r.packages) {
            (false, _) => "no package asked for it (no marker)".to_owned(),
            (true, None) => "asked for (its package list cannot be read)".to_owned(),
            (true, Some(p)) if p.is_empty() => "asked for by a package".to_owned(),
            (true, Some(p)) => format!("asked for by {}", p.join(", ")),
        }),
        theme,
    ));
    let audit: Option<Vec<&str>> = u
        .dpkg_audit
        .as_ref()
        .map(|a| a.lines().map(str::trim).filter(|l| !l.is_empty()).collect());
    lines.push(field(
        "dpkg audit",
        audit.as_ref().map(|a| {
            if a.is_empty() {
                "nothing reported".to_owned()
            } else {
                "see below".to_owned()
            }
        }),
        theme,
    ));
    // Una lista por modo: son dos lecturas, y no se comparan por paquete.
    for (title, sim) in [("UPGRADE", &u.upgrade), ("FULL UPGRADE", &u.dist_upgrade)] {
        let Some(sim) = sim else { continue };
        if sim.upgrades.is_empty() && sim.installs.is_empty() && sim.removals.is_empty() {
            continue;
        }
        lines.push(Line::default());
        lines.push(heading(title, theme));
        for c in sim.upgrades.iter().chain(&sim.installs) {
            lines.push(Line::from(vec![
                Span::styled(format!("{} ", c.package), theme.label()),
                Span::styled(
                    format!(
                        "{} {} {} {} {}",
                        c.installed.as_deref().unwrap_or("new"),
                        if theme.unicode { "→" } else { "->" },
                        c.version,
                        dot(theme),
                        c.origins.join(", ")
                    ),
                    theme.base(),
                ),
            ]));
        }
        for p in &sim.removals {
            lines.push(Line::from(vec![
                Span::styled(format!("{} ", p.package), theme.label()),
                Span::styled("removed".to_owned(), theme.warn()),
            ]));
        }
    }
    if let Some(audit) = audit.filter(|a| !a.is_empty()) {
        lines.push(Line::default());
        lines.push(heading("DPKG AUDIT", theme));
        lines.extend(
            audit
                .into_iter()
                .map(|l| Line::styled(l.to_owned(), theme.warn())),
        );
    }
    if !r.collection.warnings.is_empty() {
        lines.push(Line::default());
        lines.push(Line::styled(
            format!(
                "Partial: {} warnings (see `debtune updates check`).",
                r.collection.warnings.len()
            ),
            theme.warn(),
        ));
    }
    if !state.admin {
        lines.push(Line::default());
        lines.push(Line::styled(
            "Read only: sudo debtune refreshes the lists and applies updates from here.",
            theme.hint(),
        ));
    }
    lines
}

/// Review plan de los paquetes (01 §4.6; plan de P4, P4-3): el plan de `updates apply` con las
/// bajas aparte, la transacción y los botones; o lo que dice su trabajador, o su resultado.
fn upgrade_lines(up: &Upgrade, theme: &Theme) -> Vec<Line<'static>> {
    match &up.run {
        Some(upgrade::Run::Running {
            transaction,
            steps,
            progress,
        }) => {
            let mut lines = vec![
                heading("APPLYING", theme),
                field("Transaction", Some(transaction.clone()), theme),
                Line::default(),
            ];
            lines.extend(steps.iter().map(|s| Line::styled(s.clone(), theme.base())));
            if let Some(p) = progress {
                lines.push(Line::styled(p.clone(), theme.accent()));
            }
            if !up.started() {
                let ellipsis = if theme.unicode { "…" } else { "..." };
                lines.push(Line::styled(
                    format!("Checking the plan again and starting APT{ellipsis}"),
                    theme.warn(),
                ));
            }
            lines.push(Line::default());
            lines.push(Line::styled(
                if up.started() {
                    "APT runs in a systemd scope of its own: if you leave or the session is lost, \
                     it goes on and closes the transaction itself; debtune status shows it."
                } else {
                    "Until APT starts, leaving DebTune or losing the session may cancel the \
                     upgrade or leave it running; debtune status shows which."
                },
                theme.hint(),
            ));
            return lines;
        }
        Some(upgrade::Run::Done(result)) => return upgrade_result_lines(result, theme),
        Some(upgrade::Run::Refused(why)) => {
            return vec![
                Line::styled("NOT APPLIED", theme.error()),
                Line::styled(why.clone(), theme.base()),
                Line::default(),
                Line::styled(
                    "Nothing was changed. Enter goes back to System Updates.",
                    theme.hint(),
                ),
            ];
        }
        Some(upgrade::Run::Lost(why)) => {
            return vec![
                heading("APPLYING", theme),
                Line::styled(why.clone(), theme.warn()),
                Line::default(),
                Line::styled("Enter goes back to System Updates.", theme.hint()),
            ];
        }
        Some(upgrade::Run::Confirm { .. }) | None => {}
    }
    let mut lines = Vec::new();
    let plan = match &up.plan {
        None => {
            let ellipsis = if theme.unicode { "…" } else { "..." };
            lines.push(Line::styled(
                format!("Computing the {} plan{ellipsis}", mode_word(up.mode)),
                theme.warn(),
            ));
            lines.push(Line::styled(
                "DebTune holds its lock and asks APT what it would do with the lists it has.",
                theme.hint(),
            ));
            return lines;
        }
        Some(Err(why)) => {
            lines.push(Line::styled(
                "The plan could not be computed:",
                theme.error(),
            ));
            lines.push(Line::styled(why.clone(), theme.base()));
            lines.push(Line::default());
            lines.push(upgrade_buttons(up, theme));
            lines.push(Line::default());
            lines.push(Line::styled("Nothing was changed.", theme.hint()));
            return lines;
        }
        Some(Ok(plan)) => plan,
    };
    package_plan_lines(plan, up, &mut lines, theme);
    lines.push(Line::default());
    lines.push(Line::styled(
        format!("Note: {}.", capitalized(app::HOOKS_NOTE)),
        theme.hint(),
    ));
    lines.push(Line::default());
    lines.push(upgrade_buttons(up, theme));
    lines.push(Line::default());
    let note = if up.can_apply() {
        "Nothing is changed until you confirm. Packages cannot be rolled back; DebTune never \
         reboots."
    } else if plan.status == PlanStatus::NoChanges {
        "Nothing to upgrade with the package lists APT has."
    } else {
        "Nothing can be applied from this plan."
    };
    lines.push(Line::styled(note, theme.hint()));
    lines
}

/// El plan de paquetes: modo, estado, riesgo, transacción, lo que lo bloquea, espacio, retenidos,
/// cada acción (las bajas aparte), las fuentes y `dpkg --audit`.
fn package_plan_lines(
    plan: &UpdatesPlan,
    up: &Upgrade,
    lines: &mut Vec<Line<'static>>,
    theme: &Theme,
) {
    let status = match plan.status {
        PlanStatus::Planned => theme.ok(),
        PlanStatus::NoChanges => theme.base(),
        _ => theme.warn(),
    };
    lines.push(field("Mode", Some(mode_word(plan.mode).to_owned()), theme));
    lines.push(Line::from(vec![
        Span::styled(label_text("Plan"), theme.label()),
        Span::styled(upper(plan.status.as_str()), status),
        Span::styled(
            format!(
                " {} {}",
                dot(theme),
                plan.plan_id.get(..19).unwrap_or(&plan.plan_id)
            ),
            theme.base(),
        ),
    ]));
    let reasons: Vec<&str> = plan.risk.reasons.iter().map(|r| r.as_str()).collect();
    lines.push(field(
        "Risk",
        Some(if reasons.is_empty() {
            upper(plan.risk.level.as_str())
        } else {
            format!(
                "{} {} {}",
                upper(plan.risk.level.as_str()),
                dot(theme),
                reasons.join(", ")
            )
        }),
        theme,
    ));
    lines.push(Line::from(vec![
        Span::styled(label_text("Reversible"), theme.label()),
        Span::styled("no: packages cannot be rolled back", theme.warn()),
    ]));
    if let Some(session) = &up.session {
        lines.push(field(
            "Transaction",
            Some(session.transaction_id.clone()),
            theme,
        ));
        lines.push(field(
            "Expires",
            Some(format!(
                "{} ({} minutes after it was shown)",
                utc_time(session.expires_at),
                app::PLAN_TTL.as_secs() / 60
            )),
            theme,
        ));
    }
    for c in &plan.blocked {
        lines.push(Line::styled(format!("BLOCKED {}", c.message), theme.warn()));
    }
    let download = plan.space.download_bytes.map_or_else(
        || "unknown".to_owned(),
        |b| kib_text(i64::try_from(b.div_ceil(1024)).unwrap_or(i64::MAX), false),
    );
    let installed = plan
        .space
        .installed_change_kib
        .map_or_else(|| "unknown".to_owned(), |k| kib_text(k, true));
    lines.push(field(
        "Space",
        Some(format!("download {download}, installed {installed}")),
        theme,
    ));
    lines.push(field(
        "Held",
        plan.held.as_ref().map(|h| {
            if h.is_empty() {
                "none".to_owned()
            } else {
                h.join(", ")
            }
        }),
        theme,
    ));
    let (removed, changed): (Vec<&PackageAction>, Vec<&PackageAction>) = plan
        .actions
        .iter()
        .partition(|a| a.action == ActionKind::Remove);
    lines.push(Line::default());
    lines.push(heading("CHANGES", theme));
    if changed.is_empty() {
        lines.push(Line::styled("None.", theme.base()));
    }
    lines.extend(changed.into_iter().map(|a| package_line(a, theme)));
    if !removed.is_empty() {
        lines.push(Line::default());
        lines.push(heading("REMOVED (confirmed apart)", theme));
        lines.extend(removed.into_iter().map(|a| package_line(a, theme)));
    }
    lines.push(Line::default());
    lines.push(heading("SOURCES", theme));
    match &plan.sources {
        None => lines.push(Line::styled(UNAVAILABLE, theme.hint())),
        Some(sources) if sources.is_empty() => lines.push(Line::styled("None.", theme.base())),
        Some(sources) => lines.extend(sources.iter().map(|s| update_source(s, theme))),
    }
    match plan.dpkg_audit.as_deref().map(str::trim) {
        None => {
            lines.push(Line::default());
            lines.push(field("dpkg audit", None, theme));
        }
        Some("") => {}
        Some(audit) => {
            lines.push(Line::default());
            lines.push(heading("DPKG AUDIT", theme));
            lines.extend(
                audit
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(|l| Line::styled(l.to_owned(), theme.warn())),
            );
        }
    }
}

/// Una acción: `pkg:arch old → new · orígenes`, un alta (`new → v`) o una baja (`removed`).
fn package_line(a: &PackageAction, theme: &Theme) -> Line<'static> {
    let arrow = if theme.unicode { "→" } else { "->" };
    let unknown = || "unknown".to_owned();
    let (text, style) = match a.action {
        ActionKind::Remove => (
            format!("{} removed", a.installed.clone().unwrap_or_else(unknown)),
            theme.warn(),
        ),
        _ => (
            format!(
                "{} {arrow} {}",
                a.installed.clone().unwrap_or_else(|| "new".to_owned()),
                a.version.clone().unwrap_or_else(unknown)
            ),
            theme.base(),
        ),
    };
    let mut spans = vec![
        Span::styled(format!("{}:{} ", a.package, a.architecture), theme.label()),
        Span::styled(text, style),
    ];
    if !a.origins.is_empty() {
        spans.push(Span::styled(
            format!(" {} {}", dot(theme), a.origins.join(", ")),
            theme.base(),
        ));
    }
    Line::from(spans)
}

/// `Cancel` y, si se puede aplicar, `Apply & verify...`, con `>` en el que tiene el foco.
fn upgrade_buttons(up: &Upgrade, theme: &Theme) -> Line<'static> {
    let mut spans = Vec::new();
    for (i, button) in up.buttons().into_iter().enumerate() {
        if i > 0 {
            spans.push(Span::styled("   ", theme.base()));
        }
        let label = match button {
            upgrade::Button::Cancel => "Cancel",
            upgrade::Button::Apply => "Apply & verify...",
        };
        let focused = i == up.focus;
        spans.push(Span::styled(
            format!("{}[ {label} ]", if focused { "> " } else { "" }),
            if focused {
                theme.selected()
            } else {
                theme.accent()
            },
        ));
    }
    Line::from(spans)
}

/// El resultado de `updates apply` (03 G): el estado, cada acción con lo que dpkg tiene ahora, la
/// nota, los conffiles conservados y el reinicio. Solo `COMMITTED` es éxito.
fn upgrade_result_lines(r: &UpgradeResult, theme: &Theme) -> Vec<Line<'static>> {
    let style = match r.state {
        TransactionState::Committed => theme.ok(),
        _ => theme.error(),
    };
    let mut lines = vec![
        heading("RESULT", theme),
        Line::from(vec![
            Span::styled(label_text("Transaction"), theme.label()),
            Span::styled(state_label(r.state), style),
            Span::styled(
                format!(" {} {}", dot(theme), r.transaction_id),
                theme.base(),
            ),
        ]),
    ];
    if let Some(code) = r.code {
        lines.push(field("Code", Some(code.to_string()), theme));
    }
    for d in &r.actions {
        let done = match d.done {
            Some(true) => Span::styled(": done", theme.ok()),
            Some(false) => Span::styled(": not done", theme.warn()),
            None => Span::styled(": unknown", theme.hint()),
        };
        let mut line = package_line(&d.action, theme);
        line.spans.push(done);
        lines.push(line);
    }
    if let Some(note) = &r.note {
        lines.push(Line::styled(format!("Note: {note}"), theme.warn()));
    }
    for c in &r.kept_conffiles {
        lines.push(field(
            "Conffile",
            Some(format!("{c} kept; the package's version is {c}.dpkg-dist")),
            theme,
        ));
    }
    let reboot = match r.reboot_required {
        Some(true) => "required: DebTune never reboots",
        Some(false) => "not required",
        None => "unknown",
    };
    lines.push(field("Reboot", Some(reboot.to_owned()), theme));
    lines.push(Line::default());
    lines.push(Line::styled(
        "Enter closes this screen and reads APT again; debtune status shows the transaction.",
        theme.hint(),
    ));
    lines
}

/// El modal `irreversible` en `body` (glosario §13): su área, su texto y si cabe entero con la
/// entrada, la casilla de las bajas, los botones y la fila de las teclas. `None` sin el modal.
fn irreversible_layout(
    up: &Upgrade,
    body: Rect,
    theme: &Theme,
) -> Option<(Rect, Vec<Line<'static>>, bool)> {
    let Some(upgrade::Run::Confirm { .. }) = &up.run else {
        return None;
    };
    let lines = irreversible_lines(up, theme);
    let width = body.width.saturating_sub(4).min(78);
    let rows = Paragraph::new(lines.clone())
        .wrap(Wrap { trim: false })
        .line_count(width.saturating_sub(2));
    // El texto, la entrada, la casilla, una fila en blanco, los botones, las teclas y los bordes.
    let needed = rows + 1 + usize::from(up.removals() > 0) + 5;
    let fits = needed <= usize::from(body.height);
    let height = u16::try_from(needed).unwrap_or(u16::MAX).min(body.height);
    let area = Rect::new(
        body.x + (body.width - width) / 2,
        body.y + (body.height - height) / 2,
        width,
        height,
    );
    Some((area, lines, fits))
}

/// El texto del modal `irreversible`: la transacción, lo que cambia, que no se deshace (con las
/// bajas por nombre), lo que corre además, que nunca reinicia y qué pasa si se cae la sesión.
fn irreversible_lines(up: &Upgrade, theme: &Theme) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let id = up
        .session
        .as_ref()
        .map_or_else(String::new, |s| s.transaction_id.clone());
    lines.push(field("Transaction", Some(id), theme));
    if let Some(Ok(plan)) = &up.plan {
        let count = |kind| plan.actions.iter().filter(|a| a.action == kind).count();
        lines.push(field(
            "Changes",
            Some(format!(
                "{} upgraded, {} new, {} removed",
                count(ActionKind::Upgrade),
                count(ActionKind::Install),
                count(ActionKind::Remove)
            )),
            theme,
        ));
        let reasons: Vec<&str> = plan.risk.reasons.iter().map(|r| r.as_str()).collect();
        if !reasons.is_empty() {
            lines.push(Line::styled(
                format!("RISK {}", reasons.join(", ")),
                theme.warn(),
            ));
        }
        lines.push(Line::styled(
            "Packages cannot be rolled back: what dpkg does stays done.",
            theme.warn(),
        ));
        let removed: Vec<String> = plan
            .actions
            .iter()
            .filter(|a| a.action == ActionKind::Remove)
            .map(|a| format!("{}:{}", a.package, a.architecture))
            .collect();
        if !removed.is_empty() {
            lines.push(Line::styled(
                format!("To remove: {}", removed.join(", ")),
                theme.warn(),
            ));
        }
    }
    lines.push(Line::styled(
        format!("{}.", capitalized(app::HOOKS_NOTE)),
        theme.base(),
    ));
    lines.push(Line::styled(
        "DebTune never reboots. Once APT starts, the upgrade goes on if this session is lost and \
         closes the transaction itself; debtune status shows it.",
        theme.base(),
    ));
    lines.push(Line::styled(
        format!("Type {} to apply the plan:", mode_word(up.mode)),
        theme.hint(),
    ));
    lines
}

/// El modal `irreversible` encima de Review plan: el texto, la entrada del modo, la casilla de las
/// bajas, `Back` y `Apply` (atenuado y con el motivo mientras `ready` no se cumple) y la tecla que
/// aplica. La entrada, la casilla, los botones y las teclas van en filas propias.
fn irreversible(frame: &mut Frame, body: Rect, up: &Upgrade, theme: &Theme) {
    let Some(upgrade::Run::Confirm {
        typed,
        remove,
        focus,
        ..
    }) = &up.run
    else {
        return;
    };
    let Some((area, lines, _)) = irreversible_layout(up, body, theme) else {
        return;
    };
    frame.render_widget(Clear, area);
    let frame_block = block("APPLY THIS IRREVERSIBLE PLAN?", theme);
    let inner = frame_block.inner(area);
    frame.render_widget(frame_block, area);
    let removals = up.removals();
    let [text, entry, check, _, buttons, keys] = Layout::vertical([
        Constraint::Min(0),
        Constraint::Length(1),
        Constraint::Length(u16::from(removals > 0)),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .areas(inner);
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .style(theme.base()),
        text,
    );
    let slot = up.slots().get(*focus).copied();
    let marked = |at: Slot, label: String| {
        if slot == Some(at) {
            Span::styled(format!("> {label}"), theme.selected())
        } else {
            Span::styled(format!("  {label}"), theme.label())
        }
    };
    let word = mode_word(up.mode);
    let mut spans = vec![
        marked(Slot::Entry, label_text("Mode")),
        Span::styled(format!("[{typed}"), theme.base()),
    ];
    if slot == Some(Slot::Entry) {
        spans.push(Span::styled(
            " ",
            theme.base().add_modifier(Modifier::REVERSED),
        ));
    }
    spans.push(Span::styled("]", theme.base()));
    if typed == word {
        spans.push(Span::styled(" OK", theme.ok()));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), entry);
    if removals > 0 {
        let mark = if *remove { "[x]" } else { "[ ]" };
        let what = match removals {
            1 => "the package".to_owned(),
            n => format!("the {n} packages"),
        };
        frame.render_widget(
            Paragraph::new(Line::from(vec![marked(
                Slot::Check,
                format!("{mark} Also remove {what} listed above"),
            )])),
            check,
        );
    }
    let ready = up.ready();
    let button = |label: &str, at: Slot, active: bool| {
        let focused = slot == Some(at);
        Span::styled(
            format!("{}[ {label} ]", if focused { "> " } else { "" }),
            match (focused, active) {
                (true, _) => theme.selected(),
                (false, true) => theme.accent(),
                (false, false) => theme.hint(),
            },
        )
    };
    let mut spans = vec![
        button("Back", Slot::Back, true),
        Span::raw("   "),
        button("Apply", Slot::Apply, ready.is_ok()),
    ];
    if let Err(why) = ready {
        spans.push(Span::styled(format!("  {why}"), theme.hint()));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), buttons);
    frame.render_widget(
        Paragraph::new(Line::styled(
            "Space on Apply applies; Enter does nothing here; Esc goes back.",
            theme.hint(),
        )),
        keys,
    );
}

/// `text` con su primera letra en mayúscula.
fn capitalized(text: &str) -> String {
    let mut chars = text.chars();
    chars
        .next()
        .map_or_else(String::new, |c| c.to_uppercase().chain(chars).collect())
}

/// `456 KiB` o, desde 1 MiB, `12.3 MiB`; con `sign`, con su signo.
#[allow(clippy::cast_precision_loss)] // Una cifra con un decimal para leerla, no para calcular.
fn kib_text(kib: i64, sign: bool) -> String {
    match (kib.abs() < 1024, sign) {
        (true, true) => format!("{kib:+} KiB"),
        (true, false) => format!("{kib} KiB"),
        (false, true) => format!("{:+.1} MiB", kib as f64 / 1024.0),
        (false, false) => format!("{:.1} MiB", kib as f64 / 1024.0),
    }
}

/// Una fuente: su suite (o su URI), la fecha de su `Release`, su caducidad y si faltan listas.
fn update_source(s: &AptSource, theme: &Theme) -> Line<'static> {
    let name = s
        .suite
        .clone()
        .or_else(|| s.codename.clone())
        .or_else(|| s.entry.clone())
        .unwrap_or_else(|| "source".to_owned());
    // El día basta en pantalla; el JSON de `updates check` lleva la hora.
    let day = |t: &str| t.get(..10).unwrap_or(t).to_owned();
    let mut value = format!(
        "published {}",
        s.date
            .as_deref()
            .map_or_else(|| UNAVAILABLE.to_owned(), day)
    );
    let until = s
        .valid_until
        .as_deref()
        .map_or_else(|| UNAVAILABLE.to_owned(), day);
    match s.expiry {
        Expiry::Valid => value.push_str(&format!(", valid until {until}")),
        Expiry::Expired => value.push_str(&format!(", EXPIRED {until}")),
        Expiry::NotPublished => value.push_str(", no expiry"),
        Expiry::Unknown => value.push_str(", expiry unknown"),
    }
    if s.indexes.iter().any(|i| i.state == IndexState::Missing) {
        value.push_str(", lists missing");
    }
    if s.indexes.iter().any(|i| i.state == IndexState::Unknown) {
        value.push_str(", lists not checked");
    }
    let style = if s.expiry == Expiry::Expired {
        theme.warn()
    } else {
        theme.base()
    };
    Line::from(vec![
        Span::styled(label_text(&name), theme.label()),
        Span::styled(value, style),
    ])
}

/// `2026-12-09 03:17 UTC` de `2026-12-09T03:17:19Z`.
fn short_time(rfc3339: &str) -> String {
    match rfc3339.get(..16) {
        Some(t) => format!("{} UTC", t.replacen('T', " ", 1)),
        None => rfc3339.to_owned(),
    }
}

/// `3 upgraded, 1 new, 0 removed`.
fn counts(s: &Simulation) -> String {
    format!(
        "{} upgraded, {} new, {} removed",
        s.upgrades.len(),
        s.installs.len(),
        s.removals.len()
    )
}

/// SSH & Access en solo lectura (DA-01): el paquete, sus unidades y la configuración global en
/// disco. Lo que falta tiene su motivo en Diagnostics.
fn ssh_access(r: &InventoryResponse, theme: &Theme) -> Vec<Line<'static>> {
    let mut lines = vec![heading("SERVER", theme)];
    let Some(ssh) = &r.ssh else {
        lines.push(field("Package", None, theme));
        lines.push(Line::styled("Diagnostics says why.", theme.hint()));
        return lines;
    };
    if !ssh.installed {
        lines.push(field(
            "Package",
            Some("openssh-server is not installed".to_owned()),
            theme,
        ));
        return lines;
    }
    lines.push(field(
        "Package",
        ssh.version.as_ref().map(|v| format!("openssh-server {v}")),
        theme,
    ));
    match &ssh.units {
        Some(units) => lines.extend(units.iter().map(|u| {
            field(
                &u.id,
                Some(format!(
                    "{}, {} ({})",
                    u.active_state, u.unit_file_state, u.load_state
                )),
                theme,
            )
        })),
        None => lines.push(field("Units", None, theme)),
    }
    lines.push(Line::default());
    lines.push(heading("CONFIGURATION", theme));
    match &ssh.config {
        Some(config) => {
            lines.push(Line::styled(SSH_CONFIG_SCOPE, theme.hint()));
            lines.extend(
                config
                    .settings()
                    .into_iter()
                    .map(|(keyword, value)| field(keyword, value, theme)),
            );
        }
        None => lines.push(Line::styled(
            "Unavailable: Diagnostics says why.",
            theme.hint(),
        )),
    }
    lines.push(Line::default());
    lines.push(Line::styled(
        "Read only: DebTune does not change SSH yet.",
        theme.hint(),
    ));
    lines
}

/// Los servicios que systemd tiene en memoria: primero los fallidos, después el resto por nombre.
/// Como root, cada unidad recibe el foco y `Enter` muestra sus acciones (plan de P4, P4-4, S2).
fn services(state: &State, r: &InventoryResponse, theme: &Theme) -> Vec<Line<'static>> {
    let mut lines = vec![Line::styled(
        "Units loaded in systemd, not every installed one.",
        theme.hint(),
    )];
    let Some(s) = &r.services else {
        lines.push(Line::styled(
            "Unavailable: Diagnostics says why.",
            theme.hint(),
        ));
        return lines;
    };
    if state.admin {
        lines.push(Line::styled(
            "Tab moves to the units and Enter shows what can be done with one. DebTune does not \
             undo an action.",
            theme.hint(),
        ));
    }
    let rows = svc::rows(s);
    let failed = rows
        .iter()
        .take_while(|u| u.active_state == "failed")
        .count();
    let marked = |at: usize, u: &ServiceUnit| {
        service(u, state.admin.then_some(state.focus == Some(at)), theme)
    };
    if failed > 0 {
        lines.push(Line::default());
        lines.push(heading("FAILED", theme));
        lines.extend(
            rows[..failed]
                .iter()
                .enumerate()
                .map(|(at, u)| marked(at, u)),
        );
    }
    lines.push(Line::default());
    lines.push(heading("SERVICES", theme));
    if rows.len() == failed {
        lines.push(Line::styled("None.", theme.base()));
    }
    lines.extend(
        rows[failed..]
            .iter()
            .enumerate()
            .map(|(i, u)| marked(failed + i, u)),
    );
    if !state.admin {
        lines.push(Line::default());
        lines.push(Line::styled(
            "Read only: sudo debtune acts on services from here.",
            theme.hint(),
        ));
    }
    lines
}

/// `id active (sub), carga si no es loaded, estado de fichero · descripción`. Con `focus` (como
/// root), la marca del foco delante: `> ` en la que lo tiene.
fn service(u: &ServiceUnit, focus: Option<bool>, theme: &Theme) -> Line<'static> {
    let mut state = format!("{} ({})", u.active_state, u.sub_state);
    if u.load_state != "loaded" {
        state.push_str(&format!(", {}", u.load_state));
    }
    match &u.unit_file_state {
        // Una unidad enmascarada lo es en su carga y en su fichero: una vez.
        Some(file) if *file == u.load_state => {}
        Some(file) => state.push_str(&format!(", {file}")),
        // Sin fichero, systemd no le da estado; en otra, no se pudo leer y hay aviso.
        None if u.load_state == "not-found" => {}
        None => state.push_str(", file state unknown"),
    }
    let style = if u.active_state == "failed" || u.load_state != "loaded" {
        theme.warn()
    } else {
        theme.base()
    };
    let (mark, label) = match focus {
        Some(true) => ("> ", theme.selected()),
        Some(false) => ("  ", theme.label()),
        None => ("", theme.label()),
    };
    let mut spans = vec![
        Span::styled(format!("{mark}{} ", u.id), label),
        Span::styled(state, style),
    ];
    // Sin `Description`, systemd da el nombre: no se repite.
    if let Some(d) = u.description.as_ref().filter(|d| **d != u.id) {
        spans.push(Span::styled(format!(" {} {d}", dot(theme)), theme.hint()));
    }
    Line::from(spans)
}

/// Las acciones sobre una unidad, encima de Services: la unidad, un botón por acción con lo que
/// hace y `Back`, donde empieza el foco. Ninguna aplica nada: abren su Review plan.
fn actions_menu(frame: &mut Frame, body: Rect, menu: &Menu, theme: &Theme) {
    let button = |focused: bool, label: &str| {
        Span::styled(
            format!(
                "{:<14}",
                format!("{}[ {label} ]", if focused { "> " } else { "  " })
            ),
            if focused {
                theme.selected()
            } else {
                theme.accent()
            },
        )
    };
    // Sin la descripción, que puede ser larga: los botones caben siempre a la vista.
    let mut unit = service(&menu.unit, None, theme);
    unit.spans.truncate(2);
    let mut lines = vec![unit, Line::default()];
    if menu.actions.is_empty() {
        lines.push(Line::styled(
            format!(
                "No action applies: systemd has it {}.",
                menu.unit.load_state
            ),
            theme.warn(),
        ));
    }
    for (i, action) in menu.actions.iter().enumerate() {
        lines.push(Line::from(vec![
            button(menu.focus == i, svc::label(*action)),
            Span::styled(svc::what(*action), theme.hint()),
        ]));
    }
    lines.push(Line::from(vec![button(
        menu.focus == menu.actions.len(),
        "Back",
    )]));
    lines.push(Line::default());
    lines.push(Line::styled(
        "Enter on an action shows its plan; nothing is applied yet.",
        theme.hint(),
    ));
    let width = body.width.saturating_sub(4).min(72);
    let rows = Paragraph::new(lines.clone())
        .wrap(Wrap { trim: false })
        .line_count(width.saturating_sub(2));
    let height = u16::try_from(rows + 2).unwrap_or(u16::MAX).min(body.height);
    let area = Rect::new(
        body.x + (body.width - width) / 2,
        body.y + (body.height - height) / 2,
        width,
        height,
    );
    frame.render_widget(Clear, area);
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(block("ACTIONS", theme)),
        area,
    );
}

/// El estado de una unidad en una línea, como en la CLI: `active (running), enabled`.
fn unit_state(u: &UnitState) -> String {
    let sub = if u.sub_state.is_empty() {
        String::new()
    } else {
        format!(" ({})", u.sub_state)
    };
    let file = if u.unit_file_state.is_empty() {
        "unknown"
    } else {
        &u.unit_file_state
    };
    format!("{}{sub}, {file}", u.active_state)
}

fn link_change(l: &LinkChange, theme: &Theme) -> Line<'static> {
    let arrow = if theme.unicode { "→" } else { "->" };
    Line::styled(
        if l.create {
            format!("create {} {arrow} {}", l.path, l.target)
        } else {
            format!("remove {}", l.path)
        },
        theme.base(),
    )
}

/// Review plan de una acción sobre una unidad (01 §4.6; plan de P4, P4-4): el plan de `services`
/// con su transacción y los botones; o la acción en marcha, o su resultado.
fn service_lines(sr: &ServiceReview, theme: &Theme) -> Vec<Line<'static>> {
    let ellipsis = if theme.unicode { "…" } else { "..." };
    match &sr.run {
        Some(svc::Run::Running {
            transaction,
            leaving,
        }) => {
            return vec![
                heading("APPLYING", theme),
                field("Transaction", Some(transaction.clone()), theme),
                field("Action", Some(format!("{} {}", sr.action, sr.unit)), theme),
                Line::default(),
                Line::styled(
                    format!(
                        "DebTune checks the plan again, systemd acts and DebTune checks what \
                         it did{ellipsis}"
                    ),
                    theme.warn(),
                ),
                Line::default(),
                Line::styled(
                    if *leaving {
                        "DebTune leaves when the action ends and its result is saved."
                    } else {
                        "If the session is lost, DebTune still waits for the action and saves \
                         its result; debtune status shows it."
                    },
                    theme.hint(),
                ),
            ];
        }
        Some(svc::Run::Done(result)) => return service_result_lines(result, theme),
        Some(svc::Run::Refused(why)) => {
            return vec![
                Line::styled("NOT APPLIED", theme.error()),
                Line::styled(why.clone(), theme.base()),
                Line::default(),
                Line::styled(
                    "Nothing was changed. Enter goes back to Services.",
                    theme.hint(),
                ),
            ];
        }
        Some(svc::Run::Lost(why)) => {
            return vec![
                heading("APPLYING", theme),
                Line::styled(why.clone(), theme.warn()),
                Line::default(),
                Line::styled("Enter goes back to Services.", theme.hint()),
            ];
        }
        Some(svc::Run::Confirm { .. }) | None => {}
    }
    let mut lines = Vec::new();
    let plan = match &sr.plan {
        None => {
            lines.push(Line::styled(
                format!("Computing the plan to {} {}{ellipsis}", sr.action, sr.unit),
                theme.warn(),
            ));
            lines.push(Line::styled(
                "DebTune holds its lock and asks systemd about the unit and what it would also \
                 stop, start or reload.",
                theme.hint(),
            ));
            return lines;
        }
        Some(Err(why)) => {
            lines.push(Line::styled(
                "The plan could not be computed:",
                theme.error(),
            ));
            lines.push(Line::styled(why.clone(), theme.base()));
            lines.push(Line::default());
            lines.push(service_buttons(sr, theme));
            lines.push(Line::default());
            lines.push(Line::styled("Nothing was changed.", theme.hint()));
            return lines;
        }
        Some(Ok(plan)) => plan,
    };
    service_plan_lines(plan, sr, &mut lines, theme);
    lines.push(Line::default());
    lines.push(service_buttons(sr, theme));
    lines.push(Line::default());
    let note = if sr.can_apply() {
        "Nothing is changed until you confirm. DebTune does not undo the action.".to_owned()
    } else if svc::cli_only(plan) {
        format!(
            "It stops, disables or restarts a unit this machine is reached through: the TUI does \
             not apply it. From the local console, sudo debtune services {} {} does, asking for \
             the unit's name.",
            plan.action, plan.unit
        )
    } else if plan.status == PlanStatus::NoChanges {
        format!("Nothing to do: {} is already {}.", plan.unit, plan.expected)
    } else {
        "Nothing can be applied from this plan.".to_owned()
    };
    lines.push(Line::styled(note, theme.hint()));
    lines
}

/// El plan de una acción: unidad, acción, estado, riesgo, que no se deshace, la transacción, desde
/// dónde se actúa, lo que lo bloquea, el antes y el después, lo que arrastra, los enlaces y la
/// recarga de systemd.
fn service_plan_lines(
    plan: &ServicePlan,
    sr: &ServiceReview,
    lines: &mut Vec<Line<'static>>,
    theme: &Theme,
) {
    let status = match plan.status {
        PlanStatus::Planned => theme.ok(),
        PlanStatus::NoChanges => theme.base(),
        _ => theme.warn(),
    };
    lines.push(field(
        "Unit",
        Some(match &plan.requested {
            Some(asked) => format!("{} (asked as {asked})", plan.unit),
            None => plan.unit.clone(),
        }),
        theme,
    ));
    lines.push(field("Action", Some(plan.action.to_string()), theme));
    lines.push(Line::from(vec![
        Span::styled(label_text("Plan"), theme.label()),
        Span::styled(upper(plan.status.as_str()), status),
        Span::styled(
            format!(
                " {} {}",
                dot(theme),
                plan.plan_id.get(..19).unwrap_or(&plan.plan_id)
            ),
            theme.base(),
        ),
    ]));
    let reasons: Vec<&str> = plan.risk.reasons.iter().map(|r| r.as_str()).collect();
    lines.push(field(
        "Risk",
        Some(if reasons.is_empty() {
            upper(plan.risk.level.as_str())
        } else {
            format!(
                "{} {} {}",
                upper(plan.risk.level.as_str()),
                dot(theme),
                reasons.join(", ")
            )
        }),
        theme,
    ));
    lines.push(Line::from(vec![
        Span::styled(label_text("Rollback"), theme.label()),
        Span::styled("none: DebTune does not undo it", theme.warn()),
    ]));
    if let Some(session) = &sr.session {
        lines.push(field(
            "Transaction",
            Some(session.transaction_id.clone()),
            theme,
        ));
        lines.push(field(
            "Expires",
            Some(format!(
                "{} ({} minutes after it was shown)",
                utc_time(session.expires_at),
                app::PLAN_TTL.as_secs() / 60
            )),
            theme,
        ));
    }
    lines.push(field("Session", Some(plan.session.clone()), theme));
    for c in &plan.blocked {
        lines.push(Line::styled(format!("BLOCKED {}", c.message), theme.warn()));
    }
    for w in &plan.warnings {
        lines.push(Line::styled(format!("WARNING {w}"), theme.warn()));
    }
    lines.push(field("Now", Some(unit_state(&plan.before)), theme));
    lines.push(field("After", Some(plan.expected.clone()), theme));
    for (label, units) in [
        ("Also stops", &plan.also_stops),
        ("Also starts", &plan.also_starts),
        ("Also reloads", &plan.also_reloads),
    ] {
        if !units.is_empty() {
            lines.push(field(label, Some(units.join(", ")), theme));
        }
    }
    if !plan.links.is_empty() {
        lines.push(Line::default());
        lines.push(heading("LINKS", theme));
        lines.extend(plan.links.iter().map(|l| link_change(l, theme)));
    }
    if plan.reloads_systemd {
        lines.push(Line::default());
        lines.push(Line::styled(
            "systemd then reloads its configuration, which also applies what changed on disk \
             since its last reload.",
            theme.base(),
        ));
    }
}

/// `Cancel` y, si se puede aplicar, `Apply & verify...`, con `>` en el que tiene el foco.
fn service_buttons(sr: &ServiceReview, theme: &Theme) -> Line<'static> {
    let mut spans = Vec::new();
    for (i, button) in sr.buttons().into_iter().enumerate() {
        if i > 0 {
            spans.push(Span::styled("   ", theme.base()));
        }
        let label = match button {
            svc::Button::Cancel => "Cancel",
            svc::Button::Apply => "Apply & verify...",
        };
        let focused = i == sr.focus;
        spans.push(Span::styled(
            format!("{}[ {label} ]", if focused { "> " } else { "" }),
            if focused {
                theme.selected()
            } else {
                theme.accent()
            },
        ));
    }
    Line::from(spans)
}

/// El resultado de una acción (glosario §13, «Servicios»): el estado, la unidad antes y después,
/// los enlaces que cambió y, si no acabó `committed`, lo observado y qué hacer.
fn service_result_lines(r: &ServiceResult, theme: &Theme) -> Vec<Line<'static>> {
    let (state, style) = match r.state {
        Some(TransactionState::Committed) => (state_label(TransactionState::Committed), theme.ok()),
        Some(s) => (state_label(s), theme.error()),
        None => ("WAITING FOR SYSTEMD".to_owned(), theme.warn()),
    };
    let mut lines = vec![
        heading("RESULT", theme),
        Line::from(vec![
            Span::styled(label_text("Transaction"), theme.label()),
            Span::styled(state, style),
            Span::styled(
                format!(" {} {}", dot(theme), r.transaction_id),
                theme.base(),
            ),
        ]),
    ];
    if let Some(code) = r.code {
        lines.push(field("Code", Some(code.to_string()), theme));
    }
    lines.push(field(
        "Action",
        Some(format!("{} {}", r.action, r.unit)),
        theme,
    ));
    lines.push(field("Before", Some(unit_state(&r.before)), theme));
    lines.push(field("After", r.after.as_ref().map(unit_state), theme));
    if !r.links.is_empty() {
        lines.push(Line::default());
        lines.push(heading("LINKS", theme));
        lines.extend(r.links.iter().map(|l| link_change(l, theme)));
    }
    if let Some(note) = &r.note {
        lines.push(Line::default());
        lines.push(Line::styled(format!("Note: {note}"), theme.warn()));
    }
    lines.push(Line::default());
    lines.push(Line::styled(
        "Enter closes this screen and reads the system again; debtune status shows the \
         transaction.",
        theme.hint(),
    ));
    lines
}

/// El modal `irreversible` de una acción en `body` (glosario §13): su área, su texto y si cabe
/// entero con los botones y la fila de las teclas. `None` sin el modal.
fn service_confirm_layout(
    sr: &ServiceReview,
    body: Rect,
    theme: &Theme,
) -> Option<(Rect, Vec<Line<'static>>, bool)> {
    let Some(svc::Run::Confirm { .. }) = &sr.run else {
        return None;
    };
    let lines = service_confirm_lines(sr, theme);
    let width = body.width.saturating_sub(4).min(78);
    let rows = Paragraph::new(lines.clone())
        .wrap(Wrap { trim: false })
        .line_count(width.saturating_sub(2));
    // El texto, una fila en blanco, los botones, las teclas y los bordes.
    let needed = rows + 5;
    let fits = needed <= usize::from(body.height);
    let height = u16::try_from(needed).unwrap_or(u16::MAX).min(body.height);
    let area = Rect::new(
        body.x + (body.width - width) / 2,
        body.y + (body.height - height) / 2,
        width,
        height,
    );
    Some((area, lines, fits))
}

/// El texto del modal: la transacción, la acción, lo que arrastra y los enlaces, que DebTune no la
/// deshace y qué pasa si se cae la sesión.
fn service_confirm_lines(sr: &ServiceReview, theme: &Theme) -> Vec<Line<'static>> {
    let id = sr
        .session
        .as_ref()
        .map_or_else(String::new, |s| s.transaction_id.clone());
    let mut lines = vec![
        field("Transaction", Some(id), theme),
        field("Action", Some(format!("{} {}", sr.action, sr.unit)), theme),
    ];
    if let Some(Ok(plan)) = &sr.plan {
        for (label, units) in [
            ("Also stops", &plan.also_stops),
            ("Also starts", &plan.also_starts),
            ("Also reloads", &plan.also_reloads),
        ] {
            if !units.is_empty() {
                lines.push(field(label, Some(units.join(", ")), theme));
            }
        }
        lines.extend(plan.links.iter().map(|l| link_change(l, theme)));
        if plan.reloads_systemd {
            lines.push(Line::styled(
                "Then systemd reloads its configuration.",
                theme.base(),
            ));
        }
    }
    lines.push(Line::styled(
        "DebTune does not undo it: if the check fails, the result says what it saw.",
        theme.warn(),
    ));
    lines.push(Line::styled(
        "If the session is lost, DebTune still waits for the action and saves its result; \
         debtune status shows it.",
        theme.base(),
    ));
    lines
}

/// El modal `irreversible` de una acción encima de Review plan: el texto, `Back` y `Apply`
/// (atenuado y con el motivo mientras `ready` no se cumple) y la tecla que aplica.
fn service_confirm(frame: &mut Frame, body: Rect, sr: &ServiceReview, theme: &Theme) {
    let Some(svc::Run::Confirm { apply, .. }) = &sr.run else {
        return;
    };
    let Some((area, lines, _)) = service_confirm_layout(sr, body, theme) else {
        return;
    };
    frame.render_widget(Clear, area);
    let frame_block = block("APPLY THIS IRREVERSIBLE ACTION?", theme);
    let inner = frame_block.inner(area);
    frame.render_widget(frame_block, area);
    let [text, _, buttons, keys] = Layout::vertical([
        Constraint::Min(0),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .areas(inner);
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .style(theme.base()),
        text,
    );
    let ready = sr.ready();
    let button = |label: &str, focused: bool, active: bool| {
        Span::styled(
            format!("{}[ {label} ]", if focused { "> " } else { "" }),
            match (focused, active) {
                (true, _) => theme.selected(),
                (false, true) => theme.accent(),
                (false, false) => theme.hint(),
            },
        )
    };
    let mut spans = vec![
        button("Back", !*apply, true),
        Span::raw("   "),
        button("Apply", *apply, ready.is_ok()),
    ];
    if let Err(why) = ready {
        spans.push(Span::styled(format!("  {why}"), theme.hint()));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), buttons);
    frame.render_widget(
        Paragraph::new(Line::styled(
            "Space on Apply applies; Enter does nothing here; Esc goes back.",
            theme.hint(),
        )),
        keys,
    );
}

fn diagnostics(data: &Data, r: &InventoryResponse, theme: &Theme) -> Vec<Line<'static>> {
    let mut lines = vec![
        field(
            "Target",
            Some(format!("{} {}", r.target.kind, r.target.root.display())),
            theme,
        ),
        collection_line(r, true, theme),
    ];
    if let Data::Stale { error, .. } = data {
        lines.push(Line::styled(
            format!("Last refresh failed: {error}"),
            theme.warn(),
        ));
        lines.push(Line::styled(
            "The values shown come from the previous read.",
            theme.base(),
        ));
    }
    lines.push(Line::default());
    lines.push(heading("WARNINGS", theme));
    if r.collection.warnings.is_empty() {
        lines.push(Line::styled("None.", theme.base()));
    }
    for warning in &r.collection.warnings {
        lines.push(Line::from(vec![
            Span::styled("WARN ", theme.warn()),
            Span::styled(warning.clone(), theme.base()),
        ]));
    }
    lines
}

fn help(state: &State, theme: &Theme) -> Vec<Line<'static>> {
    let arrows = if theme.unicode {
        "↑↓ / j k"
    } else {
        "Up/Down j k"
    };
    let key = |k: &str, text: &str| {
        Line::from(vec![
            Span::styled(format!("{k:<LABEL$}"), theme.accent()),
            Span::styled(text.to_owned(), theme.base()),
        ])
    };
    let session = if state.theme_changed {
        " (this session only; not saved)"
    } else {
        ""
    };
    let mut lines = vec![
        heading("KEYS", theme),
        key(arrows, "Move in the menu, or scroll an open screen"),
        key("Enter", "Open the selected screen (one-column layout)"),
        key("Esc", "Back to the menu (one-column layout)"),
        key("Tab Shift+Tab", "Move between the editable fields"),
        key(
            "Enter",
            "Edit the field, or accept what was typed or chosen",
        ),
        key("Space", "Toggle a yes or no field of Networking"),
        key("p", "Review the plan of the changes"),
        key("PgUp PgDn", "Scroll"),
        key("r / F5", "Read the system again"),
        key("t", "Change the theme for this session"),
        key("? / F1", "This help"),
        key("q", "Quit (asks first if there are changes not applied)"),
        key("Ctrl+C", "Quit at once"),
        Line::default(),
        heading("ABOUT", theme),
        Line::styled(
            format!(
                "DebTune {}: Debian configuration from a TUI and a CLI.",
                env!("CARGO_PKG_VERSION")
            ),
            theme.base(),
        ),
        Line::styled(
            "Changes made here are only a plan until it is reviewed and applied.",
            theme.base(),
        ),
        Line::styled(
            "Networking edits the IPv4 of the interfaces DebTune writes. A new route to a \
             destination that has one replaces it. A high-risk plan asks for the name of each \
             interface it changes, and only Space on Apply applies it; if it is not confirmed \
             in time with debtune confirm, it is rolled back by itself.",
            theme.base(),
        ),
        field(
            "Theme",
            Some(format!("{}{session}", theme.chosen.label())),
            theme,
        ),
        Line::default(),
    ];
    if theme.swirl {
        lines.extend(swirl::lines().map(|l| Line::styled(l, theme.swirl_style())));
    } else {
        lines.push(Line::styled("Debian", theme.label()));
    }
    lines.push(Line::default());
    for text in [
        "Debian swirl: braille rendering of the Debian Open Use Logo,",
        "Copyright (c) 1999 Software in the Public Interest, Inc. (https://www.debian.org/logos/).",
        "This modified version is licensed under CC BY-SA 3.0 Unported:",
        "https://creativecommons.org/licenses/by-sa/3.0/",
        "Debian is a registered trademark of Software in the Public Interest, Inc.",
        "DebTune is not affiliated with or endorsed by the Debian project.",
    ] {
        lines.push(Line::styled(text, theme.hint()));
    }
    lines
}
