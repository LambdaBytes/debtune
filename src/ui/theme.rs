//! Temas de la TUI (DA-11, DA-13, 01 §2.1) y su elección.
//!
//! Oscuro (carbón/cobre, los tokens de 01 §2.1), claro (tokens propios con el mismo umbral de
//! contraste), colores del terminal y monocromo. Los temas oscuro y claro se emiten en RGB con
//! color directo o en el índice xterm-256 más cercano; con menos colores no se pueden emitir y se
//! usan los del terminal. El contraste de los colores realmente emitidos lo comprueban los tests.

use ratatui::style::{Color, Modifier, Style};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeName {
    Dark,
    Light,
    Terminal,
    Mono,
}

impl ThemeName {
    pub fn label(self) -> &'static str {
        match self {
            ThemeName::Dark => "dark",
            ThemeName::Light => "light",
            ThemeName::Terminal => "terminal colors",
            ThemeName::Mono => "monochrome",
        }
    }

    /// Siguiente tema de la tecla `t`.
    pub fn next(self) -> Self {
        match self {
            ThemeName::Dark => ThemeName::Light,
            ThemeName::Light => ThemeName::Terminal,
            ThemeName::Terminal => ThemeName::Mono,
            ThemeName::Mono => ThemeName::Dark,
        }
    }
}

/// Lo que el entorno dice del terminal. Se lee una vez al arrancar.
#[derive(Clone, Debug, Default)]
pub struct Env {
    pub colorterm: Option<String>,
    pub term: Option<String>,
    pub no_color: Option<String>,
    pub lc_all: Option<String>,
    pub lc_ctype: Option<String>,
    pub lang: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Depth {
    TrueColor,
    Ansi256,
    Basic,
}

impl Env {
    pub fn from_process() -> Self {
        let var = |name: &str| std::env::var_os(name).map(|v| v.to_string_lossy().into_owned());
        Env {
            colorterm: var("COLORTERM"),
            term: var("TERM"),
            no_color: var("NO_COLOR"),
            lc_all: var("LC_ALL"),
            lc_ctype: var("LC_CTYPE"),
            lang: var("LANG"),
        }
    }

    /// Color directo solo con `COLORTERM` `truecolor` o `24bit`; 256 colores si `TERM` lo dice.
    pub fn depth(&self) -> Depth {
        let colorterm = self.colorterm.as_deref().unwrap_or_default();
        if colorterm.eq_ignore_ascii_case("truecolor") || colorterm.eq_ignore_ascii_case("24bit") {
            Depth::TrueColor
        } else if self.term.as_deref().is_some_and(|t| t.contains("256color")) {
            Depth::Ansi256
        } else {
            Depth::Basic
        }
    }

    /// El juego de caracteres es UTF-8 según la precedencia de POSIX: `LC_ALL`, `LC_CTYPE`, `LANG`.
    pub fn unicode(&self) -> bool {
        [&self.lc_all, &self.lc_ctype, &self.lang]
            .into_iter()
            .flatten()
            .find(|v| !v.is_empty())
            .is_some_and(|v| {
                let v = v.to_ascii_lowercase();
                v.contains("utf-8") || v.contains("utf8")
            })
    }

    /// La consola Linux, cuya fuente por defecto puede no tener braille (DA-14: NOT PROVEN).
    pub fn linux_console(&self) -> bool {
        self.term.as_deref() == Some("linux")
    }

    fn no_color(&self) -> bool {
        self.no_color.as_deref().is_some_and(|v| !v.is_empty())
    }
}

/// Tema inicial (DA-11): opción de esta ejecución → preferencia guardada (no en P1: guardarla es
/// una escritura) → `NO_COLOR` definida y no vacía → predeterminado. El predeterminado es el
/// oscuro solo con color directo; si no, los colores del terminal. Es el criterio provisional de
/// «capacidades suficientes», que DA-11 tiene pendiente.
pub fn initial(option: Option<ThemeName>, env: &Env) -> ThemeName {
    match option {
        Some(theme) => theme,
        None if env.no_color() => ThemeName::Mono,
        None if env.depth() == Depth::TrueColor => ThemeName::Dark,
        None => ThemeName::Terminal,
    }
}

/// Tokens RGB de un tema propio (sin `bg.panel` ni `fg.inverse`, que la TUI de P1 no usa).
struct Tokens {
    canvas: u32,
    selected: u32,
    border: u32,
    fg: u32,
    fg2: u32,
    muted: u32,
    accent: u32,
    debian: u32,
    ok: u32,
    warn: u32,
    error: u32,
}

/// Color de la espiral: el relleno oficial de `tools/swirl/openlogo-nd.svg` (DA-14, decidido el
/// 6-11-2026), en los dos temas. Como logotipo está exento de los umbrales de contraste (WCAG 2.x,
/// criterios 1.4.3 y 1.4.11): sobre el fondo oscuro da 2,42:1. No transmite información, tiene el
/// texto `Debian` como alternativa y solo se dibuja sobre `canvas`.
const OFFICIAL_DEBIAN: u32 = 0xA80030;

/// 01 §2.1.
const DARK: Tokens = Tokens {
    canvas: 0x121212,
    selected: 0x35291F,
    border: 0x383838,
    fg: 0xE8E6E3,
    fg2: 0xAAA39A,
    muted: 0x98938E,
    accent: 0xD98B64,
    debian: OFFICIAL_DEBIAN,
    ok: 0x89AE90,
    warn: 0xE1B36A,
    error: 0xD57A7A,
};

/// Tema claro: mismos papeles y umbrales que el oscuro (≥4,5:1 cada texto sobre `canvas` y
/// `selected`), comprobados en RGB y en xterm-256 por los tests.
const LIGHT: Tokens = Tokens {
    canvas: 0xFAF8F5,
    selected: 0xF5EBE2,
    border: 0xC9C4BC,
    fg: 0x1E1C1A,
    fg2: 0x4A4540,
    muted: 0x5E5852,
    accent: 0x833B15,
    debian: OFFICIAL_DEBIAN,
    ok: 0x1E6B34,
    warn: 0x6E4A00,
    error: 0xA8282C,
};

/// Tema resuelto para pintar.
#[derive(Clone, Copy, Debug)]
pub struct Theme {
    /// El elegido.
    pub chosen: ThemeName,
    /// El que se emite: el elegido, o el del terminal si el elegido necesita más colores.
    pub shown: ThemeName,
    pub unicode: bool,
    /// Si la espiral se dibuja (solo con color propio, Unicode y fuera de la consola Linux).
    pub swirl: bool,
    canvas: Color,
    selected: Color,
    border: Color,
    fg: Color,
    fg2: Color,
    muted: Color,
    accent: Color,
    debian: Color,
    ok: Color,
    warn: Color,
    error: Color,
}

impl Theme {
    pub fn resolve(chosen: ThemeName, env: &Env) -> Theme {
        let depth = env.depth();
        let tokens = match chosen {
            ThemeName::Dark if depth != Depth::Basic => Some(&DARK),
            ThemeName::Light if depth != Depth::Basic => Some(&LIGHT),
            _ => None,
        };
        let unicode = env.unicode();
        let Some(t) = tokens else {
            let shown = match chosen {
                ThemeName::Mono => ThemeName::Mono,
                _ => ThemeName::Terminal,
            };
            let named = shown == ThemeName::Terminal;
            let pick = |c: Color| if named { c } else { Color::Reset };
            return Theme {
                chosen,
                shown,
                unicode,
                swirl: false,
                canvas: Color::Reset,
                selected: Color::Reset,
                border: Color::Reset,
                fg: Color::Reset,
                fg2: Color::Reset,
                muted: Color::Reset,
                accent: pick(Color::Yellow),
                debian: Color::Reset,
                ok: pick(Color::Green),
                warn: pick(Color::Yellow),
                error: pick(Color::Red),
            };
        };
        let c = |rgb: u32| match depth {
            Depth::TrueColor => {
                let [_, r, g, b] = rgb.to_be_bytes();
                Color::Rgb(r, g, b)
            }
            _ => Color::Indexed(to_xterm256(rgb)),
        };
        Theme {
            chosen,
            shown: chosen,
            unicode,
            swirl: unicode && !env.linux_console(),
            canvas: c(t.canvas),
            selected: c(t.selected),
            border: c(t.border),
            fg: c(t.fg),
            fg2: c(t.fg2),
            muted: c(t.muted),
            accent: c(t.accent),
            debian: c(t.debian),
            ok: c(t.ok),
            warn: c(t.warn),
            error: c(t.error),
        }
    }

    /// Temas con colores propios: todo se pinta sobre `canvas`.
    fn own(&self) -> bool {
        matches!(self.shown, ThemeName::Dark | ThemeName::Light)
    }

    pub fn base(&self) -> Style {
        Style::new().fg(self.fg).bg(self.canvas)
    }

    pub fn heading(&self) -> Style {
        self.base().add_modifier(Modifier::BOLD)
    }

    pub fn label(&self) -> Style {
        self.base().fg(self.fg2)
    }

    pub fn hint(&self) -> Style {
        self.base().fg(self.muted)
    }

    pub fn border(&self) -> Style {
        self.base().fg(self.border)
    }

    pub fn accent(&self) -> Style {
        self.base().fg(self.accent).add_modifier(Modifier::BOLD)
    }

    /// Elemento seleccionado: además del marcador `>`, acento y negrita sobre `selected` en los
    /// temas propios; vídeo inverso con colores del terminal y en monocromo (01 §2.1).
    pub fn selected(&self) -> Style {
        if self.own() {
            Style::new()
                .fg(self.accent)
                .bg(self.selected)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::new().add_modifier(Modifier::REVERSED | Modifier::BOLD)
        }
    }

    pub fn ok(&self) -> Style {
        self.base().fg(self.ok)
    }

    pub fn warn(&self) -> Style {
        self.base().fg(self.warn).add_modifier(Modifier::BOLD)
    }

    pub fn error(&self) -> Style {
        self.base().fg(self.error).add_modifier(Modifier::BOLD)
    }

    pub fn swirl_style(&self) -> Style {
        self.base().fg(self.debian)
    }

    /// Colores de papel, para los tests de contraste.
    #[cfg(test)]
    pub fn roles(&self) -> (Color, Color, Color) {
        (self.border, self.debian, self.canvas)
    }
}

/// Índice xterm-256 (16–255) más cercano en distancia euclídea RGB.
pub fn to_xterm256(rgb: u32) -> u8 {
    let [_, r, g, b] = rgb.to_be_bytes();
    let distance = |i: u8| {
        let [_, pr, pg, pb] = xterm256_rgb(i).to_be_bytes();
        let d = |a: u8, b: u8| (i32::from(a) - i32::from(b)).pow(2);
        d(r, pr) + d(g, pg) + d(b, pb)
    };
    (16..=255).min_by_key(|&i| distance(i)).unwrap_or(16)
}

/// Color de la paleta xterm-256 estándar para los índices 16–255 (cubo 6×6×6 y grises).
pub fn xterm256_rgb(index: u8) -> u32 {
    const LEVELS: [u32; 6] = [0, 95, 135, 175, 215, 255];
    match index {
        16..=231 => {
            let n = u32::from(index - 16);
            let level = |k: u32| LEVELS[usize::try_from(k).unwrap_or(0)];
            (level(n / 36) << 16) | (level(n / 6 % 6) << 8) | level(n % 6)
        }
        232..=255 => {
            let v = 8 + 10 * u32::from(index - 232);
            (v << 16) | (v << 8) | v
        }
        _ => 0,
    }
}
