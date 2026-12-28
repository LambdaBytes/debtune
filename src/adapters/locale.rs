//! Locales (plan de P2, §2.2 y §2.8): `/etc/locale.gen`, el archivo `/usr/lib/locale/locale-archive`
//! y el `LANG` del fichero de locale, sin `locale-gen` (hecho 4 del plan).
//!
//! `generate` es aditiva (decisión D2): asegura que cada locale está activo en `locale.gen` y
//! compilado, sin tocar los demás. El archivo se prepara en `apply` (P2-3); aquí solo se calcula
//! qué falta, y la huella de lo que determinaría la compilación (§2.8, «Fuentes en las huellas»).

use std::collections::{BTreeSet, HashMap};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use super::hostname::{check_mounts, file_after, kept_meta, mounted};
use super::{Cause, Current, Effects, Field, LocaleBuild, PlannedEffect, Proposal};
use crate::fsops::{FsError, MAX_HOPS, Mounts, Object, Root, resolve_confined, sha256_hex};
use crate::inventory::last_value;
use crate::model::{ErrorCode, recipe};
use crate::state::{Description, Value};

pub const LOCALE_GEN: &str = "/etc/locale.gen";
pub const ARCHIVE: &str = "/usr/lib/locale/locale-archive";
pub const DEFAULT_LOCALE: &str = "/etc/default/locale";
pub const LOCALE_CONF: &str = "/etc/locale.conf";
pub const SUPPORTED: &str = "/usr/share/i18n/SUPPORTED";
pub const LOCALEDEF: &str = "/usr/bin/localedef";
const TMPFILES: &str = "/usr/bin/systemd-tmpfiles";
pub const ALIAS: &str = "/usr/share/locale/locale.alias";
const CHARMAPS: &str = "/usr/share/i18n/charmaps";
pub const SOURCES: &str = "/usr/share/i18n/locales";
/// El `PATH` fijo de §2.7, como directorios relativos a la raíz.
const FIXED_PATH: [&str; 4] = ["usr/sbin", "usr/bin", "sbin", "bin"];
/// Más ficheros en la clausura de una fuente bloquea (§2.8).
const MAX_CLOSURE: usize = 64;
/// Estimación de lo que añade al archivo cada locale compilado: P2-0 midió 372 KB para de_DE; los
/// de escritura CJK ocupan más. Es solo para el espacio estimado del plan (§2.8).
pub const ADDED_ESTIMATE: u64 = 4 * 1024 * 1024;

fn rel(abs: &str) -> &Path {
    Path::new(abs.trim_start_matches('/'))
}

/// El directorio y el nombre de una ruta absoluta.
fn split(abs: &str) -> (&Path, &str) {
    let path = rel(abs);
    let dir = path.parent().unwrap_or(Path::new(""));
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    (dir, name)
}

type Read = Result<Option<(Vec<u8>, Object)>, FsError>;

pub(crate) fn read(root: &Root, abs: &str) -> Read {
    let (dir, name) = split(abs);
    match root.dir(dir) {
        Ok(d) => d.read(name),
        // Sin el directorio tampoco está el fichero (`/usr/share/i18n` sin el paquete `locales`).
        Err(e) if e.errno() == Some(nix::errno::Errno::ENOENT) => Ok(None),
        Err(e) => Err(e),
    }
}

fn describe(root: &Root, abs: &str) -> Result<Object, FsError> {
    let (dir, name) = split(abs);
    root.dir(dir)?.describe(name)
}

/// Si existe `abs` (de cualquier tipo); sin su directorio, tampoco.
pub(crate) fn exists(root: &Root, abs: &str) -> Result<bool, FsError> {
    let (dir, name) = split(abs);
    match root.dir(dir) {
        Ok(d) => d.exists(name),
        Err(e) if e.errno() == Some(nix::errno::Errno::ENOENT) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Dónde se escribe `LANG` (§2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
enum LangFile {
    /// `/etc/default/locale` es un enlace a `/etc/locale.conf`: se escribe este.
    Conf,
    /// `/etc/default/locale` es un fichero regular y no hay `systemd-tmpfiles`: se escribe él.
    Default,
    /// Cualquier otro caso: bloquea con `UNSUPPORTED` y este motivo.
    Blocked(String),
}

impl LangFile {
    fn path(&self) -> Option<&'static str> {
        match self {
            LangFile::Conf => Some(LOCALE_CONF),
            LangFile::Default => Some(DEFAULT_LOCALE),
            LangFile::Blocked(_) => None,
        }
    }
}

fn lang_file(root: &Root) -> Result<LangFile, FsError> {
    Ok(match describe(root, DEFAULT_LOCALE)? {
        Object::Symlink { target } if target == "../locale.conf" || target == LOCALE_CONF => {
            LangFile::Conf
        }
        Object::File { .. } if exists(root, TMPFILES)? => LangFile::Blocked(format!(
            "{DEFAULT_LOCALE} is a regular file and systemd-tmpfiles replaces it at boot with a \
             link to {LOCALE_CONF}"
        )),
        Object::File { .. } => LangFile::Default,
        Object::Symlink { target } => LangFile::Blocked(format!(
            "{DEFAULT_LOCALE} links to {target}, not to {LOCALE_CONF}"
        )),
        Object::Absent => LangFile::Blocked(format!("{DEFAULT_LOCALE} does not exist")),
    })
}

/// Lo observado de los locales.
pub struct Observed {
    localedef: Result<bool, FsError>,
    supported: Read,
    locale_gen: Read,
    archive: Result<Object, FsError>,
    compiled: Result<Vec<String>, String>,
    lang_file: Result<LangFile, FsError>,
    lang: Read,
    mounted: Result<Vec<&'static str>, FsError>,
}

/// Los ficheros que `apply` sustituye con `rename` (ruta relativa a la raíz y absoluta). Si uno es
/// raíz de un montaje, `plan` bloquea el cambio que lo sustituiría y la capacidad es
/// `read_only` (plan de P2, §2.10).
pub(crate) const REPLACED: [(&str, &str); 4] = [
    ("etc/locale.gen", LOCALE_GEN),
    ("usr/lib/locale/locale-archive", ARCHIVE),
    ("etc/locale.conf", LOCALE_CONF),
    ("etc/default/locale", DEFAULT_LOCALE),
];

pub fn observe(root: &Root, effects: &dyn Effects, mounts: &Mounts) -> Observed {
    let archive = describe(root, ARCHIVE);
    let compiled = match &archive {
        Ok(Object::File { .. }) => effects.list_archive(&root.path().join(rel(ARCHIVE))),
        Ok(Object::Absent) => Ok(Vec::new()),
        Ok(Object::Symlink { target }) => Err(format!("{ARCHIVE} is a symbolic link to {target}")),
        Err(e) => Err(e.to_string()),
    };
    let lang_file = lang_file(root);
    let lang = match &lang_file {
        Ok(f) => f.path().map_or(Ok(None), |p| read(root, p)),
        Err(e) => Err(e.clone()),
    };
    Observed {
        localedef: exists(root, LOCALEDEF),
        supported: read(root, SUPPORTED),
        locale_gen: read(root, LOCALE_GEN),
        archive,
        compiled,
        lang_file,
        lang,
        mounted: mounted(root, mounts, &REPLACED),
    }
}

/// El nombre normalizado de un locale, como lo listan `locale -a` y `--list-archive`
/// (`en_US.UTF-8` → `en_US.utf8`; `_nl_normalize_codeset` de glibc: el charset en minúsculas, sin
/// lo que no es alfanumérico, y con `iso` delante si solo quedan cifras).
pub fn normalized(name: &str) -> String {
    let (rest, modifier) = match name.split_once('@') {
        Some((r, m)) => (r, Some(m)),
        None => (name, None),
    };
    let mut out = match rest.split_once('.') {
        Some((base, charset)) => {
            let mut c: String = charset
                .chars()
                .filter(char::is_ascii_alphanumeric)
                .map(|c| c.to_ascii_lowercase())
                .collect();
            if c.chars().all(|c| c.is_ascii_digit()) {
                c.insert_str(0, "iso");
            }
            format!("{base}.{c}")
        }
        None => rest.to_owned(),
    };
    if let Some(m) = modifier {
        out.push('@');
        out.push_str(m);
    }
    out
}

/// Las entradas activas de `locale.gen`: el primer campo de cada línea que no es comentario.
fn active(bytes: &[u8]) -> BTreeSet<String> {
    String::from_utf8_lossy(bytes)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_whitespace().next().map(str::to_owned))
        .collect()
}

/// `SUPPORTED`: nombre → charset.
fn supported(bytes: &[u8]) -> HashMap<String, String> {
    String::from_utf8_lossy(bytes)
        .lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            Some((w.next()?.to_owned(), w.next()?.to_owned()))
        })
        .collect()
}

impl Observed {
    /// Las entradas activas de `locale.gen` (ninguna si no existe); `None` si no se pudo leer.
    fn active(&self) -> Option<BTreeSet<String>> {
        match &self.locale_gen {
            Ok(Some((bytes, _))) => Some(active(bytes)),
            Ok(None) => Some(BTreeSet::new()),
            Err(_) => None,
        }
    }

    /// Los locales del archivo; `None` si no se pudo saber.
    fn compiled(&self) -> Option<BTreeSet<String>> {
        self.compiled
            .as_ref()
            .ok()
            .map(|v| v.iter().cloned().collect())
    }

    /// `C.UTF-8` viene con libc-bin, fuera del archivo; los demás, en él.
    fn is_compiled(&self, name: &str, compiled: &BTreeSet<String>) -> bool {
        name == "C.UTF-8" || compiled.contains(&normalized(name))
    }

    /// Los de `names` que están activos en `locale.gen` y compilados, en su orden (el valor actual
    /// de `system.locale.generate` frente a esa lista, §2.8); `None` si no se pudo leer alguno de
    /// los dos.
    pub fn present(&self, names: &[String]) -> Option<Vec<String>> {
        let (active, compiled) = (self.active()?, self.compiled()?);
        Some(
            names
                .iter()
                .filter(|n| active.contains(*n) && self.is_compiled(n, &compiled))
                .cloned()
                .collect(),
        )
    }

    /// El `LANG` del fichero de locale.
    pub fn current_default(&self) -> Current {
        let value = match (&self.lang_file, &self.lang) {
            (Ok(f), Ok(Some((bytes, _)))) => f
                .path()
                .and_then(|p| last_value(&String::from_utf8_lossy(bytes), p, "LANG").ok()),
            _ => None,
        };
        Current {
            value: value.map(Value::Text),
            effective: None,
        }
    }

    pub fn described(&self) -> Vec<(String, Description)> {
        let mut out = Vec::new();
        let mut put = |path: &str, read: &Read| {
            if let Ok(found) = read {
                let object = found.as_ref().map_or(Object::Absent, |(_, o)| o.clone());
                out.push((path.to_owned(), Description::from(object)));
            }
        };
        put(LOCALE_GEN, &self.locale_gen);
        put(SUPPORTED, &self.supported);
        if let Ok(Some(path)) = self.lang_file.as_ref().map(LangFile::path) {
            put(path, &self.lang);
        }
        if let Ok(object) = &self.archive {
            out.push((ARCHIVE.to_owned(), Description::from(object.clone())));
        }
        if let Ok(list) = &self.compiled {
            out.push((
                format!("{ARCHIVE} (list)"),
                Description::Value {
                    value: list.join(" "),
                },
            ));
        }
        out
    }

    /// Lo que no se pudo leer para el valor actual de `field` (los avisos de `status`).
    pub fn unreadable(&self, field: Field) -> Vec<String> {
        match field {
            // Un error de la regla del fichero de locale llega también a `lang`.
            Field::LocaleDefault => self.lang.as_ref().err().map(ToString::to_string),
            Field::LocaleGenerate => self.locale_gen.as_ref().err().map(ToString::to_string),
            _ => None,
        }
        .into_iter()
        .chain(
            (field == Field::LocaleGenerate)
                .then(|| self.compiled.as_ref().err().cloned())
                .flatten(),
        )
        .collect()
    }

    /// El archivo de locales: un fichero regular o nada (§2.6), con su contenido conocido.
    fn archive_causes(&self, field: Field) -> Vec<Cause> {
        match (&self.archive, &self.compiled) {
            (Ok(Object::Symlink { target }), _) => vec![Cause::new(
                Some(ErrorCode::Unsupported),
                Some(field),
                format!("{ARCHIVE} is a symbolic link to {target}"),
            )],
            (Err(e), _) => vec![Cause::from_fs(field, e)],
            (Ok(_), Err(e)) => vec![Cause::new(None, Some(field), e.clone())],
            (Ok(_), Ok(_)) => Vec::new(),
        }
    }

    fn dependency_causes(&self, field: Field) -> Vec<Cause> {
        let mut causes = Vec::new();
        match &self.localedef {
            Ok(true) => {}
            Ok(false) => causes.push(Cause::new(
                Some(ErrorCode::MissingDependency),
                Some(field),
                format!("{LOCALEDEF} is missing: install the libc-bin package"),
            )),
            Err(e) => causes.push(Cause::from_fs(field, e)),
        }
        match &self.supported {
            Ok(Some(_)) => {}
            Ok(None) => causes.push(Cause::new(
                Some(ErrorCode::MissingDependency),
                Some(field),
                format!("{SUPPORTED} is missing: install the locales package"),
            )),
            Err(e) => causes.push(Cause::from_fs(field, e)),
        }
        causes
    }
}

/// La fuente de un locale para `localedef -i`, como la deriva `locale-gen`: el nombre sin el
/// charset y con el modificador (`ca_ES.UTF-8@valencia` → `ca_ES@valencia`).
fn source_name(name: &str) -> String {
    let (rest, modifier) = match name.split_once('@') {
        Some((r, m)) => (r, Some(m)),
        None => (name, None),
    };
    let base = rest.split_once('.').map_or(rest, |(b, _)| b);
    modifier.map_or_else(|| base.to_owned(), |m| format!("{base}@{m}"))
}

/// Una pieza de una línea lógica de una fuente: una palabra, o una cadena entre comillas (`plain`
/// si no lleva nombres simbólicos `<…>`, que `localedef` traduciría con el charmap).
#[derive(Debug, PartialEq, Eq)]
enum Token {
    Word(String),
    Text { text: String, plain: bool },
}

/// Las piezas de una línea lógica, dada por sus líneas físicas sin el escape final (todas menos la
/// última siguen en la siguiente), como las lee `lr_token` de glibc: los caracteres seguidos de una
/// línea a otra; el carácter de comentario al empezar una pieza ignora el resto de su línea física
/// (si es la última, el de la línea lógica); el escape toma el carácter siguiente tal cual; una
/// palabra acaba en un espacio o en `"`, `;`, `<` o `,`. Tras `comment_char` y `escape_char`, el
/// carácter que declaran se toma tal cual.
fn tokens(bodies: &[&str], comment: char, escape: char) -> Vec<Token> {
    let chars: Vec<(usize, char)> = bodies
        .iter()
        .enumerate()
        .flat_map(|(line, body)| body.chars().map(move |c| (line, c)))
        .collect();
    let last = bodies.len().saturating_sub(1);
    let ends_word = |c: char| c.is_whitespace() || matches!(c, '"' | ';' | '<' | ',');
    let mut out: Vec<Token> = Vec::new();
    let mut pos = 0;
    while let Some(&(line, ch)) = chars.get(pos) {
        let declares = matches!(
            out.as_slice(),
            [Token::Word(d)] if d == "comment_char" || d == "escape_char"
        );
        if ch.is_whitespace() {
            pos += 1;
        } else if declares {
            out.push(Token::Word(ch.to_string()));
            pos += 1;
        } else if ch == comment {
            if line == last {
                break;
            }
            pos += chars[pos..].iter().take_while(|(l, _)| *l == line).count();
        } else if ch == '"' {
            pos += 1;
            let (mut text, mut plain) = (String::new(), true);
            while let Some(&(_, c)) = chars.get(pos) {
                pos += 1;
                if c == '"' {
                    break;
                } else if c == escape {
                    if let Some(&(_, next)) = chars.get(pos) {
                        text.push(next);
                        pos += 1;
                    }
                } else {
                    plain &= c != '<';
                    text.push(c);
                }
            }
            out.push(Token::Text { text, plain });
        } else if matches!(ch, ';' | ',') {
            out.push(Token::Word(ch.to_string()));
            pos += 1;
        } else {
            // Una palabra, o un nombre simbólico `<…>` hasta su `>`.
            let symbolic = ch == '<';
            let mut word = String::new();
            while let Some(&(_, c)) = chars.get(pos) {
                if !word.is_empty() && !symbolic && ends_word(c) {
                    break;
                }
                pos += 1;
                if c == escape {
                    if let Some(&(_, next)) = chars.get(pos) {
                        word.push(next);
                        pos += 1;
                    }
                    continue;
                }
                word.push(c);
                if symbolic && c == '>' {
                    break;
                }
            }
            out.push(Token::Word(word));
        }
    }
    out
}

/// Las líneas lógicas de una fuente, en piezas, como `lr_next` de glibc: una línea física que
/// acaba en el carácter de escape (`\`, o el de `escape_char`) sigue en la siguiente, y
/// `comment_char` y `escape_char` cambian esos caracteres para las líneas que vienen después. Una
/// a una: quien solo necesita el principio (`identification`) no lee el resto.
fn logical_lines(text: &str) -> impl Iterator<Item = Vec<Token>> + '_ {
    let mut comment = '%';
    let mut escape = '\\';
    let mut physical = text.split_inclusive('\n').peekable();
    std::iter::from_fn(move || {
        let mut bodies: Vec<&str> = Vec::new();
        while let Some(line) = physical.next() {
            let continued = line.strip_suffix('\n').and_then(|l| l.strip_suffix(escape));
            bodies.push(continued.unwrap_or_else(|| line.trim_end_matches('\n')));
            if continued.is_some() && physical.peek().is_some() {
                continue;
            }
            let pieces = tokens(&bodies, comment, escape);
            match pieces.as_slice() {
                [Token::Word(d), Token::Word(c), ..] if d == "comment_char" => {
                    comment = c.chars().next().unwrap_or(comment);
                }
                [Token::Word(d), Token::Word(c), ..] if d == "escape_char" => {
                    escape = c.chars().next().unwrap_or(escape);
                }
                _ => {}
            }
            return Some(pieces);
        }
        None
    })
}

/// Los nombres de las directivas `copy "x"` e `include "x";…` de una fuente, por sus líneas
/// lógicas. Un `copy` o `include` que no va seguido de una cadena simple es un error: no se
/// adivina qué leería `localedef`.
fn references(text: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for pieces in logical_lines(text) {
        for (i, piece) in pieces.iter().enumerate() {
            let Token::Word(word) = piece else { continue };
            if word != "copy" && word != "include" {
                continue;
            }
            match pieces.get(i + 1) {
                Some(Token::Text { text, plain: true }) => out.push(text.clone()),
                _ => return Err(format!("a {word} directive without a plain quoted name")),
            }
        }
    }
    Ok(out)
}

/// `language` y `territory` del bloque `LC_IDENTIFICATION` de una fuente: su nombre legible
/// (plan de P2, §2.11, D12). Solo cadenas simples y no vacías: con nombres simbólicos `<…>`, o si
/// el bloque solo copia otro (`copy`), falta.
fn identification(text: &str) -> (Option<String>, Option<String>) {
    let (mut language, mut territory) = (None, None);
    let mut inside = false;
    for pieces in logical_lines(text) {
        match pieces.as_slice() {
            [Token::Word(w)] if w == "LC_IDENTIFICATION" => inside = true,
            [Token::Word(end), Token::Word(w)] if end == "END" && w == "LC_IDENTIFICATION" => break,
            [Token::Word(key), Token::Text { text, plain: true }] if inside && !text.is_empty() => {
                match key.as_str() {
                    "language" => language = Some(text.clone()),
                    "territory" => territory = Some(text.clone()),
                    _ => {}
                }
            }
            _ => {}
        }
    }
    (language, territory)
}

/// Un locale de `SUPPORTED` para elegir en la TUI (plan de P2, §2.11, D12 y D13), con el idioma y
/// el territorio de su fuente si los dice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    pub name: String,
    pub language: Option<String>,
    pub territory: Option<String>,
}

/// Los locales de `SUPPORTED`, en su orden, sin repetidos y solo con la forma que admite la
/// receta, cada uno con el nombre legible de su fuente (la de `localedef -i`). `None` sin
/// `SUPPORTED`. Una fuente que falta o no se puede leer deja el locale sin nombre legible: el
/// identificador basta para elegirlo.
pub fn catalog(root: &Root) -> Result<Option<Vec<Named>>, FsError> {
    let Some((bytes, _)) = read(root, SUPPORTED)? else {
        return Ok(None);
    };
    let mut seen = BTreeSet::new();
    let mut sources: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();
    let mut out = Vec::new();
    for line in String::from_utf8_lossy(&bytes).lines() {
        let Some(name) = line.split_whitespace().next() else {
            continue;
        };
        if !recipe::is_locale(name) || !seen.insert(name.to_owned()) {
            continue;
        }
        let source = source_name(name);
        let (language, territory) = sources
            .entry(source.clone())
            .or_insert_with(|| match read(root, &format!("{SOURCES}/{source}")) {
                Ok(Some((text, _))) => identification(&String::from_utf8_lossy(&text)),
                Ok(None) | Err(_) => (None, None),
            })
            .clone();
        out.push(Named {
            name: name.to_owned(),
            language,
            territory,
        });
    }
    Ok(Some(out))
}

/// La descripción de `abs` y, si es un enlace, la de cada destino hasta un fichero, con
/// `MAX_HOPS` saltos como mucho (para el binario, los alias y `gzip`).
fn followed(root: &Root, abs: &str) -> Result<Vec<(String, Description)>, Cause> {
    let fail = |e: FsError| Cause::new(None, Some(Field::LocaleGenerate), e.to_string());
    let mut out = Vec::new();
    let mut path = abs.to_owned();
    for _ in 0..=MAX_HOPS {
        let object = describe(root, &path).map_err(fail)?;
        out.push((path.clone(), Description::from(object.clone())));
        match object {
            Object::Symlink { target } => {
                path = if target.starts_with('/') {
                    target
                } else {
                    Path::new(&path)
                        .parent()
                        .unwrap_or(Path::new("/"))
                        .join(&target)
                        .to_string_lossy()
                        .into_owned()
                };
            }
            Object::Absent => {
                return Err(Cause::new(
                    Some(ErrorCode::MissingDependency),
                    Some(Field::LocaleGenerate),
                    format!("{path} does not exist"),
                ));
            }
            Object::File { .. } => return Ok(out),
        }
    }
    Err(Cause::new(
        Some(ErrorCode::Unsupported),
        Some(Field::LocaleGenerate),
        format!("{abs} follows more than {MAX_HOPS} links"),
    ))
}

/// El listado de nombres y tipos de un directorio de búsqueda de `localedef`.
fn listing(root: &Root, abs: &str) -> Result<(String, Description), Cause> {
    let items = root
        .dir(rel(abs))
        .and_then(|d| d.listing())
        .map_err(|e| Cause::from_fs(Field::LocaleGenerate, &e))?;
    // Los bytes del nombre tal cual y NUL, que no puede ir en un nombre, como separador: dos
    // listados distintos no dan el mismo texto (con `to_string_lossy` dos nombres no UTF-8 sí).
    let mut text = Vec::new();
    for (name, kind) in &items {
        text.extend_from_slice(name.as_bytes());
        text.push(0);
        text.extend_from_slice(kind.as_bytes());
        text.push(0);
    }
    Ok((
        format!("{abs} (listing)"),
        Description::Value {
            value: sha256_hex(&text),
        },
    ))
}

/// Un candidato a `gzip`: la descripción de `abs` y, si es un enlace, la de cada destino, y si
/// acaba en un fichero regular con permiso de ejecución. Lo que no existe, un enlace roto, un
/// directorio o un fichero especial no lo es, y la búsqueda sigue, como en `execvp`; cualquier
/// otro error (también un directorio padre que `fsops` no acepta) bloquea.
fn candidate(root: &Root, abs: &str) -> Result<(Vec<(String, Description)>, bool), Cause> {
    let fs = |e: FsError| Cause::from_fs(Field::LocaleGenerate, &e);
    let mut out = Vec::new();
    let mut path = abs.to_owned();
    for _ in 0..=MAX_HOPS {
        let (dir, name) = split(&path);
        let dir = match root.dir(dir) {
            Ok(d) => d,
            Err(e) if e.errno() == Some(nix::errno::Errno::ENOENT) => {
                out.push((path, Description::Absent));
                return Ok((out, false));
            }
            Err(e) => return Err(fs(e)),
        };
        if let Some(kind @ ("dir" | "other")) = dir.entry_kind(name).map_err(fs)? {
            out.push((
                path,
                Description::Value {
                    value: kind.to_owned(),
                },
            ));
            return Ok((out, false));
        }
        let object = dir.describe(name).map_err(fs)?;
        out.push((path.clone(), Description::from(object.clone())));
        match object {
            Object::Symlink { target } => {
                path = if target.starts_with('/') {
                    target
                } else {
                    Path::new(&path)
                        .parent()
                        .unwrap_or(Path::new("/"))
                        .join(&target)
                        .to_string_lossy()
                        .into_owned()
                };
            }
            Object::Absent => return Ok((out, false)),
            Object::File { mode, .. } => return Ok((out, mode & 0o111 != 0)),
        }
    }
    Err(Cause::new(
        Some(ErrorCode::Unsupported),
        Some(Field::LocaleGenerate),
        format!("{abs} follows more than {MAX_HOPS} links"),
    ))
}

/// `gzip` como lo busca la ejecución por `PATH` en el `PATH` fijo: el primer candidato que es un
/// fichero regular con permiso de ejecución. Cada candidato mirado entra en la huella, también los
/// que no lo son, porque si cambian cambia el `gzip` que se ejecuta. Un directorio del `PATH` que
/// es un enlace a otro ya mirado (`/bin` → `usr/bin` con `/usr` fusionado) se salta; uno que lleva
/// a otro sitio bloquea.
fn gzip(root: &Root) -> Result<Vec<(String, Description)>, Cause> {
    let field = Some(Field::LocaleGenerate);
    let mut out = Vec::new();
    let mut seen: Vec<&str> = Vec::new();
    for dir in FIXED_PATH {
        let abs = format!("/{dir}");
        if let Ok(Object::Symlink { target }) = describe(root, &abs) {
            if seen.contains(&target.trim_matches('/')) {
                continue;
            }
            return Err(Cause::new(
                Some(ErrorCode::Unsupported),
                field,
                format!("{abs}, in the PATH of localedef, links to {target}"),
            ));
        }
        seen.push(dir);
        let (chain, executable) = candidate(root, &format!("{abs}/gzip"))?;
        out.extend(chain);
        if executable {
            return Ok(out);
        }
    }
    Err(Cause::new(
        Some(ErrorCode::MissingDependency),
        field,
        "gzip is not in the PATH of localedef: install the gzip package",
    ))
}

/// El fichero `name` del directorio de búsqueda `base` (`charmaps` o `locales`), resuelto con el
/// seguimiento confinado de §2.6: su ruta resuelta, relativa a `base`. `of` es el locale que lo
/// necesita, para los mensajes.
fn confined(root: &Root, base: &str, name: &str, of: &str) -> Result<String, Cause> {
    let field = Some(Field::LocaleGenerate);
    let unsupported = |why: String| {
        Cause::new(
            Some(ErrorCode::Unsupported),
            field,
            format!("{of} needs {base}/{name}, which {why}"),
        )
    };
    // Con `/`, localedef lo toma como una ruta desde su directorio de trabajo, no de `base`.
    if name.contains('/') || name == "." || name == ".." {
        return Err(unsupported(format!("is not a name inside {base}")));
    }
    let path = format!("{base}/{name}");
    if !exists(root, &path).map_err(|e| Cause::from_fs(Field::LocaleGenerate, &e))? {
        return Err(Cause::new(
            Some(ErrorCode::MissingDependency),
            field,
            format!("{path}, needed by {of}, does not exist"),
        ));
    }
    let dir = root
        .dir(rel(base))
        .map_err(|e| Cause::from_fs(Field::LocaleGenerate, &e))?;
    resolve_confined(&dir, name).map_err(|e| match e {
        FsError::Escapes { .. } | FsError::Unsupported { .. } => unsupported(e.to_string()),
        _ => Cause::from_fs(Field::LocaleGenerate, &e),
    })
}

/// La entrada de la huella de `base/name` resuelto en `base/resolved`: el fichero y, si `name` era
/// un enlace, a qué fichero llevó.
fn resolved_entry(
    base: &str,
    name: &str,
    resolved: &str,
    object: Object,
) -> Vec<(String, Description)> {
    let mut out = Vec::new();
    if resolved != name {
        out.push((
            format!("{base}/{name}"),
            Description::Value {
                value: format!("{base}/{resolved}"),
            },
        ));
    }
    out.push((format!("{base}/{resolved}"), Description::from(object)));
    out
}

/// Fuentes de lectura con su descripción, para la huella del plan.
type Sources = Vec<(String, Description)>;

/// Lo que determina lo que compila `localedef` para `to_compile` (§2.8, regla por clase): el
/// binario, `SUPPORTED`, los alias de `-A`, `gzip` en el `PATH` fijo, el charmap de cada locale
/// en el orden en que se busca, la clausura de sus fuentes y el listado de los directorios de
/// búsqueda. Devuelve también cada compilación, con la fuente resuelta que entra en la huella.
fn fingerprint(
    root: &Root,
    obs: &Observed,
    to_compile: &[(String, String)],
) -> Result<(Sources, Vec<LocaleBuild>), Cause> {
    let field = Some(Field::LocaleGenerate);
    let fs = |e: FsError| Cause::from_fs(Field::LocaleGenerate, &e);
    let mut out = followed(root, LOCALEDEF)?;
    if let Ok(Some((_, object))) = &obs.supported {
        out.push((SUPPORTED.to_owned(), Description::from(object.clone())));
    }
    out.extend(followed(root, ALIAS)?);
    out.extend(gzip(root)?);
    out.push(listing(root, CHARMAPS)?);
    out.push(listing(root, SOURCES)?);

    // Lo que nombra cada fuente ya leída: varias clausuras comparten fuentes (`i18n`), que entran
    // en la huella una vez.
    let mut known: HashMap<String, Vec<String>> = HashMap::new();
    let mut builds = Vec::new();
    for (name, charset) in to_compile {
        // La fuente de `-i`: la primera de la clausura, resuelta igual.
        builds.push(LocaleBuild {
            name: name.clone(),
            charset: charset.clone(),
            source: confined(root, SOURCES, &source_name(name), name)?,
        });
        // El charmap, como lo busca localedef: sin comprimir y, si no está, `.gz`.
        let plain = format!("{CHARMAPS}/{charset}");
        let file = if exists(root, &plain).map_err(fs)? {
            charset.clone()
        } else {
            format!("{charset}.gz")
        };
        let resolved = confined(root, CHARMAPS, &file, name)?;
        let object = describe(root, &format!("{CHARMAPS}/{resolved}")).map_err(fs)?;
        out.extend(resolved_entry(CHARMAPS, &file, &resolved, object));
        // La clausura de sus fuentes, con su límite por locale.
        let mut closure: BTreeSet<String> = BTreeSet::new();
        let mut pending = vec![source_name(name)];
        while let Some(source) = pending.pop() {
            if !closure.insert(source.clone()) {
                continue;
            }
            if closure.len() > MAX_CLOSURE {
                return Err(Cause::new(
                    Some(ErrorCode::Unsupported),
                    field,
                    format!("the sources of {name} name more than {MAX_CLOSURE} files"),
                ));
            }
            if let Some(names) = known.get(&source) {
                pending.extend(names.iter().cloned());
                continue;
            }
            let resolved = confined(root, SOURCES, &source, name)?;
            let Some((bytes, object)) = read(root, &format!("{SOURCES}/{resolved}")).map_err(fs)?
            else {
                return Err(Cause::new(
                    Some(ErrorCode::MissingDependency),
                    field,
                    format!("{SOURCES}/{resolved}, a source of {name}, does not exist"),
                ));
            };
            out.extend(resolved_entry(SOURCES, &source, &resolved, object));
            let names = references(&String::from_utf8_lossy(&bytes)).map_err(|why| {
                Cause::new(
                    Some(ErrorCode::Unsupported),
                    field,
                    format!("{SOURCES}/{resolved}, a source of {name}, has {why}"),
                )
            })?;
            pending.extend(names.iter().cloned());
            known.insert(source, names);
        }
    }
    Ok((out, builds))
}

/// Las líneas de `bytes`, cada una con su `\n` final si lo tiene.
fn lines_of(bytes: &[u8]) -> Vec<Vec<u8>> {
    bytes
        .split_inclusive(|b| *b == b'\n')
        .map(<[u8]>::to_vec)
        .collect()
}

/// Añade `line` al final; si la última línea no acaba en `\n`, se le pone para separarlas.
fn append(lines: &mut Vec<Vec<u8>>, line: Vec<u8>) {
    if let Some(last) = lines.last_mut() {
        if last.last() != Some(&b'\n') {
            last.push(b'\n');
        }
    }
    lines.push(line);
}

/// Las palabras de una línea separadas por espacio ASCII.
fn words(line: &[u8]) -> Vec<&[u8]> {
    line.split(u8::is_ascii_whitespace)
        .filter(|w| !w.is_empty())
        .collect()
}

/// `locale.gen` con cada uno de `names` activo: una línea comentada con el mismo nombre y charset
/// se descomenta; si no hay, se añade al final. Lo demás queda byte a byte, sea o no UTF-8.
fn activated(bytes: &[u8], names: &[(String, String)]) -> Vec<u8> {
    let mut lines = lines_of(bytes);
    for (name, charset) in names {
        let wanted = format!("{name} {charset}\n").into_bytes();
        let commented = lines.iter().position(|l| {
            l.trim_ascii_start()
                .strip_prefix(b"#")
                .is_some_and(|rest| words(rest) == [name.as_bytes(), charset.as_bytes()])
        });
        match commented {
            Some(i) => lines[i] = wanted,
            None => append(&mut lines, wanted),
        }
    }
    lines.concat()
}

/// Lo que haría falta para `system.locale.generate`.
pub fn propose_generate(obs: &Observed, root: &Root, desired: &[String]) -> Proposal {
    let field = Field::LocaleGenerate;
    let mut p = Proposal {
        verification: Field::LocaleGenerate.verifications().to_vec(),
        causes: obs.dependency_causes(field),
        ..Proposal::default()
    };
    p.causes.extend(obs.archive_causes(field));
    // Sin `SUPPORTED` ya hay causa de dependencia; con él, cada nombre tiene que estar (un
    // `SUPPORTED` sin filas los rechaza todos).
    let mut charsets = Vec::new();
    if let Ok(Some((bytes, _))) = &obs.supported {
        let table = supported(bytes);
        for (i, name) in desired.iter().enumerate() {
            match table.get(name) {
                Some(c) => charsets.push((name.clone(), c.clone())),
                None => p.causes.push(Cause::new(
                    Some(ErrorCode::InvalidRecipe),
                    Some(field),
                    format!("system.locale.generate[{i}]: {name} is not in {SUPPORTED}"),
                )),
            }
        }
    }
    let locale_gen = match &obs.locale_gen {
        Ok(found) => found.clone(),
        Err(e) => {
            p.causes.push(Cause::from_fs(field, e));
            None
        }
    };
    if !p.causes.is_empty() {
        return p;
    }
    let (Some(active), Some(compiled)) = (obs.active(), obs.compiled()) else {
        // Sus errores ya son causas de arriba; esto no debería pasar.
        p.causes.push(Cause::new(
            None,
            Some(field),
            format!("{LOCALE_GEN} or {ARCHIVE} could not be read"),
        ));
        return p;
    };
    let to_activate: Vec<(String, String)> = charsets
        .iter()
        .filter(|(n, _)| !active.contains(n))
        .cloned()
        .collect();
    let to_compile: Vec<(String, String)> = charsets
        .iter()
        .filter(|(n, _)| !obs.is_compiled(n, &compiled))
        .cloned()
        .collect();

    if !to_activate.is_empty() {
        let (bytes, object) = locale_gen.unwrap_or((Vec::new(), Object::Absent));
        let content = activated(&bytes, &to_activate);
        let meta = kept_meta(&object, root);
        p.effects.push(PlannedEffect {
            object: LOCALE_GEN.to_owned(),
            before: Description::from(object),
            after: Some(file_after(&content, meta)),
            content: Some(content),
            extra: 0,
            builds: Vec::new(),
            netplan: None,
        });
        p.owned_files.push(LOCALE_GEN.to_owned());
    }
    if !to_compile.is_empty() {
        let builds = match fingerprint(root, obs, &to_compile) {
            Ok((sources, builds)) => {
                p.sources = sources;
                builds
            }
            Err(cause) => {
                p.causes.push(cause);
                p.effects.clear();
                p.owned_files.clear();
                return p;
            }
        };
        let archive = obs.archive.as_ref().map_or(Object::Absent, Clone::clone);
        let size = match &archive {
            Object::File { size, .. } => *size,
            _ => 0,
        };
        p.effects.push(PlannedEffect {
            object: ARCHIVE.to_owned(),
            before: Description::from(archive),
            // Lo que deje la preparación: se conoce en `apply` (§2.2).
            after: None,
            content: None,
            // La preparación (el archivo más lo añadido) y el anterior, mapeado.
            extra: size
                .saturating_add(size)
                .saturating_add(ADDED_ESTIMATE.saturating_mul(to_compile.len() as u64)),
            builds,
            netplan: None,
        });
        p.owned_files.push(ARCHIVE.to_owned());
    }
    check_mounts(&mut p, field, &obs.mounted);
    p
}

/// El fichero de locale con `LANG=desired`: sustituye su última asignación de `LANG` o la añade. Lo
/// demás queda byte a byte, sea o no UTF-8.
fn with_lang(bytes: &[u8], desired: &str) -> Vec<u8> {
    let mut lines = lines_of(bytes);
    let new = format!("LANG={desired}\n").into_bytes();
    match lines
        .iter()
        .rposition(|l| l.trim_ascii_start().starts_with(b"LANG="))
    {
        Some(i) => lines[i] = new,
        None => append(&mut lines, new),
    }
    lines.concat()
}

/// Lo que haría falta para `system.locale.default`. `generated` son los locales que la receta
/// pide generar: el predeterminado tiene que quedar generado después del plan (§2.2).
pub fn propose_default(
    obs: &Observed,
    root: &Root,
    desired: &str,
    generated: &[String],
) -> Proposal {
    let field = Field::LocaleDefault;
    let mut p = Proposal {
        verification: Field::LocaleDefault.verifications().to_vec(),
        causes: obs.dependency_causes(field),
        ..Proposal::default()
    };
    let file = match &obs.lang_file {
        Ok(LangFile::Blocked(why)) => {
            p.causes.push(Cause::new(
                Some(ErrorCode::Unsupported),
                Some(field),
                why.clone(),
            ));
            None
        }
        Ok(f) => f.path(),
        Err(e) => {
            p.causes.push(Cause::from_fs(field, e));
            None
        }
    };
    p.causes.extend(obs.archive_causes(field));
    if let Err(e) = &obs.locale_gen {
        p.causes.push(Cause::from_fs(field, e));
    }
    // Generado tras el plan: `C.UTF-8` (libc-bin, fuera del archivo), uno ya activo en
    // `locale.gen` y compilado, o uno que la receta pide generar. Compilado sin estar activo no
    // basta: `locale-gen` lo quitaría al regenerar el archivo. Si no se pudo leer, ya hay causa.
    let present = obs.present(&[desired.to_owned()]);
    let generated_after = desired == "C.UTF-8"
        || present.as_ref().is_some_and(|v| !v.is_empty())
        || generated.iter().any(|g| g == desired);
    if !generated_after && present.is_some() {
        p.causes.push(Cause::new(
            Some(ErrorCode::InvalidRecipe),
            Some(field),
            format!("{desired} is not generated on this system: add it to system.locale.generate"),
        ));
    }
    let lang = match &obs.lang {
        Ok(found) => found.clone(),
        Err(e) => {
            p.causes.push(Cause::from_fs(field, e));
            None
        }
    };
    let Some(file) = file else { return p };
    if !p.causes.is_empty() {
        return p;
    }
    if obs.current_default().value != Some(Value::Text(desired.to_owned())) {
        let (bytes, object) = lang.unwrap_or((Vec::new(), Object::Absent));
        let content = with_lang(&bytes, desired);
        let meta = kept_meta(&object, root);
        p.effects.push(PlannedEffect {
            object: file.to_owned(),
            before: Description::from(object),
            after: Some(file_after(&content, meta)),
            content: Some(content),
            extra: 0,
            builds: Vec::new(),
            netplan: None,
        });
        p.owned_files.push(file.to_owned());
    }
    check_mounts(&mut p, field, &obs.mounted);
    p
}

#[cfg(test)]
pub(crate) mod tests;
