//! Subconjunto YAML de la receta sobre `yaml-rust2` (DA-05), a partir de la prueba con la que se
//! eligió la biblioteca.
//!
//! La validación va sobre los eventos del parser, con posición: un solo documento, sin anchors,
//! aliases, merge keys ni tags, sin claves duplicadas ni no escalares. El árbol es un
//! `serde_json::Value` con resolución YAML 1.2 core schema propia (la de `Yaml::from_str` no
//! reconoce `True`/`TRUE`/`NULL`); los tipos se leen con `serde_path_to_error` sobre `MapsOnly` y
//! un mapa ruta → posición construido al recorrer los eventos. Las rutas internas son segmentos
//! (clave o índice), no texto: una clave con `.` no se confunde con un campo anidado.

use std::collections::HashMap;

use serde::de::DeserializeOwned;
use serde_json::{Map, Number, Value};
use yaml_rust2::parser::{Event, MarkedEventReceiver, Parser, Tag};
use yaml_rust2::scanner::{Marker, ScanError, Scanner, TScalarStyle, Token, TokenType};

use super::RecipeError;
use super::maps_only::MapsOnly;

/// Profundidad máxima del árbol construido.
const MAX_DEPTH: usize = 64;

/// Cota del anidamiento antes del parser de yaml-rust2, que desborda la pila y aborta el proceso
/// con anidamiento en bloque profundo (DA-05: entre 2000 y 5000 niveles según la forma). Se cuenta
/// sobre los tokens de su `Scanner`, que ya distingue comentarios y cadenas. Una secuencia sin
/// sangría bajo una clave no emite token de inicio, así que la profundidad real puede llegar al
/// doble de la contada.
const MAX_TOKEN_NESTING: usize = 64;

/// Un paso de una ruta: clave de un mapa o índice de una secuencia.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum Segment {
    Key(String),
    Index(usize),
}

/// Posición (línea, columna; desde 1) de cada ruta.
type Positions = HashMap<Vec<Segment>, (usize, usize)>;

/// Documento leído: el árbol y la posición de cada ruta.
pub(super) struct Document {
    tree: Value,
    positions: Positions,
}

/// El árbol de un YAML del sistema (los de Netplan, plan de P3 §2.6) con las mismas cotas y
/// restricciones que la receta: un documento, sin anchors ni tags y con el anidamiento acotado.
/// El error es su mensaje, con la línea y la columna si las tiene.
pub(crate) fn tree(src: &str) -> Result<Value, String> {
    load(src)
        .map(|doc| doc.tree)
        .map_err(|e| match (e.line, e.column) {
            (Some(line), Some(column)) => format!("{line}:{column}: {}", e.message),
            _ => e.message,
        })
}

/// Recorre los eventos con `multi = true` para detectar un segundo documento.
pub(super) fn load(src: &str) -> Result<Document, RecipeError> {
    check_nesting_bound(src)?;
    let mut builder = Builder::default();
    let scanned = Parser::new_from_str(src).load(&mut builder, true);
    // Un error del constructor ocurrió antes que cualquier error de sintaxis posterior.
    if let Some(err) = builder.error {
        return Err(err);
    }
    scanned.map_err(scan_error)?;
    Ok(Document {
        tree: builder.root.unwrap_or(Value::Null),
        positions: builder.positions,
    })
}

impl Document {
    /// `schema_version` va antes que los tipos: una receta futura se rechaza como tal
    /// (`UNSUPPORTED_SCHEMA_VERSION`) aunque traiga campos que la v1 no conoce.
    pub(super) fn check_schema_version(&self) -> Result<(), RecipeError> {
        let version = self.tree.get("schema_version");
        let err = match version.and_then(Value::as_u64) {
            Some(1) => return Ok(()),
            Some(other) => RecipeError::unsupported_version(format!(
                "schema_version {other} is not supported (this build reads 1)"
            )),
            None if version.is_none() => {
                return Err(RecipeError::invalid("missing schema_version"));
            }
            None => RecipeError::invalid("schema_version must be an integer"),
        };
        let path = [Segment::Key("schema_version".to_owned())];
        Err(locate(
            err.with_path(display(&path)),
            &self.positions,
            &path,
        ))
    }

    #[cfg(test)]
    pub(super) fn deserialize<T: DeserializeOwned>(self) -> Result<T, RecipeError> {
        self.deserialize_checked(|_: &T| Ok(()))
    }

    /// Los tipos y después `check`, las reglas entre campos (plan de P3, §2.7). El error de
    /// `check` es una ruta, como pasos, y su mensaje; sale con la ruta y su posición, como el de
    /// un tipo.
    pub(super) fn deserialize_checked<T: DeserializeOwned>(
        self,
        check: impl FnOnce(&T) -> Result<(), (Vec<Segment>, String)>,
    ) -> Result<T, RecipeError> {
        let Document { tree, positions } = self;
        let value: T = serde_path_to_error::deserialize(MapsOnly(tree)).map_err(|e| {
            let err = RecipeError::invalid(e.inner().to_string()).with_path(e.path().to_string());
            // Una ruta con segmentos que no son clave ni índice se localiza hasta ese punto.
            let path: Vec<Segment> = e
                .path()
                .iter()
                .map_while(|segment| match segment {
                    serde_path_to_error::Segment::Map { key } => Some(Segment::Key(key.clone())),
                    serde_path_to_error::Segment::Seq { index } => Some(Segment::Index(*index)),
                    _ => None,
                })
                .collect();
            locate(err, &positions, &path)
        })?;
        check(&value).map_err(|(path, message)| {
            locate(
                RecipeError::invalid(message).with_path(display(&path)),
                &positions,
                &path,
            )
        })?;
        Ok(value)
    }
}

/// Posición de la ruta o, si no está registrada, de su antepasado más cercano.
fn locate(err: RecipeError, positions: &Positions, path: &[Segment]) -> RecipeError {
    match (0..=path.len())
        .rev()
        .find_map(|n| positions.get(&path[..n]))
    {
        Some(&(line, column)) => err.at(line, column),
        None => err,
    }
}

/// Ruta en el formato de `serde_path_to_error` (`system.locale.generate[1]`), para mostrarla.
fn display(path: &[Segment]) -> String {
    let mut out = String::new();
    for segment in path {
        match segment {
            Segment::Key(key) => {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(key);
            }
            Segment::Index(index) => out.push_str(&format!("[{index}]")),
        }
    }
    out
}

enum Frame {
    Map {
        entries: Map<String, Value>,
        path: Vec<Segment>,
        key: Option<String>,
    },
    Seq {
        items: Vec<Value>,
        path: Vec<Segment>,
    },
}

#[derive(Default)]
struct Builder {
    stack: Vec<Frame>,
    root: Option<Value>,
    documents: usize,
    positions: Positions,
    error: Option<RecipeError>,
}

impl MarkedEventReceiver for Builder {
    fn on_event(&mut self, ev: Event, mark: Marker) {
        // El parser no se puede detener desde el receptor: se guarda el primer error.
        if self.error.is_none() {
            if let Err(err) = self.handle(ev, mark) {
                self.error = Some(err);
            }
        }
    }
}

impl Builder {
    fn handle(&mut self, ev: Event, mark: Marker) -> Result<(), RecipeError> {
        let is_map = matches!(ev, Event::MappingStart(..));
        match ev {
            Event::Nothing | Event::StreamStart | Event::StreamEnd | Event::DocumentEnd => Ok(()),
            Event::DocumentStart => {
                self.documents += 1;
                if self.documents > 1 {
                    return Err(at(RecipeError::invalid("more than one document"), mark));
                }
                Ok(())
            }
            Event::Alias(_) => Err(at(RecipeError::invalid("aliases are not allowed"), mark)),
            Event::Scalar(text, style, anchor, tag) => {
                reject_anchor_and_tag(anchor, tag.as_ref(), mark)?;
                if self.expects_key() {
                    self.set_key(text, style, mark)
                } else {
                    let value =
                        resolve(&text, style).map_err(|msg| at(RecipeError::invalid(msg), mark))?;
                    let path = self.child_path();
                    self.positions.entry(path).or_insert(position(mark));
                    self.attach(value);
                    Ok(())
                }
            }
            Event::SequenceStart(anchor, tag) | Event::MappingStart(anchor, tag) => {
                reject_anchor_and_tag(anchor, tag.as_ref(), mark)?;
                if self.expects_key() {
                    return Err(at(RecipeError::invalid("keys must be scalars"), mark));
                }
                if self.stack.len() >= MAX_DEPTH {
                    let msg = format!("nesting deeper than {MAX_DEPTH} levels");
                    return Err(at(RecipeError::invalid(msg), mark));
                }
                let path = self.child_path();
                self.positions.entry(path.clone()).or_insert(position(mark));
                self.stack.push(if is_map {
                    Frame::Map {
                        entries: Map::new(),
                        path,
                        key: None,
                    }
                } else {
                    Frame::Seq {
                        items: Vec::new(),
                        path,
                    }
                });
                Ok(())
            }
            Event::SequenceEnd | Event::MappingEnd => {
                let value = match self.stack.pop() {
                    Some(Frame::Map { entries, .. }) => Value::Object(entries),
                    Some(Frame::Seq { items, .. }) => Value::Array(items),
                    None => {
                        let msg = "end of a collection that was not started";
                        return Err(at(RecipeError::invalid(msg), mark));
                    }
                };
                self.attach(value);
                Ok(())
            }
        }
    }

    fn expects_key(&self) -> bool {
        matches!(self.stack.last(), Some(Frame::Map { key: None, .. }))
    }

    fn set_key(
        &mut self,
        text: String,
        style: TScalarStyle,
        mark: Marker,
    ) -> Result<(), RecipeError> {
        if style == TScalarStyle::Plain && text == "<<" {
            return Err(at(
                RecipeError::invalid("merge key `<<` is not allowed"),
                mark,
            ));
        }
        let Some(Frame::Map { entries, path, key }) = self.stack.last_mut() else {
            return Err(at(RecipeError::invalid("key outside a mapping"), mark));
        };
        let mut child = path.clone();
        child.push(Segment::Key(text.clone()));
        if entries.contains_key(&text) {
            let msg = format!("duplicate key `{text}`");
            return Err(at(RecipeError::invalid(msg), mark).with_path(display(&child)));
        }
        self.positions.insert(child, position(mark));
        *key = Some(text);
        Ok(())
    }

    /// Ruta del valor que viene a continuación.
    fn child_path(&self) -> Vec<Segment> {
        let (path, last) = match self.stack.last() {
            Some(Frame::Map {
                path,
                key: Some(key),
                ..
            }) => (path, Segment::Key(key.clone())),
            Some(Frame::Seq { path, items }) => (path, Segment::Index(items.len())),
            Some(Frame::Map {
                path, key: None, ..
            }) => return path.clone(),
            None => return Vec::new(),
        };
        let mut child = path.clone();
        child.push(last);
        child
    }

    fn attach(&mut self, value: Value) {
        match self.stack.last_mut() {
            Some(Frame::Map { entries, key, .. }) => {
                if let Some(key) = key.take() {
                    entries.insert(key, value);
                }
            }
            Some(Frame::Seq { items, .. }) => items.push(value),
            None => self.root = Some(value),
        }
    }
}

fn reject_anchor_and_tag(
    anchor: usize,
    tag: Option<&Tag>,
    mark: Marker,
) -> Result<(), RecipeError> {
    if anchor != 0 {
        return Err(at(RecipeError::invalid("anchors are not allowed"), mark));
    }
    if let Some(tag) = tag {
        let msg = format!(
            "explicit tags are not allowed: {}{}",
            tag.handle, tag.suffix
        );
        return Err(at(RecipeError::invalid(msg), mark));
    }
    Ok(())
}

/// YAML 1.2 core schema para escalares planos; entre comillas o en bloque, siempre texto.
fn resolve(text: &str, style: TScalarStyle) -> Result<Value, String> {
    if style != TScalarStyle::Plain {
        return Ok(Value::String(text.to_owned()));
    }
    match text {
        "" | "~" | "null" | "Null" | "NULL" => return Ok(Value::Null),
        "true" | "True" | "TRUE" => return Ok(Value::Bool(true)),
        "false" | "False" | "FALSE" => return Ok(Value::Bool(false)),
        _ => {}
    }
    if let Some(digits) = text
        .strip_prefix("0o")
        .filter(|d| all(d, |c| c.is_digit(8)))
    {
        return int(i64::from_str_radix(digits, 8).ok(), text);
    }
    if let Some(digits) = text
        .strip_prefix("0x")
        .filter(|d| all(d, |c| c.is_ascii_hexdigit()))
    {
        return int(i64::from_str_radix(digits, 16).ok(), text);
    }
    let unsigned = text.strip_prefix(['-', '+']).unwrap_or(text);
    if all(unsigned, |c| c.is_ascii_digit()) {
        return int(text.parse::<i64>().ok(), text);
    }
    if is_core_float(unsigned) {
        return match unsigned {
            ".inf" | ".Inf" | ".INF" | ".nan" | ".NaN" | ".NAN" => {
                Err(format!("non-finite float `{text}` is not allowed"))
            }
            _ => text
                .parse::<f64>()
                .ok()
                .and_then(Number::from_f64)
                .map(Value::Number)
                .ok_or_else(|| format!("float `{text}` is out of range")),
        };
    }
    Ok(Value::String(text.to_owned()))
}

fn int(parsed: Option<i64>, text: &str) -> Result<Value, String> {
    parsed
        .map(Value::from)
        .ok_or_else(|| format!("integer `{text}` is out of range"))
}

fn all(s: &str, pred: impl Fn(char) -> bool) -> bool {
    !s.is_empty() && s.chars().all(pred)
}

/// `( \. [0-9]+ | [0-9]+ ( \. [0-9]* )? ) ( [eE] [-+]? [0-9]+ )?` sin signo, o `.inf`/`.nan`.
fn is_core_float(s: &str) -> bool {
    if matches!(s, ".inf" | ".Inf" | ".INF" | ".nan" | ".NaN" | ".NAN") {
        return true;
    }
    let (mantissa, exponent) = match s.find(['e', 'E']) {
        Some(i) => (&s[..i], Some(&s[i + 1..])),
        None => (s, None),
    };
    let digits = |p: &str| p.chars().all(|c| c.is_ascii_digit());
    let mantissa_ok = match mantissa.split_once('.') {
        Some((int, frac)) => digits(int) && digits(frac) && !(int.is_empty() && frac.is_empty()),
        None => all(mantissa, |c| c.is_ascii_digit()),
    };
    let exponent_ok = exponent.is_none_or(|e| {
        all(e.strip_prefix(['-', '+']).unwrap_or(e), |c| {
            c.is_ascii_digit()
        })
    });
    mantissa_ok && exponent_ok
}

fn check_nesting_bound(src: &str) -> Result<(), RecipeError> {
    let mut depth = 0usize;
    for Token(mark, kind) in Scanner::new(src.chars()) {
        match kind {
            TokenType::BlockSequenceStart
            | TokenType::BlockMappingStart
            | TokenType::FlowSequenceStart
            | TokenType::FlowMappingStart => {
                depth += 1;
                if depth > MAX_TOKEN_NESTING {
                    let msg = format!("nesting deeper than {MAX_TOKEN_NESTING} levels");
                    return Err(at(RecipeError::invalid(msg), mark));
                }
            }
            TokenType::BlockEnd | TokenType::FlowSequenceEnd | TokenType::FlowMappingEnd => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    // Un error de sintaxis corta la iteración; el parser lo informa después con su posición.
    Ok(())
}

/// `Marker` documenta columna desde 1, pero la observada empieza en 0 (prueba DA-05, caso R9:
/// `system` en la primera columna llega como 0); la línea sí empieza en 1.
fn position(mark: Marker) -> (usize, usize) {
    (mark.line(), mark.col() + 1)
}

fn at(err: RecipeError, mark: Marker) -> RecipeError {
    let (line, column) = position(mark);
    err.at(line, column)
}

fn scan_error(e: ScanError) -> RecipeError {
    at(RecipeError::invalid(e.info().to_owned()), *e.marker())
}
