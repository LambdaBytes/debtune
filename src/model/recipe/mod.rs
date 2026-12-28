//! Receta `schema_version: 1` limitada al alcance de la v1 (DA-01): `system.hostname`,
//! `system.timezone` y `system.locale` (03 C1), y `network` (plan de P3, §2.7).
//!
//! Semántica (glosario §3, 03 C5): un campo ausente no se gestiona (`None`); `null` se rechaza;
//! un campo desconocido es error con su ruta. Se comprueban el subconjunto YAML de DA-05, la
//! estructura, los tipos y la forma de cada valor (`values`); los valores frente al sistema
//! objetivo (zonas o locales instalados o soportados) son de los adaptadores.

mod maps_only;
mod network;
#[cfg(test)]
mod tests;
mod values;
mod yaml;

pub use network::{
    Address, Destination, Dhcp, Dns, DnsMethod, Domain, Expectation, HostAddress, Interface, Ipv4,
    Ipv4Method, Match, Network, Route,
};
/// La forma de cada valor que admite la receta (los catálogos y los campos de la TUI).
pub(crate) use network::{
    is_interface_id, is_localhost, parse_address, parse_destination, parse_domain, parse_host,
};
pub(crate) use values::{is_hostname, is_locale, is_zone};
/// El lector de YAML de la receta, para los ficheros del sistema que lee el inventario.
pub(crate) use yaml::tree as yaml_tree;

use std::fmt;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer};

use super::ErrorCode;

/// Tamaño máximo de una receta. Las de la v1 ocupan unos cientos de bytes; la cota evita cargar
/// en memoria un fichero arbitrariamente grande.
pub const MAX_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recipe {
    pub schema_version: u32,
    #[serde(default, deserialize_with = "present")]
    pub system: Option<System>,
    #[serde(default, deserialize_with = "present")]
    pub network: Option<Network>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct System {
    #[serde(default, deserialize_with = "values::hostname")]
    pub hostname: Option<String>,
    #[serde(default, deserialize_with = "values::timezone")]
    pub timezone: Option<String>,
    #[serde(default, deserialize_with = "present")]
    pub locale: Option<Locale>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Locale {
    #[serde(default, deserialize_with = "values::locale")]
    pub default: Option<String>,
    #[serde(default, deserialize_with = "values::locales")]
    pub generate: Option<Vec<String>>,
}

/// Un campo presente debe tener valor: `null`, `~` o vacío son error, no «ausente».
fn present<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    match Option::<T>::deserialize(d)? {
        Some(v) => Ok(Some(v)),
        None => Err(D::Error::custom(
            "null is not allowed: omit the field to leave it unmanaged",
        )),
    }
}

/// Error de lectura de una receta: código de §9, ruta del campo cuando se conoce y posición
/// (línea y columna, desde 1) cuando el error señala un punto del texto.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipeError {
    pub code: ErrorCode,
    pub message: String,
    pub path: Option<String>,
    pub line: Option<usize>,
    pub column: Option<usize>,
}

impl RecipeError {
    fn invalid(message: impl Into<String>) -> Self {
        RecipeError {
            code: ErrorCode::InvalidRecipe,
            message: message.into(),
            path: None,
            line: None,
            column: None,
        }
    }

    fn unsupported_version(message: impl Into<String>) -> Self {
        RecipeError {
            code: ErrorCode::UnsupportedSchemaVersion,
            ..RecipeError::invalid(message)
        }
    }

    fn at(mut self, line: usize, column: usize) -> Self {
        self.line = Some(line);
        self.column = Some(column);
        self
    }

    fn with_path(mut self, path: impl Into<String>) -> Self {
        self.path = Some(path.into());
        self
    }
}

impl fmt::Display for RecipeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code)?;
        if let Some(path) = &self.path {
            write!(f, " [{path}]")?;
        }
        if let (Some(line), Some(column)) = (self.line, self.column) {
            write!(f, " {line}:{column}")?;
        }
        write!(f, ": {}", self.message)
    }
}

/// La receta como texto que `parse` lee igual (la receta completada de la TUI, plan de P2,
/// §2.11, y su sección `network`, plan de P3, §2.11). Cada texto va entre comillas dobles, para que
/// ninguno se lea como otro tipo (`null`, `true`); los booleanos y los números, sin ellas. Un mapa
/// sin campos se escribe `{}`, porque una clave sin valor es `null`. `complete` rechaza la receta
/// que no se lee igual.
pub(crate) fn render(recipe: &Recipe) -> String {
    let mut out = format!("schema_version: {}\n", recipe.schema_version);
    if let Some(system) = &recipe.system {
        render_system(system, &mut out);
    }
    if let Some(network) = &recipe.network {
        network::render(network, &mut out);
    }
    out
}

/// Un texto entre comillas dobles, con `\\` y `"` escapados.
fn quoted(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Una lista de textos en la forma `["a", "b"]`.
fn quoted_list(items: &[String]) -> String {
    let items: Vec<String> = items.iter().map(|i| quoted(i)).collect();
    format!("[{}]", items.join(", "))
}

fn render_system(system: &System, out: &mut String) {
    if *system == System::default() {
        out.push_str("system: {}\n");
        return;
    }
    out.push_str("system:\n");
    for (key, value) in [
        ("hostname", &system.hostname),
        ("timezone", &system.timezone),
    ] {
        if let Some(value) = value {
            out.push_str(&format!("  {key}: {}\n", quoted(value)));
        }
    }
    if let Some(locale) = &system.locale {
        if *locale == Locale::default() {
            out.push_str("  locale: {}\n");
            return;
        }
        out.push_str("  locale:\n");
        if let Some(default) = &locale.default {
            out.push_str(&format!("    default: {}\n", quoted(default)));
        }
        if let Some(generate) = &locale.generate {
            out.push_str(&format!("    generate: {}\n", quoted_list(generate)));
        }
    }
}

/// Lee una receta: tamaño, UTF-8, subconjunto YAML, `schema_version` y después tipos.
pub fn parse(bytes: &[u8]) -> Result<Recipe, RecipeError> {
    if bytes.len() > MAX_BYTES {
        return Err(RecipeError::invalid(format!(
            "the recipe is larger than {MAX_BYTES} bytes"
        )));
    }
    let src = std::str::from_utf8(bytes)
        .map_err(|e| RecipeError::invalid(format!("the recipe is not valid UTF-8: {e}")))?;
    let doc = yaml::load(src)?;
    doc.check_schema_version()?;
    doc.deserialize_checked(|recipe: &Recipe| {
        recipe.network.as_ref().map_or(Ok(()), network::check)
    })
}
