//! Edición de campos en System y Localization (plan de P2, §2.11; 01 §4.3, §5 `Field` y §6): los
//! valores de partida, las ediciones y las listas con filtro. Sin efectos: los catálogos los lee
//! la sesión (`mod.rs`) con `app`. Lo que se edita en Networking está en `net.rs`.

use crate::app::{Edits, Field, InventoryResponse, LocaleChoice, NetKey, Value, accepts};

/// Longitud máxima del texto de un campo: más que cualquier valor válido de la receta.
pub const MAX_TEXT: usize = 255;

/// Lo que se puede elegir en las listas. `Ok(None)`: no hay catálogo (sin `SUPPORTED` o sin la
/// base de zonas) y el valor se escribe; `Err`: no se pudo leer, y también se escribe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catalogs {
    pub locales: Result<Option<Vec<LocaleChoice>>, String>,
    pub zones: Result<Option<Vec<String>>, String>,
}

/// Un elemento de una lista: el valor de la receta y cómo se muestra.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    pub value: String,
    pub shown: String,
}

/// Lo que se edita: un campo de sistema, o una hoja de red de una interfaz, por su nombre (plan de
/// P3, §2.11). En la red, `NetKey::Routes` son las rutas que se añaden o cambian.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Editable {
    System(Field),
    Network { interface: String, key: NetKey },
}

/// Cómo se está usando el teclado (01 §6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    /// Los atajos de una tecla actúan.
    Navigate,
    /// Un campo de texto activo: las teclas van al texto.
    Text {
        target: Editable,
        text: String,
        /// En caracteres.
        cursor: usize,
    },
    /// Una lista con filtro; en `generate`, con selección múltiple (`chosen`).
    Pick {
        target: Editable,
        filter: String,
        /// Posición en la lista filtrada.
        cursor: usize,
        chosen: Vec<String>,
    },
    /// `q` con ediciones sin aplicar: se pregunta antes de descartarlas.
    ConfirmQuit,
}

/// La etiqueta de cada campo en su pantalla.
pub fn label(field: Field) -> &'static str {
    match field {
        Field::Hostname => "Hostname",
        Field::Timezone => "Timezone",
        Field::LocaleDefault => "System locale",
        Field::LocaleGenerate => "Also generate",
    }
}

/// El valor que el sistema tiene ahora, según el inventario: el de partida de cada campo.
pub fn base(r: Option<&InventoryResponse>, field: Field) -> Option<Value> {
    let system = &r?.system;
    let locale = system.locale.as_ref();
    match field {
        Field::Hostname => system.hostname.clone().map(Value::Text),
        Field::Timezone => system.timezone.clone().map(Value::Text),
        Field::LocaleDefault => locale.and_then(|l| l.default.clone()).map(Value::Text),
        Field::LocaleGenerate => locale.and_then(|l| l.generate.clone()).map(Value::List),
    }
}

/// La edición de `field`, si la hay.
pub fn edited(edits: &Edits, field: Field) -> Option<Value> {
    match field {
        Field::Hostname => edits.hostname.clone().map(Value::Text),
        Field::Timezone => edits.timezone.clone().map(Value::Text),
        Field::LocaleDefault => edits.locale_default.clone().map(Value::Text),
        Field::LocaleGenerate => edits.locale_generate.clone().map(Value::List),
    }
}

/// Guarda `value` como edición de `field`, o la quita si es el valor de partida: un campo
/// `edited` es uno distinto de lo que hay (01 §5). Los locales generados se comparan como
/// conjunto: su orden no cambia lo que se genera.
pub fn store(edits: &mut Edits, r: Option<&InventoryResponse>, field: Field, value: Value) {
    let normalized = |v: &Value| match v {
        Value::List(names) => {
            let mut names = names.clone();
            names.sort();
            names.dedup();
            Value::List(names)
        }
        text => text.clone(),
    };
    let same = base(r, field).is_some_and(|b| normalized(&b) == normalized(&value));
    set(edits, field, (!same).then_some(value));
}

/// Pone (o quita, con `None`) la edición de `field` tal cual, sin compararla con lo que hay: lo
/// adoptado en Review plan se declara aunque coincida.
pub fn set(edits: &mut Edits, field: Field, value: Option<Value>) {
    let text = |v: Option<Value>| match v {
        Some(Value::Text(t)) => Some(t),
        _ => None,
    };
    match field {
        Field::Hostname => edits.hostname = text(value),
        Field::Timezone => edits.timezone = text(value),
        Field::LocaleDefault => edits.locale_default = text(value),
        Field::LocaleGenerate => {
            edits.locale_generate = match value {
                Some(Value::List(names)) => Some(names),
                _ => None,
            };
        }
    }
}

/// Lo que se ve en el campo: la edición o, si no la hay, el valor de partida.
pub fn shown(edits: &Edits, r: Option<&InventoryResponse>, field: Field) -> Option<Value> {
    edited(edits, field).or_else(|| base(r, field))
}

/// Un valor como texto editable: una lista, separada por comas.
pub fn as_text(value: Option<&Value>) -> String {
    match value {
        Some(Value::Text(t)) => t.clone(),
        Some(Value::List(items)) => items.join(", "),
        Some(Value::Bool(b)) => b.to_string(),
        None => String::new(),
    }
}

/// El texto de un campo como valor de la receta, o por qué no lo es. En `generate`, nombres
/// separados por comas o espacios; una lista vacía no genera ninguno más.
pub fn parse(field: Field, text: &str) -> Result<Value, String> {
    let wrong = |what: &str, value: &str| format!("{value:?} is not {what}: {}", hint(field));
    if field == Field::LocaleGenerate {
        let names: Vec<String> = text
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|n| !n.is_empty())
            .map(str::to_owned)
            .collect();
        if let Some(bad) = names.iter().find(|n| !accepts(field, n)) {
            return Err(wrong("a locale name", bad));
        }
        return Ok(Value::List(names));
    }
    let value = text.trim();
    if accepts(field, value) {
        Ok(Value::Text(value.to_owned()))
    } else {
        Err(wrong(
            match field {
                Field::Hostname => "a hostname",
                Field::Timezone => "a time zone name",
                Field::LocaleDefault | Field::LocaleGenerate => "a locale name",
            },
            value,
        ))
    }
}

/// La forma que espera cada campo, para el mensaje de un valor no válido.
fn hint(field: Field) -> &'static str {
    match field {
        Field::Hostname => "lowercase letters, digits and hyphens, up to 63",
        Field::Timezone => "a name like Europe/Madrid",
        Field::LocaleDefault => "a name like de_DE.UTF-8",
        Field::LocaleGenerate => "names like de_DE.UTF-8, separated by commas",
    }
}

/// El nombre legible de un locale (D12): `Idioma (Territorio)`, si el catálogo lo tiene.
pub fn readable(locales: &[LocaleChoice], name: &str) -> Option<String> {
    let choice = locales.iter().find(|c| c.name == name)?;
    match (&choice.language, &choice.territory) {
        (Some(l), Some(t)) => Some(format!("{l} ({t})")),
        (Some(l), None) => Some(l.clone()),
        (None, _) => None,
    }
}

/// La zona como se lee: `Europe / Madrid`.
pub fn zone_shown(zone: &str) -> String {
    zone.replace('/', " / ")
}

/// Los elementos de la lista de `field`; `Err` con el motivo si hay que escribir el valor.
pub fn choices(catalogs: &Catalogs, field: Field) -> Result<Vec<Choice>, String> {
    let missing = |what: &str| format!("there is no list of {what} on this system: type the name");
    let unreadable =
        |what: &str, e: &str| format!("the list of {what} cannot be read ({e}): type the name");
    match field {
        Field::Hostname => Err("the hostname is typed".to_owned()),
        Field::Timezone => match &catalogs.zones {
            Ok(Some(zones)) => Ok(zones
                .iter()
                .map(|z| Choice {
                    value: z.clone(),
                    shown: zone_shown(z),
                })
                .collect()),
            Ok(None) => Err(missing("time zones")),
            Err(e) => Err(unreadable("time zones", e)),
        },
        Field::LocaleDefault | Field::LocaleGenerate => match &catalogs.locales {
            Ok(Some(locales)) => Ok(locales
                .iter()
                .map(|c| Choice {
                    value: c.name.clone(),
                    shown: readable(locales, &c.name)
                        .map_or_else(|| c.name.clone(), |r| format!("{r}  {}", c.name)),
                })
                .collect()),
            Ok(None) => Err(missing("locales")),
            Err(e) => Err(unreadable("locales", e)),
        },
    }
}

/// Los elementos que contienen `filter`, sin distinguir mayúsculas, en el nombre o en el valor.
pub fn filtered(all: Vec<Choice>, filter: &str) -> Vec<Choice> {
    let filter = filter.to_lowercase();
    all.into_iter()
        .filter(|c| {
            filter.is_empty()
                || c.shown.to_lowercase().contains(&filter)
                || c.value.to_lowercase().contains(&filter)
        })
        .collect()
}

/// Lo elegido en una lista múltiple, en el orden del catálogo y después lo que no está en él.
pub fn ordered(all: &[Choice], chosen: &[String]) -> Vec<String> {
    let mut out: Vec<String> = all
        .iter()
        .filter(|c| chosen.contains(&c.value))
        .map(|c| c.value.clone())
        .collect();
    let extra: Vec<String> = chosen
        .iter()
        .filter(|n| !all.iter().any(|c| &c.value == *n))
        .cloned()
        .collect();
    out.extend(extra);
    out
}
