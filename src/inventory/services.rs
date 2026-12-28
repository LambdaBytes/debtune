//! Services en solo lectura (glosario DA-01; 02 §5.6): los servicios que systemd tiene en memoria,
//! no todos los instalados, con su estado de carga, de actividad y de fichero tal como los da.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{Sources, Warnings};

/// 03 B1, `services`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Services {
    /// Por `id`.
    pub units: Vec<ServiceUnit>,
}

impl Services {
    /// Los que fallaron (`active_state` `failed`), por `id`.
    pub fn failed(&self) -> impl Iterator<Item = &ServiceUnit> {
        self.units.iter().filter(|u| u.active_state == "failed")
    }
}

/// Un servicio como lo da systemd, sin interpretar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceUnit {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub load_state: String,
    pub active_state: String,
    pub sub_state: String,
    /// `enabled`, `static`, `masked`… Falta en una unidad `not-found`, a la que systemd no da
    /// ninguno, y en cualquier otra si no se pudo leer, con su aviso.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit_file_state: Option<String>,
}

/// Una fila de `systemctl list-units --output=json`.
#[derive(Deserialize)]
struct Listed {
    unit: String,
    load: String,
    active: String,
    sub: String,
    #[serde(default)]
    description: String,
}

/// Una fila de `systemctl list-unit-files --output=json`.
#[derive(Deserialize)]
struct UnitFile {
    unit_file: String,
    state: String,
}

/// `None`, con su aviso, sin systemd o si no se pudieron listar.
pub(super) fn services(sources: &Sources<'_>, w: &mut Warnings) -> Option<Services> {
    if !sources.path("/run/systemd/system").is_dir() {
        w.push("systemd is not running, so the services are not read".to_owned());
        return None;
    }
    let listed: Vec<Listed> = w.keep(sources.tools().service_units().and_then(|text| {
        serde_json::from_str(&text)
            .map_err(|e| format!("systemctl list-units printed JSON of another form: {e}"))
    }))?;
    let mut units: Vec<ServiceUnit> = listed
        .into_iter()
        // Una referencia sin fichero; sin fichero pero activa o fallida, cuenta.
        .filter(|u| !(u.load == "not-found" && u.active == "inactive"))
        .map(|u| ServiceUnit {
            id: u.unit,
            description: (!u.description.is_empty()).then_some(u.description),
            load_state: u.load,
            active_state: u.active,
            sub_state: u.sub,
            unit_file_state: None,
        })
        .collect();
    units.sort_by(|a, b| a.id.cmp(&b.id));
    file_states(sources, &mut units, w);
    Some(Services { units })
}

/// El estado de fichero de cada unidad, de `list-unit-files`, que solo pregunta por ellas; las que
/// no salen ahí (una instancia habilitada por un enlace en `.wants/`, una unidad sin fichero), de
/// `systemctl show`, que da el suyo exacto y no el de su plantilla.
fn file_states(sources: &Sources<'_>, units: &mut [ServiceUnit], w: &mut Warnings) {
    // Sin patrones, `list-unit-files` listaría todos los ficheros.
    if units.is_empty() {
        return;
    }
    let tools = sources.tools();
    let ids: Vec<String> = units.iter().map(|u| u.id.clone()).collect();
    let names: Vec<&str> = ids.iter().map(String::as_str).collect();
    let files = tools.unit_files(&names).and_then(|text| {
        serde_json::from_str::<Vec<UnitFile>>(&text)
            .map_err(|e| format!("systemctl list-unit-files printed JSON of another form: {e}"))
    });
    let states: BTreeMap<String, String> = match files {
        Ok(files) => files.into_iter().map(|f| (f.unit_file, f.state)).collect(),
        Err(e) => {
            w.push(without_units(&e, &names));
            return;
        }
    };
    for u in units.iter_mut() {
        u.unit_file_state = states.get(&u.id).cloned();
    }
    let missing: Vec<String> = units
        .iter()
        .filter(|u| u.unit_file_state.is_none())
        .map(|u| u.id.clone())
        .collect();
    if missing.is_empty() {
        return;
    }
    let names: Vec<&str> = missing.iter().map(String::as_str).collect();
    let shown = match tools.unit_properties(&names).and_then(|text| shown(&text)) {
        Ok(shown) => shown,
        Err(e) => {
            w.push(without_units(&e, &names));
            return;
        }
    };
    for u in units.iter_mut().filter(|u| u.unit_file_state.is_none()) {
        match shown.get(&u.id) {
            Some(state) if !state.is_empty() => u.unit_file_state = Some(state.clone()),
            // systemd deja vacío el de una unidad sin fichero (systemd 257, 129 unidades).
            Some(_) if u.load_state == "not-found" => {}
            Some(_) => w.push(format!("systemctl gives no unit file state for {}", u.id)),
            None => w.push(format!("systemctl show did not print the unit {}", u.id)),
        }
    }
}

/// `Id` → `UnitFileState` de los bloques de `systemctl show`, separados por una línea vacía.
fn shown(text: &str) -> Result<BTreeMap<String, String>, String> {
    text.split("\n\n")
        .filter(|block| !block.trim().is_empty())
        .map(|block| {
            let get = |key: &str| {
                block
                    .lines()
                    .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
                    .map(str::to_owned)
                    .ok_or_else(|| format!("systemctl show did not print {key} for a service"))
            };
            Ok((get("Id")?, get("UnitFileState")?))
        })
        .collect()
}

/// El error de una orden que lleva `units` de argumentos, sin ellos: pueden ser cientos.
fn without_units(error: &str, units: &[&str]) -> String {
    error.replace(&units.join(" "), &format!("<{} units>", units.len()))
}

#[cfg(test)]
mod tests;
