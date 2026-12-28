//! `config.plan` (glosario §5; plan de P2, §2.8): calcula el plan sin efectos sobre el sistema.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{ErrorDetail, ErrorResponse, RecipeSource};
use crate::adapters::{Effects, Field, FieldId, LiveEffects, NetKey};
use crate::fsops::{Mounts, Root};
use crate::model::recipe::{self, Locale, Recipe, System};
use crate::planner::{self, Completed, Input, NetworkEdit, StateView};
use crate::state::Managed;

pub use crate::adapters::Cause;
pub use crate::planner::{
    Activation, CONFIRM_DEFAULT, CONFIRM_SECONDS, ChangeEntry, ChangeKind, DriftEntry, EffectEntry,
    Permissions, Plan, Recovery, Risk, SpaceEntry,
};
pub use crate::state::{Description, Value};

/// Rutas de campo que acepta `--resolve-drift` (plan de P2, §2.8).
pub const FIELDS: [&str; 4] = [
    Field::Hostname.as_str(),
    Field::Timezone.as_str(),
    Field::LocaleDefault.as_str(),
    Field::LocaleGenerate.as_str(),
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanRequest {
    pub recipe: RecipeSource,
    /// Campos cuya deriva se resuelve (DA-03).
    pub resolve_drift: Vec<String>,
    /// Completar la receta con lo gestionado que no declara (`complete`). La TUI lo pide; sin
    /// él, un campo gestionado que la receta no declara deja de gestionarse, como en la CLI.
    #[serde(default)]
    pub keep_managed: bool,
    /// El plazo para confirmar un cambio de red, en segundos (`--confirm-within`, plan de P3,
    /// §2.8); sin él, `CONFIRM_DEFAULT`.
    #[serde(default)]
    pub confirm_within: Option<u32>,
    /// Lo que el usuario cambió en la red en la TUI, por interfaz (plan de P3, §2.11): `app` arma
    /// con ello la sección `network` (`with_network`). Viaja aparte de la receta. La CLI no lo usa.
    #[serde(default)]
    pub network_edits: Vec<NetworkEdit>,
}

/// Lo que el usuario cambió en la TUI (plan de P2, §2.11): solo los campos editados. Los demás no
/// se declaran; con `keep_managed`, `app` los completa con lo gestionado.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale_default: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale_generate: Option<Vec<String>>,
}

impl Edits {
    pub fn is_empty(&self) -> bool {
        *self == Edits::default()
    }

    /// Las ediciones como receta `schema_version: 1`, en texto, para `PlanRequest` y
    /// `ApplyRequest`.
    pub fn recipe(&self) -> RecipeSource {
        let locale =
            (self.locale_default.is_some() || self.locale_generate.is_some()).then(|| Locale {
                default: self.locale_default.clone(),
                generate: self.locale_generate.clone(),
            });
        let system = System {
            hostname: self.hostname.clone(),
            timezone: self.timezone.clone(),
            locale,
        };
        RecipeSource::Inline(recipe::render(&Recipe {
            schema_version: 1,
            system: Some(system),
            network: None,
        }))
    }
}

/// Si `value` tiene la forma que admite la receta para `field`: el estado `invalid` de un campo
/// de la TUI (plan de P2, §2.11). En `system.locale.generate`, la de cada nombre de la lista. Que
/// exista en el sistema lo dice el plan.
pub fn accepts(field: Field, value: &str) -> bool {
    match field {
        Field::Hostname => recipe::is_hostname(value),
        Field::Timezone => recipe::is_zone(value),
        Field::LocaleDefault | Field::LocaleGenerate => recipe::is_locale(value),
    }
}

/// Si `value` tiene la forma que admite la receta para la hoja de red `key`, con los mismos
/// lectores que la receta (plan de P3, §2.11): en las listas, la de cada elemento; en `routes`, la
/// de una ruta `DESTINO via PASARELA[ metric N]`. Los booleanos no se escriben, y `match.name` no
/// se edita.
pub fn accepts_network(key: NetKey, value: &str) -> bool {
    match key {
        NetKey::Ipv4Method => matches!(value, "dhcp" | "static"),
        NetKey::Ipv4Addresses => recipe::parse_host(value).is_some(),
        NetKey::Ipv4Gateway | NetKey::DnsServers => recipe::parse_address(value).is_some(),
        NetKey::DnsMethod => matches!(value, "inherit" | "static"),
        NetKey::DnsSearch => recipe::parse_domain(value).is_some(),
        NetKey::Routes => planner::parse_route(value).is_ok(),
        NetKey::MatchName | NetKey::AcceptDefaultRoute | NetKey::UseDns => false,
    }
}

/// Una ruta `DESTINO via PASARELA[ metric N]` que admite la receta, escrita como la escriben `app`
/// y el índice (un espacio entre partes, el `metric` sin ceros delante); `None` si no la admite.
pub fn canonical_route(text: &str) -> Option<String> {
    let r = planner::parse_route(text).ok()?;
    Some(crate::adapters::network::route_text(
        (r.destination.network, r.destination.prefix),
        Some(r.via.0),
        r.metric,
    ))
}

fn blocked(message: String) -> ErrorResponse {
    ErrorResponse::new(ErrorDetail {
        code: None,
        message,
        path: None,
        line: None,
        column: None,
    })
}

/// El plazo para confirmar de una petición, dentro de `CONFIRM_SECONDS` (D4), o el de omisión.
pub(super) fn confirm_within(requested: Option<u32>) -> Result<u32, ErrorResponse> {
    match requested {
        None => Ok(CONFIRM_DEFAULT),
        Some(seconds) if CONFIRM_SECONDS.contains(&seconds) => Ok(seconds),
        Some(seconds) => Err(blocked(format!(
            "{seconds} seconds to confirm is out of range: use from {} to {}",
            CONFIRM_SECONDS.start(),
            CONFIRM_SECONDS.end()
        ))),
    }
}

/// El plan del sistema vivo.
pub fn plan(request: &PlanRequest) -> Result<Plan, ErrorResponse> {
    let root =
        Root::live().map_err(|e| blocked(format!("cannot open the root of the target: {e}")))?;
    plan_at(&root, &LiveEffects, request)
}

/// El plan de `root` con `effects` (las pruebas usan un árbol temporal).
pub fn plan_at(
    root: &Root,
    effects: &dyn Effects,
    request: &PlanRequest,
) -> Result<Plan, ErrorResponse> {
    let mut fields = request
        .resolve_drift
        .iter()
        .map(|f| {
            FieldId::parse(f).ok_or_else(|| {
                blocked(format!(
                    "{f:?} is not a field: use one of {}, or network.interfaces.<id>.<field>",
                    FIELDS.join(", ")
                ))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let confirm_within = confirm_within(request.confirm_within)?;
    let bytes = request.recipe.bytes()?;
    let recipe = recipe::parse(&bytes)?;
    // Sin el bloqueo de `apply`: informativo, como todo `plan`. Sin estado legible (sin root) no
    // se sabe qué está gestionado, y el planner tampoco propone dejar de gestionar nada.
    // Una sola lectura del estado para completar la receta y para el plan (`Input::state`).
    let state = planner::read_state(root);
    let (recipe, bytes) = match &state {
        StateView::Ready { index, .. } if request.keep_managed => complete(recipe, index)?,
        _ => (recipe, bytes),
    };
    let index = index_of(&state);
    let (recipe, bytes, completed) = with_network(
        root,
        effects,
        index.as_ref(),
        (recipe, bytes),
        request.keep_managed,
        &request.network_edits,
        &mut fields,
    )?;
    Ok(planner::plan(&Input {
        root,
        effects,
        mounts: &Mounts::read(),
        recipe: &recipe,
        recipe_bytes: &bytes,
        resolve_drift: &fields,
        keep_managed: request.keep_managed,
        confirm_within,
        completed: &completed,
        state: Some(&state),
    })
    .plan)
}

/// Lo gestionado según el estado: `None` si no se puede leer.
fn index_of(state: &StateView) -> Option<Managed> {
    match state {
        StateView::Ready { index, .. } => Some(index.clone()),
        StateView::Absent => Some(Managed::default()),
        StateView::Unreadable(_) | StateView::Damaged(_) => None,
    }
}

/// La receta, sus bytes y, por `id`, lo que su sección `network` tomó de lo configurado.
pub(super) type WithNetwork = (Recipe, Vec<u8>, BTreeMap<String, Completed>);

/// La receta con la sección `network` de las ediciones de red de la TUI (plan de P3, §2.11,
/// decisión 2), sus bytes y lo que la sección tomó de lo configurado, que el planner vuelve a
/// comprobar. `index` es lo gestionado: en `plan_at`, el leído sin bloqueo; en `open_at`, el
/// sincronizado bajo el bloqueo. La deriva que resolvieron va a `fields`, con el `id` de cada
/// interfaz resuelto aquí. Sin ediciones de red, la receta tal cual.
pub(super) fn with_network(
    root: &Root,
    effects: &dyn Effects,
    index: Option<&Managed>,
    (recipe, bytes): (Recipe, Vec<u8>),
    keep_managed: bool,
    edits: &[NetworkEdit],
    fields: &mut Vec<FieldId>,
) -> Result<WithNetwork, ErrorResponse> {
    // La parte `network` de una receta completada con lo gestionado solo sale de las ediciones:
    // `complete` no la completa, y antes `render` la perdía y la receta se rechazaba.
    if keep_managed && recipe.network.is_some() {
        return Err(blocked(
            "a recipe completed with what is managed cannot declare network: the network part is \
             built from the network edits"
                .to_owned(),
        ));
    }
    if edits.is_empty() {
        return Ok((recipe, bytes, BTreeMap::new()));
    }
    if !keep_managed {
        return Err(blocked(
            "network edits complete the recipe with what is managed: they need keep_managed"
                .to_owned(),
        ));
    }
    let section = planner::network_section(root, effects, index, edits).map_err(blocked)?;
    for field in section.resolve {
        if !fields.contains(&field) {
            fields.push(field);
        }
    }
    let mut recipe = recipe;
    recipe.network = Some(section.network);
    let (recipe, bytes) = rendered(recipe)?;
    Ok((recipe, bytes, section.completed))
}

/// La receta con el último valor aplicado de cada campo gestionado que no declara (plan de P2,
/// §2.11), y sus bytes, que son los que se planifican y entran en el `plan_id`. Así planificarla
/// no deja de gestionar ningún campo (`Unmanage`). Un campo gestionado cuyo último valor se
/// desconoce no se puede declarar: bloquea, en vez de dejarlo de gestionar sin decirlo.
pub(super) fn complete(
    mut recipe: Recipe,
    managed: &Managed,
) -> Result<(Recipe, Vec<u8>), ErrorResponse> {
    for field in Field::ALL {
        if planner::desired(&recipe, field).is_some() {
            continue;
        }
        let Some(entry) = managed.fields.get(field.as_str()) else {
            continue;
        };
        let system = recipe.system.get_or_insert_with(System::default);
        let locale = || Locale::default();
        match (field, &entry.value) {
            (Field::Hostname, Some(Value::Text(v))) => system.hostname = Some(v.clone()),
            (Field::Timezone, Some(Value::Text(v))) => system.timezone = Some(v.clone()),
            (Field::LocaleDefault, Some(Value::Text(v))) => {
                system.locale.get_or_insert_with(locale).default = Some(v.clone());
            }
            (Field::LocaleGenerate, Some(Value::List(v))) => {
                system.locale.get_or_insert_with(locale).generate = Some(v.clone());
            }
            (_, None) => {
                return Err(blocked(format!(
                    "{field} is managed but its last applied value is unknown (transaction {}): \
                     set it here, or apply a recipe that declares or omits it with debtune apply",
                    entry.transaction_id
                )));
            }
            (_, Some(value)) => {
                return Err(blocked(format!(
                    "{field} is managed with a value of the wrong type ({value:?}): the state in \
                     /var/lib/debtune is damaged"
                )));
            }
        }
    }
    // `generate` sin repetidos, en el orden de la receta, como lo lee `desired`: el significado
    // no cambia y la receta no crece al escribirla entre comillas.
    if let Some(Value::List(names)) = planner::desired(&recipe, Field::LocaleGenerate) {
        if let Some(locale) = recipe.system.as_mut().and_then(|s| s.locale.as_mut()) {
            locale.generate = Some(names);
        }
    }
    rendered(recipe)
}

/// La receta completada como texto, y lo que se lee de él: lo que se planifica es lo que se lee de
/// esos bytes, como con un fichero (`parse` pasa también las reglas entre campos).
fn rendered(recipe: Recipe) -> Result<(Recipe, Vec<u8>), ErrorResponse> {
    let text = recipe::render(&recipe);
    if text.len() > recipe::MAX_BYTES {
        return Err(blocked(format!(
            "the recipe completed with the managed fields is larger than {} bytes",
            recipe::MAX_BYTES
        )));
    }
    let read = recipe::parse(text.as_bytes())?;
    if read != recipe {
        return Err(blocked(
            "the completed recipe does not read back as itself".to_owned(),
        ));
    }
    Ok((read, text.into_bytes()))
}
