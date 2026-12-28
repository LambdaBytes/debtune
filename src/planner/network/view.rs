//! Lo que Networking muestra de cada interfaz (plan de P3, §2.11, P3-5a): de quién es para
//! DebTune (`BackendNotice`, 01 §5), su capacidad, por qué no se podría escribir, y de cada campo
//! lo configurado, lo que corre y lo último aplicado, con todas sus rutas. Lee lo mismo que el
//! plan y con las mismas comprobaciones de contexto, sin escribir nada. Un perfil del
//! NetworkManager de Raspberry Pi OS se lee sin sus herramientas: sus reglas (§2.10) las comprueba
//! el plan en Review.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use super::{
    ambiguous, configured, configured_value, context, effective_value, is_dns, resolver_problem,
};
use crate::adapters::FieldId;
use crate::adapters::network::{NetKey, route_text};
use crate::fsops::Root;
use crate::inventory::{NetworkState, Owner};
use crate::model::recipe::{Interface, Match, Network};
use crate::model::{Capability, NetworkBackend, OwnerConfidence};
use crate::state::{Managed, Value};

/// De quién es la interfaz para DebTune (`BackendNotice`, 01 §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendNotice {
    /// systemd-networkd o NetworkManager, confirmado: los gestores que DebTune escribe.
    Owned,
    /// Otro gestor (Netplan con networkd, ifupdown), ninguno, o uno sin confirmar.
    OtherManaged,
    /// Varios gestores la reclaman: el mismo predicado que la capacidad `ambiguous`.
    Ambiguous,
}

impl BackendNotice {
    pub fn of(owner: &Owner) -> BackendNotice {
        let writes = matches!(
            owner.backend,
            NetworkBackend::SystemdNetworkd | NetworkBackend::NetworkManager
        );
        if ambiguous(owner) {
            BackendNotice::Ambiguous
        } else if writes && owner.confidence == Some(OwnerConfidence::Confirmed) {
            BackendNotice::Owned
        } else {
            BackendNotice::OtherManaged
        }
    }

    /// Como lo nombra 01 §5.
    pub const fn as_str(self) -> &'static str {
        match self {
            BackendNotice::Owned => "owned",
            BackendNotice::OtherManaged => "other-managed",
            BackendNotice::Ambiguous => "ambiguous",
        }
    }
}

/// Un campo de red de una interfaz, como lo muestra Networking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldView {
    pub key: NetKey,
    /// Lo configurado; `None` si no hay, o si no se leyó (`InterfaceView::configured_read`).
    pub configured: Option<Value>,
    /// Lo que corre; `None` si no se puede leer o no se observa (las opciones de DHCP).
    pub running: Option<Value>,
    /// El último valor que aplicó DebTune, si lo gestiona; `Some(None)` si se desconoce.
    pub managed: Option<Option<Value>>,
    /// Por qué no se podría escribir: un `Problem` de la configuración, o D8 en el DNS.
    pub locked: Option<String>,
}

/// Una ruta configurada, con por qué la receta no la podría declarar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteView {
    pub text: String,
    pub locked: Option<String>,
}

/// Si DebTune gestiona la interfaz, según su índice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Management {
    /// Ningún `id` del índice está atado a ella, o no hay estado.
    Unmanaged,
    /// Con este `id`.
    Managed(String),
    /// El estado existe y no se puede leer (sin root) o está dañado: el motivo.
    Unknown(String),
}

/// Lo que Networking muestra de una interfaz.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceView {
    pub name: String,
    pub notice: BackendNotice,
    pub capability: Capability,
    pub management: Management,
    /// Por qué no se puede escribir: las comprobaciones de contexto y de lectura del plan (§2.7)
    /// o, con `app`, la recuperación de arranque sin armar; `None` si nada lo impide.
    pub cause: Option<String>,
    /// Un perfil del NetworkManager de Raspberry Pi OS (§2.10).
    pub netplan: bool,
    /// Si lo configurado se leyó; sin ello, `configured` y `routes` no dicen nada.
    pub configured_read: bool,
    /// Los campos de `SHOWN`, siempre: lo que corre y lo gestionado se saben aunque lo configurado
    /// no se lea.
    pub fields: Vec<FieldView>,
    /// Todas las rutas configuradas: las de `routes` y las otras formas de ruta por defecto.
    pub routes: Vec<RouteView>,
    /// Por qué `routes` no se podría escribir (un `Problem`, también el de un drop-in), aunque la
    /// lista esté vacía.
    pub routes_locked: Option<String>,
    /// Las rutas IPv4 de la tabla `main` que salen por ella; `None` si no se pueden leer.
    pub running_routes: Option<Vec<String>>,
}

/// Los campos que muestra Networking, en el orden del plan: los de D2 salvo `match.name` y
/// `routes`, que van aparte.
const SHOWN: [NetKey; 8] = [
    NetKey::Ipv4Method,
    NetKey::Ipv4Addresses,
    NetKey::Ipv4Gateway,
    NetKey::AcceptDefaultRoute,
    NetKey::UseDns,
    NetKey::DnsMethod,
    NetKey::DnsServers,
    NetKey::DnsSearch,
];

/// Cada interfaz de `state` salvo el loopback, por nombre. `capabilities` es la de cada una,
/// como la da `inventory`; `index`, el estado: `Ok(None)` si no hay, `Err` con el motivo si no se
/// puede leer.
pub fn view(
    root: &Root,
    state: &NetworkState,
    index: Result<Option<&Managed>, &str>,
    capabilities: &BTreeMap<String, Capability>,
) -> Vec<InterfaceView> {
    state
        .owners
        .interfaces
        .iter()
        .filter(|(name, _)| !state.links.get(*name).is_some_and(|l| l.loopback))
        .map(|(name, owner)| interface_view(root, state, index, capabilities, name, owner))
        .collect()
}

fn interface_view(
    root: &Root,
    state: &NetworkState,
    index: Result<Option<&Managed>, &str>,
    capabilities: &BTreeMap<String, Capability>,
    name: &str,
    owner: &Owner,
) -> InterfaceView {
    let management = match index {
        Err(why) => Management::Unknown(why.to_owned()),
        Ok(index) => match index.and_then(|i| bound_id(i, name)) {
            Some(id) => Management::Managed(id),
            None => Management::Unmanaged,
        },
    };
    // La interfaz como la declararía una receta sin campos: con ella, el plan comprueba el
    // contexto y lee lo configurado.
    let interface = Interface {
        id: match &management {
            Management::Managed(id) => id.clone(),
            Management::Unmanaged | Management::Unknown(_) => name.to_owned(),
        },
        matches: Match {
            name: name.to_owned(),
        },
        backend: None,
        ipv4: None,
        dns: None,
        routes: None,
    };
    let read = match context(&Network::default(), &interface, state) {
        Some(cause) => Err(cause.message),
        None => configured(root, None, &interface, state, &mut Vec::new()).map_err(|c| c.message),
    };
    let found = read.as_ref().ok();
    let none = Value::List(Vec::new());
    // Solo con el `id` que la ata a ella: un campo de otro `id` no es de esta interfaz.
    let managed = |key: NetKey| match (&management, index) {
        (Management::Managed(id), Ok(Some(index))) => index
            .fields
            .get(&FieldId::network(id, key).path())
            .map(|m| m.value.clone()),
        _ => None,
    };
    let fields = SHOWN
        .into_iter()
        .map(|key| FieldView {
            key,
            configured: found.and_then(|f| configured_value(&f.configured, key, &none)),
            running: effective_value(state, name, key, &none),
            managed: managed(key),
            locked: found.and_then(|f| {
                f.configured
                    .problem(key)
                    .map(|p| p.message.clone())
                    .or_else(|| {
                        is_dns(key)
                            .then(|| resolver_problem(state, f.backend))
                            .flatten()
                            .map(|why| format!("{why} (D8)"))
                    })
            }),
        })
        .collect();
    let routes = found.map_or_else(Vec::new, |f| {
        f.configured
            .routes
            .iter()
            .map(|r| RouteView {
                text: r.text(),
                locked: if r.via.is_none() {
                    Some("a route without a gateway: a recipe cannot declare it".to_owned())
                } else if r.extra {
                    Some("options a recipe cannot declare (table, scope, type…)".to_owned())
                } else {
                    None
                },
            })
            .chain(f.configured.other_defaults.iter().map(|d| RouteView {
                text: d.text(),
                locked: Some("a default route a recipe cannot declare".to_owned()),
            }))
            .collect()
    });
    InterfaceView {
        name: name.to_owned(),
        notice: BackendNotice::of(owner),
        capability: capabilities
            .get(name)
            .copied()
            .unwrap_or(Capability::Unknown),
        cause: read.as_ref().err().cloned(),
        netplan: state
            .links
            .get(name)
            .and_then(|l| l.configs.nm.as_ref())
            .is_some_and(|p| p.netplan.is_some()),
        configured_read: found.is_some(),
        fields,
        routes,
        routes_locked: found
            .and_then(|f| f.configured.problem(NetKey::Routes))
            .map(|p| p.message.clone()),
        running_routes: state.effective.as_ref().ok().map(|effective| {
            effective
                .routes
                .iter()
                .filter(|r| r.device == name)
                .map(|r| {
                    route_text(
                        r.destination.unwrap_or((Ipv4Addr::UNSPECIFIED, 0)),
                        r.gateway,
                        r.metric,
                    )
                })
                .collect()
        }),
        management,
    }
}

/// El `id` con el que el índice gestiona la interfaz `name` (su `match.name`), si hay uno.
pub(super) fn bound_id(index: &Managed, name: &str) -> Option<String> {
    index
        .fields
        .iter()
        .find_map(|(path, m)| match FieldId::parse(path) {
            Some(FieldId::Network {
                id,
                key: NetKey::MatchName,
            }) if m.value.as_ref() == Some(&Value::Text(name.to_owned())) => Some(id),
            _ => None,
        })
}
