//! Lo configurado de una interfaz en los términos de la receta (plan de P3, §2.7): lo que dicen
//! su `.network` de networkd (`networkd`) o el keyfile de su perfil de NetworkManager (`keyfile`),
//! y lo que impide adoptarlo sin perder semántica (§2.1). Solo lee bytes ya leídos: los ficheros
//! los abre el planner con `fsops`.

pub mod edit;
pub mod keyfile;
pub mod keyfile_edit;
pub mod networkd;

use std::fmt;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::inventory::Effective;
use crate::model::recipe::Ipv4Method;
use crate::state::{AddressRecord, DefaultRoute, Destination, LinkRecord, RouteRecord};

/// Cada hoja de una interfaz de la receta que es un campo (§2.7): su ruta tras
/// `network.interfaces.<id>.`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NetKey {
    MatchName,
    Ipv4Method,
    Ipv4Addresses,
    Ipv4Gateway,
    AcceptDefaultRoute,
    UseDns,
    DnsMethod,
    DnsServers,
    DnsSearch,
    Routes,
}

impl NetKey {
    /// En el orden del plan.
    pub const ALL: [NetKey; 10] = [
        NetKey::MatchName,
        NetKey::Ipv4Method,
        NetKey::Ipv4Addresses,
        NetKey::Ipv4Gateway,
        NetKey::AcceptDefaultRoute,
        NetKey::UseDns,
        NetKey::DnsMethod,
        NetKey::DnsServers,
        NetKey::DnsSearch,
        NetKey::Routes,
    ];

    pub const fn path(self) -> &'static str {
        match self {
            NetKey::MatchName => "match.name",
            NetKey::Ipv4Method => "ipv4.method",
            NetKey::Ipv4Addresses => "ipv4.addresses",
            NetKey::Ipv4Gateway => "ipv4.gateway",
            NetKey::AcceptDefaultRoute => "ipv4.dhcp.accept_default_route",
            NetKey::UseDns => "ipv4.dhcp.use_dns",
            NetKey::DnsMethod => "dns.method",
            NetKey::DnsServers => "dns.servers",
            NetKey::DnsSearch => "dns.search",
            NetKey::Routes => "routes",
        }
    }

    pub fn parse(path: &str) -> Option<NetKey> {
        NetKey::ALL.into_iter().find(|k| k.path() == path)
    }
}

impl fmt::Display for NetKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.path())
    }
}

/// Por su ruta, como `FieldId`: así viaja en las ediciones de red de la TUI (plan de P3, §2.11).
impl Serialize for NetKey {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.path())
    }
}

impl<'de> Deserialize<'de> for NetKey {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let path = String::deserialize(d)?;
        NetKey::parse(&path)
            .ok_or_else(|| serde::de::Error::custom(format!("{path:?} is not a network field")))
    }
}

/// Una ruta estática configurada en la interfaz.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfiguredRoute {
    pub destination: (Ipv4Addr, u8),
    /// Sin pasarela: una ruta directa, que la receta no puede declarar.
    pub via: Option<Ipv4Addr>,
    pub metric: Option<u32>,
    /// Lleva claves u opciones que la receta no gestiona (tabla, ámbito, `routeN_options`…).
    pub extra: bool,
}

impl ConfiguredRoute {
    /// `DESTINO via PASARELA[ metric N]`, la forma de `ip route` y del valor de `routes` (§2.7).
    pub fn text(&self) -> String {
        route_text(self.destination, self.via, self.metric)
    }
}

/// El texto de una ruta en el valor de `routes`.
pub fn route_text(
    destination: (Ipv4Addr, u8),
    via: Option<Ipv4Addr>,
    metric: Option<u32>,
) -> String {
    let mut out = format!("{}/{}", destination.0, destination.1);
    if let Some(via) = via {
        out.push_str(&format!(" via {via}"));
    }
    if let Some(metric) = metric {
        out.push_str(&format!(" metric {metric}"));
    }
    out
}

/// Lo que impide adoptar algo de la configuración (§2.1, §2.7), y a qué campos afecta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// Vacío: a todos.
    pub keys: Vec<NetKey>,
    pub message: String,
}

impl Problem {
    pub fn all(message: impl Into<String>) -> Problem {
        Problem {
            keys: Vec::new(),
            message: message.into(),
        }
    }

    pub fn of(keys: &[NetKey], message: impl Into<String>) -> Problem {
        Problem {
            keys: keys.to_vec(),
            message: message.into(),
        }
    }

    pub fn affects(&self, key: NetKey) -> bool {
        self.keys.is_empty() || self.keys.contains(&key)
    }
}

/// Lo configurado de una interfaz (§2.7, tabla «Lo configurado, por gestor»).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Configured {
    /// `None`: ni DHCPv4 ni direcciones, o las dos cosas (con su `Problem`).
    pub method: Option<Ipv4Method>,
    pub addresses: Vec<(Ipv4Addr, u8)>,
    pub gateway: Option<Ipv4Addr>,
    pub accept_default_route: bool,
    pub use_dns: bool,
    pub dns_servers: Vec<Ipv4Addr>,
    pub search: Vec<String>,
    /// Los dominios solo de encaminamiento (`~dominio`), que la receta no declara: con ellos,
    /// NetworkManager entrega a resolved los servidores del perfil, y resolved no los busca.
    pub routing_domains: Vec<String>,
    pub routes: Vec<ConfiguredRoute>,
    /// Hay otra forma de ruta por defecto que la receta no gestiona (`DefaultRouteOnDevice=`, una
    /// ruta a `0.0.0.0/0`): cuenta como fuente de ruta por defecto (§2.7).
    pub other_default_route: bool,
    /// Cada una de esas formas con lo que se leyó de ella, para mostrarlas (plan de P3, §2.11,
    /// P3-5a). El plan solo mira `other_default_route`.
    pub other_defaults: Vec<OtherDefault>,
    pub problems: Vec<Problem>,
}

/// Una ruta por defecto configurada de una forma que la receta no gestiona: `[Route]` sin
/// `Destination=` o a `0.0.0.0/0`, `DefaultRouteOnDevice=` o una `routeN` de NetworkManager a
/// `0.0.0.0/0`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtherDefault {
    /// Dónde está: `[Route]`, `DefaultRouteOnDevice=`, `route1`…
    pub source: String,
    /// La pasarela, si la tiene y es una IPv4.
    pub via: Option<Ipv4Addr>,
    pub metric: Option<u32>,
}

impl OtherDefault {
    /// `0.0.0.0/0[ via PASARELA][ metric N]`, la forma de `routes`, y dónde está.
    pub fn text(&self) -> String {
        format!(
            "{} ({})",
            route_text((Ipv4Addr::UNSPECIFIED, 0), self.via, self.metric),
            self.source
        )
    }
}

impl Configured {
    /// El primer problema que afecta a `key`.
    pub fn problem(&self, key: NetKey) -> Option<&Problem> {
        self.problems.iter().find(|p| p.affects(key))
    }

    /// Las rutas configuradas a los destinos de `destinations`, en ese orden (D15).
    pub fn routes_to(&self, destinations: &[(Ipv4Addr, u8)]) -> Vec<String> {
        destinations
            .iter()
            .flat_map(|d| {
                self.routes
                    .iter()
                    .filter(move |r| r.destination == *d)
                    .map(ConfiguredRoute::text)
            })
            .collect()
    }
}

/// `a.b.c.d/p`, con el prefijo de 0 a 32 solo en decimal sin signo ni ceros a la izquierda: la
/// forma que networkd y NetworkManager leen igual. networkd lo lee con `safe_atou8` en base 0
/// (src/basic/parse-util.c de systemd 257.13): `010` es 8, `+8` es 8 y `08` no se lee.
/// NetworkManager 1.52.1, solo con dígitos y en base 10 (`read_field`,
/// src/libnm-core-impl/nm-keyfile.c): `010` es 10, `08` es 8 y con `+8` descarta la dirección o la
/// ruta (VMs `nd` y `nm`, 25-11-2026). Con otra forma, `None`.
pub(crate) fn ipv4_prefix(text: &str) -> Option<(Ipv4Addr, u8)> {
    let (address, prefix) = text.split_once('/')?;
    if !plain_decimal(prefix) {
        return None;
    }
    let prefix: u8 = prefix.parse().ok().filter(|p| *p <= 32)?;
    Some((address.parse().ok()?, prefix))
}

/// Un número en decimal sin signo ni ceros a la izquierda: la forma que networkd y NetworkManager
/// leen igual (`ipv4_prefix`).
pub(crate) fn plain_decimal(text: &str) -> bool {
    text == "0"
        || !text.starts_with('0') && !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}

/// El destino de una ruta, `a.b.c.d/p` (`ipv4_prefix`), como lo instalan networkd y
/// NetworkManager: con los bits de host a cero. networkd los quita al leer `Destination=`
/// (`in_addr_mask` en `config_parse_route_destination`, src/network/networkd-route.c de systemd
/// 257.13), y NetworkManager 1.52.1 al pasar la `routeN` a ruta (`_init_from_connection_ip`,
/// src/core/nm-l3-config-data.c); los dos sin avisar (VMs `nd` y `nm`, 25-11-2026).
pub(crate) fn route_destination(text: &str) -> Option<(Ipv4Addr, u8)> {
    let (address, prefix) = ipv4_prefix(text)?;
    let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
    Some((Ipv4Addr::from(u32::from(address) & mask), prefix))
}

/// Si `text` es una dirección IPv4 con un prefijo que `route_destination` no lee y que el gestor
/// lee como 0 (`reads_zero`, con su gramática): una ruta por defecto.
pub(crate) fn zero_prefix(text: &str, reads_zero: impl Fn(&str) -> bool) -> bool {
    route_destination(text).is_none()
        && text.split_once('/').is_some_and(|(address, prefix)| {
            address.parse::<Ipv4Addr>().is_ok() && reads_zero(prefix)
        })
}

/// Un booleano de systemd o de GKeyFile.
pub(crate) fn boolean(text: &str) -> Option<bool> {
    match text.to_ascii_lowercase().as_str() {
        "1" | "yes" | "y" | "true" | "t" | "on" => Some(true),
        "0" | "no" | "n" | "false" | "f" | "off" => Some(false),
        _ => None,
    }
}

/// Lo efectivo de la interfaz `name`, como se registra en `ARM` y se compara al revertir (plan de
/// P3, §2.8): sus
/// direcciones, sus rutas por defecto, sus rutas a `destinations`, y sus DNS y dominios si
/// resolved los da.
pub fn link_record(effective: &Effective, name: &str, destinations: &[Destination]) -> LinkRecord {
    let link = effective.links.get(name);
    let mine = || effective.routes.iter().filter(|r| r.device == name);
    let mut record = LinkRecord {
        addresses: link
            .map(|l| {
                l.addresses
                    .iter()
                    .map(|a| AddressRecord {
                        address: a.address,
                        prefix: a.prefix,
                        dynamic: a.dynamic,
                    })
                    .collect()
            })
            .unwrap_or_default(),
        default_routes: mine()
            .filter(|r| r.destination.is_none())
            .map(|r| DefaultRoute {
                gateway: r.gateway,
                protocol: r.protocol.clone(),
            })
            .collect(),
        routes: mine()
            .filter_map(|r| {
                let (address, prefix) = r.destination?;
                let destination = Destination { address, prefix };
                destinations.contains(&destination).then_some(RouteRecord {
                    destination,
                    gateway: r.gateway,
                    metric: r.metric,
                })
            })
            .collect(),
        dns: link.and_then(|l| l.dns.clone()),
        domains: link.and_then(|l| l.domains.clone()),
    };
    record.addresses.sort();
    record.default_routes.sort();
    record.routes.sort();
    record
}
