//! `network` de la receta (plan de P3, §2.7; 03 C1 y C2; decisión D2): interfaces Ethernet con
//! IPv4 por DHCP o estática, DNS y rutas estáticas.
//!
//! La forma de cada valor se comprueba al leerlo, así que su error lleva la ruta y la posición del
//! campo; las reglas entre campos (`check`) van después, también con su ruta. Lo que depende del
//! sistema objetivo (que la interfaz exista, su owner, la ruta por defecto de las demás) es del
//! plan.

use std::collections::HashMap;
use std::fmt;
use std::hash::Hash;
use std::net::Ipv4Addr;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer};

use super::present;
use super::values::shown;
use super::yaml::Segment;
use crate::model::NetworkBackend;

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    #[serde(default, deserialize_with = "expectation")]
    pub backend: Option<Expectation>,
    #[serde(default, deserialize_with = "present")]
    pub interfaces: Option<Vec<Interface>>,
}

/// `backend` (DA-09): `detect` no exige nada; un gestor es la expectativa de que sea el owner
/// detectado de cada interfaz. No es una orden de migrar (02 §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expectation {
    Detect,
    Backend(NetworkBackend),
}

impl Expectation {
    /// La expectativa de una interfaz: la suya, si la declara, y si no la global.
    pub fn of(network: &Network, interface: &Interface) -> Option<Expectation> {
        interface.backend.or(network.backend)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Interface {
    #[serde(deserialize_with = "interface_id")]
    pub id: String,
    #[serde(rename = "match")]
    pub matches: Match,
    #[serde(default, deserialize_with = "expectation")]
    pub backend: Option<Expectation>,
    #[serde(default, deserialize_with = "present")]
    pub ipv4: Option<Ipv4>,
    #[serde(default, deserialize_with = "present")]
    pub dns: Option<Dns>,
    #[serde(default, deserialize_with = "present")]
    pub routes: Option<Vec<Route>>,
}

/// Con qué interfaz del sistema casa; en P3, solo por nombre.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Match {
    #[serde(deserialize_with = "interface_name")]
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ipv4 {
    #[serde(deserialize_with = "ipv4_method")]
    pub method: Ipv4Method,
    #[serde(default, deserialize_with = "present")]
    pub addresses: Option<Vec<HostAddress>>,
    #[serde(default, deserialize_with = "present")]
    pub gateway: Option<Address>,
    #[serde(default, deserialize_with = "present")]
    pub dhcp: Option<Dhcp>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ipv4Method {
    Dhcp,
    Static,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dhcp {
    #[serde(default, deserialize_with = "present")]
    pub accept_default_route: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    pub use_dns: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dns {
    #[serde(deserialize_with = "dns_method")]
    pub method: DnsMethod,
    #[serde(default, deserialize_with = "present")]
    pub servers: Option<Vec<Address>>,
    #[serde(default, deserialize_with = "present")]
    pub search: Option<Vec<Domain>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsMethod {
    Inherit,
    Static,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub destination: Destination,
    pub via: Address,
    #[serde(default, deserialize_with = "present")]
    pub metric: Option<u32>,
}

/// Una dirección IPv4 de una máquina: ni `0.0.0.0`, ni multidifusión, ni `255.255.255.255`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Address(pub Ipv4Addr);

/// Una dirección IPv4 de la interfaz con su prefijo (`192.0.2.10/24`), de 1 a 32. Además de lo
/// de `Address`, no es de loopback y, con un prefijo de hasta /30, no es la de red ni la de
/// difusión.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostAddress {
    pub address: Ipv4Addr,
    pub prefix: u8,
}

/// El destino de una ruta (`10.0.0.0/8`): prefijo de 1 a 32 y sin bits de host. El 0 no: la
/// ruta por defecto es la de `gateway`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Destination {
    pub network: Ipv4Addr,
    pub prefix: u8,
}

/// Un dominio de búsqueda: etiquetas RFC 1123 de 1 a 63 caracteres separadas por `.`, hasta 253,
/// sin `.` final ni `~` (dominios de enrutado, que P3 no gestiona).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Domain(pub String);

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl fmt::Display for HostAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix)
    }
}

impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

impl HostAddress {
    /// Si `address` es otra máquina de la red de esta dirección: está en ella, no es esta y, con
    /// un prefijo de hasta /30, no es la de red ni la de difusión. En un /31 las dos son
    /// de máquina (RFC 3021).
    pub fn has_neighbour(&self, address: Ipv4Addr) -> bool {
        let mask = mask(self.prefix);
        let host = u32::from(address) & !mask;
        u32::from(address) & mask == u32::from(self.address) & mask
            && address != self.address
            && !(self.prefix <= 30 && (host == 0 || host == !mask))
    }
}

/// La máscara de un prefijo de 0 a 32.
fn mask(prefix: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0)
}

/// Una dirección de máquina: ni `0.0.0.0`, ni multidifusión, ni `255.255.255.255`.
fn is_address(a: Ipv4Addr) -> bool {
    !a.is_unspecified() && !a.is_multicast() && !a.is_broadcast()
}

pub(crate) fn parse_address(s: &str) -> Option<Address> {
    s.parse().ok().filter(|a| is_address(*a)).map(Address)
}

/// `dirección/prefijo` con el prefijo en decimal de 1 a 32, sin ceros a la izquierda.
fn split_prefix(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (address, prefix) = s.split_once('/')?;
    // Solo dígitos: `u8::from_str` también acepta un `+` delante.
    let digits = !prefix.is_empty() && prefix.bytes().all(|b| b.is_ascii_digit());
    if !digits || (prefix.starts_with('0') && prefix != "0") {
        return None;
    }
    let prefix: u8 = prefix.parse().ok()?;
    Some((address.parse().ok()?, prefix)).filter(|(_, p)| (1..=32).contains(p))
}

pub(crate) fn parse_host(s: &str) -> Option<HostAddress> {
    let (address, prefix) = split_prefix(s)?;
    let host = u32::from(address) & !mask(prefix);
    let edge = prefix <= 30 && (host == 0 || host == !mask(prefix));
    (is_address(address) && !address.is_loopback() && !edge)
        .then_some(HostAddress { address, prefix })
}

pub(crate) fn parse_destination(s: &str) -> Option<Destination> {
    let (network, prefix) = split_prefix(s)?;
    (u32::from(network) & !mask(prefix) == 0).then_some(Destination { network, prefix })
}

pub(crate) fn parse_domain(s: &str) -> Option<Domain> {
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    (s.len() <= 253 && s.split('.').all(label)).then(|| Domain(s.to_owned()))
}

/// Un nombre de localhost (`is_localhost` de systemd 257), en toda caja: networkd no lo admite de
/// búsqueda y resolved lo contesta con este equipo (`resolved-dns-synthesize.c`).
pub(crate) fn is_localhost(domain: &str) -> bool {
    let d = domain.to_ascii_lowercase();
    ["localhost", "localhost.localdomain"].contains(&d.as_str())
        || d.ends_with(".localhost")
        || d.ends_with(".localhost.localdomain")
}

/// `[a-z][a-z0-9-]{0,31}`: sin `.`, para que la ruta del campo no sea ambigua (§2.7).
pub(crate) fn is_interface_id(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=32).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// Un nombre de interfaz que el kernel admite (`dev_valid_name`): de 1 a 15 bytes, sin `/`, `:`
/// ni espacios, y ni `.` ni `..`. Solo ASCII visible.
fn is_interface_name(s: &str) -> bool {
    (1..=15).contains(&s.len())
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_graphic() && b != b'/' && b != b':')
}

/// Un texto que `parse` acepta; si no, el error dice qué se esperaba.
fn parsed<'de, D: Deserializer<'de>, T>(
    d: D,
    parse: fn(&str) -> Option<T>,
    expected: &str,
) -> Result<T, D::Error> {
    let s = String::deserialize(d)?;
    parse(&s).ok_or_else(|| D::Error::custom(format!("{} is not {expected}", shown(&s))))
}

impl<'de> Deserialize<'de> for Address {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        parsed(d, parse_address, "an IPv4 address such as 192.0.2.1")
    }
}

impl<'de> Deserialize<'de> for HostAddress {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        parsed(
            d,
            parse_host,
            "an IPv4 address of this host with its prefix, such as 192.0.2.10/24 (not the \
             network or broadcast address, nor loopback)",
        )
    }
}

impl<'de> Deserialize<'de> for Destination {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        parsed(
            d,
            parse_destination,
            "an IPv4 network such as 10.0.0.0/8 (prefix 1 to 32, no host bits; the default \
             route is set with ipv4.gateway)",
        )
    }
}

impl<'de> Deserialize<'de> for Domain {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        parsed(
            d,
            parse_domain,
            "a search domain such as example.org (letters, digits and hyphens, without a \
             trailing dot or ~)",
        )
    }
}

fn expectation<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Expectation>, D::Error> {
    struct Wire(Expectation);
    impl<'de> Deserialize<'de> for Wire {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            let expected = "detect, systemd-networkd, NetworkManager, ifupdown or netplan";
            parsed(
                d,
                |s| match s {
                    "detect" => Some(Expectation::Detect),
                    _ => NetworkBackend::ALL
                        .iter()
                        .find(|b| b.as_str() == s && **b != NetworkBackend::Unknown)
                        .map(|b| Expectation::Backend(*b)),
                },
                expected,
            )
            .map(Wire)
        }
    }
    Ok(present::<D, Wire>(d)?.map(|w| w.0))
}

fn interface_id<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    parsed(
        d,
        |s| is_interface_id(s).then(|| s.to_owned()),
        "an interface id: a lowercase letter, then up to 31 lowercase letters, digits or hyphens",
    )
}

fn interface_name<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    parsed(
        d,
        |s| is_interface_name(s).then(|| s.to_owned()),
        "an interface name: 1 to 15 visible ASCII characters without / or :",
    )
}

fn ipv4_method<'de, D: Deserializer<'de>>(d: D) -> Result<Ipv4Method, D::Error> {
    parsed(
        d,
        |s| match s {
            "dhcp" => Some(Ipv4Method::Dhcp),
            "static" => Some(Ipv4Method::Static),
            _ => None,
        },
        "dhcp or static",
    )
}

fn dns_method<'de, D: Deserializer<'de>>(d: D) -> Result<DnsMethod, D::Error> {
    parsed(
        d,
        |s| match s {
            "inherit" => Some(DnsMethod::Inherit),
            "static" => Some(DnsMethod::Static),
            _ => None,
        },
        "inherit or static",
    )
}

impl Expectation {
    /// Como se escribe en la receta.
    fn as_str(self) -> &'static str {
        match self {
            Expectation::Detect => "detect",
            Expectation::Backend(b) => b.as_str(),
        }
    }
}

/// `network` como texto que `parse` lee igual (`super::render`): la sección que arma `app` con las
/// ediciones de red de la TUI (plan de P3, §2.11).
pub(super) fn render(network: &Network, out: &mut String) {
    use super::{quoted, quoted_list};
    if *network == Network::default() {
        out.push_str("network: {}\n");
        return;
    }
    out.push_str("network:\n");
    if let Some(backend) = network.backend {
        out.push_str(&format!("  backend: {}\n", quoted(backend.as_str())));
    }
    let Some(interfaces) = &network.interfaces else {
        return;
    };
    if interfaces.is_empty() {
        out.push_str("  interfaces: []\n");
        return;
    }
    out.push_str("  interfaces:\n");
    let texts = |items: Vec<String>| quoted_list(&items);
    for i in interfaces {
        out.push_str(&format!("    - id: {}\n", quoted(&i.id)));
        out.push_str(&format!(
            "      match:\n        name: {}\n",
            quoted(&i.matches.name)
        ));
        if let Some(backend) = i.backend {
            out.push_str(&format!("      backend: {}\n", quoted(backend.as_str())));
        }
        if let Some(v4) = &i.ipv4 {
            let method = match v4.method {
                Ipv4Method::Dhcp => "dhcp",
                Ipv4Method::Static => "static",
            };
            out.push_str(&format!(
                "      ipv4:\n        method: {}\n",
                quoted(method)
            ));
            if let Some(addresses) = &v4.addresses {
                let shown = addresses.iter().map(ToString::to_string).collect();
                out.push_str(&format!("        addresses: {}\n", texts(shown)));
            }
            if let Some(gateway) = &v4.gateway {
                out.push_str(&format!(
                    "        gateway: {}\n",
                    quoted(&gateway.to_string())
                ));
            }
            if let Some(dhcp) = &v4.dhcp {
                if *dhcp == Dhcp::default() {
                    out.push_str("        dhcp: {}\n");
                } else {
                    out.push_str("        dhcp:\n");
                    if let Some(accept) = dhcp.accept_default_route {
                        out.push_str(&format!("          accept_default_route: {accept}\n"));
                    }
                    if let Some(use_dns) = dhcp.use_dns {
                        out.push_str(&format!("          use_dns: {use_dns}\n"));
                    }
                }
            }
        }
        if let Some(dns) = &i.dns {
            let method = match dns.method {
                DnsMethod::Inherit => "inherit",
                DnsMethod::Static => "static",
            };
            out.push_str(&format!("      dns:\n        method: {}\n", quoted(method)));
            if let Some(servers) = &dns.servers {
                let shown = servers.iter().map(ToString::to_string).collect();
                out.push_str(&format!("        servers: {}\n", texts(shown)));
            }
            if let Some(search) = &dns.search {
                let names = search.iter().map(|d| d.0.clone()).collect();
                out.push_str(&format!("        search: {}\n", texts(names)));
            }
        }
        if let Some(routes) = &i.routes {
            if routes.is_empty() {
                out.push_str("      routes: []\n");
            } else {
                out.push_str("      routes:\n");
            }
            for r in routes {
                out.push_str(&format!(
                    "        - destination: {}\n          via: {}\n",
                    quoted(&r.destination.to_string()),
                    quoted(&r.via.to_string())
                ));
                if let Some(metric) = r.metric {
                    out.push_str(&format!("          metric: {metric}\n"));
                }
            }
        }
    }
}

/// Un error de una regla entre campos: la ruta, como pasos, y el mensaje.
pub(super) type Invalid = (Vec<Segment>, String);

/// La ruta `network.interfaces[i]` seguida de `keys`.
fn at(i: usize, keys: &[&str]) -> Vec<Segment> {
    let mut path = vec![
        Segment::Key("network".to_owned()),
        Segment::Key("interfaces".to_owned()),
        Segment::Index(i),
    ];
    path.extend(keys.iter().map(|k| Segment::Key((*k).to_owned())));
    path
}

/// `at(i, keys)` seguida del índice `k`.
fn at_item(i: usize, keys: &[&str], k: usize) -> Vec<Segment> {
    let mut path = at(i, keys);
    path.push(Segment::Index(k));
    path
}

/// El primer elemento que repite uno anterior según `key`: su índice y el del anterior. En
/// tiempo lineal: una receta de hasta `MAX_BYTES` puede tener decenas de miles de interfaces.
fn repeated<'a, T, K: Eq + Hash>(
    items: &'a [T],
    key: impl Fn(&'a T) -> K,
) -> Option<(usize, usize)> {
    let mut seen = HashMap::with_capacity(items.len());
    items
        .iter()
        .enumerate()
        .find_map(|(k, item)| seen.insert(key(item), k).map(|first| (k, first)))
}

/// Las reglas de §2.7 entre campos: listas no vacías y sin repetidos, `id` y `match.name`
/// únicos, lo que exige o prohíbe cada `method`, pasarela y `via` dentro de una red de la
/// interfaz, y como mucho una fuente de ruta por defecto.
pub(super) fn check(network: &Network) -> Result<(), Invalid> {
    let Some(interfaces) = &network.interfaces else {
        return Ok(());
    };
    if interfaces.is_empty() {
        let path = vec![
            Segment::Key("network".to_owned()),
            Segment::Key("interfaces".to_owned()),
        ];
        return Err((
            path,
            "the list is empty: omit it to manage no interface".to_owned(),
        ));
    }
    if let Some((k, first)) = repeated(interfaces, |i| i.id.as_str()) {
        return Err((
            at(k, &["id"]),
            format!(
                "network.interfaces[{first}] already has the id {}",
                interfaces[k].id
            ),
        ));
    }
    if let Some((k, first)) = repeated(interfaces, |i| i.matches.name.as_str()) {
        return Err((
            at(k, &["match", "name"]),
            format!(
                "network.interfaces[{first}] already matches the interface {}",
                interfaces[k].matches.name
            ),
        ));
    }
    for (i, interface) in interfaces.iter().enumerate() {
        if let Some(ipv4) = &interface.ipv4 {
            check_ipv4(i, ipv4)?;
        }
        if let Some(dns) = &interface.dns {
            check_dns(i, dns)?;
        }
        if let Some(routes) = &interface.routes {
            check_routes(i, interface.ipv4.as_ref(), routes)?;
        }
    }
    default_routes(interfaces)
}

fn check_ipv4(i: usize, ipv4: &Ipv4) -> Result<(), Invalid> {
    match ipv4.method {
        Ipv4Method::Static => {
            if ipv4.addresses.is_none() {
                return Err((at(i, &["ipv4"]), "method static needs addresses".to_owned()));
            }
            if ipv4.dhcp.is_some() {
                return Err((
                    at(i, &["ipv4", "dhcp"]),
                    "dhcp settings need method dhcp".to_owned(),
                ));
            }
        }
        Ipv4Method::Dhcp => {
            if ipv4.addresses.is_some() {
                return Err((
                    at(i, &["ipv4", "addresses"]),
                    "addresses need method static: with dhcp the server assigns them".to_owned(),
                ));
            }
            if ipv4.gateway.is_some() {
                return Err((
                    at(i, &["ipv4", "gateway"]),
                    "a gateway needs method static: with dhcp, use dhcp.accept_default_route"
                        .to_owned(),
                ));
            }
        }
    }
    let addresses = ipv4.addresses.as_deref().unwrap_or_default();
    if ipv4.addresses.is_some() && addresses.is_empty() {
        return Err((
            at(i, &["ipv4", "addresses"]),
            "the list is empty: method static needs at least one address".to_owned(),
        ));
    }
    if let Some((k, first)) = repeated(addresses, |a| a.address) {
        return Err((
            at_item(i, &["ipv4", "addresses"], k),
            format!("repeats the address of ipv4.addresses[{first}]"),
        ));
    }
    if let Some(Address(gateway)) = ipv4.gateway {
        if addresses.iter().any(|a| a.address == gateway) {
            return Err((
                at(i, &["ipv4", "gateway"]),
                format!("{gateway} is an address of this interface, not a gateway"),
            ));
        }
        if !addresses.iter().any(|a| a.has_neighbour(gateway)) {
            return Err((
                at(i, &["ipv4", "gateway"]),
                format!(
                    "{gateway} is not a neighbour in a network of ipv4.addresses (nor its network \
                     or broadcast address)"
                ),
            ));
        }
    }
    Ok(())
}

fn check_dns(i: usize, dns: &Dns) -> Result<(), Invalid> {
    match (dns.method, &dns.servers) {
        (DnsMethod::Static, None) => {
            return Err((at(i, &["dns"]), "method static needs servers".to_owned()));
        }
        (DnsMethod::Static, Some(servers)) if servers.is_empty() => {
            return Err((
                at(i, &["dns", "servers"]),
                "the list is empty: method static needs at least one server".to_owned(),
            ));
        }
        (DnsMethod::Inherit, Some(_)) => {
            return Err((
                at(i, &["dns", "servers"]),
                "servers need method static: inherit means no servers of its own".to_owned(),
            ));
        }
        _ => {}
    }
    if let Some((k, first)) = repeated(dns.servers.as_deref().unwrap_or_default(), |s| s.0) {
        return Err((
            at_item(i, &["dns", "servers"], k),
            format!("repeats dns.servers[{first}]"),
        ));
    }
    let search = dns.search.as_deref().unwrap_or_default();
    if let Some(k) = search.iter().position(|d| is_localhost(&d.0)) {
        return Err((
            at_item(i, &["dns", "search"], k),
            format!(
                "{} is a localhost name, which systemd-resolved answers with this host: it is not \
                 a search domain",
                search[k].0
            ),
        ));
    }
    if let Some((k, first)) = repeated(search, |d| d.0.to_ascii_lowercase()) {
        return Err((
            at_item(i, &["dns", "search"], k),
            format!("repeats dns.search[{first}]"),
        ));
    }
    Ok(())
}

fn check_routes(i: usize, ipv4: Option<&Ipv4>, routes: &[Route]) -> Result<(), Invalid> {
    if routes.is_empty() {
        return Err((
            at(i, &["routes"]),
            "the list is empty: omit it to manage no route".to_owned(),
        ));
    }
    if let Some((k, first)) = repeated(routes, |r| r.destination) {
        return Err((
            at_item(i, &["routes"], k),
            format!("repeats the destination of routes[{first}]"),
        ));
    }
    // Con `dhcp`, o sin `ipv4` declarada, las redes de la interfaz no se conocen hasta el plan
    // (§2.7).
    let Some(addresses) = ipv4
        .filter(|v| v.method == Ipv4Method::Static)
        .and_then(|v| v.addresses.as_deref())
    else {
        return Ok(());
    };
    for (k, route) in routes.iter().enumerate() {
        let via = route.via.0;
        if !addresses.iter().any(|a| a.has_neighbour(via))
            || addresses.iter().any(|a| a.address == via)
        {
            let mut path = at_item(i, &["routes"], k);
            path.push(Segment::Key("via".to_owned()));
            return Err((
                path,
                format!(
                    "{via} is not a neighbour in a network of ipv4.addresses (nor its network or \
                     broadcast address)"
                ),
            ));
        }
    }
    Ok(())
}

/// Como mucho una fuente de ruta por defecto entre todas las interfaces (03 C2, §3): un
/// `gateway`, o una interfaz `dhcp` sin `accept_default_route: false` explícito.
fn default_routes(interfaces: &[Interface]) -> Result<(), Invalid> {
    let sources: Vec<usize> = interfaces
        .iter()
        .enumerate()
        .filter(|(_, interface)| {
            interface.ipv4.as_ref().is_some_and(|v| match v.method {
                Ipv4Method::Static => v.gateway.is_some(),
                Ipv4Method::Dhcp => {
                    v.dhcp.as_ref().and_then(|d| d.accept_default_route) != Some(false)
                }
            })
        })
        .map(|(i, _)| i)
        .collect();
    let [_, second, ..] = *sources.as_slice() else {
        return Ok(());
    };
    let named: Vec<String> = sources
        .iter()
        .map(|i| format!("network.interfaces[{i}] ({})", interfaces[*i].id))
        .collect();
    Err((
        at(second, &["ipv4"]),
        format!(
            "{} would each give a default route: declare at most one gateway, and \
             dhcp.accept_default_route: false on every other dhcp interface",
            named.join(", ")
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::{is_interface_id, is_interface_name, parse_destination, parse_domain, parse_host};

    #[test]
    fn host_addresses_are_unicast_with_a_prefix_and_not_the_network_or_broadcast() {
        for ok in [
            "192.0.2.10/24",
            "10.0.0.1/8",
            "192.0.2.0/31",
            "192.0.2.1/32",
            "172.16.0.255/16",
        ] {
            assert!(parse_host(ok).is_some(), "{ok}");
        }
        for bad in [
            "192.0.2.10",
            "192.0.2.0/24",
            "192.0.2.255/24",
            "192.0.2.10/0",
            "192.0.2.10/33",
            "192.0.2.10/024",
            "192.0.2.10/+24",
            "127.0.0.1/8",
            "0.0.0.0/24",
            "224.0.0.1/24",
            "192.0.2.010/24",
            "192.0.2.10/24 ",
        ] {
            assert!(parse_host(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn destinations_have_no_host_bits_and_are_not_the_default_route() {
        for ok in ["10.0.0.0/8", "192.0.2.128/25", "192.0.2.7/32"] {
            assert!(parse_destination(ok).is_some(), "{ok}");
        }
        for bad in ["10.0.0.1/8", "0.0.0.0/0", "10.0.0.0", "10.0.0.0/33"] {
            assert!(parse_destination(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn domains_are_rfc1123_labels() {
        for ok in [
            "example.org",
            "lan",
            "a-b.example",
            &format!("{}.org", "a".repeat(63)),
        ] {
            assert!(parse_domain(ok).is_some(), "{ok}");
        }
        for bad in [
            "",
            "example.org.",
            "~example.org",
            "-a.org",
            "a..org",
            "ex ample.org",
            &format!("{}.org", "a".repeat(64)),
        ] {
            assert!(parse_domain(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn ids_and_interface_names() {
        for ok in ["uplink", "a", "lan-2", &format!("a{}", "b".repeat(31))] {
            assert!(is_interface_id(ok), "{ok}");
        }
        for bad in [
            "",
            "2lan",
            "Uplink",
            "up.link",
            "up_link",
            &format!("a{}", "b".repeat(32)),
        ] {
            assert!(!is_interface_id(bad), "{bad}");
        }
        for ok in ["ens3", "end0", "enp1s0", "wlan0", "eth0.100", "a-b_c"] {
            assert!(is_interface_name(ok), "{ok}");
        }
        for bad in [
            "",
            ".",
            "..",
            "eth/0",
            "eth:0",
            "eth 0",
            "abcdefghijklmnop",
            "ñu",
        ] {
            assert!(!is_interface_name(bad), "{bad}");
        }
    }
}
