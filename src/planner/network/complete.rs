//! La sección `network` de las ediciones de red de la TUI (plan de P3, §2.11, decisiones 2 y 3).
//! Por interfaz: su `id`, y cada grupo que el usuario tocó completado con lo editado, lo adoptado,
//! lo último aplicado y, si no, lo configurado. Lo que sale de lo configurado queda anotado
//! (`Completed`) para que el planner lo compruebe con su propia lectura: entre las dos lecturas
//! otro escritor puede cambiarlo, y entonces no se puede escribir lo leído aquí. Solo lee.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use super::view::bound_id;
use super::{configured, configured_value, context};
use crate::adapters::network::{Configured, NetKey, route_text};
use crate::adapters::{Effects, FieldId};
use crate::fsops::Root;
use crate::inventory::NetworkState;
use crate::model::NetworkBackend;
use crate::model::recipe::{
    Dhcp, Dns, DnsMethod, Expectation, Interface, Ipv4, Ipv4Method, Match, Network, Route,
    is_interface_id, parse_address, parse_destination, parse_domain, parse_host,
};
use crate::state::{Managed, Value};

/// Lo que el usuario cambió en una interfaz en la TUI, por su nombre (plan de P3, §2.11): los
/// valores, en los términos de `Value` del plan, y lo que decidió sobre la deriva.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkEdit {
    pub interface: String,
    /// Las hojas cambiadas, salvo `match.name` y `routes`.
    #[serde(default)]
    pub set: Vec<(NetKey, Value)>,
    /// Rutas añadidas o cambiadas, `DESTINO via PASARELA[ metric N]`: las gestionadas a otros
    /// destinos siguen declaradas.
    #[serde(default)]
    pub routes: Vec<String>,
    /// Hojas con la deriva resuelta tomando lo configurado (`Adopt current`).
    #[serde(default)]
    pub adopt: Vec<NetKey>,
    /// Hojas con la deriva resuelta con lo deseado (`Overwrite`).
    #[serde(default)]
    pub overwrite: Vec<NetKey>,
    /// Destinos de `routes` (`a.b.c.d/p`) con la deriva resuelta tomando su ruta configurada.
    #[serde(default)]
    pub routes_adopt: Vec<String>,
    /// Destinos de `routes` con la deriva resuelta con lo deseado.
    #[serde(default)]
    pub routes_overwrite: Vec<String>,
}

/// De una interfaz editada: lo que salió de lo configurado, que el planner compara con su lectura
/// (plan de P3, §2.11), y los destinos de `routes` con la deriva decidida (decisión 4).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Completed {
    pub configured: Vec<NetKey>,
    pub configured_routes: Vec<(Ipv4Addr, u8)>,
    pub decided_routes: Vec<(Ipv4Addr, u8)>,
}

/// La sección `network` de unas ediciones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub network: Network,
    /// Por `id`.
    pub completed: BTreeMap<String, Completed>,
    /// Los campos con la deriva resuelta, con el `id` de su interfaz.
    pub resolve: Vec<FieldId>,
}

/// De dónde salió el valor de una hoja.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    Edited,
    Adopted,
    Managed,
    Configured,
}

const IPV4: [NetKey; 5] = [
    NetKey::Ipv4Method,
    NetKey::Ipv4Addresses,
    NetKey::Ipv4Gateway,
    NetKey::AcceptDefaultRoute,
    NetKey::UseDns,
];
const DNS: [NetKey; 3] = [NetKey::DnsMethod, NetKey::DnsServers, NetKey::DnsSearch];

/// La sección `network` de `edits`, con `index` como lo gestionado (`None`: el estado no se puede
/// leer, sin root; el plan es informativo). Err: por qué no se puede editar así, con la interfaz.
pub fn section(
    root: &Root,
    effects: &dyn Effects,
    index: Option<&Managed>,
    edits: &[NetworkEdit],
) -> Result<Section, String> {
    let state = effects
        .network()
        .map_err(|e| format!("the network interfaces cannot be listed: {e}"))?;
    let mut out = Section {
        network: Network::default(),
        completed: BTreeMap::new(),
        resolve: Vec::new(),
    };
    let mut interfaces = Vec::new();
    for (k, edit) in edits.iter().enumerate() {
        if edits[..k].iter().any(|e| e.interface == edit.interface) {
            return Err(format!(
                "network interface {}: it is edited twice",
                edit.interface
            ));
        }
        let (interface, completed, resolve) = interface(root, &state, index, edit)
            .map_err(|why| format!("network interface {}: {why}", edit.interface))?;
        out.completed.insert(interface.id.clone(), completed);
        out.resolve.extend(resolve);
        interfaces.push(interface);
    }
    out.network.interfaces = Some(interfaces);
    Ok(out)
}

/// El `id` de la interfaz `name` (decisión 3): el que el índice ata a ella o, si no hay, su nombre
/// si tiene la forma de un `id` y ningún campo del índice lo usa.
fn id_of(index: Option<&Managed>, name: &str) -> Option<String> {
    if let Some(id) = index.and_then(|i| bound_id(i, name)) {
        return Some(id);
    }
    let taken = index.is_some_and(|i| {
        i.fields.keys().any(
            |path| matches!(FieldId::parse(path), Some(FieldId::Network { id, .. }) if id == name),
        )
    });
    (is_interface_id(name) && !taken).then(|| name.to_owned())
}

/// Un destino `a.b.c.d/p` de las decisiones sobre `routes`.
fn destination(text: &str) -> Result<(Ipv4Addr, u8), String> {
    parse_destination(text)
        .map(|d| (d.network, d.prefix))
        .ok_or_else(|| format!("{text:?} is not a route destination such as 10.0.0.0/8"))
}

/// Una ruta `DESTINO via PASARELA[ metric N]`, con la forma que admite la receta. También
/// comprueba cada ruta que se escribe en la TUI (`app::accepts_network`).
pub(crate) fn route(text: &str) -> Result<Route, String> {
    let wrong = || format!("{text:?} is not a route such as 10.0.0.0/8 via 192.0.2.1 metric 100");
    let parts: Vec<&str> = text.split_whitespace().collect();
    let (dest, via, metric) = match parts.as_slice() {
        [dest, "via", via] => (dest, via, None),
        [dest, "via", via, "metric", m] => {
            // Solo dígitos: `u32::from_str` también acepta un `+` delante.
            if m.is_empty() || !m.bytes().all(|b| b.is_ascii_digit()) {
                return Err(wrong());
            }
            (dest, via, Some(m.parse::<u32>().map_err(|_| wrong())?))
        }
        _ => return Err(wrong()),
    };
    Ok(Route {
        destination: parse_destination(dest).ok_or_else(wrong)?,
        via: parse_address(via).ok_or_else(wrong)?,
        metric,
    })
}

/// Las rechazadas antes de leer nada: una hoja editada y adoptada a la vez, un destino
/// editado y adoptado, o campos que no se editan así.
fn check_request(edit: &NetworkEdit) -> Result<(), String> {
    for (key, _) in &edit.set {
        if matches!(key, NetKey::MatchName | NetKey::Routes) {
            return Err(format!("{key} is not edited as a value"));
        }
        if edit.adopt.contains(key) {
            return Err(format!("{key} is both edited and adopted"));
        }
    }
    if let Some(key) = edit
        .adopt
        .iter()
        .chain(&edit.overwrite)
        .find(|k| matches!(k, NetKey::MatchName | NetKey::Routes))
    {
        return Err(format!(
            "{key} is not resolved as a value: routes are resolved by destination"
        ));
    }
    let edited: Vec<(Ipv4Addr, u8)> = edit
        .routes
        .iter()
        .map(|r| route(r).map(|r| (r.destination.network, r.destination.prefix)))
        .collect::<Result<_, _>>()?;
    for (k, d) in edited.iter().enumerate() {
        if edited[..k].contains(d) {
            return Err(format!("the route to {}/{} is edited twice", d.0, d.1));
        }
    }
    for d in &edit.routes_adopt {
        if edited.contains(&destination(d)?) {
            return Err(format!("the route to {d} is both edited and adopted"));
        }
    }
    Ok(())
}

fn interface(
    root: &Root,
    state: &NetworkState,
    index: Option<&Managed>,
    edit: &NetworkEdit,
) -> Result<(Interface, Completed, Vec<FieldId>), String> {
    check_request(edit)?;
    let name = edit.interface.as_str();
    let id = id_of(index, name).ok_or_else(|| {
        "DebTune has no id for it (its name is not an id, or another interface already uses it): \
         edit it with a recipe and debtune apply"
            .to_owned()
    })?;
    let mut interface = Interface {
        id: id.clone(),
        matches: Match {
            name: name.to_owned(),
        },
        backend: None,
        ipv4: None,
        dns: None,
        routes: None,
    };
    if let Some(cause) = context(&Network::default(), &interface, state) {
        return Err(cause.message);
    }
    let found =
        configured(root, None, &interface, state, &mut Vec::new()).map_err(|c| c.message)?;
    let c = &found.configured;
    let backend = found.backend;
    let mut search_left = false;
    let managed = |key: NetKey| {
        index
            .and_then(|i| i.fields.get(&FieldId::network(&id, key).path()))
            .map(|m| m.value.clone())
    };
    let value_of = |key: NetKey| leaf(edit, c, managed(key), key);
    let touched = |keys: &[NetKey]| {
        keys.iter()
            .any(|k| edit.set.iter().any(|(s, _)| s == k) || edit.adopt.contains(k))
    };
    let mut completed = Completed::default();
    let mut mark = |key: NetKey, source: Source| {
        if matches!(source, Source::Adopted | Source::Configured) {
            completed.configured.push(key);
        }
    };
    if touched(&IPV4) {
        let (method, source) = value_of(NetKey::Ipv4Method)?
            .ok_or("ipv4.method is not configured: choose dhcp or static")?;
        mark(NetKey::Ipv4Method, source);
        let (method, forbidden) = match text(&method, NetKey::Ipv4Method)?.as_str() {
            "dhcp" => (
                Ipv4Method::Dhcp,
                (
                    [NetKey::Ipv4Addresses, NetKey::Ipv4Gateway],
                    "ipv4.method dhcp",
                ),
            ),
            "static" => (
                Ipv4Method::Static,
                (
                    [NetKey::AcceptDefaultRoute, NetKey::UseDns],
                    "ipv4.method static",
                ),
            ),
            other => return Err(format!("{other:?} is not an ipv4.method: dhcp or static")),
        };
        forbids(edit, &forbidden.0, forbidden.1)?;
        let mut v4 = Ipv4 {
            method,
            addresses: None,
            gateway: None,
            dhcp: None,
        };
        match method {
            Ipv4Method::Static => {
                let (addresses, source) = value_of(NetKey::Ipv4Addresses)?
                    .ok_or("ipv4.addresses is not configured: set the addresses")?;
                mark(NetKey::Ipv4Addresses, source);
                v4.addresses = Some(
                    list(&addresses, NetKey::Ipv4Addresses)?
                        .iter()
                        .map(|a| parse_host(a).ok_or_else(|| invalid(a, NetKey::Ipv4Addresses)))
                        .collect::<Result<_, _>>()?,
                );
                if let Some((gateway, source)) = value_of(NetKey::Ipv4Gateway)? {
                    mark(NetKey::Ipv4Gateway, source);
                    let gateway = text(&gateway, NetKey::Ipv4Gateway)?;
                    v4.gateway = Some(
                        parse_address(&gateway)
                            .ok_or_else(|| invalid(&gateway, NetKey::Ipv4Gateway))?,
                    );
                }
            }
            Ipv4Method::Dhcp => {
                let mut dhcp = Dhcp::default();
                for key in [NetKey::AcceptDefaultRoute, NetKey::UseDns] {
                    let (value, source) =
                        value_of(key)?.ok_or(format!("{key} is not configured"))?;
                    mark(key, source);
                    let Value::Bool(b) = value else {
                        return Err(format!("{key} needs yes or no"));
                    };
                    match key {
                        NetKey::AcceptDefaultRoute => dhcp.accept_default_route = Some(b),
                        _ => dhcp.use_dns = Some(b),
                    }
                }
                v4.dhcp = Some(dhcp);
            }
        }
        interface.ipv4 = Some(v4);
    }
    if touched(&DNS) {
        let (method, source) =
            value_of(NetKey::DnsMethod)?.ok_or("dns.method is not configured")?;
        mark(NetKey::DnsMethod, source);
        let method = match text(&method, NetKey::DnsMethod)?.as_str() {
            "inherit" => DnsMethod::Inherit,
            "static" => DnsMethod::Static,
            other => return Err(format!("{other:?} is not a dns.method: inherit or static")),
        };
        if method == DnsMethod::Inherit {
            forbids(edit, &[NetKey::DnsServers], "dns.method inherit")?;
        }
        let mut dns = Dns {
            method,
            servers: None,
            search: None,
        };
        if method == DnsMethod::Static {
            let (servers, source) = value_of(NetKey::DnsServers)?
                .ok_or("dns.servers is not configured: set the servers")?;
            mark(NetKey::DnsServers, source);
            dns.servers = Some(
                list(&servers, NetKey::DnsServers)?
                    .iter()
                    .map(|s| parse_address(s).ok_or_else(|| invalid(s, NetKey::DnsServers)))
                    .collect::<Result<_, _>>()?,
            );
        }
        // Una búsqueda que solo sale de lo configurado y que el lector no lee (un `Problem`) no se
        // completa: queda sin gestionar y su fichero, como está; los lectores de networkd y de
        // keyfiles ya dejan en `after.search` lo que resolved busca. Una vacía tampoco se
        // completa: nada que gestionar.
        let only_configured = matches!(
            backend,
            NetworkBackend::SystemdNetworkd | NetworkBackend::NetworkManager
        ) && !touched(&[NetKey::DnsSearch])
            && managed(NetKey::DnsSearch).is_none();
        let search = match value_of(NetKey::DnsSearch) {
            Err(_) if only_configured => {
                search_left = true;
                None
            }
            other => other?,
        };
        match search {
            Some((Value::List(names), Source::Configured)) if names.is_empty() => {}
            Some((search, source)) => {
                mark(NetKey::DnsSearch, source);
                dns.search = Some(
                    list(&search, NetKey::DnsSearch)?
                        .iter()
                        .map(|d| parse_domain(d).ok_or_else(|| invalid(d, NetKey::DnsSearch)))
                        .collect::<Result<_, _>>()?,
                );
            }
            None => {}
        }
        interface.dns = Some(dns);
    }
    let mut decided = Vec::new();
    for d in edit.routes_adopt.iter().chain(&edit.routes_overwrite) {
        let d = destination(d)?;
        if !decided.contains(&d) {
            decided.push(d);
        }
    }
    let routes_touched = !edit.routes.is_empty() || !decided.is_empty();
    if routes_touched {
        interface.routes = Some(routes(edit, c, managed(NetKey::Routes), &mut completed)?);
    }
    completed.decided_routes = decided;
    let mut resolve: Vec<FieldId> = edit
        .adopt
        .iter()
        .chain(&edit.overwrite)
        .map(|k| FieldId::network(&id, *k))
        .collect();
    if !completed.decided_routes.is_empty() {
        resolve.push(FieldId::network(&id, NetKey::Routes));
    }
    resolve.dedup();
    // Lo que se dejó sin completar vale con el gestor que se leyó: el plan lo exige, por si cambia
    // antes de leerlo (revisión).
    if search_left {
        interface.backend = Some(Expectation::Backend(backend));
    }
    Ok((interface, completed, resolve))
}

/// El valor de una hoja y de dónde sale, en este orden: lo editado, lo adoptado (lo configurado),
/// lo último aplicado si se gestiona y lo configurado. Una que no se puede leer bloquea.
fn leaf(
    edit: &NetworkEdit,
    c: &Configured,
    managed: Option<Option<Value>>,
    key: NetKey,
) -> Result<Option<(Value, Source)>, String> {
    if let Some((_, v)) = edit.set.iter().find(|(k, _)| *k == key) {
        return Ok(Some((v.clone(), Source::Edited)));
    }
    let none = Value::List(Vec::new());
    let read = || match c.problem(key) {
        Some(p) => Err(format!(
            "{key} cannot be read from its configuration: {}",
            p.message
        )),
        None => Ok(configured_value(c, key, &none)),
    };
    if edit.adopt.contains(&key) {
        let value = read()?.ok_or(format!(
            "{key} is not configured: there is nothing to adopt"
        ))?;
        return Ok(Some((value, Source::Adopted)));
    }
    match managed {
        Some(Some(value)) => Ok(Some((value, Source::Managed))),
        Some(None) => Err(format!(
            "{key} is managed but its last applied value is unknown: edit it here, or apply a \
             recipe that declares it with debtune apply"
        )),
        None => Ok(read()?.map(|v| (v, Source::Configured))),
    }
}

/// `routes`: las gestionadas con su último valor, las editadas en su lugar y las adoptadas, que
/// tienen que ser exactamente una ruta configurada a su destino que la receta pueda declarar
/// (plan de P3, §2.11).
fn routes(
    edit: &NetworkEdit,
    c: &Configured,
    managed: Option<Option<Value>>,
    completed: &mut Completed,
) -> Result<Vec<Route>, String> {
    let mut out: Vec<Route> = Vec::new();
    let mut put = |r: Route| match out.iter_mut().find(|o| o.destination == r.destination) {
        Some(o) => *o = r,
        None => out.push(r),
    };
    match managed {
        Some(Some(Value::List(items))) => {
            for item in items {
                put(route(&item)?);
            }
        }
        Some(None) => {
            return Err(
                "routes are managed but their last applied value is unknown: apply a recipe that \
                 declares them with debtune apply"
                    .to_owned(),
            );
        }
        Some(Some(other)) => {
            return Err(format!(
                "routes are managed with a value of the wrong type ({other:?}): the state in \
                 /var/lib/debtune is damaged"
            ));
        }
        None => {}
    }
    for text in &edit.routes {
        put(route(text)?);
    }
    for text in &edit.routes_adopt {
        let d = destination(text)?;
        if let Some(p) = c.problem(NetKey::Routes) {
            return Err(format!(
                "routes cannot be read from its configuration: {}",
                p.message
            ));
        }
        let to: Vec<_> = c.routes.iter().filter(|r| r.destination == d).collect();
        let configured = match to.as_slice() {
            [one] if one.via.is_some() && !one.extra => one,
            [] => return Err(format!("there is no route to {text} to adopt")),
            [_] => {
                return Err(format!(
                    "the route to {text} cannot be adopted: a recipe cannot declare it"
                ));
            }
            _ => {
                return Err(format!(
                    "the route to {text} cannot be adopted: it is configured more than once"
                ));
            }
        };
        put(route(&route_text(
            configured.destination,
            configured.via,
            configured.metric,
        ))?);
        completed.configured_routes.push(d);
    }
    Ok(out)
}

/// Una hoja que el método elegido prohíbe no se edita ni se adopta: se descartaría sin decirlo, o
/// su deriva se daría por resuelta sin sobrescribirla. Dejar de gestionarla es del planner, y su
/// deriva solo se resuelve sobrescribiendo.
fn forbids(edit: &NetworkEdit, keys: &[NetKey], method: &str) -> Result<(), String> {
    for key in keys {
        if edit.set.iter().any(|(k, _)| k == key) {
            return Err(format!("{key} cannot be set with {method}"));
        }
        if edit.adopt.contains(key) {
            return Err(format!(
                "{key} cannot be adopted with {method}: overwrite it to stop managing it"
            ));
        }
    }
    Ok(())
}

fn text(value: &Value, key: NetKey) -> Result<String, String> {
    match value {
        Value::Text(t) => Ok(t.clone()),
        _ => Err(format!("{key} needs a text value")),
    }
}

fn list(value: &Value, key: NetKey) -> Result<Vec<String>, String> {
    match value {
        Value::List(items) => Ok(items.clone()),
        _ => Err(format!("{key} needs a list")),
    }
}

fn invalid(value: &str, key: NetKey) -> String {
    format!("{value:?} is not a valid value for {key}")
}

#[cfg(test)]
mod tests {
    use super::{NetworkEdit, id_of, route, section};
    use crate::adapters::Actions;
    use crate::adapters::{FieldId, NetKey};
    use crate::executor::tests::apply_network::{
        LAN_KEYFILE, LAN_KEYFILE_BEFORE, system, system_with,
    };
    use crate::executor::tests::network::{LAN, LAN_BEFORE};
    use crate::model::NetworkBackend;
    use crate::model::recipe::{Expectation, parse_address};
    use crate::state::{Managed, ManagedField, TransactionId, Value};

    fn managed(fields: &[(&str, Option<Value>)]) -> Managed {
        Managed {
            fields: fields
                .iter()
                .map(|(path, value)| {
                    (
                        (*path).to_owned(),
                        ManagedField {
                            value: value.clone(),
                            transaction_id: TransactionId::parse("20261125T120000Z-0a1b").unwrap(),
                        },
                    )
                })
                .collect(),
            ..Managed::default()
        }
    }

    fn edit(name: &str) -> NetworkEdit {
        NetworkEdit {
            interface: name.to_owned(),
            ..NetworkEdit::default()
        }
    }

    /// Decisión 3: el `id` atado, el nombre si es un `id` libre, y si no ninguno.
    #[test]
    fn the_id_is_the_bound_one_or_a_free_name() {
        let name = |n: &str| Some(Value::Text(n.to_owned()));
        let index = managed(&[
            ("network.interfaces.uplink.match.name", name("lan0")),
            ("network.interfaces.wan0.match.name", name("eth9")),
        ]);
        assert_eq!(id_of(Some(&index), "lan0").as_deref(), Some("uplink"));
        assert_eq!(id_of(Some(&index), "eth1").as_deref(), Some("eth1"));
        assert_eq!(
            id_of(Some(&index), "wan0"),
            None,
            "otra interfaz usa ese id"
        );
        assert_eq!(id_of(None, "Eth0"), None, "no es un id");
        assert_eq!(id_of(None, "eth0.5"), None, "no es un id");
        assert_eq!(id_of(None, "eth0").as_deref(), Some("eth0"));
    }

    /// Las rutas, con la forma de la receta: prefijo y métrica solo en decimal.
    #[test]
    fn a_route_is_read_as_a_recipe_reads_it() {
        assert!(route("10.0.0.0/8 via 192.0.2.1 metric 100").is_ok());
        for wrong in [
            "10.0.0.0/+8 via 192.0.2.1",
            "10.0.0.0/08 via 192.0.2.1",
            "10.1.0.0/8 via 192.0.2.1",
            "10.0.0.0/8 via 192.0.2.1 metric +1",
            "10.0.0.0/8 via 0.0.0.0",
            "10.0.0.0/8 192.0.2.1",
        ] {
            assert!(route(wrong).is_err(), "{wrong}");
        }
    }

    fn refused(
        t: &crate::fsops::tests::TempRoot,
        sys: &crate::executor::tests::Sys,
        index: Option<&Managed>,
        e: NetworkEdit,
    ) -> String {
        match section(&t.root(), sys.effects(), index, &[e]) {
            Ok(s) => panic!("se armó: {:#?}", s.network),
            Err(why) => why,
        }
    }

    /// Solo se adopta exactamente una ruta configurada que la receta pueda declarar.
    #[test]
    fn only_one_declarable_route_is_adopted() {
        let (t, sys) = system("complete-route-adopt");
        let adopt = || NetworkEdit {
            routes_adopt: vec!["10.0.0.0/8".to_owned()],
            ..edit("lan0")
        };
        let cases = [
            ("", "there is no route to 10.0.0.0/8 to adopt"),
            (
                "\n[Route]\nDestination=10.0.0.0/8\n",
                "a recipe cannot declare it",
            ),
            (
                "\n[Route]\nDestination=10.0.0.0/8\nGateway=198.51.100.254\nTable=10\n",
                "a recipe cannot declare it",
            ),
            (
                "\n[Route]\nDestination=10.0.0.0/8\nGateway=198.51.100.254\n\n[Route]\n\
                 Destination=10.0.0.0/8\nGateway=198.51.100.254\n",
                "it is configured more than once",
            ),
        ];
        for (routes, expected) in cases {
            t.write(
                LAN.trim_start_matches('/'),
                format!("{LAN_BEFORE}{routes}").as_bytes(),
                0o644,
            );
            let why = refused(&t, &sys, None, adopt());
            assert!(why.contains(expected), "{routes:?}: {why}");
        }
        t.write(
            LAN.trim_start_matches('/'),
            format!("{LAN_BEFORE}\n[Route]\nDestination=10.0.0.0/8\nGateway=198.51.100.254\n")
                .as_bytes(),
            0o644,
        );
        let s = section(&t.root(), sys.effects(), None, &[adopt()]).unwrap();
        assert_eq!(
            s.completed["lan0"].configured_routes,
            [("10.0.0.0".parse().unwrap(), 8)]
        );
        assert_eq!(s.resolve, [FieldId::network("lan0", NetKey::Routes)]);
    }

    /// Editar solo los servidores DNS no completa una búsqueda configurada que el lector no lee (un
    /// `Problem`: un dominio de encaminamiento, uno que no es un nombre simple), con networkd o
    /// NetworkManager: queda sin gestionar, y su fichero como está. Adoptada, sí bloquea.
    #[test]
    fn a_configured_search_that_cannot_be_declared_is_not_completed() {
        let networkd = system("complete-search");
        let nm = system_with("complete-search-nm", true);
        let servers = || NetworkEdit {
            set: vec![
                (NetKey::DnsMethod, Value::Text("static".to_owned())),
                (NetKey::DnsServers, Value::List(vec!["9.9.9.9".to_owned()])),
            ],
            ..edit("lan0")
        };
        for (domains, backend) in [
            (
                "Domains=~lab.example Lab.example ok.example\n",
                NetworkBackend::SystemdNetworkd,
            ),
            ("Domains=a_b.example\n", NetworkBackend::SystemdNetworkd),
            (
                "dns-search=~lab.example;Lab.example;ok.example;\n",
                NetworkBackend::NetworkManager,
            ),
            ("dns-search=a_b.example;\n", NetworkBackend::NetworkManager),
            // Una lista que resolved rechaza entera.
            (
                "dns-search=~.x;y.example;\n",
                NetworkBackend::NetworkManager,
            ),
        ] {
            let ((t, sys), file, before, mode) = if backend == NetworkBackend::NetworkManager {
                (&nm, LAN_KEYFILE, LAN_KEYFILE_BEFORE, 0o600)
            } else {
                (&networkd, LAN, LAN_BEFORE, 0o644)
            };
            t.write(
                file.trim_start_matches('/'),
                format!("{before}{domains}").as_bytes(),
                mode,
            );
            let s = section(&t.root(), sys.effects(), None, &[servers()])
                .unwrap_or_else(|why| panic!("{domains}: {why}"));
            let interface = &s.network.interfaces.as_ref().unwrap()[0];
            let dns = interface.dns.as_ref().unwrap();
            assert_eq!(dns.search, None, "{domains}");
            // Fijado: si el gestor cambia antes del plan, el plan se bloquea.
            assert_eq!(
                interface.backend,
                Some(Expectation::Backend(backend)),
                "{domains}"
            );
            assert_eq!(
                dns.servers.as_deref(),
                Some(&[parse_address("9.9.9.9").unwrap()][..]),
                "{domains}"
            );
            let why = refused(
                t,
                sys,
                None,
                NetworkEdit {
                    adopt: vec![NetKey::DnsSearch],
                    ..servers()
                },
            );
            assert!(why.contains("dns.search"), "{domains}: {why}");
        }
    }

    /// Una hoja ilegible bloquea: gestionada con su valor desconocido, o con un `Problem` en lo
    /// configurado cuando hace falta para completar su grupo.
    #[test]
    fn an_unreadable_leaf_is_refused() {
        let (t, sys) = system("complete-unreadable");
        let gateway = || NetworkEdit {
            set: vec![(NetKey::Ipv4Gateway, Value::Text("198.51.100.1".to_owned()))],
            ..edit("lan0")
        };
        let index = managed(&[
            (
                "network.interfaces.lan.match.name",
                Some(Value::Text("lan0".to_owned())),
            ),
            ("network.interfaces.lan.ipv4.addresses", None),
        ]);
        let why = refused(&t, &sys, Some(&index), gateway());
        assert!(
            why.starts_with(
                "network interface lan0: ipv4.addresses is managed but its last applied value \
                 is unknown"
            ),
            "{why}"
        );
        t.write(
            LAN.trim_start_matches('/'),
            b"[Match]\nName=lan0\n\n[Network]\nAddress=garbage\n",
            0o644,
        );
        let why = refused(&t, &sys, None, gateway());
        // El lector la cuenta también para `ipv4.method`, la primera hoja del grupo.
        assert!(
            why.contains("cannot be read from its configuration: [Network] Address=garbage"),
            "{why}"
        );
        // Campos que no se editan como valor.
        let why = refused(
            &t,
            &sys,
            None,
            NetworkEdit {
                set: vec![(NetKey::Routes, Value::List(Vec::new()))],
                ..edit("lan0")
            },
        );
        assert!(why.contains("routes is not edited as a value"), "{why}");
        // Una ruta editada dos veces al mismo destino no se queda con la última sin decirlo.
        let why = refused(
            &t,
            &sys,
            None,
            NetworkEdit {
                routes: vec![
                    "10.0.0.0/8 via 198.51.100.254".to_owned(),
                    "10.0.0.0/8 via 198.51.100.253".to_owned(),
                ],
                ..edit("lan0")
            },
        );
        assert!(
            why.contains("the route to 10.0.0.0/8 is edited twice"),
            "{why}"
        );
    }
}
