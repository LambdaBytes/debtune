//! El editor del keyfile de un perfil de NetworkManager (plan de P3, §2.9): escribe en `[ipv4]`
//! las claves de los campos que cambian y deja lo demás byte a byte (comentarios, orden, grupos y
//! claves ajenas, IPv6, claves con locale).
//!
//! La sintaxis es la de GKeyFile, como en `keyfile`: sin continuaciones, una clave repetida vale lo
//! último y los grupos con el mismo nombre se juntan. Lo que escribe se comprueba fuera: lo leído
//! del resultado tiene que dar lo deseado (`planner`).

use std::net::Ipv4Addr;

use super::keyfile::{MAX_INDEX, gspace, numbered};
use super::{NetKey, ipv4_prefix, route_destination};
use crate::state::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    Blank,
    Comment,
    Group(String),
    Assign { key: String },
    Other,
}

#[derive(Debug, Clone)]
struct Line {
    raw: String,
    kind: Kind,
}

/// La clase de una línea, con las reglas de `keyfile::groups` (los espacios de GKeyFile).
fn kind(raw: &str) -> Kind {
    let line = raw.trim_start_matches(gspace);
    if line.is_empty() {
        Kind::Blank
    } else if line.starts_with('#') {
        Kind::Comment
    } else if let Some(name) = line
        .trim_end_matches(gspace)
        .strip_prefix('[')
        .and_then(|l| l.strip_suffix(']'))
    {
        Kind::Group(name.to_owned())
    } else if let Some((key, _)) = line.split_once('=') {
        Kind::Assign {
            key: key.trim_end_matches(gspace).to_owned(),
        }
    } else {
        Kind::Other
    }
}

/// El keyfile que se edita: solo se toca el grupo `[ipv4]`.
struct Doc {
    lines: Vec<Line>,
    /// Si el texto acaba en `\n`: uno que no acaba sigue sin acabar.
    newline: bool,
}

impl Doc {
    /// Los rangos `[cabecera, fin)` de los grupos `[ipv4]`.
    fn groups(&self) -> Vec<(usize, usize)> {
        let heads: Vec<usize> = (0..self.lines.len())
            .filter(|&i| matches!(self.lines[i].kind, Kind::Group(_)))
            .collect();
        heads
            .iter()
            .enumerate()
            .filter(|&(_, &h)| matches!(&self.lines[h].kind, Kind::Group(n) if n == "ipv4"))
            .map(|(k, &h)| (h, heads.get(k + 1).copied().unwrap_or(self.lines.len())))
            .collect()
    }

    /// Las asignaciones de `[ipv4]` cuya clave acepta `keep`, en orden.
    fn assigns_by(&self, keep: impl Fn(&str) -> bool) -> Vec<usize> {
        self.groups()
            .into_iter()
            .flat_map(|(start, end)| start + 1..end)
            .filter(|&i| matches!(&self.lines[i].kind, Kind::Assign { key } if keep(key)))
            .collect()
    }

    fn assigns(&self, key: &str) -> Vec<usize> {
        self.assigns_by(|k| k == key)
    }

    fn key(&self, i: usize) -> &str {
        match &self.lines[i].kind {
            Kind::Assign { key } => key,
            _ => "",
        }
    }

    /// El valor de la asignación `i`, sin el espacio tras `=`, que GKeyFile no cuenta.
    fn value(&self, i: usize) -> &str {
        self.lines[i]
            .raw
            .split_once('=')
            .map_or("", |(_, v)| v.trim_start_matches(gspace))
    }

    /// Dónde añadir una clave a `[ipv4]`: tras la última asignación de su último grupo o, sin
    /// ninguna, tras su cabecera; lo que sigue (líneas vacías, comentarios) es de lo que viene
    /// después. Sin el grupo, lo crea al final.
    fn end(&mut self) -> usize {
        if let Some(&(start, end)) = self.groups().last() {
            return (start + 1..end)
                .filter(|&i| matches!(self.lines[i].kind, Kind::Assign { .. }))
                .last()
                .map_or(start + 1, |i| i + 1);
        }
        if self.lines.last().is_some_and(|l| l.kind != Kind::Blank) {
            self.lines.push(Line {
                raw: String::new(),
                kind: Kind::Blank,
            });
        }
        self.lines.push(Line {
            raw: "[ipv4]".to_owned(),
            kind: Kind::Group("ipv4".to_owned()),
        });
        self.lines.len()
    }

    fn insert(&mut self, at: usize, lines: &[String]) {
        let new = lines.iter().map(|raw| Line {
            raw: raw.clone(),
            kind: kind(raw),
        });
        self.lines.splice(at..at, new);
    }

    /// Quita las líneas `doomed`. Las que van antes de la menor no se mueven, así que esa posición
    /// sigue valiendo para insertar donde estaba.
    fn remove(&mut self, doomed: &[usize]) {
        let mut doomed = doomed.to_vec();
        doomed.sort_unstable();
        for i in doomed.into_iter().rev() {
            self.lines.remove(i);
        }
    }

    /// Escribe `key=value`: sustituye la última asignación de `key`, que es la que vale, o la
    /// añade.
    fn set(&mut self, key: &str, value: &str) {
        let line = format!("{key}={value}");
        match self.assigns(key).last() {
            Some(&i) => self.lines[i].raw = line,
            None => {
                let at = self.end();
                self.insert(at, &[line]);
            }
        }
    }

    /// Sustituye todas las asignaciones de `key` por una con la lista `items` (`a;b;`, como la
    /// escribe NetworkManager), donde estaba la primera o al final; una lista vacía solo las
    /// quita.
    fn set_list(&mut self, key: &str, items: &[String]) {
        let found = self.assigns(key);
        let first = found.first().copied();
        self.remove(&found);
        if items.is_empty() {
            return;
        }
        let at = match first {
            Some(i) => i,
            None => self.end(),
        };
        self.insert(at, &[format!("{key}={};", items.join(";"))]);
    }

    /// Quita todas las `addressN` (con la pasarela que lleven), y devuelve dónde estaba la
    /// primera.
    fn remove_addresses(&mut self) -> Option<usize> {
        let found = self.assigns_by(|k| numbered(k, "address").is_some());
        let first = found.first().copied();
        self.remove(&found);
        first
    }

    fn render(&self) -> String {
        let mut out = self
            .lines
            .iter()
            .map(|l| l.raw.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        if self.newline && !self.lines.is_empty() {
            out.push('\n');
        }
        out
    }
}

fn list(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::List(items)) => items.clone(),
        _ => Vec::new(),
    }
}

/// `true`/`false` de GKeyFile para una clave que niega el campo (`never-default`,
/// `ignore-auto-dns`).
fn negated(value: Option<&Value>) -> Option<&'static str> {
    match value {
        Some(Value::Bool(true)) => Some("false"),
        Some(Value::Bool(false)) => Some("true"),
        _ => None,
    }
}

/// Una ruta del valor de `routes` (`DESTINO via PASARELA[ metric N]`).
fn route(text: &str) -> Option<((Ipv4Addr, u8), Ipv4Addr, Option<u32>)> {
    let parts: Vec<&str> = text.split_whitespace().collect();
    match parts.as_slice() {
        [dest, "via", via] => Some((ipv4_prefix(dest)?, via.parse().ok()?, None)),
        [dest, "via", via, "metric", m] => {
            Some((ipv4_prefix(dest)?, via.parse().ok()?, Some(m.parse().ok()?)))
        }
        _ => None,
    }
}

/// El texto nuevo de `text` con los campos de `set` escritos según lo deseado en `desired` (los
/// declarados de la interfaz, como los da el plan). `gateway` es la pasarela configurada, como la
/// lee `keyfile::read`: si iba en una `addressN` que se reescribe, se conserva.
pub fn edit(
    text: &str,
    desired: &[(NetKey, Value)],
    set: &[NetKey],
    gateway: Option<Ipv4Addr>,
) -> String {
    let mut doc = Doc {
        lines: text
            .split_terminator('\n')
            .map(|raw| Line {
                raw: raw.to_owned(),
                kind: kind(raw),
            })
            .collect(),
        newline: text.is_empty() || text.ends_with('\n'),
    };
    let want = |key: NetKey| desired.iter().find(|(k, _)| *k == key).map(|(_, v)| v);
    let changes = |key: NetKey| set.contains(&key);
    if changes(NetKey::Ipv4Method) {
        match want(NetKey::Ipv4Method) {
            Some(Value::Text(m)) if m == "static" => doc.set("method", "manual"),
            Some(Value::Text(m)) if m == "dhcp" => {
                doc.set("method", "auto");
                doc.remove_addresses();
                // NetworkManager no carga un perfil con pasarela y sin direcciones, y se queda con
                // el anterior en memoria (P3-4a, `p34.f3-gateway-without-addresses`): es lo único
                // que no declara la receta y se quita.
                let gateways = doc.assigns("gateway");
                doc.remove(&gateways);
            }
            _ => {}
        }
    }
    if changes(NetKey::Ipv4Addresses) {
        let keyed = !doc.assigns("gateway").is_empty();
        let first = doc.remove_addresses();
        let mut lines: Vec<String> = list(want(NetKey::Ipv4Addresses))
            .iter()
            .enumerate()
            .map(|(n, a)| format!("address{}={a}", n + 1))
            .collect();
        // Sin `gateway=`, la pasarela configurada iba en una `addressN` de las quitadas: se
        // conserva en su propia clave, la forma que escribe NetworkManager y que gana a la de una
        // `addressN` (`p34.f1-nm-writes-gateway`, `p34.f2-gateway-key`).
        if !keyed && !changes(NetKey::Ipv4Gateway) {
            if let Some(g) = gateway {
                lines.push(format!("gateway={g}"));
            }
        }
        let at = match first {
            Some(i) => i,
            None => doc.end(),
        };
        doc.insert(at, &lines);
    }
    if changes(NetKey::Ipv4Gateway) {
        if let Some(Value::Text(g)) = want(NetKey::Ipv4Gateway) {
            doc.set("gateway", g);
        }
    }
    if changes(NetKey::AcceptDefaultRoute) {
        if let Some(v) = negated(want(NetKey::AcceptDefaultRoute)) {
            doc.set("never-default", v);
        }
    }
    if changes(NetKey::UseDns) {
        if let Some(v) = negated(want(NetKey::UseDns)) {
            doc.set("ignore-auto-dns", v);
        }
    }
    if changes(NetKey::DnsMethod) || changes(NetKey::DnsServers) {
        let inherit = matches!(want(NetKey::DnsMethod), Some(Value::Text(m)) if m == "inherit");
        let servers = if inherit {
            Vec::new()
        } else {
            list(want(NetKey::DnsServers))
        };
        doc.set_list("dns", &servers);
    }
    if changes(NetKey::DnsSearch) {
        doc.set_list("dns-search", &list(want(NetKey::DnsSearch)));
    }
    if changes(NetKey::Routes) {
        edit_routes(&mut doc, &list(want(NetKey::Routes)));
    }
    doc.render()
}

/// `routes` por destino (D15): quita las `routeN` cuyo valor, el que lee `keyfile::read` (el
/// último de su clave), va a un destino declarado, con todas las asignaciones de esa clave, y
/// añade una `routeM` por ruta declarada. Cada `M` es el menor número libre: ni el de una ruta que
/// queda ni el de unas `routeN_options` sin su ruta, que si no se pegarían a la nueva. Así nunca
/// pasa de `MAX_INDEX`, por encima del cual NetworkManager descarta la ruta.
///
fn edit_routes(doc: &mut Doc, wanted: &[String]) {
    let routes: Vec<_> = wanted.iter().filter_map(|r| route(r)).collect();
    let numbered_routes = doc.assigns_by(|k| numbered(k, "route").is_some());
    let mut doomed_keys: Vec<String> = Vec::new();
    for &i in &numbered_routes {
        let key = doc.key(i).to_owned();
        let last = numbered_routes
            .iter()
            .copied()
            .filter(|&j| doc.key(j) == key)
            .last();
        if last != Some(i) {
            continue;
        }
        let dest = doc.value(i).split(',').next().and_then(route_destination);
        if dest.is_some_and(|d| routes.iter().any(|(rd, _, _)| *rd == d)) {
            doomed_keys.push(key);
        }
    }
    let doomed: Vec<usize> = numbered_routes
        .iter()
        .copied()
        .filter(|&i| doomed_keys.iter().any(|k| k == doc.key(i)))
        .collect();
    doc.remove(&doomed);
    let route_number = |key: &str| numbered(key.strip_suffix("_options").unwrap_or(key), "route");
    let left = doc.assigns_by(|k| route_number(k).is_some());
    let used: std::collections::BTreeSet<u32> = left
        .iter()
        .filter_map(|&i| route_number(doc.key(i)))
        .collect();
    let free = (1..=MAX_INDEX).filter(|n| !used.contains(n));
    let lines: Vec<String> = routes
        .iter()
        .zip(free)
        .map(|(((dest, prefix), via, metric), n)| {
            let metric = metric.map(|m| format!(",{m}")).unwrap_or_default();
            format!("route{n}={dest}/{prefix},{via}{metric}")
        })
        .collect();
    // Tras la última ruta o sus opciones; sin ninguna, al final de `[ipv4]`.
    let at = match left.last() {
        Some(&i) => i + 1,
        None => doc.end(),
    };
    doc.insert(at, &lines);
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::edit;
    use crate::adapters::network::NetKey;
    use crate::adapters::network::keyfile::read;
    use crate::model::recipe::Ipv4Method;
    use crate::state::Value;

    fn word(s: &str) -> Value {
        Value::Text(s.to_owned())
    }

    fn list(items: &[&str]) -> Value {
        Value::List(items.iter().map(|s| (*s).to_owned()).collect())
    }

    fn keys(desired: &[(NetKey, Value)]) -> Vec<NetKey> {
        desired.iter().map(|(k, _)| *k).collect()
    }

    /// El perfil `p3-ens4` de la VM `nm` (`tests/fixtures/network/nm`), con lo ajeno que se
    /// conserva: un comentario, claves y grupos que NetworkManager no conoce, `[ipv6]`.
    const P3_ENS4: &str = "# comentario del administrador\n[connection]\nid=p3-ens4\n\
        uuid=72a98199-52df-478f-b8a9-ea80303e0dcb\ntype=ethernet\ninterface-name=ens4\n\
        x-p3-foreign=1\n\n[ethernet]\nmtu=1400\n\n[ipv4]\nmethod=auto\ndhcp-timeout=45\n\
        dns-search=example.org;\n\n[ipv6]\nmethod=ignore\n\n[x-p3]\na=b\n";

    #[test]
    fn to_static_keeps_everything_foreign() {
        let desired = [
            (NetKey::Ipv4Method, word("static")),
            (
                NetKey::Ipv4Addresses,
                list(&["10.0.3.20/24", "10.0.3.21/24"]),
            ),
            (NetKey::Ipv4Gateway, word("10.0.3.2")),
            (NetKey::DnsMethod, word("static")),
            (NetKey::DnsServers, list(&["10.0.3.3", "192.0.2.53"])),
            (NetKey::DnsSearch, list(&["lan", "example.org"])),
        ];
        let got = edit(P3_ENS4, &desired, &keys(&desired), None);
        assert_eq!(
            got,
            "# comentario del administrador\n[connection]\nid=p3-ens4\n\
             uuid=72a98199-52df-478f-b8a9-ea80303e0dcb\ntype=ethernet\ninterface-name=ens4\n\
             x-p3-foreign=1\n\n[ethernet]\nmtu=1400\n\n[ipv4]\nmethod=manual\ndhcp-timeout=45\n\
             dns-search=lan;example.org;\naddress1=10.0.3.20/24\naddress2=10.0.3.21/24\n\
             gateway=10.0.3.2\ndns=10.0.3.3;192.0.2.53;\n\n[ipv6]\nmethod=ignore\n\n[x-p3]\na=b\n"
        );
        let c = read(&got, "ens4", None);
        assert!(c.problems.is_empty(), "{:?}", c.problems);
        assert_eq!(c.method, Some(Ipv4Method::Static));
        assert_eq!(
            c.addresses,
            [
                (Ipv4Addr::new(10, 0, 3, 20), 24),
                (Ipv4Addr::new(10, 0, 3, 21), 24)
            ]
        );
        assert_eq!(c.gateway, Some(Ipv4Addr::new(10, 0, 3, 2)));
        assert_eq!(c.search, ["lan", "example.org"]);
        assert_eq!(c.dns_servers.len(), 2);
    }

    /// A `dhcp` se quitan las direcciones y la pasarela, en su clave y en una `addressN`: NM no
    /// carga una pasarela sin direcciones (`p34.f3-gateway-without-addresses`).
    #[test]
    fn to_dhcp_drops_the_addresses_and_the_gateway() {
        let text = "[connection]\ninterface-name=ens3\n\n[ipv4]\n# fijas\n\
            address1=192.0.2.10/24,192.0.2.1\nmethod=manual\naddress2=198.51.100.5/25\n\
            gateway=192.0.2.1\ndns=192.0.2.53;\n\n[ipv6]\nmethod=auto\n";
        let desired = [(NetKey::Ipv4Method, word("dhcp"))];
        let got = edit(
            text,
            &desired,
            &keys(&desired),
            Some(Ipv4Addr::new(192, 0, 2, 1)),
        );
        assert_eq!(
            got,
            "[connection]\ninterface-name=ens3\n\n[ipv4]\n# fijas\nmethod=auto\n\
             dns=192.0.2.53;\n\n[ipv6]\nmethod=auto\n"
        );
        let c = read(&got, "ens3", None);
        assert_eq!(c.method, Some(Ipv4Method::Dhcp));
        assert_eq!(c.gateway, None);
        assert!(c.problems.is_empty(), "{:?}", c.problems);
    }

    /// Reescribir las direcciones conserva la pasarela que iba en una de ellas, ya en su clave.
    #[test]
    fn new_addresses_keep_a_gateway_that_was_in_an_address() {
        let text = "[connection]\ninterface-name=ens3\n[ipv4]\nmethod=manual\n\
            address1=192.0.2.10/24,192.0.2.1\nroute1=10.0.0.0/8,192.0.2.254\n";
        let desired = [(NetKey::Ipv4Addresses, list(&["192.0.2.20/24"]))];
        let got = edit(
            text,
            &desired,
            &keys(&desired),
            Some(Ipv4Addr::new(192, 0, 2, 1)),
        );
        assert_eq!(
            got,
            "[connection]\ninterface-name=ens3\n[ipv4]\nmethod=manual\naddress1=192.0.2.20/24\n\
             gateway=192.0.2.1\nroute1=10.0.0.0/8,192.0.2.254\n"
        );
        assert_eq!(
            read(&got, "ens3", None).gateway,
            Some(Ipv4Addr::new(192, 0, 2, 1))
        );
        // Con `gateway=` la pasarela no iba en las direcciones: no se repite.
        let keyed = "[ipv4]\nmethod=manual\naddress1=192.0.2.10/24\ngateway=192.0.2.1\n";
        assert_eq!(
            edit(
                keyed,
                &desired,
                &keys(&desired),
                Some(Ipv4Addr::new(192, 0, 2, 1))
            ),
            "[ipv4]\nmethod=manual\naddress1=192.0.2.20/24\ngateway=192.0.2.1\n"
        );
    }

    /// Una clave repetida vale lo último (GKeyFile): se sustituye la última; dos grupos `[ipv4]`
    /// se juntan, y lo nuevo va al final del último.
    #[test]
    fn repeated_keys_and_groups_follow_gkeyfile() {
        let text = "[ipv4]\nmethod=auto\nnever-default=false\n\n[ipv6]\nmethod=auto\n\n\
            [ipv4]\nnever-default=false\n# fin\n";
        let desired = [
            (NetKey::AcceptDefaultRoute, Value::Bool(false)),
            (NetKey::UseDns, Value::Bool(false)),
        ];
        let got = edit(text, &desired, &keys(&desired), None);
        assert_eq!(
            got,
            "[ipv4]\nmethod=auto\nnever-default=false\n\n[ipv6]\nmethod=auto\n\n\
             [ipv4]\nnever-default=true\nignore-auto-dns=true\n# fin\n"
        );
        let c = read(
            &format!("[connection]\ninterface-name=ens3\n{got}"),
            "ens3",
            None,
        );
        assert!(!c.accept_default_route && !c.use_dns);
    }

    /// Una `routeN` a un destino declarado escrita con bits de host (`10.23.45.67/8`, que
    /// NetworkManager instala como `10.0.0.0/8`) se sustituye: no queda otra al mismo prefijo.
    #[test]
    fn a_route_written_with_host_bits_is_replaced() {
        let text = "[ipv4]\nmethod=manual\naddress1=192.0.2.10/24\n\
            route1=10.23.45.67/8,192.0.2.250\ndns=192.0.2.53;\n";
        let desired = [(NetKey::Routes, list(&["10.0.0.0/8 via 192.0.2.1"]))];
        let got = edit(text, &desired, &keys(&desired), None);
        assert_eq!(
            got,
            "[ipv4]\nmethod=manual\naddress1=192.0.2.10/24\ndns=192.0.2.53;\n\
             route1=10.0.0.0/8,192.0.2.1\n"
        );
    }

    /// Una `routeN` con un prefijo que no es decimal sin más no se quita: NetworkManager descarta
    /// `10.23.45.67/+8`.
    #[test]
    fn a_route_with_a_prefix_it_does_not_read_is_not_removed() {
        let text = "[ipv4]\nmethod=manual\naddress1=192.0.2.10/24\n\
            route1=10.23.45.67/+8,192.0.2.250\ndns=192.0.2.53;\n";
        let desired = [(NetKey::Routes, list(&["10.0.0.0/8 via 192.0.2.1"]))];
        let got = edit(text, &desired, &keys(&desired), None);
        assert_eq!(
            got,
            "[ipv4]\nmethod=manual\naddress1=192.0.2.10/24\nroute1=10.23.45.67/+8,192.0.2.250\n\
             route2=10.0.0.0/8,192.0.2.1\ndns=192.0.2.53;\n"
        );
    }

    /// `routes` por destino: la ruta a un destino declarado se sustituye, con todas las
    /// asignaciones de su clave; las demás quedan, y cada nueva toma el menor número libre, que no
    /// es el de unas opciones sin ruta.
    #[test]
    fn routes_by_destination() {
        let text = "[ipv4]\nmethod=manual\naddress1=192.0.2.10/24\n\
            route2=172.16.0.0/12,192.0.2.253\nroute1=10.0.0.0/8,192.0.2.254\n\
            route2_options=table=10\nroute1=10.0.0.0/8,192.0.2.250,7\nroute7_options=lock-mtu=true\n\
            dns=192.0.2.53;\n";
        let desired = [(
            NetKey::Routes,
            list(&[
                "10.0.0.0/8 via 192.0.2.1 metric 50",
                "10.1.0.0/16 via 192.0.2.1",
            ]),
        )];
        let got = edit(text, &desired, &keys(&desired), None);
        assert_eq!(
            got,
            "[ipv4]\nmethod=manual\naddress1=192.0.2.10/24\n\
             route2=172.16.0.0/12,192.0.2.253\nroute2_options=table=10\n\
             route7_options=lock-mtu=true\nroute1=10.0.0.0/8,192.0.2.1,50\n\
             route3=10.1.0.0/16,192.0.2.1\ndns=192.0.2.53;\n"
        );
        let c = read(
            &format!("[connection]\ninterface-name=ens3\n{got}"),
            "ens3",
            None,
        );
        let texts: Vec<String> = c.routes.iter().map(|r| r.text()).collect();
        assert_eq!(
            texts,
            [
                "10.0.0.0/8 via 192.0.2.1 metric 50",
                "172.16.0.0/12 via 192.0.2.253",
                "10.1.0.0/16 via 192.0.2.1"
            ]
        );
        // Unas opciones sin ruta en el número más alto que carga NM: la nueva no pasa de él.
        let high = "[ipv4]\nmethod=manual\naddress1=192.0.2.10/24\n\
            route2147483647_options=lock-mtu=true\n";
        let desired = [(NetKey::Routes, list(&["10.1.0.0/16 via 192.0.2.1"]))];
        assert_eq!(
            edit(high, &desired, &keys(&desired), None),
            "[ipv4]\nmethod=manual\naddress1=192.0.2.10/24\nroute2147483647_options=lock-mtu=true\n\
             route1=10.1.0.0/16,192.0.2.1\n"
        );
    }

    /// `inherit` y una búsqueda vacía quitan sus claves, también las repetidas; sin `[ipv4]`, el
    /// grupo se añade al final, y un fichero sin salto final sigue sin él.
    #[test]
    fn lists_that_empty_and_a_missing_group() {
        let text = "[ipv4]\ndns=1.1.1.1;\nmethod=auto\ndns=9.9.9.9;\ndns-search=lan;\n";
        let desired = [
            (NetKey::DnsMethod, word("inherit")),
            (NetKey::DnsSearch, list(&[])),
        ];
        assert_eq!(
            edit(text, &desired, &keys(&desired), None),
            "[ipv4]\nmethod=auto\n"
        );
        let bare = "[connection]\nid=x\ninterface-name=ens3";
        let desired = [
            (NetKey::DnsMethod, word("static")),
            (NetKey::DnsServers, list(&["192.0.2.53"])),
        ];
        assert_eq!(
            edit(bare, &desired, &keys(&desired), None),
            "[connection]\nid=x\ninterface-name=ens3\n\n[ipv4]\ndns=192.0.2.53;"
        );
    }

    /// Las claves con locale, las de otros grupos con el mismo nombre, una precedida de un carácter
    /// que GKeyFile no toma por espacio (U+00A0, U+000B: otra clave) y lo que no es una clave no se tocan.
    ///
    #[test]
    fn foreign_lines_stay() {
        let text = "[ipv4]\n  method=auto\ndns[es]=x\n\u{a0}dns=192.0.2.9;\n\x0bdns=192.0.2.8;\n\
            [ipv6]\ndns=2001:db8::1;\n";
        let desired = [
            (NetKey::Ipv4Method, word("static")),
            (NetKey::Ipv4Addresses, list(&["192.0.2.10/24"])),
            (NetKey::DnsMethod, word("inherit")),
        ];
        assert_eq!(
            edit(text, &desired, &keys(&desired), None),
            "[ipv4]\nmethod=manual\ndns[es]=x\n\u{a0}dns=192.0.2.9;\n\x0bdns=192.0.2.8;\n\
             address1=192.0.2.10/24\n[ipv6]\ndns=2001:db8::1;\n"
        );
    }
}
