//! El editor del `.network` de systemd-networkd (plan de P3, §2.8): escribe los campos que
//! cambian y deja lo demás byte a byte (comentarios, orden, claves y secciones ajenas, IPv6).
//!
//! Trabaja sobre las líneas físicas, con el papel que les da `networkd::unit_lines`, el mismo que
//! les da systemd. Una línea lógica que sigue con `\` (y los comentarios que haya dentro, que
//! systemd.syntax(7) no cuenta) es una unidad: se quita o se sustituye entera. Lo que escribe se
//! comprueba fuera: lo leído del resultado tiene que dar lo deseado (`planner`).

use std::net::Ipv4Addr;

use super::networkd::{Role as Kind, unit_lines};
use super::{NetKey, boolean, ipv4_prefix, route_destination};
use crate::state::Value;

#[derive(Debug, Clone)]
struct Line {
    raw: String,
    kind: Kind,
}

/// Las líneas de `text` como las lee systemd, y si acaba dentro de una línea que sigue. Err:
/// networkd no lo carga, no se lee como él, o no se puede editar sin cambiar lo ajeno.
fn parse(text: &str) -> Result<(Vec<Line>, bool), String> {
    // systemd se salta solo el primer BOM al principio de una línea: con otro detrás, quitar o
    // sustituir la línea del primero haría que se saltara el siguiente, y cambiaría una línea
    // ajena.
    let boms = text
        .split_terminator('\n')
        .filter(|l| l.starts_with('\u{feff}'))
        .count();
    if boms > 1 {
        return Err(
            "it has more than one byte order mark at the start of a line, and an edit \
                    could change which one systemd skips"
                .to_owned(),
        );
    }
    let (lines, open) = unit_lines(text)?;
    let lines = lines
        .into_iter()
        .map(|(raw, kind)| Line {
            raw: raw.to_owned(),
            kind,
        })
        .collect();
    Ok((lines, open))
}

/// Una línea que escribe el editor (`Clave=Valor`, `[Sección]` o vacía), con su papel.
fn written(raw: String) -> Line {
    let kind = if raw.is_empty() {
        Kind::Blank
    } else if let Some(name) = raw.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
        Kind::Section(name.to_owned())
    } else if let Some((key, value)) = raw.split_once('=') {
        Kind::Assign {
            key: key.to_owned(),
            value: value.to_owned(),
        }
    } else {
        Kind::Ignored
    };
    Line { raw, kind }
}

/// El fichero que se edita.
struct Doc {
    lines: Vec<Line>,
    /// Si el texto acaba en `\n`: uno que no acaba sigue sin acabar.
    newline: bool,
    /// Si acaba dentro de una línea que sigue: lo que se añada al final va tras una línea vacía,
    /// que la cierra (`close`).
    open: bool,
}

impl Doc {
    /// Los rangos `[cabecera, fin)` de las secciones `name`: cada una acaba en la cabecera
    /// siguiente, sea cual sea.
    fn sections(&self, name: &str) -> Vec<(usize, usize)> {
        let heads: Vec<usize> = (0..self.lines.len())
            .filter(|&i| matches!(self.lines[i].kind, Kind::Section(_)))
            .collect();
        heads
            .iter()
            .enumerate()
            .filter(|&(_, &h)| matches!(&self.lines[h].kind, Kind::Section(n) if n == name))
            .map(|(k, &h)| (h, heads.get(k + 1).copied().unwrap_or(self.lines.len())))
            .collect()
    }

    /// El fin (exclusivo) de la unidad de la asignación `i`.
    fn unit_end(&self, i: usize) -> usize {
        let mut end = i + 1;
        while end < self.lines.len() && self.lines[end].kind == Kind::Continued {
            end += 1;
        }
        end
    }

    /// El valor de la asignación `i`, el de toda su línea lógica.
    fn value(&self, i: usize) -> String {
        match &self.lines[i].kind {
            Kind::Assign { value, .. } => value.clone(),
            _ => String::new(),
        }
    }

    /// Las asignaciones de `key` en las secciones `section`, en orden.
    fn assigns(&self, section: &str, key: &str) -> Vec<usize> {
        self.sections(section)
            .into_iter()
            .flat_map(|(start, end)| start + 1..end)
            .filter(|&i| matches!(&self.lines[i].kind, Kind::Assign { key: k, .. } if k == key))
            .collect()
    }

    /// El fin del cuerpo de la sección `[start, end)`: tras su última asignación o, sin ninguna,
    /// tras su cabecera. Lo que sigue (líneas vacías, comentarios) es de lo que viene después.
    fn body_end(&self, start: usize, end: usize) -> usize {
        (start + 1..end)
            .filter(|&i| matches!(self.lines[i].kind, Kind::Assign { .. }))
            .last()
            .map_or_else(|| self.unit_end(start), |i| self.unit_end(i))
    }

    /// Sustituye la unidad de la asignación `i` por la línea `raw`, de la misma clave.
    fn replace(&mut self, i: usize, raw: String) {
        let end = self.unit_end(i);
        self.lines.drain(i + 1..end);
        self.lines[i] = written(raw);
    }

    /// Quita las unidades que empiezan en `starts`.
    fn remove(&mut self, starts: &[usize]) {
        let mut ranges: Vec<(usize, usize)> =
            starts.iter().map(|&i| (i, self.unit_end(i))).collect();
        ranges.sort_unstable();
        for (start, end) in ranges.into_iter().rev() {
            self.lines.drain(start..end);
        }
    }

    fn insert(&mut self, mut at: usize, lines: &[String]) {
        if at == self.lines.len() {
            self.close();
            at = self.lines.len();
        }
        let new = lines.iter().map(|raw| written(raw.clone()));
        self.lines.splice(at..at, new);
    }

    /// Cierra con una línea vacía la línea que sigue al final, si la hay. La línea vacía es parte
    /// de ella (`Continued`): lo que se añada después a su sección va detrás.
    fn close(&mut self) {
        if self.open {
            self.lines.push(Line {
                raw: String::new(),
                kind: Kind::Continued,
            });
            self.open = false;
        }
    }

    /// Si hay que separar con una línea vacía lo que se añade al final: no tras una vacía.
    fn needs_blank(&self) -> bool {
        self.lines
            .last()
            .is_some_and(|l| l.kind != Kind::Blank && !l.raw.is_empty())
    }

    /// Dónde añadir una asignación a `section`: tras la última de su última instancia o, sin
    /// ninguna, tras su cabecera. Sin la sección, la crea al final.
    fn end_of(&mut self, section: &str) -> usize {
        if let Some(&(start, end)) = self.sections(section).last() {
            return self.body_end(start, end);
        }
        self.close();
        if self.needs_blank() {
            self.lines.push(Line {
                raw: String::new(),
                kind: Kind::Blank,
            });
        }
        self.lines.push(Line {
            raw: format!("[{section}]"),
            kind: Kind::Section(section.to_owned()),
        });
        self.lines.len()
    }

    /// Escribe `key=value` en `section`: sustituye la última asignación de `key` o la añade.
    fn set(&mut self, section: &str, key: &str, value: &str) {
        let line = format!("{key}={value}");
        match self.assigns(section, key).last() {
            Some(&i) => self.replace(i, line),
            None => {
                let at = self.end_of(section);
                self.insert(at, &[line]);
            }
        }
    }

    /// Sustituye todas las asignaciones de `key` en `[Network]` (también las vacías) por una con
    /// `value`, donde estaba la primera o al final de la sección; sin valor, solo las quita.
    fn replace_list(&mut self, key: &str, value: &str) {
        let found = self.assigns("Network", key);
        let first = found.first().copied();
        self.remove(&found);
        if value.is_empty() {
            return;
        }
        let at = match first {
            Some(i) => i,
            None => self.end_of("Network"),
        };
        self.insert(at, &[format!("{key}={value}")]);
    }

    /// Quita las direcciones IPv4: los `Address=` IPv4 de `[Network]` y las secciones
    /// `[Address]` que solo llevan `Address=` y cuya última es IPv4 (las que cuenta el lector).
    /// Devuelve dónde estaba, ya quitadas, la primera de `[Network]`.
    fn remove_ipv4_addresses(&mut self) -> Option<usize> {
        let ipv4 = |doc: &Doc, i: usize| {
            let v = doc.value(i);
            !v.is_empty() && !v.contains(':')
        };
        let mut ranges: Vec<(usize, usize)> = self
            .assigns("Network", "Address")
            .into_iter()
            .filter(|&i| ipv4(self, i))
            .map(|i| (i, self.unit_end(i)))
            .collect();
        let first = ranges.first().map(|&(start, _)| start);
        for (start, end) in self.sections("Address") {
            let assigns: Vec<usize> = (start + 1..end)
                .filter(|&i| matches!(self.lines[i].kind, Kind::Assign { .. }))
                .collect();
            let only = assigns.iter().all(
                |&i| matches!(&self.lines[i].kind, Kind::Assign { key, .. } if key == "Address"),
            );
            if only && assigns.last().is_some_and(|&i| ipv4(self, i)) {
                ranges.push((start, self.body_end(start, end)));
            }
        }
        ranges.sort_unstable();
        // Lo que se quita antes de la primera la adelanta.
        let first = first.map(|at| {
            at - ranges
                .iter()
                .filter(|&&(_, end)| end <= at)
                .map(|&(start, end)| end - start)
                .sum::<usize>()
        });
        for &(start, end) in ranges.iter().rev() {
            self.lines.drain(start..end);
        }
        first
    }

    /// `[Network] DHCP=` hacia `static` o hacia `dhcp`, conservando lo IPv6 (§2.7).
    fn set_dhcp(&mut self, to_static: bool) {
        let current = self
            .assigns("Network", "DHCP")
            .last()
            .map(|&i| self.value(i));
        let on = |v: &str| v == "ipv4" || boolean(v) == Some(true);
        let new = match (current.as_deref(), to_static) {
            (Some("ipv6"), true) | (None, true) => None,
            (Some("ipv4"), true) => Some("no"),
            (Some(v), true) if on(v) => Some("ipv6"),
            (Some(_), true) => None,
            (Some("ipv6"), false) => Some("yes"),
            (Some(v), false) if on(v) => None,
            (Some(_) | None, false) => Some("ipv4"),
        };
        if let Some(new) = new {
            self.set("Network", "DHCP", new);
        }
    }

    fn render(&self) -> String {
        let mut out = self
            .lines
            .iter()
            .map(|l| l.raw.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        // Sin `\n` final, una última línea que era de un `\r\n` conserva su `\n`: un `\r` suelto
        // sería otro salto de línea.
        if (self.newline && !self.lines.is_empty()) || out.ends_with('\r') {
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

fn yes_no(value: Option<&Value>) -> Option<&'static str> {
    match value {
        Some(Value::Bool(true)) => Some("yes"),
        Some(Value::Bool(false)) => Some("no"),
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
/// declarados de la interfaz, como los da el plan). Err: un fichero que networkd no carga o que
/// no se lee como él (`networkd::unit_lines`).
pub fn edit(text: &str, desired: &[(NetKey, Value)], set: &[NetKey]) -> Result<String, String> {
    let (lines, open) = parse(text)?;
    let mut doc = Doc {
        lines,
        newline: text.is_empty() || text.ends_with('\n'),
        open,
    };
    let want = |key: NetKey| desired.iter().find(|(k, _)| *k == key).map(|(_, v)| v);
    let changes = |key: NetKey| set.contains(&key);
    if changes(NetKey::Ipv4Method) {
        match want(NetKey::Ipv4Method) {
            Some(Value::Text(m)) if m == "static" => doc.set_dhcp(true),
            Some(Value::Text(m)) if m == "dhcp" => {
                doc.set_dhcp(false);
                doc.remove_ipv4_addresses();
            }
            _ => {}
        }
    }
    if changes(NetKey::Ipv4Addresses) {
        let first = doc.remove_ipv4_addresses();
        // Tras el último `Address=` vacío, que vacía la lista y se conserva; si no, donde estaba la primera; si no, al final de `[Network]`.
        //
        let reset = doc
            .assigns("Network", "Address")
            .into_iter()
            .filter(|&i| doc.value(i).is_empty())
            .last()
            .map(|i| doc.unit_end(i));
        let at = match (reset, first) {
            (Some(at), _) | (None, Some(at)) => at,
            (None, None) => doc.end_of("Network"),
        };
        let lines: Vec<String> = list(want(NetKey::Ipv4Addresses))
            .iter()
            .map(|a| format!("Address={a}"))
            .collect();
        doc.insert(at, &lines);
    }
    if changes(NetKey::Ipv4Gateway) {
        if let Some(Value::Text(gateway)) = want(NetKey::Ipv4Gateway) {
            let found = doc.assigns("Network", "Gateway");
            // La última IPv4, salvo que la vacíe un `Gateway=` posterior: entonces se añade.
            let ipv4 = found
                .iter()
                .copied()
                .filter(|&i| doc.value(i).parse::<Ipv4Addr>().is_ok())
                .last()
                .filter(|&i| !found.iter().any(|&j| j > i && doc.value(j).is_empty()));
            match ipv4 {
                Some(i) => doc.replace(i, format!("Gateway={gateway}")),
                None => {
                    let at = doc.end_of("Network");
                    doc.insert(at, &[format!("Gateway={gateway}")]);
                }
            }
        }
    }
    if changes(NetKey::AcceptDefaultRoute) {
        if let Some(v) = yes_no(want(NetKey::AcceptDefaultRoute)) {
            doc.set("DHCPv4", "UseGateway", v);
            doc.set("DHCPv4", "UseRoutes", v);
        }
    }
    if changes(NetKey::UseDns) {
        if let Some(v) = yes_no(want(NetKey::UseDns)) {
            doc.set("DHCPv4", "UseDNS", v);
        }
    }
    if changes(NetKey::DnsMethod) || changes(NetKey::DnsServers) {
        let inherit = matches!(want(NetKey::DnsMethod), Some(Value::Text(m)) if m == "inherit");
        let servers = if inherit {
            Vec::new()
        } else {
            list(want(NetKey::DnsServers))
        };
        doc.replace_list("DNS", &servers.join(" "));
    }
    if changes(NetKey::DnsSearch) {
        doc.replace_list("Domains", &list(want(NetKey::DnsSearch)).join(" "));
    }
    if changes(NetKey::Routes) {
        let routes: Vec<_> = list(want(NetKey::Routes))
            .iter()
            .filter_map(|r| route(r))
            .collect();
        // Las que el lector cuenta como rutas IPv4 a un destino declarado: una con destino IPv6
        // no es de la receta y queda. Una con pasarela IPv6 a un destino IPv4 el lector la cuenta
        // con `extra`, y el plan bloquea ese destino antes de llegar aquí.
        let doomed: Vec<(usize, usize)> = doc
            .sections("Route")
            .into_iter()
            .filter(|&(start, end)| {
                let last = |name: &str| {
                    (start + 1..end)
                        .filter(
                            |&i| matches!(&doc.lines[i].kind, Kind::Assign { key, .. } if key == name),
                        )
                        .last()
                        .map(|i| doc.value(i))
                };
                if last("Gateway").is_some_and(|g| g.contains(':')) {
                    return false;
                }
                let dest = last("Destination").and_then(|v| {
                    route_destination(&v).or_else(|| v.parse().ok().map(|a| (a, 32)))
                });
                dest.is_some_and(|d| routes.iter().any(|(rd, _, _)| *rd == d))
            })
            .collect();
        for (start, end) in doomed.into_iter().rev() {
            let body = doc.body_end(start, end);
            doc.lines.drain(start..body);
        }
        for ((dest, prefix), via, metric) in routes {
            doc.close();
            let at = doc.lines.len();
            let mut lines = Vec::new();
            if doc.needs_blank() {
                lines.push(String::new());
            }
            lines.push("[Route]".to_owned());
            lines.push(format!("Destination={dest}/{prefix}"));
            lines.push(format!("Gateway={via}"));
            if let Some(m) = metric {
                lines.push(format!("Metric={m}"));
            }
            doc.lines.splice(at..at, lines.into_iter().map(written));
        }
    }
    Ok(doc.render())
}

#[cfg(test)]
mod tests {
    use super::edit;
    use crate::adapters::network::NetKey;
    use crate::adapters::network::networkd::read;
    use crate::state::Value;

    fn word(s: &str) -> Value {
        Value::Text(s.to_owned())
    }

    fn list(items: &[&str]) -> Value {
        Value::List(items.iter().map(|s| (*s).to_owned()).collect())
    }

    /// Un `.network` con todo lo ajeno que el editor tiene que conservar.
    const RICH: &str = "# Administrado a mano: no tocar lo que no gestiona DebTune\n\
        [Match]\n\
        Name=ens3\n\
        \n\
        [Link]\n\
        MTUBytes=1400\n\
        \n\
        [Network]\n\
        DHCP=yes\n\
        # la IPv6 fija\n\
        Address=2001:db8::5/64\n\
        LLDP=yes\n\
        DNS=192.0.2.53 \\\n\
        # el segundo\n\
          192.0.2.54\n\
        IPv6AcceptRA=no\n\
        \n\
        [DHCPv4]\n\
        RouteMetric=100\n\
        \n\
        [Route]\n\
        Destination=172.16.0.0/12\n\
        Gateway=192.0.2.253\n\
        Table=10\n";

    #[test]
    fn to_static_keeps_ipv6_and_everything_foreign() {
        let desired = [
            (NetKey::Ipv4Method, word("static")),
            (NetKey::Ipv4Addresses, list(&["192.0.2.10/24"])),
            (NetKey::Ipv4Gateway, word("192.0.2.1")),
        ];
        let set = [
            NetKey::Ipv4Method,
            NetKey::Ipv4Addresses,
            NetKey::Ipv4Gateway,
        ];
        let got = edit(RICH, &desired, &set).unwrap();
        assert_eq!(
            got,
            "# Administrado a mano: no tocar lo que no gestiona DebTune\n\
             [Match]\n\
             Name=ens3\n\
             \n\
             [Link]\n\
             MTUBytes=1400\n\
             \n\
             [Network]\n\
             DHCP=ipv6\n\
             # la IPv6 fija\n\
             Address=2001:db8::5/64\n\
             LLDP=yes\n\
             DNS=192.0.2.53 \\\n\
             # el segundo\n\
               192.0.2.54\n\
             IPv6AcceptRA=no\n\
             Address=192.0.2.10/24\n\
             Gateway=192.0.2.1\n\
             \n\
             [DHCPv4]\n\
             RouteMetric=100\n\
             \n\
             [Route]\n\
             Destination=172.16.0.0/12\n\
             Gateway=192.0.2.253\n\
             Table=10\n"
        );
        let c = read(&got, &[], "ens3");
        assert_eq!(
            c.method
                .map(|m| m == crate::model::recipe::Ipv4Method::Static),
            Some(true)
        );
        assert_eq!(
            c.gateway.map(|g| g.to_string()).as_deref(),
            Some("192.0.2.1")
        );
    }

    #[test]
    fn dhcp_transitions_follow_the_plan() {
        let to = |dhcp: &str, method: &str| {
            let text = format!("[Match]\nName=ens3\n[Network]\n{dhcp}Address=192.0.2.10/24\n");
            let desired = [
                (NetKey::Ipv4Method, Value::Text(method.to_owned())),
                (NetKey::Ipv4Addresses, list(&["192.0.2.10/24"])),
            ];
            edit(&text, &desired, &[NetKey::Ipv4Method]).unwrap()
        };
        assert!(to("DHCP=yes\n", "static").contains("DHCP=ipv6\n"));
        assert!(to("DHCP=ipv4\n", "static").contains("DHCP=no\n"));
        assert!(to("DHCP=ipv6\n", "static").contains("DHCP=ipv6\n"));
        assert!(!to("", "static").contains("DHCP="));
        let dhcp = to("DHCP=no\n", "dhcp");
        assert!(dhcp.contains("DHCP=ipv4\n"), "{dhcp}");
        assert!(
            !dhcp.contains("Address=192.0.2.10/24"),
            "dhcp quita las IPv4: {dhcp}"
        );
        assert!(to("DHCP=ipv6\n", "dhcp").contains("DHCP=yes\n"));
        assert!(to("", "dhcp").contains("DHCP=ipv4\n"));
    }

    /// Las direcciones nuevas van tras el último `Address=` vacío.
    #[test]
    fn addresses_go_after_a_reset() {
        let text = "[Match]\nName=ens3\n[Network]\nAddress=192.0.2.9/24\nAddress=\n\
                    Address=2001:db8::5/64\n";
        let desired = [
            (NetKey::Ipv4Method, word("static")),
            (NetKey::Ipv4Addresses, list(&["192.0.2.10/24"])),
        ];
        let got = edit(text, &desired, &[NetKey::Ipv4Addresses]).unwrap();
        assert_eq!(
            got,
            "[Match]\nName=ens3\n[Network]\nAddress=\nAddress=192.0.2.10/24\nAddress=2001:db8::5/64\n"
        );
        let c = read(&got, &[], "ens3");
        assert_eq!(c.addresses.len(), 1);
    }

    #[test]
    fn dhcp_flags_dns_search_and_routes() {
        let text = "[Match]\nName=ens3\n[Network]\nDHCP=ipv4\nDNS=\nDNS=192.0.2.53\n\
                    Domains=old.example\n[Route]\nDestination=10.0.0.0/8\nGateway=10.0.2.250\n\
                    [Route]\nDestination=172.16.0.0/12\nGateway=10.0.2.253\n";
        let desired = [
            (NetKey::Ipv4Method, word("dhcp")),
            (NetKey::AcceptDefaultRoute, Value::Bool(false)),
            (NetKey::UseDns, Value::Bool(false)),
            (NetKey::DnsMethod, word("static")),
            (NetKey::DnsServers, list(&["1.1.1.1", "9.9.9.9"])),
            (NetKey::DnsSearch, list(&["example.org"])),
            (
                NetKey::Routes,
                list(&["10.0.0.0/8 via 10.0.2.254 metric 100"]),
            ),
        ];
        let set = [
            NetKey::AcceptDefaultRoute,
            NetKey::UseDns,
            NetKey::DnsServers,
            NetKey::DnsSearch,
            NetKey::Routes,
        ];
        let got = edit(text, &desired, &set).unwrap();
        let c = read(&got, &[], "ens3");
        assert!(!c.accept_default_route && !c.use_dns, "{got}");
        assert_eq!(
            c.dns_servers
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["1.1.1.1", "9.9.9.9"],
            "{got}"
        );
        assert_eq!(c.search, ["example.org"], "{got}");
        let routes: Vec<String> = c.routes.iter().map(|r| r.text()).collect();
        assert_eq!(
            routes,
            [
                "172.16.0.0/12 via 10.0.2.253",
                "10.0.0.0/8 via 10.0.2.254 metric 100"
            ],
            "la ruta a otro destino queda: {got}"
        );
        assert!(c.problems.is_empty(), "{:?}\n{got}", c.problems);
        // `inherit` y una búsqueda vacía quitan las líneas.
        let none = edit(
            &got,
            &[
                (NetKey::DnsMethod, word("inherit")),
                (NetKey::DnsSearch, list(&[])),
            ],
            &[NetKey::DnsMethod, NetKey::DnsSearch],
        )
        .unwrap();
        assert!(
            !none
                .lines()
                .any(|l| l.starts_with("DNS=") || l.starts_with("Domains=")),
            "{none}"
        );
    }

    #[test]
    fn missing_sections_are_added_at_the_end() {
        let got = edit(
            "[Match]\nName=ens3\n",
            &[
                (NetKey::Ipv4Method, word("dhcp")),
                (NetKey::UseDns, Value::Bool(false)),
            ],
            &[NetKey::Ipv4Method, NetKey::UseDns],
        )
        .unwrap();
        assert_eq!(
            got,
            "[Match]\nName=ens3\n\n[Network]\nDHCP=ipv4\n\n[DHCPv4]\nUseDNS=no\n"
        );
    }

    /// Un `Gateway=` IPv4 que vacía otro posterior no se sustituye: la nueva va al final de
    /// `[Network]`. Sin vaciado, se sustituye en su sitio y la IPv6 queda.
    #[test]
    fn a_gateway_emptied_later_is_added_at_the_end() {
        let desired = [
            (NetKey::Ipv4Method, word("static")),
            (NetKey::Ipv4Gateway, word("192.0.2.254")),
        ];
        let reset = "[Match]\nName=ens3\n[Network]\nAddress=192.0.2.10/24\nGateway=192.0.2.1\n\
                     Gateway=\nLLDP=yes\n";
        let got = edit(reset, &desired, &[NetKey::Ipv4Gateway]).unwrap();
        assert_eq!(
            got,
            "[Match]\nName=ens3\n[Network]\nAddress=192.0.2.10/24\nGateway=192.0.2.1\nGateway=\n\
             LLDP=yes\nGateway=192.0.2.254\n"
        );
        let c = read(&got, &[], "ens3");
        assert_eq!(
            c.gateway.map(|g| g.to_string()).as_deref(),
            Some("192.0.2.254")
        );
        let kept = "[Match]\nName=ens3\n[Network]\nAddress=192.0.2.10/24\nGateway=192.0.2.1\n\
                    Gateway=2001:db8::1\n";
        assert_eq!(
            edit(kept, &desired, &[NetKey::Ipv4Gateway]).unwrap(),
            "[Match]\nName=ens3\n[Network]\nAddress=192.0.2.10/24\nGateway=192.0.2.254\n\
             Gateway=2001:db8::1\n"
        );
    }

    /// Una sección `[Address]` antes de `[Network]` no mueve el sitio de las direcciones nuevas:
    /// van donde estaba la primera de `[Network]`. De la sección se quita su cuerpo; lo que la
    /// sigue queda.
    #[test]
    fn addresses_keep_their_place_after_an_address_section() {
        let text = "[Match]\nName=ens3\n[Address]\nAddress=192.0.2.8/24\n\n[Network]\n\
                    DNS=1.1.1.1\nAddress=192.0.2.9/24\nLLDP=yes\n";
        let desired = [
            (NetKey::Ipv4Method, word("static")),
            (NetKey::Ipv4Addresses, list(&["192.0.2.10/24"])),
        ];
        let got = edit(text, &desired, &[NetKey::Ipv4Addresses]).unwrap();
        assert_eq!(
            got,
            "[Match]\nName=ens3\n\n[Network]\nDNS=1.1.1.1\nAddress=192.0.2.10/24\nLLDP=yes\n"
        );
        assert_eq!(read(&got, &[], "ens3").addresses.len(), 1);
    }

    /// Un fichero sin `\n` final sigue sin él.
    #[test]
    fn a_file_without_a_final_newline_keeps_it() {
        let got = edit(
            "[Match]\nName=ens3\n[Network]\nDHCP=ipv4",
            &[(NetKey::UseDns, Value::Bool(false))],
            &[NetKey::UseDns],
        )
        .unwrap();
        assert_eq!(
            got,
            "[Match]\nName=ens3\n[Network]\nDHCP=ipv4\n\n[DHCPv4]\nUseDNS=no"
        );
    }

    /// Una asignación que sigue con `\` se sustituye entera, con el comentario de dentro; el de
    /// fuera queda.
    #[test]
    fn a_continued_assignment_is_replaced_whole() {
        let text = "[Match]\nName=ens3\n[Network]\nDomains=a.example \\\n  # dentro\n  \
                    b.example\n# fuera\nDHCP=ipv4\n";
        assert_eq!(read(text, &[], "ens3").search, ["a.example", "b.example"]);
        let got = edit(
            text,
            &[(NetKey::DnsSearch, list(&["c.example"]))],
            &[NetKey::DnsSearch],
        )
        .unwrap();
        assert_eq!(
            got,
            "[Match]\nName=ens3\n[Network]\nDomains=c.example\n# fuera\nDHCP=ipv4\n"
        );
    }

    /// Al quitar la ruta a un destino declarado, el comentario que precede a la sección siguiente
    /// queda con ella.
    #[test]
    fn a_replaced_route_keeps_what_follows_it() {
        let text = "[Match]\nName=ens3\n[Network]\nDHCP=ipv4\n[Route]\nDestination=10.0.0.0/8\n\
                    Gateway=10.0.2.250\n\n# la de gestión\n[Route]\nDestination=172.16.0.0/12\n\
                    Gateway=10.0.2.253\n";
        let got = edit(
            text,
            &[(NetKey::Routes, list(&["10.0.0.0/8 via 10.0.2.254"]))],
            &[NetKey::Routes],
        )
        .unwrap();
        assert_eq!(
            got,
            "[Match]\nName=ens3\n[Network]\nDHCP=ipv4\n\n# la de gestión\n[Route]\n\
             Destination=172.16.0.0/12\nGateway=10.0.2.253\n\n[Route]\nDestination=10.0.0.0/8\n\
             Gateway=10.0.2.254\n"
        );
    }

    /// La ruta a un destino declarado escrita con bits de host (`10.23.45.67/8`, que networkd
    /// instala como `10.0.0.0/8`) se sustituye: no queda otro `[Route]` al mismo prefijo.
    #[test]
    fn a_route_written_with_host_bits_is_replaced() {
        let text = "[Match]\nName=ens3\n[Network]\nDHCP=ipv4\n[Route]\nDestination=10.23.45.67/8\n\
                    Gateway=10.0.2.250\n";
        let got = edit(
            text,
            &[(NetKey::Routes, list(&["10.0.0.0/8 via 10.0.2.254"]))],
            &[NetKey::Routes],
        )
        .unwrap();
        assert_eq!(
            got,
            "[Match]\nName=ens3\n[Network]\nDHCP=ipv4\n\n[Route]\nDestination=10.0.0.0/8\n\
             Gateway=10.0.2.254\n"
        );
    }

    /// Un `[Route]` con un prefijo que no es decimal sin más no se quita: `10.23.45.67/010` es
    /// `10.0.0.0/8` para networkd, no el `10.0.0.0/10` declarado.
    #[test]
    fn a_route_with_a_prefix_it_does_not_read_is_not_removed() {
        let text = "[Match]\nName=ens3\n[Network]\nDHCP=ipv4\n[Route]\n\
                    Destination=10.23.45.67/010\nGateway=10.0.2.250\n";
        let got = edit(
            text,
            &[(NetKey::Routes, list(&["10.0.0.0/10 via 10.0.2.254"]))],
            &[NetKey::Routes],
        )
        .unwrap();
        assert_eq!(
            got,
            format!("{text}\n[Route]\nDestination=10.0.0.0/10\nGateway=10.0.2.254\n")
        );
    }

    /// Aceptar la ruta por defecto de DHCP escribe las dos claves en `yes` (§2.8).
    #[test]
    fn accepting_the_default_route_writes_both_flags() {
        let text = "[Match]\nName=ens3\n[Network]\nDHCP=ipv4\n[DHCPv4]\nUseGateway=no\n\
                    UseRoutes=no\n";
        assert!(!read(text, &[], "ens3").accept_default_route);
        let got = edit(
            text,
            &[(NetKey::AcceptDefaultRoute, Value::Bool(true))],
            &[NetKey::AcceptDefaultRoute],
        )
        .unwrap();
        assert_eq!(
            got,
            "[Match]\nName=ens3\n[Network]\nDHCP=ipv4\n[DHCPv4]\nUseGateway=yes\nUseRoutes=yes\n"
        );
        assert!(read(&got, &[], "ens3").accept_default_route);
    }

    /// Una ruta a un destino declarado por una pasarela IPv6 no la cuenta el lector: no es de la
    /// receta y queda.
    #[test]
    fn a_route_through_an_ipv6_gateway_is_kept() {
        let text = "[Match]\nName=ens3\n[Network]\nDHCP=ipv4\n[Route]\nDestination=10.0.0.0/8\n\
                    Gateway=fe80::1\n";
        let got = edit(
            text,
            &[(NetKey::Routes, list(&["10.0.0.0/8 via 10.0.2.254"]))],
            &[NetKey::Routes],
        )
        .unwrap();
        assert_eq!(
            got,
            format!("{text}\n[Route]\nDestination=10.0.0.0/8\nGateway=10.0.2.254\n")
        );
    }

    /// El editor ve las mismas líneas que systemd 257.13 (`networkd::unit_lines`). Un
    /// `\u{a0}[Route]` no es una cabecera para systemd (VM `nd`, 25-11-2026: «Missing '='»): lo de
    /// debajo es de `[Network]`, y editar `routes` no lo quita.
    #[test]
    fn a_line_systemd_does_not_take_for_a_header_is_not_a_section() {
        let text = "[Match]\nName=ens3\n[Network]\nAddress=192.0.2.10/24\n\u{a0}[Route]\n\
                    Destination=10.0.0.0/8\nGateway=192.0.2.254\n";
        let got = edit(
            text,
            &[(NetKey::Routes, list(&["10.0.0.0/8 via 192.0.2.1"]))],
            &[NetKey::Routes],
        )
        .unwrap();
        assert_eq!(
            got,
            format!("{text}\n[Route]\nDestination=10.0.0.0/8\nGateway=192.0.2.1\n")
        );
        let c = read(&got, &[], "ens3");
        assert_eq!(c.gateway, "192.0.2.254".parse().ok());
        assert_eq!(
            c.routes_to(&[("10.0.0.0".parse().unwrap(), 8)]),
            ["10.0.0.0/8 via 192.0.2.1"]
        );
    }

    /// Una línea sin `=` que acaba en `\` se traga la siguiente (VM `nd`: «Unknown key 'Foo
    /// Gateway'»): esa no es un `Gateway=` que sustituir, sino una asignación de `Foo Gateway`, y
    /// la pasarela va detrás.
    #[test]
    fn a_line_swallowed_by_a_continuation_is_not_an_assignment() {
        let text =
            "[Match]\nName=ens3\n[Network]\nAddress=192.0.2.10/24\nFoo\\\nGateway=192.0.2.9\n";
        let got = edit(
            text,
            &[(NetKey::Ipv4Gateway, word("192.0.2.1"))],
            &[NetKey::Ipv4Gateway],
        )
        .unwrap();
        assert_eq!(got, format!("{text}Gateway=192.0.2.1\n"));
        assert_eq!(read(&got, &[], "ens3").gateway, "192.0.2.1".parse().ok());
    }

    /// El primer BOM del fichero no es parte de la línea, aunque no esté en la primera (VM `nd`),
    /// y se conserva.
    #[test]
    fn a_header_after_the_first_byte_order_mark_is_a_section() {
        let text =
            "[Match]\nName=ens3\n\u{feff}[Network]\nAddress=192.0.2.10/24\nGateway=192.0.2.9\n";
        let got = edit(
            text,
            &[(NetKey::Ipv4Gateway, word("192.0.2.1"))],
            &[NetKey::Ipv4Gateway],
        )
        .unwrap();
        assert_eq!(got, text.replace("192.0.2.9", "192.0.2.1"));
    }

    /// Un fichero que networkd no carga no se edita: lo que escribiera tampoco lo cargaría.
    #[test]
    fn a_file_networkd_does_not_load_is_not_edited() {
        let why = edit(
            "[Match]\nName=ens3\n[Network]\nDHCP=ipv4\n[Route\nDestination=10.0.0.0/8\n",
            &[(NetKey::UseDns, Value::Bool(false))],
            &[NetKey::UseDns],
        )
        .unwrap_err();
        assert!(why.contains("invalid section header"), "{why}");
    }

    /// Con dos BOM al principio de una línea, sustituir la del primero haría que systemd se saltara
    /// el segundo: `IPv6AcceptRA=no` pasaría a contar. No se edita.
    #[test]
    fn a_file_with_two_byte_order_marks_is_not_edited() {
        let text = "[Match]\nName=ens3\n[Network]\nIPv6AcceptRA=yes\n\u{feff}Gateway=192.0.2.9\n\
                    \u{feff}IPv6AcceptRA=no\n";
        let why = edit(
            text,
            &[(NetKey::Ipv4Gateway, word("192.0.2.1"))],
            &[NetKey::Ipv4Gateway],
        )
        .unwrap_err();
        assert!(why.contains("byte order mark"), "{why}");
    }

    /// Una cabecera que sigue con `\` en una línea vacía es una cabecera: lo de la sección va tras
    /// las dos líneas, no dentro de su continuación (`[DHCPv4] UseDNS=no` no sería una cabecera).
    #[test]
    fn what_goes_after_a_continued_header_goes_after_the_whole_header() {
        let text = "[Match]\nName=ens3\n[Network]\nDHCP=ipv4\n[DHCPv4]\\\n\n";
        let got = edit(
            text,
            &[(NetKey::UseDns, Value::Bool(false))],
            &[NetKey::UseDns],
        )
        .unwrap();
        assert_eq!(got, format!("{text}UseDNS=no\n"));
        let c = read(&got, &[], "ens3");
        assert!(c.problems.is_empty() && !c.use_dns, "{c:?}");
    }

    /// Sin `\n` final, quitar la última línea de un fichero con `\r\n` no deja un `\r` suelto, que
    /// sería otro salto de línea.
    #[test]
    fn a_crlf_file_without_a_final_newline_keeps_its_line_breaks() {
        let text =
            "[Match]\r\nName=ens3\r\n[Network]\r\nDHCP=ipv4\r\nDescription=lan\r\nDNS=1.1.1.1";
        let got = edit(
            text,
            &[(NetKey::DnsMethod, word("inherit"))],
            &[NetKey::DnsMethod],
        )
        .unwrap();
        assert_eq!(
            got,
            "[Match]\r\nName=ens3\r\n[Network]\r\nDHCP=ipv4\r\nDescription=lan\r\n"
        );
        let c = read(&got, &[], "ens3");
        assert!(c.problems.is_empty() && c.dns_servers.is_empty(), "{c:?}");
    }

    /// Un fichero que acaba dentro de una línea que sigue: lo que se añade al final va tras una
    /// línea vacía, que la cierra; si no, se uniría a ella (`SendHostname=no UseGateway=no`).
    #[test]
    fn what_is_added_after_an_open_continuation_does_not_join_it() {
        let text = "[Match]\nName=ens3\n[Network]\nDHCP=ipv4\n[DHCPv4]\nSendHostname=no\\\n";
        let got = edit(
            text,
            &[(NetKey::AcceptDefaultRoute, Value::Bool(false))],
            &[NetKey::AcceptDefaultRoute],
        )
        .unwrap();
        assert_eq!(got, format!("{text}\nUseGateway=no\nUseRoutes=no\n"));
        let (lines, open) = super::unit_lines(&got).unwrap();
        assert!(!open);
        assert!(lines.contains(&(
            "SendHostname=no\\",
            super::Kind::Assign {
                key: "SendHostname".to_owned(),
                value: "no".to_owned()
            }
        )));
    }

    /// La línea vacía que cierra una línea que sigue al final es parte de ella: lo que se añade
    /// después a su sección va detrás, no dentro de la continuación (`IPv6AcceptRA=no
    /// Domains=…`).
    #[test]
    fn a_second_edit_after_closing_an_open_continuation_does_not_join_it() {
        let text = "[Match]\nName=ens3\n[Network]\nDHCP=ipv4\nIPv6AcceptRA=no\\\n";
        let got = edit(
            text,
            &[
                (NetKey::UseDns, Value::Bool(false)),
                (NetKey::DnsSearch, list(&["example.org"])),
            ],
            &[NetKey::UseDns, NetKey::DnsSearch],
        )
        .unwrap();
        assert_eq!(
            got,
            format!("{text}\nDomains=example.org\n[DHCPv4]\nUseDNS=no\n")
        );
        let c = read(&got, &[], "ens3");
        assert!(c.problems.is_empty() && !c.use_dns, "{c:?}");
        assert_eq!(c.search, ["example.org"]);
        let (lines, _) = super::unit_lines(&got).unwrap();
        assert!(lines.contains(&(
            "IPv6AcceptRA=no\\",
            super::Kind::Assign {
                key: "IPv6AcceptRA".to_owned(),
                value: "no".to_owned()
            }
        )));
    }
}
