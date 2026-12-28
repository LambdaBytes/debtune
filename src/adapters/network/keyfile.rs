//! Lo configurado de una interfaz en el keyfile de su perfil de NetworkManager (plan de P3, §2.7),
//! y lo que impide adoptarlo. La sintaxis es la de GKeyFile: grupos `[nombre]`, `clave=valor`,
//! comentarios con `#`, escapes `\s \n \t \r \\`, y listas separadas por `;` (con `\;` dentro).

use std::net::Ipv4Addr;

use super::{
    Configured, ConfiguredRoute, NetKey, OtherDefault, Problem, ipv4_prefix, route_destination,
    zero_prefix,
};
use crate::model::recipe::{Ipv4Method, parse_domain};

/// Un espacio para GKeyFile (`g_ascii_isspace`): espacio, tabulador, salto de línea, retorno de
/// carro y salto de página. Una clave precedida de otro carácter, como U+00A0 o el tabulador
/// vertical U+000B, es otra clave para NetworkManager (P3-4a, `p34.f9-nbsp-key` y
/// `p34.f11-vt-ff-key`).
pub(super) fn gspace(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0c')
}

/// Los grupos del keyfile con sus claves, en orden. Una clave con locale (`clave[es]`) no cuenta.
fn groups(text: &str) -> Vec<(String, Vec<(String, String)>)> {
    let mut out: Vec<(String, Vec<(String, String)>)> = Vec::new();
    for raw in text.lines() {
        let line = raw.trim_start_matches(gspace);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line
            .trim_end_matches(gspace)
            .strip_prefix('[')
            .and_then(|l| l.strip_suffix(']'))
        {
            out.push((name.to_owned(), Vec::new()));
        } else if let Some((key, value)) = line.split_once('=') {
            let key = key.trim_end_matches(gspace);
            if key.contains('[') {
                continue;
            }
            if let Some((_, entries)) = out.last_mut() {
                // GKeyFile no cuenta los espacios entre `=` y el valor.
                entries.push((key.to_owned(), value.trim_start_matches(gspace).to_owned()));
            }
        }
    }
    out
}

/// El valor sin los escapes de GKeyFile.
fn unescape(value: &str) -> String {
    let mut out = String::new();
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('s') => out.push(' '),
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some(other) => out.push(other),
            None => {}
        }
    }
    out
}

/// Un dominio que le llega por D-Bus como lo enseña resolved 257 en `Domains`, con `\DDD` lo que
/// no es `[A-Za-z0-9_-]` (`dns_name_concat` y `dns_label_escape`, src/shared/dns-domain.c; VM
/// `nm`, 8-12-2026), o `None` si rechaza la lista entera (o no se sabe, con un `\`).
fn resolved_name(name: &str) -> Option<String> {
    let valid = !name.contains('\\')
        && name.len() <= 253
        && (name.is_empty() // La raíz, de `~.`.
            || name.split('.').all(|label| {
                (1..=63).contains(&label.len()) && label.bytes().all(|b| b >= b' ' && b != 0x7f)
            }));
    valid.then(|| {
        name.bytes()
            .map(|b| match b {
                b'.' | b'_' | b'-' => char::from(b).to_string(),
                b if b.is_ascii_alphanumeric() => char::from(b).to_string(),
                b => format!("\\{b:03}"),
            })
            .collect()
    })
}

/// El primer escape de una lista que GKeyFile rechaza, y con él la clave entera: solo admite `\s`,
/// `\n`, `\t`, `\r`, `\\` y `\;` (`g_key_file_parse_value_as_string`; VM `nm`, 8-12-2026).
fn rejected_escape(value: &str) -> Option<String> {
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('s' | 'n' | 't' | 'r' | '\\' | ';') => {}
                Some(other) => return Some(format!("\\{other}")),
                None => return Some("\\".to_owned()),
            }
        }
    }
    None
}

/// Una lista de GKeyFile: separada por `;`, con `\;` dentro de un elemento.
fn list(value: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        match c {
            ';' => out.push(unescape(&std::mem::take(&mut current))),
            '\\' => {
                current.push('\\');
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        out.push(unescape(&current));
    }
    out.retain(|e| !e.is_empty());
    out
}

const DEFAULT_ROUTE: [NetKey; 2] = [NetKey::Ipv4Gateway, NetKey::AcceptDefaultRoute];

/// El valor de `key` en `[group]`, sin escapes: lo último que dice, como GKeyFile.
pub fn value(text: &str, group: &str, key: &str) -> Option<String> {
    groups(text)
        .iter()
        .filter(|(g, _)| g == group)
        .flat_map(|(_, e)| e)
        .rev()
        .find(|(k, _)| k == key)
        .map(|(_, v)| unescape(v))
}

/// Lo configurado para `interface` (con su MAC actual `mac`) en el keyfile `text`.
pub fn read(text: &str, interface: &str, mac: Option<&str>) -> Configured {
    read_with(text, Some((interface, mac)))
}

/// Lo configurado en el keyfile `text` de un perfil del NetworkManager de Raspberry Pi OS, sin D9:
/// lo que persiste es el YAML, y su atado se mira en el YAML predicho (plan de P3, §2.10,
/// regla 6).
pub fn read_netplan(text: &str) -> Configured {
    read_with(text, None)
}

/// `read`, con la comprobación de D9 para `binding` (la interfaz y su MAC) o sin ella.
fn read_with(text: &str, binding: Option<(&str, Option<&str>)>) -> Configured {
    let mut c = Configured::default();
    let groups = groups(text);
    // Como GKeyFile, una clave repetida vale lo último que dice.
    let raw = |group: &str, key: &str| {
        groups
            .iter()
            .filter(|(g, _)| g == group)
            .flat_map(|(_, e)| e)
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
    };
    let get = |group: &str, key: &str| raw(group, key).map(|v| unescape(&v));
    // D9: ligado a la interfaz por nombre o, sin nombre, por su MAC actual.
    let name = get("connection", "interface-name");
    let profile_mac =
        get("ethernet", "mac-address").or_else(|| get("802-3-ethernet", "mac-address"));
    let bound = binding.is_none_or(|(interface, mac)| match (&name, &profile_mac) {
        (Some(n), _) => n == interface,
        (None, Some(m)) => mac.is_some_and(|mac| m.eq_ignore_ascii_case(mac)),
        (None, None) => false,
    });
    if !bound {
        c.problems.push(Problem::all(
            "the profile is not bound to this interface: it has no interface-name with its name \
             and no mac-address with its MAC (D9)",
        ));
    }
    let flag = |c: &mut Configured, key: &str, keys: &[NetKey]| {
        let value = get("ipv4", key)?;
        match gboolean(&value) {
            Some(v) => Some(v),
            None => {
                c.problems.push(Problem::of(
                    keys,
                    format!("[ipv4] {key}={value} is not a boolean"),
                ));
                None
            }
        }
    };
    let never_default = flag(&mut c, "never-default", &DEFAULT_ROUTE).unwrap_or(false);
    let ignore_auto_dns = flag(&mut c, "ignore-auto-dns", &[NetKey::UseDns]).unwrap_or(false);
    let ignore_auto_routes =
        flag(&mut c, "ignore-auto-routes", &[NetKey::AcceptDefaultRoute]).unwrap_or(false);
    c.accept_default_route = !never_default;
    c.use_dns = !ignore_auto_dns;
    if ignore_auto_routes {
        c.problems.push(Problem::of(
            &[NetKey::AcceptDefaultRoute],
            "[ipv4] ignore-auto-routes=true may also drop the DHCP default route (not proven)",
        ));
    }
    // Cada clave una vez, con su último valor.
    let mut ipv4: Vec<&(String, String)> = Vec::new();
    for entry in groups
        .iter()
        .filter(|(g, _)| g == "ipv4")
        .flat_map(|(_, e)| e)
    {
        ipv4.retain(|(k, _)| *k != entry.0);
        ipv4.push(entry);
    }
    // NetworkManager toma la pasarela de la `addressN` de menor número que la lleve, no la primera
    // del texto (P3-4a, `p34.f7-address-gateway`).
    let mut address_gateway: Option<(u32, Ipv4Addr)> = None;
    let mut addresses: Vec<(u32, (Ipv4Addr, u8))> = Vec::new();
    let mut routes: Vec<(u32, ConfiguredRoute)> = Vec::new();
    for (key, written) in &ipv4 {
        let value = unescape(written);
        // NetworkManager descarta una `addressN` o una `routeN` con un espacio dentro, y rechaza el
        // fichero si el espacio va al final (P3-4a, `p34.f10-spaces-in-entries`): lo que leería este lector no es lo que carga NM.
        //
        if (numbered(key, "address").is_some() || numbered(key, "route").is_some())
            && value.chars().any(char::is_whitespace)
        {
            c.problems.push(Problem::all(format!(
                "[ipv4] {key}={value} has a space inside, and NetworkManager does not load it as \
                 written"
            )));
            continue;
        }
        if let Some(n) = numbered(key, "address") {
            // Solo la forma que escriben nmcli y Netplan: las demás, NetworkManager 1.52.1 las
            // interpreta, descarta la entrada o no carga el perfil, según cuál (VM `nm`, 21-12-2026).
            let Some((address, gateway)) = canonical_address(written) else {
                c.problems.push(Problem::all(format!(
                    "[ipv4] {key}={value} is not address/prefix with an optional ,gateway, the \
                     only form this build reads as NetworkManager does"
                )));
                continue;
            };
            addresses.push((n, address));
            if let Some(g) = gateway {
                if address_gateway.is_none_or(|(m, _)| n < m) {
                    address_gateway = Some((n, g));
                }
            }
        } else if let Some(n) = numbered(key, "route") {
            let mut parts = value.split(',');
            let written = parts.next();
            // Un prefijo que NetworkManager lee como 0 (`00`) es otra forma de la ruta por
            // defecto, además del problema de `routes` (`zero_prefix`).
            let zero = written.is_some_and(|w| zero_prefix(w, reads_zero));
            if zero {
                c.problems.push(Problem::of(
                    &[NetKey::Routes],
                    format!(
                        "[ipv4] {key}={value} is not an IPv4 route with a plain decimal prefix"
                    ),
                ));
            }
            let destination = if zero {
                Some((Ipv4Addr::UNSPECIFIED, 0))
            } else {
                written.and_then(route_destination)
            };
            let via = parts.next().map(str::trim).filter(|v| !v.is_empty());
            let metric = parts.next().map(str::trim);
            match destination {
                Some((_, 0)) => {
                    c.other_default_route = true;
                    c.other_defaults.push(OtherDefault {
                        source: key.clone(),
                        via: via.and_then(|v| v.parse().ok()),
                        metric: metric.and_then(|m| m.parse().ok()),
                    });
                    c.problems.push(Problem::of(
                        &DEFAULT_ROUTE,
                        format!(
                            "[ipv4] {key} is a route to 0.0.0.0/0, another form of the default \
                             route"
                        ),
                    ));
                }
                Some(destination) => {
                    let parsed_via = via.map(str::parse::<Ipv4Addr>);
                    let parsed_metric = metric.map(str::parse::<u32>);
                    routes.push((
                        n,
                        ConfiguredRoute {
                            destination,
                            via: parsed_via.clone().and_then(Result::ok),
                            metric: parsed_metric.clone().and_then(Result::ok),
                            extra: parsed_via.is_some_and(|v| v.is_err())
                                || parsed_metric.is_some_and(|m| m.is_err()),
                        },
                    ));
                }
                None => c.problems.push(Problem::of(
                    &[NetKey::Routes],
                    format!(
                        "[ipv4] {key}={value} is not an IPv4 route with a plain decimal prefix"
                    ),
                )),
            }
        } else if (key.starts_with("address") || key.starts_with("route"))
            && key
                .strip_suffix("_options")
                .and_then(|k| numbered(k, "route"))
                .is_none()
        {
            // `addresses`, `routes`, `address0`, `route01`…: otras formas que este build no lee.
            c.problems.push(Problem::all(format!(
                "[ipv4] has the key {key}, a form of addresses or routes this build does not read"
            )));
        }
    }
    addresses.sort_by_key(|(n, _)| *n);
    c.addresses = addresses.into_iter().map(|(_, a)| a).collect();
    routes.sort_by_key(|(n, _)| *n);
    for (n, route) in &mut routes {
        if ipv4.iter().any(|(k, _)| *k == format!("route{n}_options")) {
            route.extra = true;
        }
    }
    c.routes = routes.into_iter().map(|(_, r)| r).collect();
    // Ilegible o vacía, NetworkManager no carga el perfil; `0.0.0.0` lo deja sin pasarela, también
    // la de las `addressN` (VM `nm`, 21-12-2026).
    c.gateway = match raw("ipv4", "gateway") {
        Some(g) => match canonical_gateway(&g) {
            Some(g) => Some(g),
            None => {
                c.problems.push(Problem::all(format!(
                    "[ipv4] gateway={g} is not an IPv4 gateway as NetworkManager reads one"
                )));
                None
            }
        },
        None => address_gateway.map(|(_, g)| g),
    };
    // Con `gateway=` y sin ninguna `addressN`, NetworkManager no carga el perfil (P3-4a,
    // `p34.f3-gateway-without-addresses`; VM `nm`, 21-12-2026).
    if c.addresses.is_empty() && raw("ipv4", "gateway").is_some() {
        c.problems.push(Problem::all(
            "[ipv4] has gateway= and no addressN, and NetworkManager does not load the profile",
        ));
    }
    // Sin pasarela configurada no hay nada que NetworkManager ignore: se lee como ninguna
    // (Raspberry Pi OS, 3-12-2026: la TUI no calculaba ningún plan de `eth0`).
    if never_default && c.gateway.is_some() {
        c.problems.push(Problem::of(
            &[NetKey::Ipv4Gateway],
            "[ipv4] never-default=true makes NetworkManager ignore gateway=",
        ));
    }
    for server in raw("ipv4", "dns").map(|v| list(&v)).unwrap_or_default() {
        match server.parse::<Ipv4Addr>() {
            Ok(s) => c.dns_servers.push(s),
            Err(_) => c.problems.push(Problem::of(
                &[NetKey::DnsMethod, NetKey::DnsServers],
                format!("[ipv4] dns= has {server}, which is not a plain IPv4 address"),
            )),
        }
    }
    // Lo que resolved deja de búsqueda (VM `nm`, 8-12-2026): NetworkManager 1.52.1 descarta los
    // que empiezan por `.` o tienen `..`, quita un `.` final y los repetidos exactos
    // (`_check_and_add_domain`); resolved deja el primero de los iguales sin caja, con el `~` del
    // último. Un nombre que no es simple bloquea aunque se lea.
    let mut sent: Vec<String> = Vec::new();
    let mut domains: Vec<(String, bool)> = Vec::new();
    let mut unknown = false;
    let mut search = raw("ipv4", "dns-search");
    // GKeyFile corta el valor en un NUL (VM `nm`, 8-12-2026).
    if let Some(at) = search.as_deref().and_then(|v| v.find('\0')) {
        c.problems.push(Problem::of(
            &[NetKey::DnsSearch],
            "[ipv4] dns-search= has a NUL byte: NetworkManager reads up to it".to_owned(),
        ));
        search = search.map(|v| v[..at].to_owned());
    }
    // Con un escape que GKeyFile rechaza, NetworkManager no lee la lista: resolved no recibe nada.
    let rejected = search.as_deref().and_then(rejected_escape);
    if let Some(escape) = &rejected {
        c.problems.push(Problem::of(
            &[NetKey::DnsSearch],
            format!("[ipv4] dns-search= has the escape {escape}: NetworkManager ignores the key"),
        ));
    }
    for domain in search
        .filter(|_| rejected.is_none())
        .map(|v| list(&v))
        .unwrap_or_default()
    {
        let route = domain.starts_with('~');
        if route {
            c.problems.push(Problem::of(
                &[NetKey::DnsSearch],
                format!("[ipv4] dns-search= has the routing domain {domain}"),
            ));
            c.routing_domains.push(domain.clone());
        } else if parse_domain(domain.strip_suffix('.').unwrap_or(&domain)).is_none() {
            c.problems.push(Problem::of(
                &[NetKey::DnsSearch],
                format!("[ipv4] dns-search= has {domain}, which is not a plain domain name"),
            ));
        }
        let kept = domain.strip_suffix('.').unwrap_or(&domain);
        if domain.starts_with('.') || domain.contains("..") || sent.iter().any(|s| s == kept) {
            continue;
        }
        sent.push(kept.to_owned());
        let name = kept.strip_prefix('~').unwrap_or(kept);
        match resolved_name(name) {
            None => unknown = true,
            Some(shown) => match domains
                .iter_mut()
                .find(|(d, _)| d.eq_ignore_ascii_case(&shown))
            {
                Some((_, was)) => *was = route,
                None => domains.push((shown, route)),
            },
        }
    }
    if !unknown {
        c.search = domains
            .into_iter()
            .filter_map(|(d, route)| (!route).then_some(d))
            .collect();
    }
    let method = get("ipv4", "method").unwrap_or_else(|| "auto".to_owned());
    c.method = match (method.as_str(), c.addresses.is_empty()) {
        ("auto", true) => Some(Ipv4Method::Dhcp),
        ("manual", _) => Some(Ipv4Method::Static),
        ("auto", false) => {
            c.problems.push(Problem::of(
                &[NetKey::Ipv4Method],
                "[ipv4] method=auto with static addresses at once",
            ));
            None
        }
        (other, _) => {
            c.problems.push(Problem::all(format!(
                "[ipv4] method={other} is not auto or manual"
            )));
            None
        }
    };
    c
}

/// Una `addressN` tal como está en el fichero, en la forma que escriben nmcli y Netplan:
/// `a.b.c.d/p` (`ipv4_prefix`) y, si la lleva, `,pasarela` (`canonical_gateway`). Con un escape, un
/// `;` (otro separador para NetworkManager), un NUL o más campos, `None`.
fn canonical_address(raw: &str) -> Option<((Ipv4Addr, u8), Option<Ipv4Addr>)> {
    if raw.contains(['\\', ';', '\0']) {
        return None;
    }
    let mut fields = raw.split(',');
    let address = ipv4_prefix(fields.next()?)?;
    let gateway = match fields.next() {
        Some(g) => Some(canonical_gateway(g)?),
        None => None,
    };
    fields.next().is_none().then_some((address, gateway))
}

/// Una pasarela tal como está en el fichero: una IPv4 en su forma normal, y no `0.0.0.0`, que para
/// NetworkManager es ninguna.
fn canonical_gateway(raw: &str) -> Option<Ipv4Addr> {
    raw.parse::<Ipv4Addr>().ok().filter(|g| !g.is_unspecified())
}

/// Un booleano de GKeyFile: `true`, `false`, `1` o `0`; otro valor no se lee.
fn gboolean(text: &str) -> Option<bool> {
    match text.trim_end() {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

/// El mayor `N` de una `addressN` o `routeN` que NetworkManager carga: descarta `route2147483648`
/// y conserva `route2147483647` (P3-4a, `p34.f8-route-index`).
pub(super) const MAX_INDEX: u32 = 2_147_483_647;

/// `N` si `key` es `<prefijo>N` con `N` de 1 a `MAX_INDEX`. Una clave con un `N` mayor la descarta
/// NetworkManager: no se lee como dirección ni como ruta, y el lector la trata como una forma que
/// no conoce.
pub(super) fn numbered(key: &str, prefix: &str) -> Option<u32> {
    let n = key.strip_prefix(prefix)?;
    (!n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) && !n.starts_with('0'))
        .then(|| n.parse().ok())
        .flatten()
        .filter(|n| *n <= MAX_INDEX)
}

/// Si un prefijo de `routeN` se cuenta como 0. NetworkManager 1.52.1 lo lee solo con dígitos y en
/// base 10 (`read_field` y `get_one_int`, src/libnm-core-impl/nm-keyfile.c): `00` es 0, y `0x0`
/// o `+0` descartan la ruta (VM `nm`, 25-11-2026). `+0` se sigue contando como 0, como antes de
/// leer el prefijo solo en decimal: bloquea de más, no de menos.
fn reads_zero(prefix: &str) -> bool {
    let digits = prefix.strip_prefix('+').unwrap_or(prefix);
    !digits.is_empty() && digits.bytes().all(|b| b == b'0')
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{list, read};
    use crate::adapters::network::{NetKey, OtherDefault};
    use crate::model::recipe::Ipv4Method;

    /// El perfil `p3-ens3` de la VM `nm` (P3-0).
    const P3_ENS3: &str = "[connection]\nid=p3-ens3\nuuid=2ea1bcd4-9ecf-489a-87f3-d59bd178bb75\n\
        type=ethernet\ninterface-name=ens3\ntimestamp=1794488224\n\n[ethernet]\n\n[ipv4]\n\
        method=auto\n\n[ipv6]\naddr-gen-mode=default\nmethod=auto\n\n[proxy]\n";

    /// El perfil del instalador netinst (P3-0): sin `interface-name` ni MAC.
    const NETINST: &str = "\n[connection]\nid=Wired connection 1\n\
        uuid=22da1f97-af04-412e-aae6-3b874a83dea7\ntype=802-3-ethernet\n\n[802-3-ethernet]\n\n\
        [ipv4]\nmethod=auto\n\n[ipv6]\nmethod=auto\nip6-privacy=2\n";

    #[test]
    fn the_profiles_of_the_vms() {
        let c = read(P3_ENS3, "ens3", Some("52:54:00:00:01:01"));
        assert_eq!(c.method, Some(Ipv4Method::Dhcp));
        assert!(c.accept_default_route && c.use_dns);
        assert!(c.problems.is_empty(), "{:?}", c.problems);
        let other = read(P3_ENS3, "ens4", None);
        assert!(other.problem(NetKey::Ipv4Method).is_some());
        let netinst = read(NETINST, "ens3", Some("52:54:00:00:01:01"));
        assert!(
            netinst.problem(NetKey::DnsSearch).is_some(),
            "D9: {:?}",
            netinst.problems
        );
        let by_mac = format!("{NETINST}[802-3-ethernet]\nmac-address=52:54:00:00:01:01\n");
        assert!(
            read(&by_mac, "ens3", Some("52:54:00:00:01:01"))
                .problems
                .is_empty()
        );
        assert!(
            !read(&by_mac, "ens3", Some("52:54:00:00:01:02"))
                .problems
                .is_empty()
        );
    }

    #[test]
    fn a_manual_profile_with_lists_and_routes() {
        let c = read(
            "[connection]\ninterface-name=ens3\n[ipv4]\nmethod=manual\naddress2=198.51.100.5/25\n\
             address1=192.0.2.10/24,192.0.2.1\ndns=1.1.1.1;9.9.9.9;\ndns-search=example.org;lan;\n\
             route1=10.0.0.0/8,192.0.2.254,100\nroute2=172.16.0.0/12,192.0.2.253\n\
             route2_options=table=10\nignore-auto-dns=true\n",
            "ens3",
            None,
        );
        assert_eq!(c.method, Some(Ipv4Method::Static));
        assert_eq!(c.addresses[0], (Ipv4Addr::new(192, 0, 2, 10), 24));
        assert_eq!(c.gateway, Some(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(c.dns_servers.len(), 2);
        assert_eq!(c.search, vec!["example.org", "lan"]);
        assert_eq!(c.routes[0].text(), "10.0.0.0/8 via 192.0.2.254 metric 100");
        assert!(c.routes[1].extra, "route2_options");
        assert!(!c.use_dns);
        assert!(c.problems.is_empty(), "{:?}", c.problems);
    }

    #[test]
    fn keys_that_override_a_managed_one_block_it() {
        let blocked = |ipv4: &str, key: NetKey| {
            let c = read(
                &format!("[connection]\ninterface-name=ens3\n[ipv4]\n{ipv4}"),
                "ens3",
                None,
            );
            assert!(c.problem(key).is_some(), "{key}: {ipv4}: {:?}", c.problems);
        };
        blocked(
            "method=auto\nignore-auto-routes=true\n",
            NetKey::AcceptDefaultRoute,
        );
        blocked(
            "method=manual\naddress1=192.0.2.10/24\ngateway=192.0.2.1\nnever-default=true\n",
            NetKey::Ipv4Gateway,
        );
        blocked(
            "method=manual\naddress1=192.0.2.10/24,192.0.2.1\nnever-default=true\n",
            NetKey::Ipv4Gateway,
        );
        // Sin pasarela, `never-default=true` no deja nada ilegible.
        let c = read(
            "[connection]\ninterface-name=ens3\n[ipv4]\nmethod=auto\nnever-default=true\n",
            "ens3",
            None,
        );
        assert!(!c.accept_default_route);
        assert_eq!(c.gateway, None);
        assert!(c.problems.is_empty(), "{:?}", c.problems);
        blocked(
            "method=manual\naddress1=192.0.2.10/24\nroute1=0.0.0.0/0,192.0.2.1\n",
            NetKey::Ipv4Gateway,
        );
        blocked("method=auto\naddress1=192.0.2.10/24\n", NetKey::Ipv4Method);
        blocked("method=link-local\n", NetKey::DnsServers);
        blocked("method=manual\naddresses1=192.0.2.10/24\n", NetKey::Routes);
        blocked("method=auto\ndns=2001:db8::1;\n", NetKey::DnsServers);
        blocked("method=auto\ndns-search=~corp;\n", NetKey::DnsSearch);
    }

    /// NetworkManager 1.52.1 instala el destino de una `routeN` con los bits de host a cero
    /// (`_init_from_connection_ip`, src/core/nm-l3-config-data.c; VM `nm`, 25-11-2026):
    /// `10.23.45.67/8` es la ruta a `10.0.0.0/8`.
    #[test]
    fn a_route_destination_is_read_without_its_host_bits() {
        let c = read(
            "[connection]\ninterface-name=ens3\n[ipv4]\nmethod=manual\naddress1=192.0.2.10/24\n\
             route1=10.23.45.67/8,192.0.2.254\n",
            "ens3",
            None,
        );
        assert_eq!(
            c.routes_to(&[(Ipv4Addr::new(10, 0, 0, 0), 8)]),
            ["10.0.0.0/8 via 192.0.2.254"]
        );
    }

    /// El prefijo de una `routeN` solo se lee en decimal sin signo ni ceros a la izquierda:
    /// NetworkManager 1.52.1 descarta `route1=10.23.45.67/+8,…` y lee `/010` como `/10` (VM `nm`,
    /// 25-11-2026). Otra forma bloquea las rutas; `00`, que lee como 0, y `+0`, que se contaba
    /// como 0, también son otra forma de la ruta por defecto (VM `nm`: `0xa` se descarta).
    #[test]
    fn a_route_prefix_is_only_read_in_plain_decimal() {
        let route = |prefix: &str| {
            read(
                &format!(
                    "[connection]\ninterface-name=ens3\n[ipv4]\nmethod=manual\n\
                     address1=192.0.2.10/24\nroute1=10.23.45.67/{prefix},192.0.2.254\n"
                ),
                "ens3",
                None,
            )
        };
        for prefix in ["+8", "010", "08", "33", "0xa", "0x0"] {
            let c = route(prefix);
            assert!(
                c.routes.is_empty() && !c.other_default_route,
                "{prefix}: {c:?}"
            );
            assert!(
                c.problem(NetKey::Routes).is_some() && c.problem(NetKey::Ipv4Gateway).is_none(),
                "{prefix}: {:?}",
                c.problems
            );
        }
        for prefix in ["00", "+0"] {
            let c = route(prefix);
            assert!(
                c.routes.is_empty() && c.other_default_route,
                "{prefix}: {c:?}"
            );
            assert!(
                c.problem(NetKey::Routes).is_some() && c.problem(NetKey::Ipv4Gateway).is_some(),
                "{prefix}: {:?}",
                c.problems
            );
        }
    }

    /// El prefijo de una `addressN`, como el de una `routeN` (`ipv4_prefix`): NetworkManager 1.52.1
    /// solo lee dígitos en base 10 y descarta la dirección con `+24`. Otra forma bloquea en vez de
    /// leerse como 24.
    #[test]
    fn an_address_prefix_is_only_read_in_plain_decimal() {
        for prefix in ["+24", "024", "0x18", "33", ""] {
            let c = read(
                &format!(
                    "[connection]\ninterface-name=ens3\n[ipv4]\nmethod=manual\n\
                     address1=192.0.2.10/{prefix}\n"
                ),
                "ens3",
                None,
            );
            assert!(c.addresses.is_empty(), "{prefix}: {c:?}");
            assert!(
                c.problem(NetKey::Ipv4Addresses).is_some(),
                "{prefix}: {:?}",
                c.problems
            );
        }
    }

    /// Una `routeN` a `0.0.0.0/0` queda con su pasarela y su métrica, para mostrarla (plan de P3,
    /// §2.11, P3-5a); el indicador del plan no cambia.
    #[test]
    fn a_route_to_the_default_destination_is_kept_with_its_values() {
        let c = read(
            "[connection]\ninterface-name=ens3\n[ipv4]\nmethod=manual\naddress1=192.0.2.10/24\n\
             route1=0.0.0.0/0,192.0.2.1,50\nroute2=0.0.0.0/0\n",
            "ens3",
            None,
        );
        assert!(c.other_default_route);
        let shown: Vec<String> = c.other_defaults.iter().map(OtherDefault::text).collect();
        assert_eq!(
            shown,
            [
                "0.0.0.0/0 via 192.0.2.1 metric 50 (route1)",
                "0.0.0.0/0 (route2)"
            ]
        );
    }

    /// Las `addressN` y la `gateway=` en la forma que escriben nmcli y Netplan se leen como las
    /// carga NetworkManager 1.52.1; cualquier otra bloquea la interfaz entera, porque NM la
    /// interpreta, descarta la entrada o no carga el perfil según cuál (VM `nm`, 21-12-2026; lo
    /// que NM cargó va en cada caso).
    #[test]
    fn only_the_form_network_manager_writes_is_read() {
        let profile = |ipv4: &str| {
            read(
                &format!("[connection]\ninterface-name=ens3\n[ipv4]\nmethod=manual\n{ipv4}"),
                "ens3",
                None,
            )
        };
        let ip = |d| Ipv4Addr::new(192, 0, 2, d);
        let other = Ipv4Addr::new(198, 51, 100, 5);
        let read_as = [
            ("address1=192.0.2.10/24\n", vec![(ip(10), 24)], None),
            (
                "address1=192.0.2.10/24,192.0.2.1\n",
                vec![(ip(10), 24)],
                Some(ip(1)),
            ),
            (
                "address1=192.0.2.10/24\ngateway=192.0.2.1\n",
                vec![(ip(10), 24)],
                Some(ip(1)),
            ),
            (
                "address1=192.0.2.10/24,192.0.2.1\naddress2=198.51.100.5/25,198.51.100.1\n",
                vec![(ip(10), 24), (other, 25)],
                Some(ip(1)),
            ),
            (
                "address2=192.0.2.10/24,192.0.2.1\naddress1=198.51.100.5/25\n",
                vec![(other, 25), (ip(10), 24)],
                Some(ip(1)),
            ),
            (
                "address1=192.0.2.10/24,192.0.2.1\ngateway=192.0.2.254\n",
                vec![(ip(10), 24)],
                Some(ip(254)),
            ),
        ];
        for (ipv4, addresses, gateway) in read_as {
            let c = profile(ipv4);
            assert!(c.problems.is_empty(), "{ipv4}: {:?}", c.problems);
            assert_eq!((c.addresses, c.gateway), (addresses, gateway), "{ipv4}");
        }
        // NM interpreta (`;` como `,`, sin prefijo o con uno que no es el suyo como /24), descarta
        // la entrada (`,` o `,0.0.0.0` sin pasarela, una dirección ilegible) o no carga el perfil.
        for ipv4 in [
            "address1=192.0.2.10/24;192.0.2.1\n",
            "address1=192.0.2.10/24,192.0.2.1;\n",
            "address1=192.0.2.10,192.0.2.1\n",
            "address1=192.0.2.10/024,192.0.2.1\n",
            "address1=192.0.2.10/33,192.0.2.1\n",
            "address1=192.0.2.10/24,\n",
            "address1=192.0.2.10/24,0.0.0.0\n",
            "address1=192.0.2.10/24\naddress2=bad/24,198.51.100.1\n",
            "address1=bad,192.0.2.1\naddress2=198.51.100.5/25,198.51.100.1\n",
            "address1=192.0.2.10/+24,192.0.2.1\n",
            "address1=192.0.2.10/24,192.0.2.1,192.0.2.2\n",
            "address1=192.0.2.10/24\\,192.0.2.1\n",
            "address1=192.0.2.10/24,bad\naddress2=198.51.100.5/25,198.51.100.1\n",
            "address1=192.0.2.010/24,192.0.2.1\n",
            "address1=192.0.2.10/24,192.0.2.1\\q\n",
            "address1=192.0.2.10/24,192.0.2.1\ngateway=192.0.2.300\n",
            "address1=192.0.2.10/24,192.0.2.1\ngateway=0.0.0.0\n",
            "address1=192.0.2.10/24,192.0.2.1\ngateway=\n",
            "method=auto\ngateway=192.0.2.1\n",
        ] {
            let c = profile(ipv4);
            assert!(
                c.problems.iter().any(|p| p.keys.is_empty()),
                "{ipv4}: {:?}",
                c.problems
            );
        }
        // La pasarela de una entrada que no se lee no cuenta: la de 0.0.0.0 no es ninguna.
        let c = profile("address1=bad,192.0.2.1\naddress2=198.51.100.5/25,198.51.100.1\n");
        assert_eq!(c.gateway, Some(Ipv4Addr::new(198, 51, 100, 1)));
        let c = profile("address1=192.0.2.10/24,192.0.2.1\ngateway=0.0.0.0\n");
        assert_eq!(c.gateway, None);
    }

    /// Como NetworkManager 1.52.1 en la VM `nm`: la pasarela es la de la `addressN` de
    /// menor número que la lleve (`p34.f7-address-gateway`); un número por encima de `MAX_INDEX` no
    /// se carga (`p34.f8-route-index`); y una clave precedida de U+00A0 es otra
    /// (`p34.f9-nbsp-key`).
    #[test]
    fn as_network_manager_reads_them() {
        let profile = |ipv4: &str| {
            read(
                &format!("[connection]\ninterface-name=ens3\n[ipv4]\n{ipv4}"),
                "ens3",
                None,
            )
        };
        let c = profile(
            "method=manual\naddress2=192.0.2.20/24,192.0.2.2\naddress1=192.0.2.10/24,192.0.2.1\n",
        );
        assert_eq!(c.gateway, Some(Ipv4Addr::new(192, 0, 2, 1)));
        let c =
            profile("method=manual\naddress1=192.0.2.10/24\naddress2=192.0.2.20/24,192.0.2.2\n");
        assert_eq!(c.gateway, Some(Ipv4Addr::new(192, 0, 2, 2)));
        let c = profile(
            "method=manual\naddress1=192.0.2.10/24\nroute2147483647=10.1.0.0/16,192.0.2.254\n",
        );
        assert_eq!(c.routes.len(), 1);
        assert!(c.problems.is_empty(), "{:?}", c.problems);
        let c = profile(
            "method=manual\naddress1=192.0.2.10/24\nroute2147483648=10.2.0.0/16,192.0.2.254\n",
        );
        assert!(c.problem(NetKey::Routes).is_some(), "{:?}", c.problems);
        let c = profile("method=manual\naddress1=192.0.2.10/24\n\u{a0}dns=192.0.2.53;\n");
        assert!(c.dns_servers.is_empty());
        assert!(c.problems.is_empty(), "{:?}", c.problems);
        // El tabulador vertical tampoco es un espacio de GKeyFile; el salto de página sí
        // (`p34.f11-vt-ff-key`).
        let c = profile("method=manual\naddress1=192.0.2.10/24\n\x0bdns=192.0.2.53;\n");
        assert!(c.dns_servers.is_empty());
        let c = profile("method=manual\naddress1=192.0.2.10/24\n\x0cdns=192.0.2.53;\n");
        assert_eq!(c.dns_servers, [Ipv4Addr::new(192, 0, 2, 53)]);
        // Una entrada con un espacio dentro no la carga NM (`p34.f10-spaces-in-entries`):
        // no se lee su pasarela ni su dirección, y bloquea.
        for ipv4 in [
            "method=manual\naddress2=192.0.2.20/24,192.0.2.2\naddress1=192.0.2.10/24, 192.0.2.1\n",
            "method=manual\naddress1=192.0.2.10/24 ,192.0.2.1\n",
            "method=manual\naddress1=192.0.2.10/24\nroute1=10.1.0.0/16, 192.0.2.254\n",
        ] {
            let c = profile(ipv4);
            assert!(
                c.problems
                    .iter()
                    .any(|p| p.affects(NetKey::Ipv4Gateway) && p.message.contains("a space inside")),
                "{ipv4}: {:?}",
                c.problems
            );
        }
    }

    #[test]
    fn lists_unescape_their_separator() {
        assert_eq!(list("a;b\\;c;\\sd;"), vec!["a", "b;c", " d"]);
        assert!(list("").is_empty());
        // Por `read`, la lista se des-escapa una sola vez (revisión de Rust, hallazgo 9).
        let c = read(
            "[connection]\ninterface-name=ens3\n[ipv4]\nmethod=auto\ndns-search=corp\\;x;lan;\n",
            "ens3",
            None,
        );
        let problem = c.problem(NetKey::DnsSearch).map(|p| p.message.as_str());
        assert_eq!(
            problem,
            Some("[ipv4] dns-search= has corp;x, which is not a plain domain name")
        );
        assert_eq!(c.search, ["corp\\059x", "lan"]);
    }

    /// `dns-search=` como lo deja NetworkManager 1.52.1 en resolved (VM `nm`, 8-12-2026,
    /// `Domains` de resolved en una dummy): los que no le llegan no cuentan, los demás van como los
    /// enseña, escapados, y un nombre que rechaza deja sin dominios el enlace. Lo que no es un
    /// nombre simple bloquea.
    #[test]
    fn search_domains_are_the_ones_resolved_keeps() {
        let name = |last: &str| format!("{}{last}", "abcdefghi.".repeat(25));
        let (longest, too_long) = (name("abc"), name("abcd"));
        let label = format!("{}.example;o.example;", "a".repeat(64));
        let cases: &[(&str, &[&str], bool)] = &[
            (
                "a.example;A.Example;a.example.;b.example;",
                &["a.example", "b.example"],
                false,
            ),
            (
                "a.example;b.example;A.example;",
                &["a.example", "b.example"],
                false,
            ),
            ("c.example.;", &["c.example"], false),
            ("r.example;;s.example;", &["r.example", "s.example"], false),
            ("U.Example;", &["U.Example"], false),
            (
                "lan;com;co.uk;e.example;",
                &["lan", "com", "co.uk", "e.example"],
                false,
            ),
            (
                "localhost;x.localhost;localhost.localdomain;b.example;",
                &[
                    "localhost",
                    "x.localhost",
                    "localhost.localdomain",
                    "b.example",
                ],
                false,
            ),
            (".;f.example;", &["f.example"], true),
            ("..g;g..example;.h.example;i.example;", &["i.example"], true),
            ("c.example;~c.example;", &[], true),
            ("z.example;~Z.example.;", &[], true),
            ("~d.example;d.example;", &["d.example"], true),
            (
                "a.example;~a.example;a.example.;ok.example;",
                &["ok.example"],
                true,
            ),
            ("~.;t.example;", &["t.example"], true),
            ("~a..example;ok.example;", &["ok.example"], true),
            (
                "x_y.example;-m.example;n.example;",
                &["x_y.example", "-m.example", "n.example"],
                true,
            ),
            (
                "j.example\\;x;k.example;",
                &["j.example\\059x", "k.example"],
                true,
            ),
            (
                "ñ.example;l.example;",
                &["\\195\\177.example", "l.example"],
                true,
            ),
            (
                "x~y.example;v.example;",
                &["x\\126y.example", "v.example"],
                true,
            ),
            (
                " p.example ;q.example;",
                &["p.example\\032", "q.example"],
                true,
            ),
            ("~.x;y.example;", &[], true),
            ("a\\tb.example;q.example;", &[], true),
            (&label, &[], true),
            // Un escape que GKeyFile rechaza: NetworkManager no lee ninguno.
            ("~lab.example;bad\\q.example;ok.example;", &[], true),
            ("bad\\q.example;ok.example;", &[], true),
            ("ok.example;bad.example\\", &[], true),
            (
                "ok.example;a\\sb.example;",
                &["ok.example", "a\\032b.example"],
                true,
            ),
            ("ok.example;a\\\\b.example;", &[], true),
            // Lo que va tras un NUL no cuenta.
            ("~lab.example;\0\\q;", &[], true),
            ("a.example;\0b.example;", &["a.example"], true),
        ];
        let read_search = |search: &str| {
            read(
                &format!(
                    "[connection]\ninterface-name=ens3\n[ipv4]\nmethod=auto\ndns=192.0.2.53;\n\
                     dns-search={search}\n"
                ),
                "ens3",
                None,
            )
        };
        for &(search, kept, blocks) in cases {
            let c = read_search(search);
            assert_eq!(c.search, kept, "{search}");
            assert_eq!(
                c.problem(NetKey::DnsSearch).is_some(),
                blocks,
                "{search}: {:?}",
                c.problems
            );
        }
        assert_eq!(read_search("~a..example;").routing_domains, ["~a..example"]);
        let c = read_search("~lab.example;\0\\q;");
        assert_eq!(c.routing_domains, ["~lab.example"]);
        let c = read_search("~lab.example;bad\\q.example;");
        assert!(c.routing_domains.is_empty(), "{:?}", c.routing_domains);
        assert_eq!(
            c.problem(NetKey::DnsSearch).map(|p| p.message.as_str()),
            Some("[ipv4] dns-search= has the escape \\q: NetworkManager ignores the key")
        );
        let c = read_search(&format!("{longest};w.example;"));
        assert_eq!(c.search, [longest.as_str(), "w.example"]);
        assert!(c.problems.is_empty(), "{:?}", c.problems);
        let c = read_search(&format!("{too_long};w.example;"));
        assert!(c.search.is_empty(), "{:?}", c.search);
        assert!(c.problem(NetKey::DnsSearch).is_some());
    }

    /// Como GKeyFile: una clave repetida vale lo último, el espacio tras `=` no cuenta y los
    /// booleanos son `true`, `false`, `1` o `0`.
    #[test]
    fn keys_follow_gkeyfile() {
        let c = read(
            "[connection]\ninterface-name=ens3\n[ipv4]\nmethod=manual\n\
             address1=192.0.2.10/24\naddress1= 192.0.2.20/24\nnever-default=1\n",
            "ens3",
            None,
        );
        assert_eq!(c.addresses, vec![(Ipv4Addr::new(192, 0, 2, 20), 24)]);
        assert!(!c.accept_default_route);
        let blocked = |ipv4: &str, key: NetKey| {
            let c = read(
                &format!("[connection]\ninterface-name=ens3\n[ipv4]\n{ipv4}"),
                "ens3",
                None,
            );
            assert!(c.problem(key).is_some(), "{key}: {ipv4}: {:?}", c.problems);
        };
        blocked("method=auto\nnever-default=yes\n", NetKey::Ipv4Gateway);
        let yes = read(
            "[connection]\ninterface-name=ens3\n[ipv4]\nmethod=auto\nnever-default=yes\n",
            "ens3",
            None,
        );
        assert!(
            yes.problems
                .iter()
                .any(|p| p.message.contains("never-default=yes is not a boolean")),
            "{:?}",
            yes.problems
        );
        blocked(
            "method=manual\naddress0=192.0.2.10/24\n",
            NetKey::Ipv4Addresses,
        );
        blocked(
            "method=manual\nroute01=10.0.0.0/8,192.0.2.1\n",
            NetKey::Routes,
        );
        blocked(
            "method=manual\naddress1=192.0.2.10/24,192.0.2.x\n",
            NetKey::Ipv4Gateway,
        );
    }
}
