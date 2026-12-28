//! Lo configurado de una interfaz en su `.network` de systemd-networkd y sus drop-ins (plan de P3,
//! §2.7), y lo que impide adoptarlo. La sintaxis es la de systemd.syntax(7): secciones que pueden
//! repetirse, `Clave=Valor`, comentarios con `#` o `;`, líneas que siguen con `\` al final; en las
//! claves de lista, una asignación vacía vacía la lista. Las líneas se separan como el conf-parser
//! de systemd 257 (`unit_lines`), que el editor también usa: los dos ven lo que carga networkd.

use std::net::Ipv4Addr;

use super::{
    Configured, ConfiguredRoute, NetKey, OtherDefault, Problem, boolean, ipv4_prefix,
    plain_decimal, route_destination, zero_prefix,
};
use crate::model::recipe::{Ipv4Method, is_localhost, parse_domain};

/// Los espacios que recorta systemd (`WHITESPACE`, src/basic/string-util.h de la v257.13): solo
/// los ASCII. Un U+00A0 es parte de la línea, la clave o el valor.
const WHITESPACE: [char; 4] = [' ', '\t', '\n', '\r'];

/// `LONG_LINE_MAX` (src/basic/fileio.h): con una línea de este tamaño o más, o una continuación
/// de más, networkd no carga el fichero.
const LONG_LINE_MAX: usize = 1024 * 1024;

/// El papel de una línea física para el conf-parser de systemd 257.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Role {
    /// Vacía o con solo espacios.
    Blank,
    /// `#` o `;` tras los espacios: no cuenta, tampoco dentro de una continuación.
    Comment,
    /// La cabecera `[nombre]` de una sección.
    Section(String),
    /// `Clave=Valor`, en la primera línea física de la línea lógica, con lo de toda ella.
    Assign { key: String, value: String },
    /// Una línea lógica que systemd ignora con un aviso: sin `=` o sin clave.
    Ignored,
    /// Parte de la línea lógica anterior: su continuación o un comentario dentro de ella.
    Continued,
}

/// Las líneas físicas de un fichero de unidad con su papel, y si acaba dentro de una línea que
/// sigue.
pub(super) type UnitLines<'a> = (Vec<(&'a str, Role)>, bool);

/// Las líneas físicas de `text` (separadas por `\n`; la de un `\r\n` lleva su `\r`) con su papel,
/// como las lee el conf-parser de systemd 257.13 (`config_parse` y `parse_line`,
/// src/shared/conf-parser.c; cada caso, visto en la VM `nd` el 25-11-2026), y si el fichero acaba
/// dentro de una línea que sigue: lo que se añadiera detrás se uniría a ella. Err, con la causa: si
/// networkd no carga el fichero, o si tiene saltos de línea que systemd también separa
/// (`read_line_full`) y este lector no: un `\r` suelto o un NUL.
pub(super) fn unit_lines(text: &str) -> Result<UnitLines<'_>, String> {
    if text.contains('\0')
        || text
            .match_indices('\r')
            .any(|(i, _)| !text[i + 1..].starts_with('\n'))
    {
        return Err(
            "it has a line break other than LF or CR LF (a lone CR or a NUL), which \
                    DebTune does not read"
                .to_owned(),
        );
    }
    let not_loaded = |why: String| format!("systemd-networkd does not load it: {why}");
    let mut out: Vec<(&str, Role)> = Vec::new();
    // La línea lógica que sigue: su primera línea física y lo leído, con la `\` final cambiada por
    // un espacio, como hace systemd.
    let mut pending: Option<(usize, String)> = None;
    let mut bom_seen = false;
    let mut number = 0;
    for raw in text.split_terminator('\n') {
        number += 1;
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.len() >= LONG_LINE_MAX {
            return Err(not_loaded(format!("line {number} is 1 MiB or longer")));
        }
        // El comentario se mira antes de quitar el BOM, y se salta también dentro de una
        // continuación, que sigue después.
        if line.trim_start_matches(WHITESPACE).starts_with(['#', ';']) {
            let role = if pending.is_some() {
                Role::Continued
            } else {
                Role::Comment
            };
            out.push((raw, role));
            continue;
        }
        // Solo el primer BOM del fichero, en la línea que sea.
        let mut line = line;
        if !bom_seen {
            if let Some(rest) = line.strip_prefix('\u{feff}') {
                line = rest;
                bom_seen = true;
            }
        }
        let (start, mut logical) = match pending.take() {
            Some((start, so_far)) => {
                if so_far.len() + line.len() > LONG_LINE_MAX {
                    return Err(not_loaded(format!(
                        "the line continued up to line {number} is longer than 1 MiB"
                    )));
                }
                (start, so_far)
            }
            None => (out.len(), String::new()),
        };
        out.push((raw, Role::Continued));
        logical.push_str(line);
        // Sigue si acaba en una `\` sin escapar: una `\` escapa el carácter siguiente, también
        // otra `\`, y tras un espacio ya no es la última.
        let mut escaped = false;
        for c in line.chars() {
            escaped = !escaped && c == '\\';
        }
        if escaped {
            logical.pop();
            logical.push(' ');
            pending = Some((start, logical));
            continue;
        }
        out[start].1 = logical_role(&logical, number).map_err(not_loaded)?;
    }
    // Una continuación abierta al final del fichero también se lee.
    let open = pending.is_some();
    if let Some((start, logical)) = pending {
        out[start].1 = logical_role(&logical, number).map_err(not_loaded)?;
    }
    Ok((out, open))
}

/// El papel de la línea lógica `l`, que acaba en la línea física `number`, como `parse_line`.
/// Err: lo que hace que networkd no cargue el fichero (una cabecera inválida, un carácter que no
/// toma por UTF-8).
fn logical_role(l: &str, number: usize) -> Result<Role, String> {
    let l = l.trim_matches(WHITESPACE);
    if l.is_empty() {
        return Ok(Role::Blank);
    }
    // `utf8_is_valid` (src/basic/utf8.c, `unichar_is_valid`): rechaza los no caracteres de
    // Unicode, que un `&str` admite.
    if l.chars()
        .any(|c| matches!(c as u32, 0xFDD0..=0xFDEF) || c as u32 & 0xFFFE == 0xFFFE)
    {
        return Err(format!(
            "line {number} has a Unicode noncharacter, which systemd does not take as UTF-8"
        ));
    }
    if let Some(rest) = l.strip_prefix('[') {
        let Some(name) = rest.strip_suffix(']') else {
            return Err(format!("line {number} is an invalid section header"));
        };
        // `string_is_safe` (src/basic/string-util.c): sin comillas, `\\`, DEL ni caracteres
        // de control.
        if name
            .chars()
            .any(|c| c < ' ' || matches!(c, '"' | '\'' | '\\' | '\x7f'))
        {
            return Err(format!(
                "line {number} is a section header with quotes, backslashes or control \
                 characters"
            ));
        }
        return Ok(Role::Section(name.to_owned()));
    }
    Ok(match l.split_once('=') {
        Some((key, value)) if !key.is_empty() => Role::Assign {
            key: key.trim_matches(WHITESPACE).to_owned(),
            value: value.trim_matches(WHITESPACE).to_owned(),
        },
        _ => Role::Ignored,
    })
}

/// Una sección con sus asignaciones, en orden.
type Section = (String, Vec<(String, String)>);

/// Las secciones de un fichero de unidad. Err: lo que da `unit_lines`.
fn sections(text: &str) -> Result<Vec<Section>, String> {
    let mut out: Vec<Section> = Vec::new();
    for (_, role) in unit_lines(text)?.0 {
        match role {
            Role::Section(name) => out.push((name, Vec::new())),
            // Una asignación antes de la primera sección no cuenta, como en systemd.
            Role::Assign { key, value } => {
                if let Some((_, assignments)) = out.last_mut() {
                    assignments.push((key, value));
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

/// Las secciones que gestionan los campos de la receta, o con qué interfaces casa el fichero: si
/// un drop-in tiene alguna, no hay un mapeo seguro desde el fichero principal (§1.2, §2.7).
const MANAGED_SECTIONS: [&str; 6] = ["Match", "Network", "DHCPv4", "DHCP", "Address", "Route"];

const DEFAULT_ROUTE: [NetKey; 2] = [NetKey::Ipv4Gateway, NetKey::AcceptDefaultRoute];
const ADDRESSING: [NetKey; 2] = [NetKey::Ipv4Method, NetKey::Ipv4Addresses];
const DNS: [NetKey; 2] = [NetKey::DnsMethod, NetKey::DnsServers];

/// Lo configurado para `interface` en `main` (el `NetworkFile`) y sus drop-ins, con su ruta.
pub fn read(main: &str, dropins: &[(String, String)], interface: &str) -> Configured {
    let mut c = Configured {
        accept_default_route: true,
        use_dns: true,
        ..Configured::default()
    };
    for (path, text) in dropins {
        // networkd tampoco carga el `.network` si no carga uno de sus drop-ins.
        let sections = match sections(text) {
            Ok(sections) => sections,
            Err(why) => {
                c.problems
                    .push(Problem::all(format!("the drop-in {path}: {why}")));
                continue;
            }
        };
        let managed: Vec<String> = sections
            .into_iter()
            .map(|(name, _)| name)
            .filter(|n| MANAGED_SECTIONS.contains(&n.as_str()))
            .collect();
        if let Some(name) = managed.first() {
            c.problems.push(Problem::all(format!(
                "the drop-in {path} has a [{name}] section, which changes what the main file \
                 says"
            )));
        }
    }
    let sections = match sections(main) {
        Ok(sections) => sections,
        Err(why) => {
            c.problems
                .push(Problem::all(format!("its .network: {why}")));
            return c;
        }
    };
    match_section(&sections, interface, &mut c);

    let mut dhcp4 = false;
    let mut gateways: Vec<Ipv4Addr> = Vec::new();
    let (mut use_gateway, mut use_routes): (Option<bool>, Option<bool>) = (None, None);
    // Un `Gateway=` vacío de `[Network]` borra en networkd todas las rutas declaradas hasta ahí,
    // también las de los `[Route]` anteriores (`config_parse_gateway`,
    // src/network/networkd-route.c de systemd 257.13; VM `nd`, 25-11-2026): los `[Route]` de antes
    // del último no cuentan. Un drop-in con `[Network]` o `[Route]` ya bloquea.
    let reset = sections.iter().rposition(|(name, assignments)| {
        name == "Network"
            && assignments
                .iter()
                .any(|(key, value)| key == "Gateway" && value.is_empty())
    });
    // Un `Domains=` vacío borra los dominios de búsqueda y de encaminamiento anteriores
    // (`config_parse_domains`, src/network/networkd-dns.c de la v257.13): no cuentan.
    let domains_reset = last_empty(&sections, "Domains");
    // Un `Address=` vacío borra las direcciones anteriores, también las de los `[Address]`
    // (`config_parse_address_section`, src/network/networkd-address.c): no cuentan.
    let address_reset = last_empty(&sections, "Address");
    let mut escaped = false;
    for (i, (name, assignments)) in sections.iter().enumerate() {
        match name.as_str() {
            "Network" => {
                for (j, (key, value)) in assignments.iter().enumerate() {
                    if key == "Domains" && domains_reset.is_some_and(|r| (i, j) < r)
                        || key == "Address" && address_reset.is_some_and(|r| (i, j) < r)
                    {
                        continue;
                    }
                    network_key(key, value, &mut c, &mut dhcp4, &mut gateways, &mut escaped);
                }
            }
            "Address" if address_reset.is_some_and(|(r, _)| i < r) => {}
            "Address" => address_section(assignments, &mut c),
            "Route" if reset.is_some_and(|r| i < r) => {}
            "Route" => route_section(assignments, &mut c),
            "DHCPv4" => {
                for (key, value) in assignments {
                    if !matches!(key.as_str(), "UseDNS" | "UseGateway" | "UseRoutes") {
                        continue;
                    }
                    let Some(flag) = boolean(value) else {
                        c.problems.push(Problem::of(
                            &[NetKey::AcceptDefaultRoute, NetKey::UseDns],
                            format!("[DHCPv4] {key}={value} is not a boolean"),
                        ));
                        continue;
                    };
                    match key.as_str() {
                        "UseDNS" => c.use_dns = flag,
                        "UseGateway" => use_gateway = Some(flag),
                        _ => use_routes = Some(flag),
                    }
                }
            }
            "DHCP" => c.problems.push(Problem::of(
                &[NetKey::AcceptDefaultRoute, NetKey::UseDns],
                "the file has a [DHCP] section, the old name of [DHCPv4]",
            )),
            _ => {}
        }
    }
    // La ruta por defecto de DHCP llega por la opción 3 (UseGateway, que por omisión sigue a
    // UseRoutes) o como ruta sin clase de la 121 (UseRoutes): solo se rechaza con las dos en `no`
    // (§2.7).
    let routes = use_routes.unwrap_or(true);
    c.accept_default_route = use_gateway.unwrap_or(routes) || routes;
    match gateways.as_slice() {
        [] => {}
        [one] => c.gateway = Some(*one),
        several => {
            c.problems.push(Problem::of(
                &DEFAULT_ROUTE,
                "[Network] has more than one IPv4 Gateway=",
            ));
            // Cada una queda como ruta por defecto que la receta no puede declarar; el plan las sigue viendo por el `Problem`.
            //
            c.other_defaults
                .extend(several.iter().map(|g| OtherDefault {
                    source: "Gateway=".to_owned(),
                    via: Some(*g),
                    metric: None,
                }));
        }
    }
    // resolved deja de búsqueda solo lo que no es también de encaminamiento (v257.13,
    // `link_update_search_domains`; VM `nd`, 4-12-2026), y tras un `\` no se saben las palabras.
    if escaped {
        c.search.clear();
    } else {
        let routing = &c.routing_domains;
        c.search
            .retain(|d| !routing.iter().any(|r| r.eq_ignore_ascii_case(d)));
    }
    c.method = match (dhcp4, c.addresses.is_empty()) {
        (true, true) => Some(Ipv4Method::Dhcp),
        (false, false) => Some(Ipv4Method::Static),
        (false, true) => None,
        (true, false) => {
            c.problems.push(Problem::of(
                &[NetKey::Ipv4Method],
                "the file has DHCPv4 and static IPv4 addresses at once",
            ));
            None
        }
    };
    c
}

/// Dónde está el último `key=` vacío de `[Network]`: sección y asignación.
fn last_empty(sections: &[Section], key: &str) -> Option<(usize, usize)> {
    sections
        .iter()
        .enumerate()
        .filter(|(_, (name, _))| name == "Network")
        .flat_map(|(i, (_, assignments))| {
            assignments
                .iter()
                .enumerate()
                .filter(move |(_, (k, value))| k == key && value.is_empty())
                .map(move |(j, _)| (i, j))
        })
        .last()
}

/// Las claves de `[Route]` que crean la ruta (`config_parse_route_section` en
/// src/network/networkd-network-gperf.gperf de systemd 257.13); `TTLPropagate=` solo avisa.
const ROUTE_KEYS: [&str; 23] = [
    "Gateway",
    "Destination",
    "Source",
    "Metric",
    "Scope",
    "PreferredSource",
    "Table",
    "GatewayOnLink",
    "GatewayOnlink",
    "IPv6Preference",
    "Protocol",
    "Type",
    "MultiPathRoute",
    "NextHop",
    "MTUBytes",
    "TCPAdvertisedMaximumSegmentSize",
    "HopLimit",
    "InitialCongestionWindow",
    "TCPRetransmissionTimeoutSec",
    "InitialAdvertisedReceiveWindow",
    "QuickAck",
    "TCPCongestionControlAlgorithm",
    "FastOpenNoCookie",
];

/// `[Match]`: un único `Name=` con el nombre exacto de la interfaz y nada más (§2.7).
fn match_section(sections: &[Section], interface: &str, c: &mut Configured) {
    let assignments: Vec<&(String, String)> = sections
        .iter()
        .filter(|(name, _)| name == "Match")
        .flat_map(|(_, a)| a)
        .collect();
    let exact = matches!(
        assignments.as_slice(),
        [(key, value)] if key == "Name" && value == interface
    );
    if !exact {
        c.problems.push(Problem::all(format!(
            "its [Match] is not just Name={interface}, so it may also match other interfaces"
        )));
    }
}

fn network_key(
    key: &str,
    value: &str,
    c: &mut Configured,
    dhcp4: &mut bool,
    gateways: &mut Vec<Ipv4Addr>,
    escaped: &mut bool,
) {
    match key {
        "DHCP" => match value {
            "ipv4" => *dhcp4 = true,
            "ipv6" => *dhcp4 = false,
            other => match boolean(other) {
                Some(on) => *dhcp4 = on,
                None => c.problems.push(Problem::of(
                    &ADDRESSING,
                    format!("[Network] DHCP={value} is not a value this build reads"),
                )),
            },
        },
        "Address" if value.is_empty() => c.addresses.clear(),
        "Address" => {
            if value.contains(':') {
                return; // IPv6: no se gestiona en P3.
            }
            match ipv4_prefix(value) {
                Some(a) => c.addresses.push(a),
                None => c.problems.push(Problem::of(
                    &ADDRESSING,
                    format!("[Network] Address={value} is not an IPv4 address with its prefix"),
                )),
            }
        }
        // Como networkd 257: `Gateway=X` seguido de `Gateway=` no deja ruta por defecto (VM `nd`,
        // 24-11-2026).
        "Gateway" if value.is_empty() => gateways.clear(),
        "Gateway" => {
            if value.contains(':') {
                return;
            }
            match value.parse::<Ipv4Addr>() {
                Ok(g) => gateways.push(g),
                Err(_) => c.problems.push(Problem::of(
                    &DEFAULT_ROUTE,
                    format!("[Network] Gateway={value} is not a plain IPv4 address"),
                )),
            }
        }
        "DNS" if value.is_empty() => c.dns_servers.clear(),
        "DNS" => {
            // Las palabras, como `extract_first_word`: separadas solo por espacios ASCII.
            for server in value.split(WHITESPACE).filter(|w| !w.is_empty()) {
                match server.parse::<Ipv4Addr>() {
                    Ok(s) => c.dns_servers.push(s),
                    Err(_) => c.problems.push(Problem::of(
                        &DNS,
                        format!(
                            "[Network] DNS= has {server}, which is not a plain IPv4 address (no \
                             port, interface or name)"
                        ),
                    )),
                }
            }
        }
        "Domains" if value.is_empty() => c.search.clear(),
        // networkd separa las palabras con `extract_first_word`, que deshace `\`: `a\ b` es una.
        "Domains" if value.contains('\\') => {
            *escaped = true;
            c.problems.push(Problem::of(
                &[NetKey::DnsSearch],
                format!("[Network] Domains={value} has a \\ escape"),
            ));
        }
        "Domains" => {
            for domain in value.split(WHITESPACE).filter(|w| !w.is_empty()) {
                if let Some(route) = domain.strip_prefix('~') {
                    // Como lo normaliza networkd sin `\`: sin el punto final.
                    let route = route.strip_suffix('.').unwrap_or(route);
                    if !route.is_empty() {
                        c.routing_domains.push(route.to_owned());
                    }
                    c.problems.push(Problem::of(
                        &[NetKey::DnsSearch],
                        format!("[Network] Domains= has the routing domain {domain}"),
                    ));
                } else if parse_domain(domain).is_none() {
                    // networkd normaliza unos (`a.example.`) y descarta otros; `.` y `*` enrutan.
                    c.problems.push(Problem::of(
                        &[NetKey::DnsSearch],
                        format!(
                            "[Network] Domains= has {domain}, which is not a plain domain name"
                        ),
                    ));
                } else if !is_localhost(domain)
                    && !c.search.iter().any(|d| d.eq_ignore_ascii_case(domain))
                {
                    // Como networkd 257 (VM `nd`, 4-12-2026): ignora los de localhost y deja una
                    // vez cada dominio, sin distinguir mayúsculas.
                    c.search.push(domain.to_owned());
                }
            }
        }
        "DefaultRouteOnDevice" => {
            let on = boolean(value);
            c.other_default_route |= on != Some(false);
            // Para mostrarla vale la última asignación válida, como en systemd, que ignora la que
            // no es un booleano; el plan sigue contando
            // cualquiera que no sea `no`.
            if let Some(on) = on {
                c.other_defaults
                    .retain(|d| d.source != "DefaultRouteOnDevice=");
                if on {
                    c.other_defaults.push(OtherDefault {
                        source: "DefaultRouteOnDevice=".to_owned(),
                        via: None,
                        metric: None,
                    });
                }
            }
            c.problems.push(Problem::of(
                &DEFAULT_ROUTE,
                "[Network] has DefaultRouteOnDevice=, another form of the default route",
            ));
        }
        _ => {}
    }
}

/// `[Address]`: una dirección IPv4 que solo lleva `Address=` cuenta como las de `[Network]`.
fn address_section(assignments: &[(String, String)], c: &mut Configured) {
    let addresses: Vec<&str> = assignments
        .iter()
        .filter(|(k, _)| k == "Address")
        .map(|(_, v)| v.as_str())
        .collect();
    let Some(address) = addresses.last() else {
        return;
    };
    if address.contains(':') {
        return;
    }
    let only = assignments.iter().all(|(k, _)| k == "Address");
    match ipv4_prefix(address) {
        Some(a) if only => c.addresses.push(a),
        Some(_) => c.problems.push(Problem::of(
            &ADDRESSING,
            format!("an [Address] section for {address} has other keys"),
        )),
        None => c.problems.push(Problem::of(
            &ADDRESSING,
            format!("[Address] Address={address} is not an IPv4 address with its prefix"),
        )),
    }
}

/// `[Route]`: sin `Destination=` o a `0.0.0.0/0` es otra forma de la ruta por defecto; una a
/// otro destino IPv4 es una ruta, con `extra` si lleva más que destino, pasarela y métrica.
fn route_section(assignments: &[(String, String)], c: &mut Configured) {
    // networkd crea la ruta con la primera clave de `[Route]` que lee (`route_new_static`,
    // src/network/networkd-route.c de systemd 257.13), de las de `ROUTE_KEYS`; las demás las
    // ignora. De una cabecera sola o con solo otras claves, ninguna (VM `nd`, 25-11 y 7-12-2026).
    let assignments: Vec<&(String, String)> = assignments
        .iter()
        .filter(|(k, _)| ROUTE_KEYS.contains(&k.as_str()))
        .collect();
    if assignments.is_empty() {
        return;
    }
    // Un valor que no lee invalida la sección entera (`route_unref_or_set_invalidp`): un
    // `Gateway=` que no es una dirección ni `_dhcp`, `_dhcp4` o `_ipv6ra`, o un `Metric=` que
    // `safe_atou32` no lee (VM `nd`, 7-12-2026). Una con `:` se deja a la familia, más abajo.
    let unread = |(k, v): &&(String, String)| match k.as_str() {
        "Gateway" => {
            !matches!(v.as_str(), "" | "_dhcp" | "_dhcp4" | "_ipv6ra")
                && !v.contains(':')
                && v.parse::<Ipv4Addr>().is_err()
        }
        "Metric" => safe_atou32(v).is_none(),
        _ => false,
    };
    if assignments.iter().any(unread) {
        return;
    }
    let last = |key: &str| {
        assignments
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    };
    // La familia, como networkd 257: la fija la primera de `Destination=`, `Source=` y
    // `PreferredSource=` y, sin ninguna, la pasarela, con `_ipv6ra` IPv6
    // (`route_section_verify_nexthops`). Una a `0.0.0.0/0` por `fe80::1`
    // es IPv4: networkd la instala en la tabla IPv4 con un siguiente salto IPv6 (VM `nd`,
    // 24-11-2026).
    let family = assignments
        .iter()
        .find(|(k, _)| matches!(k.as_str(), "Destination" | "Source" | "PreferredSource"));
    let ipv6 = match family {
        Some((_, v)) => v.contains(':'),
        None => last("Gateway").is_some_and(|g| g.contains(':') || g == "_ipv6ra"),
    };
    if ipv6 {
        return;
    }
    let destination = last("Destination");
    let destination = match destination {
        None => None,
        Some(d) => match route_destination(d).or_else(|| d.parse().ok().map(|a| (a, 32))) {
            Some(d) => Some(d),
            None => {
                c.problems.push(Problem::of(
                    &[NetKey::Routes],
                    format!(
                        "[Route] Destination={d} is not an IPv4 network with a plain decimal prefix"
                    ),
                ));
                // Un prefijo que networkd lee como 0 es otra forma de la ruta por defecto
                // (`zero_prefix`).
                if !zero_prefix(d, reads_zero) {
                    return;
                }
                None
            }
        },
    };
    let Some(destination) = destination.filter(|(_, p)| *p != 0) else {
        c.other_default_route = true;
        c.other_defaults.push(OtherDefault {
            source: "[Route]".to_owned(),
            via: last("Gateway").and_then(|g| g.parse().ok()),
            metric: last("Metric").and_then(safe_atou32),
        });
        c.problems.push(Problem::of(
            &DEFAULT_ROUTE,
            "a [Route] section without Destination= or to 0.0.0.0/0, another form of the default \
             route",
        ));
        return;
    };
    let via = last("Gateway").and_then(|g| g.parse().ok());
    // Como networkd: `010` es 8 y `0x10`, 16; pero en otra forma que el decimal simple es `extra`,
    // como el prefijo de una dirección (`ipv4_prefix`): no se adopta ni se sustituye.
    let metric = last("Metric").and_then(safe_atou32);
    let extra = assignments
        .iter()
        .any(|(k, _)| !matches!(k.as_str(), "Destination" | "Gateway" | "Metric"))
        || last("Gateway").is_some() && via.is_none()
        || last("Metric").is_some_and(|m| !plain_decimal(m));
    c.routes.push(ConfiguredRoute {
        destination,
        via,
        metric,
        extra,
    });
}

/// Si networkd 257.13 lee `prefix` como 0 (VM `nd`, 25-11-2026: `00`, `+0`, `-0`, `0x0`, `0b0`,
/// `0b+0`, `+0b0`, `0b0b0` y `\v0` dan una ruta por defecto; `0xa` es `/10` y `\v0o0` no se lee).
fn reads_zero(prefix: &str) -> bool {
    safe_atou32(prefix) == Some(0)
}

/// `safe_atou32` de systemd 257.13 (`safe_atou_full` en base 0, src/basic/parse-util.c) sobre el
/// `strtoul` de C23 de glibc 2.41: salta los espacios de systemd, `mangle_base` quita `0b` u `0o` y
/// fija la base 2 u 8; `strtoul` salta `isspace`, admite un signo y, en base 0, `0x`, `0b` o un `0`
/// de octal, y en base 2, `0b`, y lee hasta el final. Con `-`, solo 0; y que quepa en 32 bits.
fn safe_atou32(text: &str) -> Option<u32> {
    let s = text.trim_start_matches([' ', '\t', '\n', '\r']);
    let (base, s) = if let Some(rest) = s.strip_prefix("0b").or_else(|| s.strip_prefix("0B")) {
        (2, rest)
    } else if let Some(rest) = s.strip_prefix("0o").or_else(|| s.strip_prefix("0O")) {
        (8, rest)
    } else {
        (0, s)
    };
    let minus = s.starts_with('-');
    let t = s.trim_start_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
    let (negative, t) = match t.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    // `strtoul` solo toma la marca si le sigue un dígito de su base.
    fn marked<'a>(t: &'a str, marks: [&str; 2], radix: u32) -> Option<&'a str> {
        marks
            .iter()
            .find_map(|m| t.strip_prefix(m))
            .filter(|r| r.starts_with(|c: char| c.is_digit(radix)))
    }
    let (radix, digits) = match base {
        2 => (2, marked(t, ["0b", "0B"], 2).unwrap_or(t)),
        8 => (8, t),
        _ => match (marked(t, ["0x", "0X"], 16), marked(t, ["0b", "0B"], 2)) {
            (Some(hex), _) => (16, hex),
            (None, Some(bin)) => (2, bin),
            (None, None) if t.starts_with('0') => (8, t),
            (None, None) => (10, t),
        },
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return None;
    }
    // `unsigned long` tiene el ancho de palabra de esta máquina, la de su networkd: `strtoul` da
    // ERANGE si no cabe y niega en ese ancho.
    let value = usize::from_str_radix(digits, radix).ok()?;
    let value = if negative {
        value.wrapping_neg()
    } else {
        value
    };
    if value != 0 && minus {
        return None;
    }
    u32::try_from(value).ok()
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{read, safe_atou32};
    use crate::adapters::network::{NetKey, OtherDefault};
    use crate::model::recipe::Ipv4Method;

    /// El `.network` de la VM `nd` (P3-0).
    const ND: &str = "[Match]\nName=ens3\n\n[Network]\nDHCP=ipv4\n";

    #[test]
    fn the_file_of_the_nd_vm_is_dhcp_with_its_defaults() {
        let c = read(ND, &[], "ens3");
        assert_eq!(c.method, Some(Ipv4Method::Dhcp));
        assert!(c.accept_default_route && c.use_dns);
        assert!(c.addresses.is_empty() && c.gateway.is_none());
        assert!(c.problems.is_empty(), "{:?}", c.problems);
    }

    #[test]
    fn a_static_file_with_lists_routes_and_resets() {
        let c = read(
            "# administrador\n[Match]\nName=ens3\n[Network]\nAddress=192.0.2.10/24\n\
             Address=2001:db8::1/64\nGateway=192.0.2.1\nDNS=1.1.1.1 \\\n  9.9.9.9\nDNS=\n\
             DNS=192.0.2.53\nDomains=example.org lan\n[Address]\nAddress=198.51.100.5/25\n\
             [Route]\nDestination=10.0.0.0/8\nGateway=192.0.2.254\nMetric=100\n[Route]\n\
             Destination=172.16.0.0/12\nGateway=192.0.2.253\nTable=10\n",
            &[],
            "ens3",
        );
        assert_eq!(c.method, Some(Ipv4Method::Static));
        assert_eq!(
            c.addresses,
            vec![
                (Ipv4Addr::new(192, 0, 2, 10), 24),
                (Ipv4Addr::new(198, 51, 100, 5), 25)
            ]
        );
        assert_eq!(c.gateway, Some(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(c.dns_servers, vec![Ipv4Addr::new(192, 0, 2, 53)]);
        assert_eq!(c.search, vec!["example.org", "lan"]);
        assert_eq!(c.routes.len(), 2);
        assert_eq!(c.routes[0].text(), "10.0.0.0/8 via 192.0.2.254 metric 100");
        assert!(!c.routes[0].extra);
        assert!(c.routes[1].extra, "Table= no lo gestiona la receta");
        assert!(c.problems.is_empty(), "{:?}", c.problems);
    }

    #[test]
    fn what_cannot_be_adopted_names_the_fields_it_affects() {
        let blocked = |text: &str, key: NetKey| {
            let c = read(text, &[], "ens3");
            assert!(c.problem(key).is_some(), "{key}: {text}: {:?}", c.problems);
            c
        };
        let c = blocked("[Match]\nName=ens*\n[Network]\nDHCP=yes\n", NetKey::Routes);
        assert!(
            c.problems[0].keys.is_empty(),
            "un [Match] amplio afecta a todo"
        );
        blocked("[Match]\nName=ens3\nType=ether\n", NetKey::Ipv4Method);
        let mixed = blocked(
            "[Match]\nName=ens3\n[Network]\nDHCP=yes\nAddress=192.0.2.10/24\n",
            NetKey::Ipv4Method,
        );
        assert_eq!(mixed.method, None);
        assert!(mixed.problem(NetKey::DnsServers).is_none());
        blocked(
            "[Match]\nName=ens3\n[Network]\nGateway=192.0.2.1\nGateway=192.0.2.2\n",
            NetKey::Ipv4Gateway,
        );
        blocked(
            "[Match]\nName=ens3\n[Route]\nGateway=192.0.2.1\n",
            NetKey::AcceptDefaultRoute,
        );
        blocked(
            "[Match]\nName=ens3\n[Route]\nDestination=0.0.0.0/0\nGateway=192.0.2.1\n",
            NetKey::Ipv4Gateway,
        );
        blocked(
            "[Match]\nName=ens3\n[Network]\nDefaultRouteOnDevice=yes\n",
            NetKey::Ipv4Gateway,
        );
        blocked("[Match]\nName=ens3\n[DHCP]\nUseDNS=no\n", NetKey::UseDns);
        blocked(
            "[Match]\nName=ens3\n[Network]\nDNS=1.1.1.1#one.one.one.one\n",
            NetKey::DnsServers,
        );
        blocked(
            "[Match]\nName=ens3\n[Network]\nDomains=~corp\n",
            NetKey::DnsSearch,
        );
        blocked(
            "[Match]\nName=ens3\n[Address]\nAddress=192.0.2.10/24\nLabel=x\n",
            NetKey::Ipv4Addresses,
        );
        let c = read(
            ND,
            &[(
                "/etc/systemd/network/20-ens3.network.d/x.conf".to_owned(),
                "[Network]\nDNS=1.1.1.1\n".to_owned(),
            )],
            "ens3",
        );
        assert!(c.problem(NetKey::Routes).is_some(), "{:?}", c.problems);
        let c = read(
            ND,
            &[(
                "/etc/systemd/network/20-ens3.network.d/x.conf".to_owned(),
                "[Link]\nMTUBytes=1400\n".to_owned(),
            )],
            "ens3",
        );
        assert!(
            c.problems.is_empty(),
            "un drop-in de [Link] no toca lo gestionado"
        );
    }

    /// Un comentario dentro de una línea que sigue no cuenta; un `[Match]` en un drop-in no se
    /// adopta; las formas de ruta por defecto se acumulan (revisión de Rust, hallazgos 3, 5 y 8).
    #[test]
    fn comments_drop_in_matches_and_default_route_forms() {
        let c = read(
            "[Match]\nName=ens3\n[Network]\nDNS=1.1.1.1 \\\n# comentario\n  9.9.9.9\n",
            &[],
            "ens3",
        );
        assert_eq!(c.dns_servers.len(), 2, "{:?}", c.problems);
        assert!(c.problems.is_empty(), "{:?}", c.problems);
        let c = read(
            ND,
            &[(
                "/etc/systemd/network/20-ens3.network.d/m.conf".to_owned(),
                "[Match]\nName=ens4\n".to_owned(),
            )],
            "ens3",
        );
        assert!(c.problem(NetKey::Ipv4Method).is_some(), "{:?}", c.problems);
        let c = read(
            "[Match]\nName=ens3\n[Route]\nGateway=192.0.2.1\n[Network]\nDefaultRouteOnDevice=no\n",
            &[],
            "ens3",
        );
        assert!(c.other_default_route, "la del [Route] sigue contando");
    }

    /// Cada forma de ruta por defecto que la receta no gestiona queda con sus valores, para
    /// mostrarla (plan de P3, §2.11, P3-5a); el indicador del plan no cambia.
    #[test]
    fn each_other_form_of_the_default_route_is_kept_with_its_values() {
        let c = read(
            "[Match]\nName=ens3\n[Network]\nDefaultRouteOnDevice=yes\n[Route]\nGateway=192.0.2.1\n\
             Metric=50\n[Route]\nDestination=0.0.0.0/0\nGateway=192.0.2.2\n",
            &[],
            "ens3",
        );
        assert!(c.other_default_route);
        let shown: Vec<String> = c.other_defaults.iter().map(OtherDefault::text).collect();
        assert_eq!(
            shown,
            [
                "0.0.0.0/0 (DefaultRouteOnDevice=)",
                "0.0.0.0/0 via 192.0.2.1 metric 50 ([Route])",
                "0.0.0.0/0 via 192.0.2.2 ([Route])",
            ]
        );
        let c = read(
            "[Match]\nName=ens3\n[Network]\nDefaultRouteOnDevice=no\n",
            &[],
            "ens3",
        );
        assert!(!c.other_default_route);
        assert!(c.other_defaults.is_empty(), "{:?}", c.other_defaults);
        // Repetida, la última asignación: una entrada, o ninguna si es `no`; el plan la cuenta.
        let c = read(
            "[Match]\nName=ens3\n[Network]\nDefaultRouteOnDevice=yes\nDefaultRouteOnDevice=yes\n",
            &[],
            "ens3",
        );
        assert_eq!(c.other_defaults.len(), 1, "{:?}", c.other_defaults);
        let c = read(
            "[Match]\nName=ens3\n[Network]\nDefaultRouteOnDevice=yes\nDefaultRouteOnDevice=no\n",
            &[],
            "ens3",
        );
        assert!(c.other_default_route, "el plan no cambia");
        assert!(c.other_defaults.is_empty(), "{:?}", c.other_defaults);
        // Un valor que no es un booleano no cambia lo que hay, como en networkd.
        let c = read(
            "[Match]\nName=ens3\n[Network]\nDefaultRouteOnDevice=no\nDefaultRouteOnDevice=nonsense\n",
            &[],
            "ens3",
        );
        assert!(c.other_default_route, "el plan la cuenta");
        assert!(c.other_defaults.is_empty(), "{:?}", c.other_defaults);
        // Varias `Gateway=`: cada una, porque la receta solo declara una.
        let c = read(
            "[Match]\nName=ens3\n[Network]\nGateway=192.0.2.1\nGateway=192.0.2.2\n",
            &[],
            "ens3",
        );
        assert_eq!(c.gateway, None);
        let shown: Vec<String> = c.other_defaults.iter().map(OtherDefault::text).collect();
        assert_eq!(
            shown,
            [
                "0.0.0.0/0 via 192.0.2.1 (Gateway=)",
                "0.0.0.0/0 via 192.0.2.2 (Gateway=)",
            ]
        );
    }

    /// La familia de un `[Route]` la da su destino y, sin él, su pasarela, con `_ipv6ra` IPv6.
    /// En la VM `nd` (systemd 257.13, 24-11-2026), networkd instala `Destination=0.0.0.0/0` con
    /// `Gateway=fe80::1` como `default via inet6 fe80::1` en la tabla IPv4, y de
    /// `Gateway=_ipv6ra` sin destino dice que es la pasarela de los RA de IPv6.
    ///
    #[test]
    fn the_family_of_a_route_comes_from_its_destination_first() {
        let c = read(
            "[Match]\nName=ens3\n[Route]\nDestination=0.0.0.0/0\nGateway=fe80::1\n",
            &[],
            "ens3",
        );
        assert!(c.other_default_route, "es una ruta por defecto IPv4");
        let shown: Vec<String> = c.other_defaults.iter().map(OtherDefault::text).collect();
        assert_eq!(shown, ["0.0.0.0/0 ([Route])"]);
        assert!(
            c.problem(NetKey::AcceptDefaultRoute).is_some(),
            "{:?}",
            c.problems
        );
        let c = read(
            "[Match]\nName=ens3\n[Route]\nDestination=10.0.0.0/8\nGateway=fe80::1\n",
            &[],
            "ens3",
        );
        assert_eq!(c.routes.len(), 1, "una ruta IPv4");
        assert!(c.routes[0].extra, "la receta no declara una pasarela IPv6");
        for ipv6 in ["Gateway=_ipv6ra\n", "Gateway=fe80::1\n"] {
            let c = read(&format!("[Match]\nName=ens3\n[Route]\n{ipv6}"), &[], "ens3");
            assert!(!c.other_default_route, "{ipv6}");
            assert!(c.other_defaults.is_empty() && c.routes.is_empty(), "{ipv6}");
            assert!(c.problems.is_empty(), "{ipv6}: {:?}", c.problems);
        }
        // `Source=` y `PreferredSource=` también fijan la familia, antes que la pasarela
        // (networkd-route.c de systemd 257.13).
        for ipv4 in [
            "PreferredSource=192.0.2.10\nGateway=_ipv6ra\n",
            "Source=192.0.2.0/24\nGateway=fe80::1\n",
        ] {
            let c = read(&format!("[Match]\nName=ens3\n[Route]\n{ipv4}"), &[], "ens3");
            assert!(c.other_default_route, "{ipv4}");
            let shown: Vec<String> = c.other_defaults.iter().map(OtherDefault::text).collect();
            assert_eq!(shown, ["0.0.0.0/0 ([Route])"], "{ipv4}");
        }
    }

    /// RFC 3442: la opción 121 deja sin efecto la 3; solo con las dos en `no` no hay ruta por
    /// defecto de DHCP.
    #[test]
    fn the_dhcp_default_route_needs_both_flags_off_to_be_refused() {
        let accept = |dhcp: &str| {
            read(
                &format!("[Match]\nName=ens3\n[Network]\nDHCP=ipv4\n[DHCPv4]\n{dhcp}"),
                &[],
                "ens3",
            )
            .accept_default_route
        };
        assert!(accept(""));
        assert!(
            accept("UseGateway=no\n"),
            "UseRoutes sigue aceptando la 121"
        );
        assert!(accept("UseRoutes=no\nUseGateway=yes\n"));
        assert!(!accept("UseRoutes=no\n"), "UseGateway sigue a UseRoutes");
        assert!(!accept("UseGateway=no\nUseRoutes=no\n"));
        let c = read(
            "[Match]\nName=ens3\n[Network]\nDHCP=ipv4\n[DHCPv4]\nUseDNS=false\n",
            &[],
            "ens3",
        );
        assert!(!c.use_dns);
    }

    /// `Domains=` como lo deja networkd 257 en resolved (VM `nd`, 4-12-2026, `resolvectl domain`):
    /// una vez cada dominio, sin mirar la caja ni entre líneas, y sin los de localhost. Un nombre
    /// que no es simple, que networkd normaliza, descarta o toma de encaminamiento, bloquea.
    #[test]
    fn search_domains_are_the_ones_networkd_keeps() {
        let c = read(
            "[Match]\nName=ens3\n[Network]\nDomains=Lab.Example lab.example localhost \
             LOCALHOST.localdomain x.LocalHost y.localhost.localdomain localdomain localhostx\n\
             Domains=LAB.example b.example\n",
            &[],
            "ens3",
        );
        assert_eq!(
            c.search,
            ["Lab.Example", "localdomain", "localhostx", "b.example"]
        );
        assert!(c.problems.is_empty(), "{:?}", c.problems);
        let long = format!("{}.example", "a".repeat(64));
        for odd in [
            "a_b.example",
            "example.org.",
            ".",
            "*",
            "\"q.example\"",
            "a\\ b",
            &long,
        ] {
            let c = read(
                &format!("[Match]\nName=ens3\n[Network]\nDomains=c.example {odd}\n"),
                &[],
                "ens3",
            );
            assert!(
                c.problem(NetKey::DnsSearch).is_some(),
                "{odd}: {:?}",
                c.problems
            );
            let kept: &[&str] = if odd.contains('\\') {
                &[]
            } else {
                &["c.example"]
            };
            assert_eq!(c.search, kept, "{odd}");
        }
        // Un `Domains=` vacío borra lo anterior, sus problemas también; lo que también es de
        // encaminamiento, en cualquier línea y caja, resolved no lo busca; tras un `\`, nada.
        let domains = |text: &str| {
            read(
                &format!("[Match]\nName=ens3\n[Network]\n{text}"),
                &[],
                "ens3",
            )
        };
        let c = domains("Domains=old.example. ~old.example a\\ b\nDomains=\nDomains=ok.example\n");
        assert_eq!(c.search, ["ok.example"]);
        assert!(c.problems.is_empty(), "{:?}", c.problems);
        for text in [
            "Domains=~lab.example Lab.example ok.example\n",
            "Domains=Lab.example ok.example\nDomains=~LAB.example.\n",
        ] {
            let c = domains(text);
            assert_eq!(c.search, ["ok.example"], "{text}");
            assert!(c.problem(NetKey::DnsSearch).is_some(), "{text}");
        }
        let c = domains("Domains=\\~lab.example\nDomains=lab.example ok.example\n");
        assert!(c.search.is_empty(), "{:?}", c.search);
        assert!(c.problem(NetKey::DnsSearch).is_some());
    }

    /// Lo que va antes de cada caso de las líneas: `[Match]` y `[Network]` con una dirección.
    const HEAD: &str = "[Match]\nName=ens3\n[Network]\nAddress=192.0.2.10/24\n";

    /// Una línea sigue en la siguiente si acaba en una `\` sin escapar, como en el conf-parser
    /// de systemd 257.13 (`config_parse`, src/shared/conf-parser.c). Cada caso, visto en la VM
    /// `nd` el 25-11-2026: con `Domains=a\\` y con `Domains=a\ ` networkd instala la pasarela, y
    /// con `Foo\` avisa de la clave `Foo Gateway`.
    #[test]
    fn a_line_continues_only_on_an_unescaped_final_backslash() {
        let gateway = |network: &str| read(&format!("{HEAD}{network}"), &[], "ens3").gateway;
        let g = Some(Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(gateway("Domains=a\\\\\nGateway=192.0.2.1\n"), g, "escapada");
        assert_eq!(
            gateway("Domains=a\\ \nGateway=192.0.2.1\n"),
            g,
            "con un espacio detrás"
        );
        assert_eq!(
            gateway("Domains=a\\\nGateway=192.0.2.1\n"),
            None,
            "sola: sigue"
        );
        assert_eq!(
            gateway("Foo\\\nGateway=192.0.2.1\n"),
            None,
            "sin `=` también sigue"
        );
    }

    /// systemd quita el primer BOM al principio de una línea, sea cual sea, y solo ese (VM `nd`,
    /// 25-11-2026: con el segundo, avisa de la clave `\u{feff}Gateway`).
    #[test]
    fn only_the_first_byte_order_mark_is_skipped() {
        let bom = '\u{feff}';
        let c = read(&format!("{HEAD}{bom}Gateway=192.0.2.1\n"), &[], "ens3");
        assert_eq!(c.gateway, Some(Ipv4Addr::new(192, 0, 2, 1)));
        let c = read(&format!("{bom}{HEAD}{bom}Gateway=192.0.2.1\n"), &[], "ens3");
        assert!(c.problems.is_empty(), "{:?}", c.problems);
        assert_eq!(c.gateway, None);
    }

    /// systemd solo recorta los espacios ASCII (`WHITESPACE`, `" \t\n\r"`): un U+00A0 se queda
    /// en la línea, la clave o el valor (VM `nd`, 25-11-2026: `\u{a0}[Route]` es una línea sin
    /// `=`, y `Gateway=192.0.2.1\u{a0}` no se puede leer).
    #[test]
    fn only_ascii_spaces_are_trimmed() {
        let nbsp = '\u{a0}';
        let c = read(
            &format!("{HEAD}{nbsp}[Route]\nDestination=10.0.0.0/8\nGateway=192.0.2.254\n"),
            &[],
            "ens3",
        );
        assert!(c.routes.is_empty() && !c.other_default_route, "{c:?}");
        assert_eq!(c.gateway, Some(Ipv4Addr::new(192, 0, 2, 254)));
        let c = read(&format!("{HEAD}Gateway=192.0.2.1{nbsp}\n"), &[], "ens3");
        assert_eq!(c.gateway, None);
        assert!(c.problem(NetKey::Ipv4Gateway).is_some());
        // Tampoco separa las palabras de una lista (`extract_first_word`).
        let c = read(&format!("{HEAD}DNS=1.1.1.1{nbsp}8.8.8.8\n"), &[], "ens3");
        assert!(c.dns_servers.is_empty());
        assert!(c.problem(NetKey::DnsServers).is_some());
    }

    /// Lo que networkd no carga (una cabecera inválida, una línea de 1 MiB o más) y los saltos
    /// de línea que este lector no separa (`\r` suelto, NUL) bloquean la interfaz con la causa,
    /// también en un drop-in. VM `nd`, 25-11-2026: con `[Route` sin cerrar, «Failed to parse file»
    /// y la interfaz queda sin gestionar.
    #[test]
    fn what_networkd_does_not_load_blocks_with_its_cause() {
        let long = format!("Description={}\n", "x".repeat(1024 * 1024));
        for (text, why) in [
            (
                "[Route\nDestination=10.0.0.0/8\n".to_owned(),
                "invalid section header",
            ),
            ("[Ro\"ute]\n".to_owned(), "section header"),
            (long, "1 MiB"),
            ("Gateway=192.0.2.1\rDNS=1.1.1.1\n".to_owned(), "line break"),
            ("Gateway=192.0.2.1\0\n".to_owned(), "line break"),
            ("Description=a\u{fdd0}\n".to_owned(), "noncharacter"),
            ("Description=a\u{ffff}\n".to_owned(), "noncharacter"),
        ] {
            let c = read(&format!("{HEAD}{text}"), &[], "ens3");
            let all: Vec<&str> = c
                .problems
                .iter()
                .filter(|p| p.keys.is_empty())
                .map(|p| p.message.as_str())
                .collect();
            assert!(all.iter().any(|m| m.contains(why)), "{text:.40?}: {all:?}");
        }
        let c = read(
            HEAD,
            &[(
                "/etc/systemd/network/10-x.network.d/a.conf".to_owned(),
                "[Route\n".to_owned(),
            )],
            "ens3",
        );
        assert!(
            c.problems
                .iter()
                .any(|p| p.keys.is_empty() && p.message.contains("a.conf")),
            "{:?}",
            c.problems
        );
    }

    /// Un `Gateway=` vacío de `[Network]` borra todas las rutas declaradas hasta ahí, también las
    /// de los `[Route]` anteriores (`config_parse_gateway`, src/network/networkd-route.c de
    /// systemd 257.13). VM `nd`, 25-11-2026: detrás de los `[Route]`, networkd no instala
    /// ninguna; delante, todas.
    #[test]
    fn an_empty_network_gateway_drops_the_routes_declared_before_it() {
        let routes = "[Route]\nDestination=10.0.0.0/8\nGateway=192.0.2.254\n[Route]\n\
                      Destination=0.0.0.0/0\nGateway=fe80::1\n[Route]\n\
                      Destination=172.16.0.0/12\nGateway=192.0.2.253\nTable=10\n";
        let after = read(&format!("{HEAD}{routes}[Network]\nGateway=\n"), &[], "ens3");
        assert!(after.routes.is_empty(), "{after:?}");
        assert!(
            after.other_defaults.is_empty() && !after.other_default_route,
            "{after:?}"
        );
        assert!(after.problems.is_empty(), "{:?}", after.problems);
        let before = read(&format!("{HEAD}Gateway=\n{routes}"), &[], "ens3");
        assert_eq!(before.routes.len(), 2, "{before:?}");
        assert!(before.other_default_route);
        assert!(before.problem(NetKey::Ipv4Gateway).is_some());
        // Las rutas de después del vacío siguen.
        let later = read(
            &format!(
                "{HEAD}{routes}[Network]\nGateway=\n[Route]\nDestination=10.0.0.0/8\nGateway=192.0.2.9\n"
            ),
            &[],
            "ens3",
        );
        assert_eq!(
            later.routes_to(&[(Ipv4Addr::new(10, 0, 0, 0), 8)]),
            ["10.0.0.0/8 via 192.0.2.9"]
        );
    }

    /// El vacío se reconoce como lo reconoce systemd: también con una continuación, y no con un
    /// U+00A0, que deja un valor que networkd no lee y no borra nada.
    #[test]
    fn only_what_systemd_takes_for_an_empty_gateway_drops_the_routes() {
        let route = "[Route]\nDestination=0.0.0.0/0\nGateway=fe80::1\n";
        let continued = read(
            &format!("{HEAD}{route}[Network]\nGateway=\\\n  \n"),
            &[],
            "ens3",
        );
        assert!(!continued.other_default_route, "{continued:?}");
        let nbsp = read(
            &format!("{HEAD}{route}[Network]\nGateway=\u{a0}\n"),
            &[],
            "ens3",
        );
        assert!(nbsp.other_default_route, "{nbsp:?}");
        assert!(nbsp.problem(NetKey::Ipv4Gateway).is_some());
    }

    /// networkd crea la ruta de un `[Route]` con la primera clave suya que lee
    /// (`route_new_static`, src/network/networkd-route.c de systemd 257.13): de una cabecera sola
    /// no crea ninguna (VM `nd`, 25-11-2026).
    #[test]
    fn a_route_section_without_assignments_is_no_route() {
        let c = read(&format!("{HEAD}[Route]\n"), &[], "ens3");
        assert!(
            !c.other_default_route && c.other_defaults.is_empty(),
            "{c:?}"
        );
        assert!(c.problems.is_empty(), "{:?}", c.problems);
        let c = read(
            &format!("{HEAD}[Route]\n[Route]\nDestination=10.0.0.0/8\nGateway=192.0.2.254\n"),
            &[],
            "ens3",
        );
        assert!(!c.other_default_route, "{c:?}");
        assert_eq!(
            c.routes_to(&[(Ipv4Addr::new(10, 0, 0, 0), 8)]),
            ["10.0.0.0/8 via 192.0.2.254"]
        );
    }

    /// networkd instala el destino de un `[Route]` con los bits de host a cero (`in_addr_mask` en
    /// `config_parse_route_destination`, src/network/networkd-route.c de systemd 257.13; VM `nd`,
    /// 25-11-2026): `10.23.45.67/8` es la ruta a `10.0.0.0/8`, también para sus opciones.
    #[test]
    fn a_route_destination_is_read_without_its_host_bits() {
        let ten = (Ipv4Addr::new(10, 0, 0, 0), 8);
        let route = "[Route]\nDestination=10.23.45.67/8\nGateway=192.0.2.254\n";
        let c = read(&format!("{HEAD}{route}"), &[], "ens3");
        assert_eq!(c.routes_to(&[ten]), ["10.0.0.0/8 via 192.0.2.254"]);
        let c = read(&format!("{HEAD}{route}Table=10\n"), &[], "ens3");
        assert!(
            c.routes.iter().any(|r| r.destination == ten && r.extra),
            "{c:?}"
        );
    }

    /// El prefijo de `Destination=` solo se lee en decimal sin signo ni ceros a la izquierda:
    /// networkd 257.13 lo lee con `safe_atou8` en base 0, y `10.23.45.67/010` es `10.0.0.0/8` (VM
    /// `nd`, 25-11-2026). Otra forma bloquea las rutas; si networkd la lee como 0, también es
    /// otra forma de la ruta por defecto (VM `nd`: `0x0`, `0b0`, `-0`, `0b+0`, `+0b0`, `0b0b0` y
    /// `\v0` dan una ruta por defecto, `0xa` es `/10` y `\v0o0` no se lee).
    #[test]
    fn a_destination_prefix_is_only_read_in_plain_decimal() {
        let route = |destination: &str| {
            read(
                &format!("{HEAD}[Route]\nDestination={destination}\nGateway=192.0.2.254\n"),
                &[],
                "ens3",
            )
        };
        for d in [
            "10.23.45.67/010",
            "10.23.45.67/+8",
            "10.23.45.67/08",
            "10.23.45.67/0x8",
            "10.23.45.67/0xa",
            "0.0.0.0/0x",
            "0.0.0.0/\u{b}0o0",
            "10.0.0.0/33",
            "nowhere",
        ] {
            let c = route(d);
            assert!(c.routes.is_empty() && !c.other_default_route, "{d}: {c:?}");
            assert!(
                c.problem(NetKey::Routes).is_some() && c.problem(NetKey::Ipv4Gateway).is_none(),
                "{d}: {:?}",
                c.problems
            );
        }
        for d in [
            "10.23.45.67/00",
            "0.0.0.0/+0",
            "0.0.0.0/-0",
            "0.0.0.0/0x0",
            "0.0.0.0/0b0",
            "0.0.0.0/0b+0",
            "0.0.0.0/+0b0",
            "0.0.0.0/0b0b0",
            "0.0.0.0/\u{b}0",
        ] {
            let c = route(d);
            assert!(c.routes.is_empty() && c.other_default_route, "{d}: {c:?}");
            assert!(
                c.problem(NetKey::Routes).is_some() && c.problem(NetKey::Ipv4Gateway).is_some(),
                "{d}: {:?}",
                c.problems
            );
        }
    }

    /// Un `[Route]` que networkd 257.13 no instala no cuenta (VM `nd`, 7-12-2026): con solo claves
    /// que no crean la ruta (`Foo=`, `gateway=`, `TTLPropagate=`), que ignora, o con un `Gateway=`
    /// o un `Metric=` que no lee, que invalida la sección entera (`route_unref_or_set_invalidp`).
    /// Lo que sí lee sigue contando: `Metric=0x10`, `+5` o `-0`, y `Gateway=_dhcp4` sin destino,
    /// otra forma de la ruta por defecto.
    #[test]
    fn a_route_section_networkd_drops_is_not_counted() {
        let route = |body: &str| read(&format!("{HEAD}[Route]\n{body}"), &[], "ens3");
        let ten = (Ipv4Addr::new(10, 0, 0, 0), 8);
        for body in [
            "Foo=bar\n",
            "TTLPropagate=yes\n",
            "Gateway=garbage\n",
            "Destination=10.0.0.0/8\nGateway=garbage\n",
            "Destination=10.0.0.0/8\nGateway=192.0.2.0254\n",
            "Destination=10.0.0.0/8\nGateway=192.0.2.254\nMetric=abc\n",
            "Destination=10.0.0.0/8\nGateway=192.0.2.254\nMetric=-1\n",
            "Destination=10.0.0.0/8\nGateway=192.0.2.254\nMetric=4294967296\n",
            "Destination=10.0.0.0/8\nGateway=192.0.2.254\nMetric=5 6\n",
            "Gateway=192.0.2.254\nMetric=abc\n",
        ] {
            let c = route(body);
            assert!(
                c.routes.is_empty() && !c.other_default_route,
                "{body}: {c:?}"
            );
            assert!(c.problems.is_empty(), "{body}: {:?}", c.problems);
        }
        // Las claves que no crean la ruta no la cambian: sin `extra`.
        for body in [
            "Destination=10.0.0.0/8\nGateway=192.0.2.254\nFoo=bar\n",
            "Destination=10.0.0.0/8\nGateway=192.0.2.254\nTTLPropagate=yes\n",
        ] {
            let c = route(body);
            assert_eq!(c.routes.len(), 1, "{body}: {c:?}");
            assert!(
                c.routes[0].destination == ten && !c.routes[0].extra,
                "{body}: {c:?}"
            );
        }
        let c = route("Destination=10.0.0.0/8\ngateway=192.0.2.254\n");
        assert!(
            c.routes.len() == 1 && c.routes[0].via.is_none() && !c.routes[0].extra,
            "{c:?}"
        );
        // La métrica, como la lee networkd; en otra forma que el decimal simple, `extra`.
        for (metric, value, extra) in [
            ("16", 16, false),
            ("0", 0, false),
            ("0x10", 16, true),
            ("+5", 5, true),
            ("-0", 0, true),
            ("010", 8, true),
        ] {
            let c = route(&format!(
                "Destination=10.0.0.0/8\nGateway=192.0.2.254\nMetric={metric}\nFoo=bar\n"
            ));
            assert_eq!(c.routes.len(), 1, "{metric}: {c:?}");
            assert!(
                c.routes[0].metric == Some(value) && c.routes[0].extra == extra,
                "{metric}: {c:?}"
            );
        }
        for body in [
            "Destination=10.0.0.0/8\nGateway=192.0.2.254\nMetric=0x10\n",
            "Destination=10.0.0.0/8\nGateway=192.0.2.254\nMetric=+5\n",
            "Destination=10.0.0.0/8\nGateway=192.0.2.254\nMetric=-0\n",
            "Destination=10.0.0.0/8\nGateway=\n",
        ] {
            let c = route(body);
            assert!(
                c.routes.len() == 1 && c.routes[0].destination == ten,
                "{body}: {c:?}"
            );
        }
        for body in ["Gateway=_dhcp4\n", "Gateway=_dhcp\n"] {
            assert!(route(body).other_default_route, "{body}");
        }
    }

    /// `safe_atou32` lee como networkd 257.13: lo visto en la VM `nd` (`Metric=0x10` es 16, `+5`,
    /// `-0`, `/010` es 8; `-1`, `2^32`, `5 6` y `abc` no se leen) y lo que dice su código.
    #[test]
    fn safe_atou32_reads_like_networkd() {
        for (text, value) in [
            ("0x10", 16),
            ("+5", 5),
            ("-0", 0),
            ("010", 8),
            ("0o17", 15),
            ("0b101", 5),
            ("0b0b1", 1),
            ("\u{b}5", 5),
            (" 7", 7),
            ("4294967295", u32::MAX),
        ] {
            assert_eq!(safe_atou32(text), Some(value), "{text:?}");
        }
        // En 32 bits `strtoul` niega en 32 bits: networkd lee 5 (revisión, QEMU i386); en 64, no
        // cabe en 32 y no se lee.
        let wraps = safe_atou32("0o -37777777773");
        if cfg!(target_pointer_width = "32") {
            assert_eq!(wraps, Some(5));
        } else {
            assert_eq!(wraps, None);
        }
        for text in [
            "-1",
            "4294967296",
            "5 6",
            "abc",
            "",
            "0x",
            "08",
            "-0o5",
            "+-1",
            "0b2",
        ] {
            assert_eq!(safe_atou32(text), None, "{text:?}");
        }
    }

    /// El prefijo de una dirección, como el de un destino (`ipv4_prefix`): networkd 257.13 lee
    /// `024` como 20 y `0x18` como 24 (`in_addr_parse_prefixlen`). Otra forma bloquea la dirección
    /// en vez de leerse distinta de lo que corre, en `[Network]` y en `[Address]`.
    #[test]
    fn an_address_prefix_is_only_read_in_plain_decimal() {
        for prefix in ["+24", "024", "0x18", "33", ""] {
            for text in [
                format!("[Match]\nName=ens3\n[Network]\nAddress=192.0.2.10/{prefix}\n"),
                format!("[Match]\nName=ens3\n[Address]\nAddress=192.0.2.10/{prefix}\n"),
            ] {
                let c = read(&text, &[], "ens3");
                assert!(c.addresses.is_empty(), "{text}: {c:?}");
                assert!(
                    c.problem(NetKey::Ipv4Addresses).is_some(),
                    "{text}: {:?}",
                    c.problems
                );
            }
        }
        let c = read(HEAD, &[], "ens3");
        assert_eq!(c.addresses, [(Ipv4Addr::new(192, 0, 2, 10), 24)]);
        // Un `Address=` vacío de `[Network]` borra lo asignado antes, también en `[Address]`, y
        // lo que no se leía de ello ya no bloquea.
        for before in [
            "[Network]\nAddress=192.0.2.10/024\n",
            "[Address]\nAddress=192.0.2.10/024\n",
        ] {
            let text =
                format!("[Match]\nName=ens3\n{before}[Network]\nAddress=\nAddress=192.0.2.11/24\n");
            let c = read(&text, &[], "ens3");
            assert_eq!(c.addresses, [(Ipv4Addr::new(192, 0, 2, 11), 24)], "{text}");
            assert!(c.problems.is_empty(), "{text}: {:?}", c.problems);
        }
    }
}
