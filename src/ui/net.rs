//! Edición de la red IPv4 en Networking (plan de P3, §2.11, P3-5b): qué interfaces y qué hojas se
//! editan, el valor que se ve, las ediciones por interfaz (`NetworkEdit`, solo valores) y la deriva
//! de red que se resuelve en Review plan, por hoja o, en `routes`, por destino. Sin efectos: el
//! plan lo calcula `app` con lo que manda la sesión (`mod.rs`).

use super::edit::Choice;
use crate::app::{
    BackendNotice, FieldId, InterfaceView, Management, NetKey, NetworkEdit, Plan, Value,
    accepts_network, canonical_route,
};

const STATIC: [NetKey; 2] = [NetKey::Ipv4Addresses, NetKey::Ipv4Gateway];
const DHCP: [NetKey; 2] = [NetKey::AcceptDefaultRoute, NetKey::UseDns];
const IPV4: [NetKey; 5] = [
    NetKey::Ipv4Method,
    NetKey::Ipv4Addresses,
    NetKey::Ipv4Gateway,
    NetKey::AcceptDefaultRoute,
    NetKey::UseDns,
];
const DNS: [NetKey; 3] = [NetKey::DnsMethod, NetKey::DnsServers, NetKey::DnsSearch];

/// Longitud máxima del texto de una fila de red: una lista de dominios o de rutas pasa de los 255
/// de un campo de sistema. Al llegar, se avisa en vez de cortar.
pub const MAX_TEXT: usize = 4096;

/// Si la TUI edita la interfaz: la escribe DebTune (`OWNED`), nada lo impide, lo configurado se
/// leyó y se sabe si la gestiona. Las demás se ven como en P3-5a.
pub fn editable(v: &InterfaceView) -> bool {
    v.notice == BackendNotice::Owned
        && v.cause.is_none()
        && v.configured_read
        && !matches!(v.management, Management::Unknown(_))
}

/// Por qué no se podría escribir `key`: un `Problem` de lo configurado, o D8 en el DNS.
pub fn locked(v: &InterfaceView, key: NetKey) -> Option<&str> {
    if key == NetKey::Routes {
        return v.routes_locked.as_deref();
    }
    v.fields
        .iter()
        .find(|f| f.key == key)
        .and_then(|f| f.locked.as_deref())
}

fn is_dns(key: NetKey) -> bool {
    matches!(
        key,
        NetKey::DnsMethod | NetKey::DnsServers | NetKey::DnsSearch
    )
}

/// Las hojas que se ven de una interfaz que se edita, en el orden del plan: cada grupo con las que
/// admite el método que se ve, el editado o el configurado. Sin `routes`, que va aparte.
pub fn visible(edits: &[NetworkEdit], v: &InterfaceView) -> Vec<NetKey> {
    let method = |key| match shown(edits, v, key) {
        Some(Value::Text(text)) => text,
        _ => String::new(),
    };
    let mut keys = vec![NetKey::Ipv4Method];
    match method(NetKey::Ipv4Method).as_str() {
        "static" => keys.extend(STATIC),
        "dhcp" => keys.extend(DHCP),
        _ => {}
    }
    keys.push(NetKey::DnsMethod);
    if method(NetKey::DnsMethod) == "static" {
        keys.push(NetKey::DnsServers);
    }
    keys.push(NetKey::DnsSearch);
    keys
}

/// Las filas que se editan, en el orden del foco: las hojas que se ven salvo las `locked` y las de
/// un grupo con su método `locked` (sin método no se completa el grupo), y las rutas nuevas si
/// `routes` se puede escribir.
pub fn rows(edits: &[NetworkEdit], v: &InterfaceView) -> Vec<NetKey> {
    let mut out: Vec<NetKey> = visible(edits, v)
        .into_iter()
        .filter(|key| {
            let method = if is_dns(*key) {
                NetKey::DnsMethod
            } else {
                NetKey::Ipv4Method
            };
            locked(v, *key).is_none() && locked(v, method).is_none()
        })
        .collect();
    if v.routes_locked.is_none() {
        out.push(NetKey::Routes);
    }
    out
}

fn edit_of<'a>(edits: &'a [NetworkEdit], interface: &str) -> Option<&'a NetworkEdit> {
    edits.iter().find(|e| e.interface == interface)
}

fn entry<'a>(edits: &'a mut Vec<NetworkEdit>, interface: &str) -> &'a mut NetworkEdit {
    let at = match edits.iter().position(|e| e.interface == interface) {
        Some(at) => at,
        None => {
            edits.push(NetworkEdit {
                interface: interface.to_owned(),
                ..NetworkEdit::default()
            });
            edits.len() - 1
        }
    };
    &mut edits[at]
}

/// Quita las interfaces sin ediciones.
fn prune(edits: &mut Vec<NetworkEdit>) {
    edits.retain(|e| {
        *e != NetworkEdit {
            interface: e.interface.clone(),
            ..NetworkEdit::default()
        }
    });
}

/// La edición de `key` en `interface`; en `routes`, la lista de rutas nuevas, si hay alguna.
pub fn edited(edits: &[NetworkEdit], interface: &str, key: NetKey) -> Option<Value> {
    let e = edit_of(edits, interface)?;
    if key == NetKey::Routes {
        return (!e.routes.is_empty()).then(|| Value::List(e.routes.clone()));
    }
    e.set
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v.clone())
}

fn configured(v: &InterfaceView, key: NetKey) -> Option<Value> {
    v.fields
        .iter()
        .find(|f| f.key == key)
        .and_then(|f| f.configured.clone())
}

/// Lo que se ve de `key`: lo editado o, si no, lo configurado. La fila de `routes` solo tiene las
/// rutas nuevas: las configuradas se ven encima, cada una con su línea.
pub fn shown(edits: &[NetworkEdit], v: &InterfaceView, key: NetKey) -> Option<Value> {
    let edited = edited(edits, &v.name, key);
    if key == NetKey::Routes {
        return edited;
    }
    edited.or_else(|| configured(v, key))
}

/// Guarda `value` como edición de `key`, o la quita si es lo configurado: como en P2, una hoja
/// editada es una distinta de lo que hay (01 §5), y una ruta nueva igual a una configurada no es un
/// cambio. Las ediciones de las hojas que prohíbe el método que queda se quitan: ya no se ven.
pub fn store(edits: &mut Vec<NetworkEdit>, v: &InterfaceView, key: NetKey, value: Value) {
    let e = entry(edits, &v.name);
    if key == NetKey::Routes {
        if let Value::List(routes) = value {
            e.routes = routes
                .into_iter()
                .filter(|r| !v.routes.iter().any(|c| c.text == *r))
                .collect();
        }
    } else {
        e.set.retain(|(k, _)| *k != key);
        if configured(v, key).as_ref() != Some(&value) {
            e.set.push((key, value));
        }
    }
    let keep = visible(edits, v);
    let e = entry(edits, &v.name);
    e.set.retain(|(k, _)| keep.contains(k));
    prune(edits);
}

/// Las opciones de una hoja que se elige de una lista: los métodos.
pub fn choices(key: NetKey) -> Vec<Choice> {
    let names: &[&str] = match key {
        NetKey::Ipv4Method => &["dhcp", "static"],
        NetKey::DnsMethod => &["inherit", "static"],
        _ => &[],
    };
    names
        .iter()
        .map(|n| Choice {
            value: (*n).to_owned(),
            shown: (*n).to_owned(),
        })
        .collect()
}

/// El texto de una fila como valor de la receta, o por qué no lo es, con los lectores de la receta
/// (`app::accepts_network`). Las listas van separadas por comas; una ruta lleva espacios.
pub fn parse(key: NetKey, text: &str) -> Result<Value, String> {
    let wrong = |value: &str| format!("{value:?} is not valid: {}", hint(key));
    match key {
        NetKey::Ipv4Addresses | NetKey::DnsServers | NetKey::DnsSearch | NetKey::Routes => {
            let items: Vec<String> = text
                .split(',')
                .map(str::trim)
                .filter(|i| !i.is_empty())
                .map(str::to_owned)
                .collect();
            if let Some(bad) = items.iter().find(|i| !accepts_network(key, i)) {
                return Err(wrong(bad));
            }
            if items.is_empty() && needs_one(key) {
                return Err(format!("at least one is needed: {}", hint(key)));
            }
            // Una ruta, como la escribe `app`: así una igual a una configurada no es un cambio.
            if key == NetKey::Routes {
                return Ok(Value::List(
                    items.iter().filter_map(|r| canonical_route(r)).collect(),
                ));
            }
            Ok(Value::List(items))
        }
        _ => {
            let value = text.trim();
            if accepts_network(key, value) {
                Ok(Value::Text(value.to_owned()))
            } else {
                Err(wrong(value))
            }
        }
    }
}

/// Si la lista de `key` necesita al menos un elemento: las direcciones de `static` y los servidores
/// de `static`.
fn needs_one(key: NetKey) -> bool {
    matches!(key, NetKey::Ipv4Addresses | NetKey::DnsServers)
}

/// Si la receta puede declarar `value` en `key`, con los lectores de la receta y lo que exige de
/// cada lista.
fn declarable(key: NetKey, value: &Value) -> bool {
    match value {
        Value::Text(text) => accepts_network(key, text),
        Value::List(items) => {
            !(items.is_empty() && needs_one(key)) && items.iter().all(|i| accepts_network(key, i))
        }
        Value::Bool(_) => true,
    }
}

/// La forma que espera cada fila, para el mensaje de un valor no válido.
fn hint(key: NetKey) -> &'static str {
    match key {
        NetKey::Ipv4Addresses => "addresses like 192.0.2.10/24, separated by commas",
        NetKey::Ipv4Gateway => "an address like 192.0.2.1",
        NetKey::DnsServers => "addresses like 192.0.2.53, separated by commas",
        NetKey::DnsSearch => "domains like example.org, separated by commas",
        NetKey::Routes => "routes like 10.0.0.0/8 via 192.0.2.1 metric 100, separated by commas",
        NetKey::Ipv4Method => "dhcp or static",
        NetKey::DnsMethod => "inherit or static",
        NetKey::MatchName | NetKey::AcceptDefaultRoute | NetKey::UseDns => "yes or no",
    }
}

/// Las hojas editadas y las rutas nuevas de todas las interfaces: «Changes» en Networking.
pub fn count(edits: &[NetworkEdit]) -> usize {
    edits.iter().map(|e| e.set.len() + e.routes.len()).sum()
}

/// Una hoja, o un destino de `routes` (`a.b.c.d/p`), de una interfaz por su nombre.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetAt {
    pub interface: String,
    pub what: NetWhat,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetWhat {
    Leaf(NetKey),
    Route(String),
}

impl NetAt {
    /// Cómo se nombra en la pantalla: `lan0 IPv4 address`, `lan0 route to 10.0.0.0/8`.
    pub fn text(&self, label: impl Fn(NetKey) -> &'static str) -> String {
        match &self.what {
            NetWhat::Leaf(key) => format!("{} {}", self.interface, label(*key)),
            NetWhat::Route(d) => format!("{} route to {d}", self.interface),
        }
    }
}

/// Lo decidido en Review plan sobre una deriva de red: tomar lo configurado o sobrescribirlo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetDecision {
    pub at: NetAt,
    pub adopt: bool,
}

/// Una deriva de red que se resuelve en Review plan (decisión 4): la entrada `entry` de
/// `plan.drift`, una hoja o un destino de sus rutas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetDrift {
    pub entry: usize,
    pub at: NetAt,
    /// Si se ofrece `Adopt current`: un valor que la receta puede declarar. No lo es una
    /// hoja que el método prohíbe, ni un destino sin ruta, con varias o con una que la receta no
    /// lee (sin `via`).
    pub adoptable: bool,
    /// En un destino, lo último aplicado y lo configurado, como se leen.
    pub last: String,
    pub now: String,
}

/// El destino de una ruta `a.b.c.d/p via ...`, como lo escriben `app` y el índice.
fn destination(route: &str) -> &str {
    route.split_whitespace().next().unwrap_or("")
}

fn routes_to(routes: &[String], d: &str) -> Vec<String> {
    routes
        .iter()
        .filter(|r| destination(r) == d)
        .cloned()
        .collect()
}

/// La deriva de red de `plan` que se resuelve aquí, con la interfaz que el índice ata a cada `id`
/// (`views`). Una deriva de `routes` con lo último aplicado desconocido no se resuelve por destino:
/// su causa dice que se aplique una receta.
pub fn drift(plan: &Plan, views: &[InterfaceView]) -> Vec<NetDrift> {
    let mut out = Vec::new();
    for (entry, d) in plan.drift.iter().flatten().enumerate() {
        let FieldId::Network { id, key } = &d.field else {
            continue;
        };
        let Some(view) = views
            .iter()
            .find(|v| matches!(&v.management, Management::Managed(m) if m == id))
        else {
            continue;
        };
        let at = |what| NetAt {
            interface: view.name.clone(),
            what,
        };
        if *key != NetKey::Routes {
            let adoptable =
                d.desired.is_some() && d.current.as_ref().is_some_and(|v| declarable(*key, v));
            out.push(NetDrift {
                entry,
                at: at(NetWhat::Leaf(*key)),
                adoptable,
                last: String::new(),
                now: String::new(),
            });
            continue;
        }
        let Some(Value::List(last)) = &d.last_applied else {
            continue;
        };
        let now = match &d.current {
            Some(Value::List(now)) => now.clone(),
            _ => Vec::new(),
        };
        let mut seen: Vec<&str> = Vec::new();
        for r in last {
            let dest = destination(r);
            if seen.contains(&dest) {
                continue;
            }
            seen.push(dest);
            let (was, is) = (routes_to(last, dest), routes_to(&now, dest));
            if was == is {
                continue;
            }
            out.push(NetDrift {
                entry,
                at: at(NetWhat::Route(dest.to_owned())),
                adoptable: is.len() == 1 && accepts_network(NetKey::Routes, &is[0]),
                last: was.join(", "),
                now: if is.is_empty() {
                    "none".to_owned()
                } else {
                    is.join(", ")
                },
            });
        }
    }
    out
}

/// Lo que quitó adoptar: la edición de la hoja o la ruta nueva a ese destino.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Removed {
    Leaf(NetKey, Value),
    Route(String),
}

/// Adoptar una hoja o un destino quita su edición (editar y adoptar a la vez es un error de
/// la petición). Devuelve lo quitado, para deshacerlo si el plan con la adopción no se calcula.
pub fn unset(edits: &mut Vec<NetworkEdit>, at: &NetAt) -> Option<Removed> {
    let e = edits.iter_mut().find(|e| e.interface == at.interface)?;
    let removed = match &at.what {
        NetWhat::Leaf(key) => {
            let k = e.set.iter().position(|(s, _)| s == key)?;
            let (key, value) = e.set.remove(k);
            Removed::Leaf(key, value)
        }
        NetWhat::Route(d) => {
            let k = e.routes.iter().position(|r| destination(r) == d)?;
            Removed::Route(e.routes.remove(k))
        }
    };
    prune(edits);
    Some(removed)
}

/// Vuelve a poner lo que quitó `unset`.
pub fn restore(edits: &mut Vec<NetworkEdit>, interface: &str, removed: Removed) {
    let e = entry(edits, interface);
    match removed {
        Removed::Leaf(key, value) => e.set.push((key, value)),
        Removed::Route(route) => e.routes.push(route),
    }
}

/// El método configurado de `v` si DebTune lo gestiona con otro último valor, o uno desconocido:
/// `app` completaría el grupo con lo último aplicado, no con el que Networking enseña.
fn drifted_method(v: &InterfaceView, method: NetKey) -> Option<Value> {
    let f = v.fields.iter().find(|f| f.key == method)?;
    let configured = f.configured.clone()?;
    match &f.managed {
        Some(last) if last.as_ref() != Some(&configured) => Some(configured),
        _ => None,
    }
}

/// Las ediciones con las decisiones de Review plan, para `PlanRequest` y `ApplyRequest`: cada una
/// en la interfaz a la que se refiere, como intención y no como valor (decisión 4). En un grupo que
/// se toca, el método es el que se ve (`views`) si el gestionado es otro: así las filas que se
/// editaron son las de ese método, y Review dice su deriva en vez de rechazar la receta. No si ese
/// método se adopta.
pub fn with_decisions(
    edits: &[NetworkEdit],
    decisions: &[NetDecision],
    views: &[InterfaceView],
) -> Vec<NetworkEdit> {
    let mut out = edits.to_vec();
    for d in decisions {
        let e = entry(&mut out, &d.at.interface);
        match (&d.at.what, d.adopt) {
            (NetWhat::Leaf(key), true) => e.adopt.push(*key),
            (NetWhat::Leaf(key), false) => e.overwrite.push(*key),
            (NetWhat::Route(dest), true) => e.routes_adopt.push(dest.clone()),
            (NetWhat::Route(dest), false) => e.routes_overwrite.push(dest.clone()),
        }
    }
    for e in &mut out {
        let Some(v) = views.iter().find(|v| v.name == e.interface) else {
            continue;
        };
        for (method, group) in [
            (NetKey::Ipv4Method, &IPV4[..]),
            (NetKey::DnsMethod, &DNS[..]),
        ] {
            let touched = group
                .iter()
                .any(|k| e.set.iter().any(|(s, _)| s == k) || e.adopt.contains(k));
            let chosen = e.set.iter().any(|(s, _)| *s == method) || e.adopt.contains(&method);
            if let (true, false, Some(shown)) = (touched, chosen, drifted_method(v, method)) {
                e.set.push((method, shown));
            }
        }
    }
    out
}
