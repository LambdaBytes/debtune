//! El registro de red de una transacción (`state_version` 2, y 3 con el gestor de cada interfaz;
//! plan de P3, §2.8 y §2.9): lo que la reversión, `recover` y `confirm` necesitan saber de una
//! transacción con cambios de red, también en otro proceso y tras un reinicio.

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

/// `Transaction.network`: `None` en una transacción sin cambios de red y en las de la v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkRecord {
    /// `/proc/sys/kernel/random/boot_id` en `ARM`: `deadline_mono` solo vale en ese arranque.
    pub boot_id: String,
    /// La hora límite en milisegundos de `CLOCK_MONOTONIC`, el reloj del temporizador
    /// (`--on-active`): no se mueve con el reloj de pared y se para con él en una suspensión.
    pub deadline_mono: u64,
    /// La misma hora límite en UTC (`2026-11-17T18:02:00Z`), solo para mostrarla.
    pub deadline: String,
    /// La unidad transitoria del temporizador armado ahora (`debtune-recover-<id>`).
    pub timer: Option<String>,
    /// Cuándo terminó `APPLY`, en milisegundos de `CLOCK_BOOTTIME` (el reloj del `starttime` de
    /// los procesos): una sesión de `confirm` es nueva si empezó después.
    pub applied_boot: Option<u64>,
    /// Si algún `set` puede afectar al acceso remoto (`active_management_interface_will_change`):
    /// entonces `confirm` tiene que entrar por una dirección de una interfaz cambiada.
    pub remote: bool,
    /// Quién tiene el bloqueo para esta transacción: `recover` mata al `apply` o al `confirm`
    /// atascado cuando el plazo ha vencido.
    pub holder: Option<Holder>,
    /// Las interfaces cambiadas, en el orden de `APPLY`.
    pub interfaces: Vec<InterfaceRecord>,
}

/// Un proceso de DebTune: su `pid` y su `starttime` (ticks de `/proc/<pid>/stat`), que lo
/// distinguen de otro que reutilice el número, en el arranque `boot_id` (tras un reinicio, otro
/// proceso puede tener los mismos dos números).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Holder {
    pub pid: i32,
    pub starttime: u64,
    pub boot_id: String,
    pub operation: Operation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Apply,
    Confirm,
    Recover,
}

/// La tanda de `APPLY` de una interfaz (plan de P3, §2.8): primero las que
/// pierden su fuente de ruta por defecto; la reversión va al revés.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Batch {
    LosesDefault,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceRecord {
    /// El `id` de la receta: sus campos son `network.interfaces.<id>.*`, y sus ficheros, los
    /// efectos de `network.interfaces.<id>.match.name`.
    pub id: String,
    /// El nombre de la interfaz en el sistema.
    pub name: String,
    pub batch: Batch,
    /// Los destinos de las rutas que gestiona la receta: tras revertir, las rutas a ellos son las
    /// de `before`, también ninguna.
    pub destinations: Vec<Destination>,
    /// Lo efectivo antes del cambio, contra lo que se verifica la reversión.
    ///
    pub before: LinkRecord,
    /// Con qué se reactiva (plan de P3, §2.9). Falta en las versiones 1 y 2, que solo escribían
    /// networkd: `Store::load` la pone; en la 3, que falte es estado dañado. Un `null` no es que
    /// falte: no lo escribe ninguna versión, y no se lee.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub reactivate: Option<Reactivate>,
}

/// Una clave que, si está, tiene valor: `null` no se lee como si faltara.
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Reactivate>, D::Error> {
    Reactivate::deserialize(d).map(Some)
}

/// Cómo se reactiva una interfaz: con networkd, `networkctl reload` y `reconfigure`; con
/// NetworkManager, la carga de su keyfile y `nmcli connection up` de su perfil en ella. Son datos
/// para construir las órdenes, nunca órdenes leídas del estado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "backend", deny_unknown_fields)]
pub enum Reactivate {
    #[serde(rename = "systemd-networkd")]
    Networkd,
    #[serde(rename = "NetworkManager")]
    NetworkManager {
        /// El keyfile del perfil (`FILENAME`).
        file: String,
        /// El perfil (`CON-UUID`).
        uuid: String,
        /// Un perfil del NetworkManager de Raspberry Pi OS, que persiste en un YAML de Netplan
        /// (`state_version` 4; plan de P3, §2.10): `file` es su perfil de `/run`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        netplan: Option<NetplanRecord>,
    },
}

/// Lo que la carga, la reversión y los residuos necesitan de un perfil de Netplan (plan de P3,
/// §2.10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetplanRecord {
    /// `/etc/netplan/90-NM-<uuid>.yaml`.
    pub yaml: String,
    /// El `id` de su definición `ethernets.<id>`, el de `netplan-<id>.nmconnection` en `/run`.
    pub id: String,
    /// Su `connection.id` (`netplan-…`): los keyfiles temporales que NetworkManager deja al
    /// abortar se llaman `<connection.id>.nmconnection` y `<connection.id>-<uuid>[-N].nmconnection`
    /// (`p34c.residues`).
    pub connection_id: String,
    /// Suelto (`match: {}`): se adoptó por ser su interfaz la única Ethernet, que `APPLY` vuelve a
    /// mirar antes y después de la carga (regla 6).
    pub unbound: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Destination {
    pub address: Ipv4Addr,
    pub prefix: u8,
}

/// Lo efectivo de una interfaz: sus direcciones IPv4, sus rutas por defecto, sus rutas a los
/// destinos gestionados y, con systemd-resolved, sus DNS y dominios.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkRecord {
    pub addresses: Vec<AddressRecord>,
    pub default_routes: Vec<DefaultRoute>,
    pub routes: Vec<RouteRecord>,
    /// `None`: resolved no los daba.
    pub dns: Option<Vec<Ipv4Addr>>,
    pub domains: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressRecord {
    pub address: Ipv4Addr,
    pub prefix: u8,
    /// Con tiempo de vida: la dio DHCP.
    pub dynamic: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefaultRoute {
    pub gateway: Option<Ipv4Addr>,
    /// `dhcp`, `static`, `kernel`…, como lo da `ip -j route`.
    pub protocol: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteRecord {
    pub destination: Destination,
    pub gateway: Option<Ipv4Addr>,
    pub metric: Option<u32>,
}
