//! Estado persistente (glosario DA-03; plan de P2, §2.3 y §2.5): qué gestionó DebTune, qué aplicó
//! y cómo terminó cada transacción, en `/var/lib/debtune`.
//!
//! - `transactions/<id>/transaction.json` es la fuente de verdad: target, plan, historial de
//!   estados con hora, y por campo y por efecto lo que había, lo que se escribió y cómo acabó.
//! - `transactions/<id>/snapshots/` guarda el contenido de los ficheros antes y después.
//! - `managed.json` es un índice que se reconstruye desde las transacciones finales.
//! - `network-pending` existe mientras haya una transacción de red sin estado final: las unidades
//!   de arranque solo corren con ella (plan de P3, §2.8).
//!
//! La versión 2 añade a la transacción su registro de red (`network`). Una transacción o un índice
//! de la versión 1 se leen como de la 2 sin red, y lo que se vuelve a guardar es de la 2: un binario
//! anterior lo rechaza como estado dañado (fail-closed).
//!
//! Una transacción se monta en `<id>.partial/` (primero la reserva, `reserve`) y se publica con
//! `rename`; un `.partial` que sobrevive a un corte no aplicó nada y se borra. Todo se escribe con
//! `fsops` (directorios 0700, ficheros 0600, temporal, `fsync` y `rename`). Solo se escribe bajo
//! el bloqueo de DA-06; las consultas usan `open_existing` e `index_view`, que no escriben.

mod network;
mod packages;
mod services;
#[cfg(test)]
mod tests;
pub(crate) mod time;

pub use network::{
    AddressRecord, Batch, DefaultRoute, Destination, Holder, InterfaceRecord, LinkRecord,
    NetplanRecord, NetworkRecord, Operation, Reactivate, RouteRecord,
};
pub use packages::{ActionKind, PackageAction, PackagePhase, PackageRecord, UpgradeMode, Worker};
pub use services::{
    Client, LinkChange, ServiceAction, ServicePhase, ServiceRecord, UnitRun, UnitState,
};

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use nix::errno::Errno;
use nix::unistd;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::fsops::{Dir, FsError, Identity, Meta, Object, Root};
use crate::model::{TargetKind, TransactionState, Verification};

/// Versión del formato de los ficheros de estado: la 3 dice con qué gestor se reactiva cada
/// interfaz del registro de red (plan de P3, §2.9), y la 4, los perfiles del NetworkManager de
/// Raspberry Pi OS y el papel de sus efectos (§2.10); la 5, las transacciones de paquetes (plan de
/// P4, P4-3), y la 6, las de servicios (P4-4).
pub const STATE_VERSION: u32 = 6;
/// La versión más antigua que se lee: la 1 es la 2 sin registro de red, y la 2, la 3 con networkd.
const OLDEST_VERSION: u32 = 1;
/// La primera versión cuyo registro de red dice el gestor de cada interfaz.
const REACTIVATE_VERSION: u32 = 3;
/// La primera versión con perfiles de Netplan y papeles de efectos.
const NETPLAN_VERSION: u32 = 4;
/// La marca de que la puerta de dpkg aprobó una transacción de paquetes.
const GATED: &str = "gated";
const VETOED: &str = "vetoed";
/// Desde la que una transacción puede ser de paquetes (plan de P4, P4-3).
const PACKAGES_VERSION: u32 = 5;
/// Desde la que una transacción puede ser de servicios (plan de P4, P4-4).
const SERVICES_VERSION: u32 = 6;
/// Directorio del estado, relativo a la raíz.
pub const STATE_DIR: &str = "var/lib/debtune";
/// Espacio reservado para los registros de la reversión (plan de P2, §2.5). Un test
/// comprueba que la mayor `transaction.json` de la v1 cabe en él con un margen de diez veces.
pub const RESERVE_BYTES: u64 = 1024 * 1024;

const TRANSACTIONS: &str = "transactions";
const MANAGED: &str = "managed.json";
const TRANSACTION: &str = "transaction.json";
const SNAPSHOTS: &str = "snapshots";
/// Los residuos de NetworkManager apartados (plan de P3, §2.10).
const RESIDUES: &str = "residue";
/// La etiqueta del temporal de lo que se guarda en una transacción publicada.
const KEEP: &str = "keep";
const RESERVE: &str = "reserve";
const PARTIAL: &str = ".partial";
/// La marca de una transacción de red sin estado final (plan de P3, §2.8).
pub const NETWORK_PENDING: &str = "network-pending";
/// Paso máximo del sufijo entre dos identificadores con la misma marca: deja sitio para cientos
/// de transacciones en un mismo segundo antes de avanzar la marca.
const SUFFIX_STEP: u32 = 0x100;
/// Longitud máxima de un texto de diagnóstico en `outcome` (motivo de un conflicto, detalle de
/// una comprobación, error): acota lo que ocupa `transaction.json` (la reserva, §2.5).
pub const MAX_DETAIL: usize = 256;
/// Lo más que anota un YAML de Netplan (`ManagerWritten`), que acota `transaction.json` igual: los
/// ficheros de cada listado de `/etc/NetworkManager/system-connections`, las marcas y los
/// residuos. Pasarlos es un error de `ARM` o, al revertir, una intervención.
/// En Raspberry Pi OS NetworkManager guarda sus perfiles en YAML, así que el directorio suele estar
/// vacío; un bucle de reinicios deja un residuo cada dos segundos (`p34c.residues`), y la reversión
/// lo para en cuanto empieza. Con estos topes, el registro de dos perfiles cabe en la décima parte
/// de la reserva.
pub const MAX_LISTED: usize = 16;
pub const MAX_MARKS: usize = 16;
pub const MAX_RESIDUES: usize = 32;

/// `text` acotado a `MAX_DETAIL` bytes, sin partir un carácter.
pub fn bounded(text: &str) -> String {
    if text.len() <= MAX_DETAIL {
        return text.to_owned();
    }
    let mut end = MAX_DETAIL;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateError {
    Fs(FsError),
    /// No cabe la reserva al preparar la transacción: `ROLLBACK_UNAVAILABLE`.
    NoSpace(FsError),
    /// Un fichero de estado no se puede leer: JSON inválido, otra versión u otro identificador.
    Corrupt {
        path: PathBuf,
        reason: String,
    },
    /// El reloj está antes de 1970.
    Clock,
    /// `Partial::publish` hizo el `rename` y falló el `fsync` de `transactions/` después: la
    /// transacción está publicada y reserva el target.
    Unsynced(FsError),
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StateError::Fs(e) => write!(f, "{e}"),
            StateError::NoSpace(e) => write!(f, "no space to arm the rollback: {e}"),
            StateError::Corrupt { path, reason } => {
                write!(f, "{}: unreadable state: {reason}", path.display())
            }
            StateError::Clock => f.write_str("the system clock is before 1970"),
            StateError::Unsynced(e) => {
                write!(f, "published, but transactions/ could not be synced: {e}")
            }
        }
    }
}

impl std::error::Error for StateError {}

impl From<FsError> for StateError {
    fn from(e: FsError) -> Self {
        StateError::Fs(e)
    }
}

pub type Result<T> = std::result::Result<T, StateError>;

/// Identificador de transacción (DA-03): marca UTC y sufijo hexadecimal de 4 cifras,
/// `20261105T093012Z-3f9a`. El orden de los textos es el de creación (`Store::next_id`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TransactionId(String);

impl TransactionId {
    /// `None` si `s` no tiene la forma de un identificador.
    pub fn parse(s: &str) -> Option<TransactionId> {
        let b = s.as_bytes();
        let ok = b.len() == 21
            && b[..8].iter().all(u8::is_ascii_digit)
            && b[8] == b'T'
            && b[9..15].iter().all(u8::is_ascii_digit)
            && b[15] == b'Z'
            && b[16] == b'-'
            && b[17..]
                .iter()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c));
        ok.then(|| TransactionId(s.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn stamp(&self) -> &str {
        &self.0[..16]
    }

    fn suffix(&self) -> u32 {
        u32::from_str_radix(&self.0[17..], 16).unwrap_or(0)
    }
}

impl TryFrom<String> for TransactionId {
    type Error = String;
    fn try_from(s: String) -> std::result::Result<Self, String> {
        TransactionId::parse(&s).ok_or_else(|| format!("{s:?} is not a transaction id"))
    }
}

impl From<TransactionId> for String {
    fn from(id: TransactionId) -> String {
        id.0
    }
}

impl fmt::Display for TransactionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Valor de un campo gestionado: texto (`system.hostname`), lista (`system.locale.generate`) o
/// booleano (`ipv4.dhcp.use_dns` de una interfaz, plan de P3, §2.7). Sin etiqueta: lo guardado con
/// las dos primeras se lee igual.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Value {
    Text(String),
    List(Vec<String>),
    Bool(bool),
}

/// Qué hace la transacción con un campo (plan de P2, §2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    /// Escribir el valor de la receta.
    Set,
    /// Registrar el valor actual como último aplicado, sin tocar el sistema (DA-03); el índice lo
    /// trata como un `set`.
    Adopt,
    /// Dejar de gestionarlo: no toca el sistema, solo el índice.
    Unmanage,
}

/// Cómo acabó un campo (DA-03: escrito, verificado, restaurado o desconocido).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldResult {
    Written,
    Verified,
    Restored,
    Unknown,
}

/// Estado de un efecto (plan de P2, §2.5): `started` se persiste antes del efecto y `done`
/// después; en la reversión, `restoring` antes de publicar lo que había y `restored` después.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectStatus {
    Pending,
    Started,
    Done,
    Restoring,
    Restored,
}

/// Lo que había en un campo antes de la transacción.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Previous {
    pub persisted: Option<Value>,
    /// El nombre del núcleo en el hostname; en la zona, la salida de `zone_offsets(None)`
    /// (plan de P2, §2.9).
    pub effective: Option<Value>,
    /// En el hostname, si el nombre anterior resolvía: la reversión exige lo mismo.
    pub resolvable: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldRecord {
    /// Ruta del campo en la receta, como en `--resolve-drift` (`system.hostname`).
    pub field: String,
    pub change: Change,
    pub previous: Previous,
    /// Lo que se escribe; `None` en `unmanage`.
    pub written: Option<Value>,
    /// `None` mientras no se ha intentado.
    pub result: Option<FieldResult>,
}

/// Descripción de un objeto del plan: la de `fsops`, o un valor del núcleo (el nombre efectivo).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Description {
    Absent,
    File {
        sha256: String,
        size: u64,
        mode: u32,
        uid: u32,
        gid: u32,
    },
    Symlink {
        target: String,
    },
    Value {
        value: String,
    },
}

impl From<Object> for Description {
    fn from(o: Object) -> Self {
        match o {
            Object::Absent => Description::Absent,
            Object::File {
                sha256,
                size,
                mode,
                uid,
                gid,
            } => Description::File {
                sha256,
                size,
                mode,
                uid,
                gid,
            },
            Object::Symlink { target } => Description::Symlink { target },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectRecord {
    /// El campo al que pertenece (`system.hostname`).
    pub field: String,
    /// Ruta absoluta del objeto (`/etc/hosts`) o nombre del valor del núcleo (`kernel.hostname`).
    pub object: String,
    pub before: Description,
    pub after: Description,
    pub status: EffectStatus,
    /// La identidad de la copia de restauración que DebTune creó, anotada tras crearla: lo único
    /// que la limpieza y la reversión aceptan como propio (plan de P2, §2.9).
    pub restore_copy: Option<Identity>,
    /// En el archivo de locales, la identidad del directorio de preparación que DebTune creó
    /// (`.debtune-<txid>-prep`), con la misma regla que `restore_copy`.
    pub prep: Option<Identity>,
    /// En un perfil del NetworkManager de Raspberry Pi OS (`state_version` 4; plan de P3, §2.10),
    /// quién escribe el objeto.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<Role>,
}

/// Quién escribe el objeto de un efecto de un perfil de Netplan (plan de P3, §2.10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Role {
    /// El perfil de `/run`, que escribe DebTune: al revertir se regenera del YAML con `netplan
    /// generate`, nunca se restaura por bytes.
    Input,
    /// El YAML, que escribe NetworkManager al cargar el perfil, con el predicho como «después».
    ManagerWritten(Box<ManagerWritten>),
}

/// Lo que la carga y la reversión de un YAML que escribe NetworkManager anotan (plan de P3, §2.10,
/// §3 y §4).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagerWritten {
    /// El sha256 de cada predicción del plan, guardada como snapshot del efecto (`Which`): las dos
    /// normalizaciones con `nmcli --offline`, que son los bytes de los residuos posibles, y los dos
    /// YAML de una propagación de residuos.
    pub predicted: Vec<(Prediction, String)>,
    /// El listado de `/etc/NetworkManager/system-connections` en `ARM`: lo que había antes no es
    /// un residuo.
    pub armed: Vec<Listed>,
    /// El inodo del YAML al guardar `started`.
    pub inode: Option<Inode>,
    /// Cada vez que DebTune hizo que NetworkManager escribiera el YAML, antes de hacerlo.
    pub marks: Vec<Mark>,
    /// El listado de `/etc/NetworkManager/system-connections` tras la primera marca, justo antes
    /// de la carga: un fichero que ya estaba no es un residuo.
    pub snapshot: Option<Vec<Listed>>,
    /// Lo que se atribuyó a NetworkManager antes de restaurar (la regla de la ventana), con sus
    /// bytes en el snapshot `Attributed`.
    pub attribution: Option<Attribution>,
    /// Los residuos, guardados antes del primer movimiento; el inventario solo crece.
    pub residues: Vec<Residue>,
    /// Lo que desplazó cada publicación del «antes». Cada uno se queda con su nombre propio hasta
    /// el estado final, por si un escritor lo tenía abierto, y se anota antes del intercambio con
    /// lo que se esperaba desplazar: de ello sale el conflicto, también al reanudar.
    ///
    #[serde(default)]
    pub displaced: Vec<Displaced>,
}

/// Lo que desplazó la publicación `k` del YAML: queda con el nombre
/// `.<YAML>.debtune-<id>-displaced-<k>`, que no se guarda porque sale de los tres.
///
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Displaced {
    /// La fuente del intercambio y su inodo: tras el intercambio, el de lo que queda con su nombre
    /// siempre es otro, así que un corte antes del intercambio no la toma por lo desplazado, aunque
    /// el sistema de ficheros no dé la hora de creación.
    pub source: Source,
    pub source_inode: Option<Inode>,
    /// Lo atribuido o, sin atribución, el «después» cuando se publicó.
    pub expected: Description,
    /// Lo que resultó ser; `None` mientras no se ha leído.
    pub description: Option<Description>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Prediction {
    NormalizedBefore,
    NormalizedAfter,
    PropagatedBefore,
    PropagatedAfter,
}

/// La fuente de una publicación del «antes».
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// La copia de restauración de `ARM` (`.<YAML>.debtune-<id>-restore`).
    Copy,
    /// Un temporal desde el snapshot (`.<YAML>.debtune-<id>-undo`).
    Undo,
}

/// Un fichero de un listado: el sha256 de su nombre, que acota lo que ocupa aunque el nombre llegue
/// a 255 bytes, y su identidad.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listed {
    pub name_sha256: String,
    pub identity: Option<Identity>,
}

impl Listed {
    pub fn of(name: &str, identity: Option<Identity>) -> Listed {
        Listed {
            name_sha256: crate::fsops::sha256_hex(name.as_bytes()),
            identity,
        }
    }
}

/// El dispositivo y el inodo de un fichero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inode {
    pub dev: u64,
    pub ino: u64,
}

/// Qué hizo que NetworkManager escribiera el YAML.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MarkKind {
    /// La carga de `APPLY`: puede dejar el «después» o un YAML de una propagación.
    ApplyLoad,
    /// La carga de la reversión con el gestor en marcha: el «antes».
    RollbackLoad,
    /// El arranque de la rama con el gestor parado, o el que sigue a `--boot`: el «antes», en
    /// cualquier inodo, o ninguno.
    Start,
}

/// Una marca: antes de que NetworkManager escriba, la hora (`CLOCK_REALTIME_COARSE`, el reloj de
/// las fechas de los ficheros) y el inodo del YAML, si existe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mark {
    pub kind: MarkKind,
    pub sec: i64,
    pub nsec: u32,
    pub inode: Option<Inode>,
}

/// Un YAML atribuido a NetworkManager: su descripción entera y su inodo, o su ausencia.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attribution {
    pub description: Description,
    pub inode: Option<Inode>,
}

/// Un keyfile temporal que NetworkManager dejó al abortar (`p34c.residues`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Residue {
    pub name: String,
    pub sha256: String,
    /// Ya está en `transactions/<id>/residue/`.
    pub moved: bool,
}

/// Dónde se ejecutó una comprobación.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Apply,
    Rollback,
}

/// Resultado de una comprobación: `unavailable` si no se pudo ejecutar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckResult {
    Passed,
    Failed,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Check {
    pub field: String,
    pub stage: Stage,
    pub check: Verification,
    pub result: CheckResult,
    /// Acotado a `MAX_DETAIL`.
    pub detail: Option<String>,
}

/// Un objeto que otro actor cambió (DA-03).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Conflict {
    pub object: String,
    /// Acotado a `MAX_DETAIL`.
    pub reason: String,
}

/// Lo que explica el estado final (plan de P2, §2.9): se guarda con él, así que el resultado
/// sigue en el estado aunque la salida de `apply` se haya perdido.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Outcome {
    pub conflicts: Vec<Conflict>,
    pub checks: Vec<Check>,
    /// El error que llevó a la reversión, acotado a `MAX_DETAIL`.
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryEntry {
    pub state: TransactionState,
    /// Hora UTC, `2026-11-05T09:30:12Z`.
    pub at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetRecord {
    pub kind: TargetKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanRecord {
    /// sha256 del plan autorizado (plan de P2, §2.1).
    pub plan_id: String,
}

/// `transaction.json` (DA-03).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transaction {
    pub state_version: u32,
    pub transaction_id: TransactionId,
    pub target: TargetRecord,
    pub plan: PlanRecord,
    pub history: Vec<HistoryEntry>,
    pub fields: Vec<FieldRecord>,
    pub effects: Vec<EffectRecord>,
    /// Nulo hasta el estado final.
    pub outcome: Option<Outcome>,
    /// Nulo sin cambios de red; falta en la versión 1.
    #[serde(default)]
    pub network: Option<NetworkRecord>,
    /// Nulo si no es de paquetes; falta antes de la versión 5.
    #[serde(default)]
    pub packages: Option<PackageRecord>,
    /// Nulo si no es de servicios; falta antes de la versión 6.
    #[serde(default)]
    pub service: Option<ServiceRecord>,
}

/// Estados finales de una transacción (glosario §7).
pub fn is_final(state: TransactionState) -> bool {
    matches!(
        state,
        TransactionState::Committed
            | TransactionState::Unverified
            | TransactionState::Partial
            | TransactionState::RolledBack
            | TransactionState::Failed
            | TransactionState::Unknown
    )
}

impl Transaction {
    /// El último estado del historial.
    pub fn state(&self) -> Option<TransactionState> {
        self.history.last().map(|h| h.state)
    }

    pub fn is_final(&self) -> bool {
        self.state().is_some_and(is_final)
    }
}

/// Un campo del índice: el último valor aplicado (`None`: desconocido) y su transacción.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedField {
    pub value: Option<Value>,
    pub transaction_id: TransactionId,
}

/// `managed.json` (DA-03): por campo gestionado, el último valor aplicado y la última
/// transacción final que refleja.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Managed {
    pub state_version: u32,
    pub last_transaction: Option<TransactionId>,
    pub fields: BTreeMap<String, ManagedField>,
}

impl Managed {
    fn empty() -> Managed {
        Managed {
            state_version: STATE_VERSION,
            ..Managed::default()
        }
    }

    /// Lo que deja en el índice una transacción final (DA-03): los valores escritos en
    /// `committed`; nada en `rolled_back`; los escritos y no restaurados en `partial`,
    /// `unverified` y `failed`; desconocido para cada campo afectado en `unknown`. Un `unmanage`
    /// solo saca el campo del índice si la transacción terminó en `committed`; un `adopt` es como
    /// un `set` cuyo valor escrito es el actual.
    fn fold(&mut self, tx: &Transaction) {
        let Some(state) = tx.state().filter(|s| is_final(*s)) else {
            return;
        };
        for f in &tx.fields {
            let set = |m: &mut Managed, value: Option<Value>| {
                m.fields.insert(
                    f.field.clone(),
                    ManagedField {
                        value,
                        transaction_id: tx.transaction_id.clone(),
                    },
                );
            };
            let writes = matches!(f.change, Change::Set | Change::Adopt);
            match (f.change, state) {
                (Change::Unmanage, TransactionState::Committed) => {
                    self.fields.remove(&f.field);
                }
                (Change::Unmanage, _) => {}
                (_, TransactionState::RolledBack) if writes => {}
                (_, TransactionState::Committed) => set(self, f.written.clone()),
                (_, TransactionState::Unknown) => set(self, None),
                (_, _) => match f.result {
                    Some(FieldResult::Written | FieldResult::Verified) => {
                        set(self, f.written.clone());
                    }
                    Some(FieldResult::Unknown) => set(self, None),
                    Some(FieldResult::Restored) | None => {}
                },
            }
        }
        self.last_transaction = Some(tx.transaction_id.clone());
    }
}

/// Fuente de la hora: segundos UTC desde 1970.
pub type Clock = Box<dyn Fn() -> Result<i64>>;

fn system_clock() -> Result<i64> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| StateError::Clock)?
        .as_secs();
    i64::try_from(secs).map_err(|_| StateError::Clock)
}

/// Qué snapshot de un efecto.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Which {
    Before,
    After,
    /// Una predicción del plan de un YAML que escribe NetworkManager (plan de P3, §2.10).
    Predicted(Prediction),
    /// Lo que la reversión atribuyó a NetworkManager antes de restaurar.
    Attributed,
    /// Lo que desplazó la publicación `k` de la copia de restauración.
    Displaced(usize),
}

fn snapshot_name(effect: usize, which: Which) -> String {
    let side = match which {
        Which::Before => "before",
        Which::After => "after",
        Which::Predicted(Prediction::NormalizedBefore) => "normalized-before",
        Which::Predicted(Prediction::NormalizedAfter) => "normalized-after",
        Which::Predicted(Prediction::PropagatedBefore) => "propagated-before",
        Which::Predicted(Prediction::PropagatedAfter) => "propagated-after",
        Which::Attributed => "attributed",
        Which::Displaced(k) => return format!("{effect}.displaced-{k}"),
    };
    format!("{effect}.{side}")
}

/// El estado de un target, abierto.
pub struct Store {
    transactions: Dir,
    dir: Dir,
    meta: Meta,
    clock: Clock,
}

/// Errores de «no hay sitio».
fn no_space(e: &FsError) -> bool {
    matches!(e.errno(), Some(Errno::ENOSPC | Errno::EDQUOT))
}

/// Si se lee un fichero de estado de esta versión.
fn readable(version: u32) -> bool {
    (OLDEST_VERSION..=STATE_VERSION).contains(&version)
}

/// Una transacción leída de una versión legible, como de la actual, que es como se vuelve a
/// guardar (plan de P3, §2.9). Una de la 1 es una de la 2 sin red; una de la 2 solo escribía
/// networkd: cada interfaz de su registro de red se reactiva con networkd, y un `reactivate` en
/// ella es estado dañado, porque esa versión no lo podía escribir. En una de
/// la 3, una interfaz sin su gestor también: no se adivina con qué se reactiva. Antes de la 4, un perfil de Netplan o un papel de efecto también es estado dañado.
///
fn migrate(tx: &mut Transaction) -> std::result::Result<(), String> {
    let version = tx.state_version;
    if version < PACKAGES_VERSION && tx.packages.is_some() {
        return Err(format!(
            "it records a package transaction, which state_version {version} cannot say"
        ));
    }
    if let Some(service) = &tx.service {
        if version < SERVICES_VERSION {
            return Err(format!(
                "it records a service transaction, which state_version {version} cannot say"
            ));
        }
        // Los consumidores eligen el flujo por el registro que hay: uno de servicios va solo.
        if tx.packages.is_some()
            || tx.network.is_some()
            || !tx.fields.is_empty()
            || !tx.effects.is_empty()
        {
            return Err(format!(
                "it records a service transaction on {} together with other changes",
                service.unit
            ));
        }
        if tx.target.kind != TargetKind::Live {
            return Err("it records a service transaction outside the live system".to_owned());
        }
    }
    if version < NETPLAN_VERSION {
        let netplan = tx.network.iter().flat_map(|n| &n.interfaces).any(|i| {
            matches!(
                &i.reactivate,
                Some(Reactivate::NetworkManager {
                    netplan: Some(_),
                    ..
                })
            )
        });
        if netplan || tx.effects.iter().any(|e| e.role.is_some()) {
            return Err(format!(
                "it records a Netplan profile of NetworkManager, which state_version {version} \
                 cannot say"
            ));
        }
    }
    let old = version < REACTIVATE_VERSION;
    if let Some(net) = tx.network.as_mut() {
        for i in &mut net.interfaces {
            match (&i.reactivate, old) {
                (None, true) => i.reactivate = Some(Reactivate::Networkd),
                (Some(_), true) => {
                    return Err(format!(
                        "its network record says how to reactivate {}, which state_version \
                         {version} cannot say",
                        i.name
                    ));
                }
                (None, false) => {
                    return Err(format!(
                        "its network record does not say how to reactivate {}",
                        i.name
                    ));
                }
                (Some(_), false) => {}
            }
        }
    }
    tx.state_version = STATE_VERSION;
    Ok(())
}

fn parse_json<T: DeserializeOwned>(path: &Path, bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes).map_err(|e| StateError::Corrupt {
        path: path.to_owned(),
        reason: e.to_string(),
    })
}

/// El texto de un fichero de estado: JSON con sangría y salto de línea final.
pub(crate) fn to_json<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|e| StateError::Corrupt {
        path: PathBuf::new(),
        reason: e.to_string(),
    })?;
    bytes.push(b'\n');
    Ok(bytes)
}

impl Store {
    /// Abre el estado, creando con modo 0700 lo que falte. Solo bajo el bloqueo (DA-06).
    pub fn open(root: &Root) -> Result<Store> {
        Store::open_with_clock(root, Box::new(system_clock))
    }

    pub fn open_with_clock(root: &Root, clock: Clock) -> Result<Store> {
        let dir = root.private_dir(Path::new(STATE_DIR))?;
        let transactions = dir.private_subdir(TRANSACTIONS)?;
        Ok(Store::new(root, dir, transactions, clock))
    }

    /// Abre el estado sin crear nada (`plan`, `status`): `None` si no existe.
    pub fn open_existing(root: &Root) -> Result<Option<Store>> {
        let state = Path::new(STATE_DIR);
        let (Some(parent), Some(name)) = (state.parent(), state.file_name()) else {
            return Ok(None);
        };
        let Some(dir) = root.dir(parent)?.existing_private_subdir(name)? else {
            return Ok(None);
        };
        let Some(transactions) = dir.existing_private_subdir(TRANSACTIONS)? else {
            // Un índice sin la fuente de verdad no es «sin estado»: algo se borró.
            if dir.exists(MANAGED)? {
                return Err(StateError::Corrupt {
                    path: dir.path().join(TRANSACTIONS),
                    reason: "it is missing, but managed.json exists".to_owned(),
                });
            }
            return Ok(None);
        };
        Ok(Some(Store::new(
            root,
            dir,
            transactions,
            Box::new(system_clock),
        )))
    }

    fn new(root: &Root, dir: Dir, transactions: Dir, clock: Clock) -> Store {
        Store {
            transactions,
            dir,
            meta: Meta {
                mode: 0o600,
                uid: root.owner().as_raw(),
                gid: unistd::getegid().as_raw(),
            },
            clock,
        }
    }

    fn ids(&self) -> Result<(Vec<TransactionId>, Vec<TransactionId>)> {
        let mut published = Vec::new();
        let mut partial = Vec::new();
        for name in self.transactions.entries()? {
            let Some(name) = name.to_str() else { continue };
            if let Some(id) = name.strip_suffix(PARTIAL).and_then(TransactionId::parse) {
                partial.push(id);
            } else if let Some(id) = TransactionId::parse(name) {
                published.push(id);
            }
        }
        published.sort();
        partial.sort();
        Ok((published, partial))
    }

    /// Transacciones publicadas, de la más antigua a la más reciente.
    pub fn transactions(&self) -> Result<Vec<TransactionId>> {
        Ok(self.ids()?.0)
    }

    fn read_json<T: DeserializeOwned>(dir: &Dir, name: &str) -> Result<Option<T>> {
        let path = dir.path().join(name);
        match dir.read(name)? {
            None => Ok(None),
            Some((bytes, _)) => parse_json(&path, &bytes).map(Some),
        }
    }

    /// Lee una transacción publicada y comprueba su versión y su identificador.
    pub fn load(&self, id: &TransactionId) -> Result<Transaction> {
        let dir = self.transactions.subdir(id.as_str())?;
        let path = dir.path().join(TRANSACTION);
        let mut tx: Transaction =
            Store::read_json(&dir, TRANSACTION)?.ok_or_else(|| StateError::Corrupt {
                path: path.clone(),
                reason: "missing".to_owned(),
            })?;
        if !readable(tx.state_version) {
            return Err(StateError::Corrupt {
                path,
                reason: format!(
                    "state_version {} is not one of {OLDEST_VERSION} to {STATE_VERSION}",
                    tx.state_version
                ),
            });
        }
        if let Err(reason) = migrate(&mut tx) {
            return Err(StateError::Corrupt { path, reason });
        }
        if tx.transaction_id != *id {
            return Err(StateError::Corrupt {
                path,
                reason: format!("it says it is transaction {}", tx.transaction_id),
            });
        }
        Ok(tx)
    }

    /// Transacciones publicadas sin estado final (reservan el target: `TARGET_LOCKED`, DA-06).
    pub fn unfinished(&self) -> Result<Vec<Transaction>> {
        let mut open = Vec::new();
        for id in self.transactions()? {
            let tx = self.load(&id)?;
            if !tx.is_final() {
                open.push(tx);
            }
        }
        Ok(open)
    }

    /// Los `.partial` que sobrevivieron a un corte, cada uno con su `transaction.json` si se puede
    /// leer (y es de esa transacción): la limpieza retira con él lo que anotó como creado (plan de
    /// P2, §2.9) antes de borrarlo.
    pub fn partials(&self) -> Result<Vec<(TransactionId, Option<Transaction>)>> {
        let (_, partial) = self.ids()?;
        Ok(partial
            .into_iter()
            .map(|id| {
                let tx = self
                    .transactions
                    .subdir(format!("{id}{PARTIAL}"))
                    .ok()
                    .and_then(|dir| Store::read_json::<Transaction>(&dir, TRANSACTION).ok())
                    .flatten()
                    .filter(|tx| tx.transaction_id == id && readable(tx.state_version))
                    // Como `load`: uno que no se migra es una preparación ilegible.
                    //
                    .and_then(|mut tx| migrate(&mut tx).is_ok().then_some(tx));
                (id, tx)
            })
            .collect())
    }

    /// Borra el `.partial` de `id`.
    pub fn remove_partial(&self, id: &TransactionId) -> Result<()> {
        self.transactions.remove_tree(format!("{id}{PARTIAL}"))?;
        Ok(())
    }

    /// Borra los `.partial` que sobrevivieron a un corte (no aplicaron nada) y dice cuáles.
    pub fn remove_partials(&self) -> Result<Vec<TransactionId>> {
        let (_, partial) = self.ids()?;
        for id in &partial {
            self.transactions.remove_tree(format!("{id}{PARTIAL}"))?;
        }
        Ok(partial)
    }

    /// Un identificador nuevo, posterior a todos los existentes. Público para mostrarlo antes de
    /// autorizar (plan de P2, §2.9): bajo el bloqueo nadie más crea uno. Lleva la marca de este segundo;
    /// si el último tiene una marca igual o posterior (varias en un segundo, o el reloj retrocedió),
    /// la de ese último con un sufijo mayor, y si su sufijo ya es `ffff`, la marca siguiente. El
    /// sufijo es aleatorio dentro de un paso corto (`SUFFIX_STEP`).
    pub fn next_id(&self) -> Result<TransactionId> {
        let now = (self.clock)()?;
        let (published, partial) = self.ids()?;
        let latest = published.into_iter().chain(partial).max();
        let (secs, floor) = match &latest {
            None => (now, 0),
            Some(l) => {
                let last = time::parse_compact(l.stamp()).ok_or_else(|| StateError::Corrupt {
                    path: self.transactions.path().join(l.as_str()),
                    reason: "its transaction id does not name a valid instant".to_owned(),
                })?;
                if last < now {
                    (now, 0)
                } else if l.suffix() < 0xffff {
                    (last, l.suffix() + 1)
                } else {
                    (last + 1, 0)
                }
            }
        };
        let span = (0x1_0000 - floor).min(SUFFIX_STEP);
        let suffix = floor + random_u16()? % span;
        let id = format!("{}-{suffix:04x}", time::compact(secs));
        TransactionId::parse(&id).ok_or(StateError::Clock)
    }

    /// `ARM` (plan de P2, §2.4 y §2.5): crea `<id>.partial/` con la reserva primero, después
    /// `snapshots/` y `transaction.json` en estado `armed`. Sin sitio para la reserva: `NoSpace`,
    /// sin dejar nada.
    pub fn arm(
        &self,
        target: TargetKind,
        plan_id: &str,
        fields: Vec<FieldRecord>,
        effects: Vec<EffectRecord>,
    ) -> Result<Partial<'_>> {
        let id = self.next_id()?;
        self.arm_with(id, target, plan_id, fields, effects)
    }

    /// `arm` con el identificador que dio `next_id` (el que se mostró al autorizar). Tiene que ser
    /// posterior a todos los existentes: un `.partial` con ese nombre no se reutiliza.
    pub fn arm_with(
        &self,
        id: TransactionId,
        target: TargetKind,
        plan_id: &str,
        fields: Vec<FieldRecord>,
        effects: Vec<EffectRecord>,
    ) -> Result<Partial<'_>> {
        let (published, partial) = self.ids()?;
        if published.iter().chain(&partial).any(|other| *other >= id) {
            return Err(StateError::Corrupt {
                path: self.transactions.path().join(id.as_str()),
                reason: "the transaction id is not after the existing ones".to_owned(),
            });
        }
        let name = format!("{id}{PARTIAL}");
        let built = (|| {
            let dir = self.transactions.private_subdir(&name)?;
            dir.reserve(RESERVE, RESERVE_BYTES, self.meta)
                .map_err(|e| {
                    if no_space(&e) {
                        StateError::NoSpace(e)
                    } else {
                        StateError::Fs(e)
                    }
                })?;
            dir.private_subdir(SNAPSHOTS)?;
            let tx = Transaction {
                state_version: STATE_VERSION,
                transaction_id: id.clone(),
                target: TargetRecord { kind: target },
                plan: PlanRecord {
                    plan_id: plan_id.to_owned(),
                },
                history: vec![HistoryEntry {
                    state: TransactionState::Armed,
                    at: time::rfc3339((self.clock)()?),
                }],
                fields,
                effects,
                outcome: None,
                network: None,
                packages: None,
                service: None,
            };
            self.write_state(&dir, TRANSACTION, &tx, id.as_str())?;
            Ok((dir, tx))
        })();
        match built {
            Ok((dir, tx)) => Ok(Partial {
                store: self,
                dir,
                name,
                tx,
            }),
            Err(e) => {
                // El `.partial` no aplicó nada: se retira entero, también si solo llegó a crearse
                // el directorio. Si eso falla, queda para la limpieza de la siguiente escritura
                // (`remove_partials`).
                let _ = self.transactions.remove_tree(&name);
                Err(e)
            }
        }
    }

    /// Escribe un fichero de estado con `fsops` (temporal, `fsync` y `rename`). Un temporal con su
    /// mismo nombre solo puede ser de un intento anterior cortado entre su `fsync` y su `rename`:
    /// los directorios de estado son 0700 y solo se escriben bajo el bloqueo de DA-06. Se retira
    /// antes de escribir; si no, `O_EXCL` bloquearía para siempre la recuperación.
    fn write_state<T: Serialize>(&self, dir: &Dir, name: &str, value: &T, tag: &str) -> Result<()> {
        let bytes = to_json(value)?;
        dir.remove(Dir::temp_name(OsStr::new(name), tag))?;
        dir.write_file(name, &bytes, self.meta, tag)?;
        Ok(())
    }

    /// Marca que la puerta de dpkg aprobó la transacción `id` de paquetes (plan de P4, P4-3): un
    /// fichero aparte de `transaction.json`, que solo escribe el trabajador. Se escribe con su `fsync`
    /// y se publica sin reemplazar (`RENAME_NOREPLACE`) y con `fsync` del directorio: si existe, está
    /// entero.
    pub fn mark_gated(&self, id: &TransactionId) -> Result<()> {
        self.mark(id, GATED, b"")
    }

    /// Deja por qué vetó la puerta la transacción `id`: APT solo ve su exit, y el cierre lo dice.
    pub fn mark_vetoed(&self, id: &TransactionId, why: &str) -> Result<()> {
        self.mark(id, VETOED, why.as_bytes())
    }

    /// Una marca de la puerta, entera o ninguna (`mark_gated`).
    fn mark(&self, id: &TransactionId, name: &str, bytes: &[u8]) -> Result<()> {
        let dir = self.transactions.subdir(id.as_str())?;
        let temp = format!(".{name}.{}", std::process::id());
        dir.write_file(&temp, bytes, self.meta, id.as_str())?;
        if let Err(e) = dir.rename(&temp, name, false) {
            let _ = dir.remove(&temp);
            return Err(e.into());
        }
        Ok(())
    }

    /// Por qué vetó la puerta la transacción `id` (`mark_vetoed`), si vetó.
    pub fn vetoed(&self, id: &TransactionId) -> Result<Option<String>> {
        let dir = self.transactions.subdir(id.as_str())?;
        Ok(dir
            .read(VETOED)?
            .map(|(bytes, _)| String::from_utf8_lossy(&bytes).into_owned()))
    }

    /// Si la puerta aprobó la transacción `id` (`mark_gated`).
    pub fn gated(&self, id: &TransactionId) -> Result<bool> {
        let dir = self.transactions.subdir(id.as_str())?;
        Ok(dir.exists(GATED)?)
    }

    /// Persiste `tx`, ya publicada (DA-03: cada cambio de estado antes del paso siguiente).
    pub fn save(&self, tx: &Transaction) -> Result<()> {
        let dir = self.transactions.subdir(tx.transaction_id.as_str())?;
        self.write_state(&dir, TRANSACTION, tx, tx.transaction_id.as_str())
    }

    /// La hora UTC de dentro de `secs` segundos según el reloj del estado
    /// (`2026-11-17T18:02:00Z`): la hora límite de la red, para mostrarla.
    pub fn time_in(&self, secs: u64) -> Result<String> {
        let secs = i64::try_from(secs).map_err(|_| StateError::Clock)?;
        Ok(time::rfc3339((self.clock)()? + secs))
    }

    /// Añade `state` al historial de `tx` con la hora actual y lo persiste.
    pub fn transition(&self, tx: &mut Transaction, state: TransactionState) -> Result<()> {
        tx.history.push(HistoryEntry {
            state,
            at: time::rfc3339((self.clock)()?),
        });
        self.save(tx)
    }

    /// Crea la marca de red (`fsync` del fichero y del directorio) antes de escribir nada de una
    /// transacción de red (plan de P3, §2.8).
    pub fn mark_network_pending(&self) -> Result<()> {
        // Vacía: las unidades solo miran si existe. El temporal de un intento cortado se retira
        // antes, como en `write_state`.
        let tag = "network";
        self.dir
            .remove(Dir::temp_name(OsStr::new(NETWORK_PENDING), tag))?;
        self.dir.write_file(NETWORK_PENDING, b"", self.meta, tag)?;
        Ok(())
    }

    /// Borra la marca de red si ninguna transacción de red publicada queda sin estado final;
    /// `true` si la borró. Una ilegible la conserva: no se sabe si es de red.
    pub fn clear_network_pending(&self) -> Result<bool> {
        if self.unfinished()?.iter().any(|t| t.network.is_some()) {
            return Ok(false);
        }
        Ok(self.dir.remove(NETWORK_PENDING)?)
    }

    /// Si existe la marca de red.
    pub fn network_pending(&self) -> Result<bool> {
        Ok(self.dir.exists(NETWORK_PENDING)?)
    }

    /// Libera la reserva de una transacción publicada (al empezar la reversión o tras el estado
    /// final). `false` si ya no estaba.
    pub fn release_reserve(&self, id: &TransactionId) -> Result<bool> {
        let dir = self.transactions.subdir(id.as_str())?;
        Ok(dir.remove(RESERVE)?)
    }

    /// Contenido de un snapshot de una transacción publicada.
    pub fn snapshot(
        &self,
        id: &TransactionId,
        effect: usize,
        which: Which,
    ) -> Result<Option<Vec<u8>>> {
        let dir = self.transactions.subdir(id.as_str())?.subdir(SNAPSHOTS)?;
        Ok(dir
            .read(snapshot_name(effect, which))?
            .map(|(bytes, _)| bytes))
    }

    /// Guarda `bytes` como snapshot `which` del efecto `effect` de una transacción publicada,
    /// sustituyendo el que hubiera (lo atribuido y lo desplazado de un YAML de Netplan; plan de P3,
    /// §2.10, §4), y devuelve su descripción.
    pub fn keep_snapshot(
        &self,
        id: &TransactionId,
        effect: usize,
        which: Which,
        bytes: &[u8],
    ) -> Result<Object> {
        let dir = self.transactions.subdir(id.as_str())?.subdir(SNAPSHOTS)?;
        let name = snapshot_name(effect, which);
        // Un temporal propio que dejó un corte impediría cada reintento (`O_EXCL`): bajo el bloqueo, es de una pasada muerta.
        //
        dir.remove(Dir::temp_name(name.as_ref(), KEEP))?;
        dir.write_file(&name, bytes, self.meta, KEEP)?;
        Ok(dir.describe(&name)?)
    }

    /// Aparta un residuo de NetworkManager a `transactions/<id>/residue/<name>` (plan de P3, §2.10,
    /// §4), o comprueba que ya está con esos bytes; devuelve su descripción.
    pub fn keep_residue(&self, id: &TransactionId, name: &str, bytes: &[u8]) -> Result<Object> {
        let tx = self.transactions.subdir(id.as_str())?;
        let dir = tx.private_subdir(RESIDUES)?;
        if let Some((kept, object)) = dir.read(name)? {
            if kept == bytes {
                return Ok(object);
            }
        }
        dir.remove(Dir::temp_name(name.as_ref(), KEEP))?;
        dir.write_file(name, bytes, self.meta, KEEP)?;
        Ok(dir.describe(name)?)
    }

    /// Los bytes de un residuo apartado; `None` si no está.
    pub fn residue(&self, id: &TransactionId, name: &str) -> Result<Option<Vec<u8>>> {
        let tx = self.transactions.subdir(id.as_str())?;
        if !tx.exists(RESIDUES)? {
            return Ok(None);
        }
        Ok(tx.subdir(RESIDUES)?.read(name)?.map(|(bytes, _)| bytes))
    }

    /// Copia un snapshot de una transacción publicada a `name` de `dest` (que no puede existir) con
    /// `meta`, sin cargarlo en memoria (el archivo de locales), y devuelve la descripción de lo
    /// copiado.
    pub fn copy_snapshot(
        &self,
        id: &TransactionId,
        effect: usize,
        which: Which,
        dest: &Dir,
        name: impl AsRef<OsStr>,
        meta: Meta,
    ) -> Result<Object> {
        let dir = self.transactions.subdir(id.as_str())?.subdir(SNAPSHOTS)?;
        Ok(dest.copy_into(name, &dir, snapshot_name(effect, which), meta)?)
    }

    fn final_transactions(&self) -> Result<Vec<Transaction>> {
        let mut out = Vec::new();
        for id in self.transactions()? {
            let tx = self.load(&id)?;
            if tx.is_final() {
                out.push(tx);
            }
        }
        Ok(out)
    }

    /// El índice como debe ser y el guardado: el de `managed.json` si refleja la última
    /// transacción final; si no (o si es ilegible o de otra versión), reconstruido desde todas.
    fn view(&self) -> Result<(Managed, Option<Managed>)> {
        let finals = self.final_transactions()?;
        let last = finals.last().map(|t| t.transaction_id.clone());
        let stored: Option<Managed> = match Store::read_json(&self.dir, MANAGED) {
            Ok(m) => m,
            // Es un índice: si no se puede leer, se reconstruye desde la fuente de verdad.
            Err(StateError::Corrupt { .. }) => None,
            Err(e) => return Err(e),
        };
        if let Some(m) = &stored {
            if m.state_version == STATE_VERSION && m.last_transaction == last {
                return Ok((m.clone(), stored));
            }
        }
        let mut rebuilt = Managed::empty();
        for tx in &finals {
            rebuilt.fold(tx);
        }
        Ok((rebuilt, stored))
    }

    /// El índice como debe ser, sin escribirlo (`plan` y `status`, DA-03).
    pub fn index_view(&self) -> Result<Managed> {
        Ok(self.view()?.0)
    }

    /// Pone `managed.json` al día bajo el bloqueo (tras un estado final, o antes de escribir si un
    /// corte lo dejó atrás) y devuelve el índice.
    pub fn sync_index(&self) -> Result<Managed> {
        let (index, stored) = self.view()?;
        let empty = index.last_transaction.is_none() && stored.is_none();
        if stored.as_ref() != Some(&index) && !empty {
            let tag = index
                .last_transaction
                .as_ref()
                .map_or_else(|| "index".to_owned(), |id| id.to_string());
            self.write_state(&self.dir, MANAGED, &index, &tag)?;
        }
        Ok(index)
    }
}

/// Lee dos bytes de `/dev/urandom` para el sufijo de `transaction_id`.
fn random_u16() -> Result<u32> {
    let mut b = [0u8; 2];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .map_err(|e| {
            StateError::Fs(FsError::Sys {
                path: PathBuf::from("/dev/urandom"),
                op: "read",
                errno: Errno::from_raw(e.raw_os_error().unwrap_or(0)),
            })
        })?;
    Ok(u32::from(u16::from_le_bytes(b)))
}

/// Una transacción en preparación (`<id>.partial/`).
pub struct Partial<'a> {
    store: &'a Store,
    dir: Dir,
    name: String,
    tx: Transaction,
}

impl Partial<'_> {
    pub fn transaction(&self) -> &Transaction {
        &self.tx
    }

    /// Cambia el registro de la preparación y lo guarda (la identidad de lo creado, §2.9).
    pub fn update(&mut self, change: impl FnOnce(&mut Transaction)) -> Result<()> {
        change(&mut self.tx);
        self.store.write_state(
            &self.dir,
            TRANSACTION,
            &self.tx,
            self.tx.transaction_id.as_str(),
        )
    }

    /// Guarda el contenido de un snapshot y devuelve su descripción.
    pub fn snapshot(&self, effect: usize, which: Which, bytes: &[u8]) -> Result<Object> {
        let dir = self.dir.subdir(SNAPSHOTS)?;
        Ok(dir.create_file(snapshot_name(effect, which), bytes, self.store.meta)?)
    }

    /// Guarda como snapshot una copia del fichero `src_name` de `src`, sin cargarlo en memoria
    /// (el archivo de locales).
    pub fn snapshot_copy(
        &self,
        effect: usize,
        which: Which,
        src: &Dir,
        src_name: impl AsRef<OsStr>,
    ) -> Result<Object> {
        let dir = self.dir.subdir(SNAPSHOTS)?;
        Ok(dir.copy_into(snapshot_name(effect, which), src, src_name, self.store.meta)?)
    }

    /// Publica la transacción: `rename` de `<id>.partial/` a `<id>/` (que no puede existir) y
    /// `fsync` de `transactions/`. Desde aquí reserva el target. `Unsynced` si solo falló ese
    /// último `fsync`: está publicada. Cualquier otro error: sigue en `.partial`, sin publicar.
    pub fn publish(self) -> Result<Transaction> {
        let Partial {
            store,
            dir,
            name,
            tx,
        } = self;
        dir.sync()?;
        drop(dir);
        store
            .transactions
            .rename_unsynced(&name, tx.transaction_id.as_str(), false)?;
        store.transactions.sync().map_err(StateError::Unsynced)?;
        Ok(tx)
    }

    /// Descarta la preparación (`PLAN_STALE` en `ARM`): no se aplicó nada.
    pub fn discard(self) -> Result<()> {
        let Partial {
            store, dir, name, ..
        } = self;
        drop(dir);
        store.transactions.remove_tree(&name)?;
        Ok(())
    }
}
