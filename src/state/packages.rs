//! El registro de una transacción de paquetes (plan de P4, P4-3, objetivo B): lo que se autorizó,
//! quién lo aplica y hasta dónde llegó. APT no tiene reversión: estas transacciones acaban en
//! `committed`, `failed`, `partial`, `unverified` o `unknown`, nunca en `rolled_back`.

use serde::{Deserialize, Serialize};

/// Los modos de `updates plan` (glosario §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UpgradeMode {
    /// `apt-get upgrade`: por omisión no da de baja ni instala paquetes nuevos.
    Upgrade,
    /// `apt-get dist-upgrade`: puede hacer las dos cosas.
    FullUpgrade,
}

/// Lo que hace una acción con su paquete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    /// Otra versión de un paquete instalado.
    Upgrade,
    /// Un paquete que no estaba instalado.
    Install,
    /// Una baja, sin purga.
    Remove,
}

/// Una acción del plan, con la identidad que comprueba la puerta de `updates.apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageAction {
    pub action: ActionKind,
    /// El nombre, sin `:arch`.
    pub package: String,
    pub architecture: String,
    /// La versión instalada; falta en un alta.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed: Option<String>,
    /// La versión nueva; falta en una baja.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// La SHA-256 del `.deb` en el índice de APT; falta en una baja.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Los orígenes tal como los imprime `apt-get -s`, solo los de un `Release` leído.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub origins: Vec<String>,
}

impl PackageAction {
    /// `pkg:arch`, como lo pide `apt-cache show`; `None` en una baja. Sin `=version`: con ella APT da
    /// solo el primer registro de esa versión, y dos fuentes pueden publicarla con `.deb` distintos
    /// (sandbox de APT 3.0.3). `attach` elige la versión.
    pub fn index_spec(&self) -> Option<String> {
        self.version.as_ref()?;
        Some(format!("{}:{}", self.package, self.architecture))
    }
}

/// El trabajador que aplica (`debtune updates worker`): su proceso, el arranque en que corre y el
/// scope de systemd que lo contiene, con todo lo que lance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Worker {
    pub pid: i32,
    /// Ticks desde el arranque en que empezó: con el `pid`, lo identifica.
    pub starttime: u64,
    pub boot_id: String,
    /// La unidad `.scope` de systemd.
    pub scope: String,
}

impl std::fmt::Display for PackagePhase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            PackagePhase::Waiting => "waiting",
            PackagePhase::Downloading => "downloading",
            PackagePhase::Installing => "installing",
            PackagePhase::Verifying => "verifying",
        })
    }
}

/// Hasta dónde llegó el trabajador.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackagePhase {
    /// Armada: el trabajador aún no tenía paso.
    Waiting,
    /// `apt-get --download-only`.
    Downloading,
    /// `apt-get` con la puerta: dpkg puede haber empezado si la puerta aprobó (marca `gated`).
    Installing,
    /// La instalación acabó y se comprueba.
    Verifying,
}

/// `transaction.json` de una transacción de paquetes (desde `state_version` 5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageRecord {
    pub mode: UpgradeMode,
    /// Las acciones autorizadas, con la SHA-256 de cada `.deb`: las que exige la puerta.
    pub actions: Vec<PackageAction>,
    /// Nulo hasta que el visor lo lanza y lo anota, antes de darle paso.
    pub worker: Option<Worker>,
    pub phase: PackagePhase,
    /// El exit de `apt-get --download-only`, cuando acabó; nulo si murió por una señal.
    #[serde(default)]
    pub download_exit: Option<i32>,
    /// El exit de la instalación, cuando acabó; nulo si murió por una señal.
    #[serde(default)]
    pub install_exit: Option<i32>,
}
