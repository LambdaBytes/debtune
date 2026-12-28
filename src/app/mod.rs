//! API de casos de uso (02 §3.1, DA-07): peticiones y respuestas tipadas, serializables y con
//! `api_version`. La CLI y la TUI solo llaman a este módulo; no usan `model::recipe` ni los
//! detectores directamente.

mod apply;
mod confirm;
mod plan;
mod query;
mod recover;
mod refresh;
mod services;
mod updates;
mod upgrade;

pub use crate::adapters::{Field, FieldId, NetKey};
pub use crate::executor::packages::{ActionKind, PackageAction, PackageSpace};
/// Lo que pide la TUI al salir con una lectura de APT en curso.
pub(crate) use crate::inventory::STOP_APT;
/// Los tipos de `updates.check` (plan de P4, P4-1).
pub use crate::inventory::{
    AptIndex, AptMode, AptOutput, AptSource, Candidate, Expiry, IndexState, Reboot, Removal,
    Simulation, Updates,
};
/// Tipos del inventario que exponen las respuestas, y sus fuentes.
pub use crate::inventory::{
    BusProperty, Evidence, FsStats, Generated, Hardware, InodeFlags, Interface, Ipv4Entry, Kernel,
    LiveKernel, LiveTools, Locale, Memory, NetplanSource, Network, NoServices, Os, Owner,
    SSH_CONFIG_SCOPE, ServiceUnit, Services, Sources, Space, Ssh, SshConfig, SshUnit, System,
    Tools,
};
pub use crate::model::{Target, TransactionState};
pub use crate::planner::{
    BackendNotice, FieldView, InterfaceView, ManagedEntry, Management, NetworkEdit, RouteView,
    ServiceRef, TransactionRef,
};
pub use crate::state::{LinkChange, PackagePhase, ServiceAction, ServicePhase, UnitState};
pub use apply::{
    APPLY_PROMPT, ApplyRequest, ApplyResult, ApplySession, FieldOutcome, NO_SYSTEMD, Opened,
    PLAN_TTL, Progress, RollbackInfo, Screen, apply_open, hold_signals, rollback, rollback_at,
};
pub use confirm::{confirm, confirm_at, confirm_instruction};
pub use plan::{
    Activation, CONFIRM_DEFAULT, CONFIRM_SECONDS, Cause, ChangeEntry, ChangeKind, Description,
    DriftEntry, Edits, EffectEntry, FIELDS, Permissions, Plan, PlanRequest, Recovery, Risk,
    SpaceEntry, Value, accepts, accepts_network, canonical_route, plan, plan_at,
};
pub use query::{
    Capabilities, Collection, InterfaceCapability, InventoryResponse, LocaleChoice, Refresh,
    RefreshStatus, StatusResponse, StatusSystem, UpdatesResponse, inventory, locale_catalog,
    networking, networking_at, status, updates_check, zone_catalog,
};
pub use recover::{
    BootRecovery, Recovered, TIMER_PREFIX, recover, recover_at, recover_boot, recover_boot_at,
    recover_verify, recover_verify_at,
};
pub use refresh::{updates_refresh, updates_refresh_until};
pub use services::{
    ServiceOpened, ServicePlan, ServiceResult, ServiceSession, UNIT_PROMPT, services_open,
    services_plan_live,
};
pub use updates::{UpdatesPlan, UpgradeMode, updates_plan};
pub use upgrade::{
    HOOKS_NOTE, REMOVE_PROMPT, UpgradeDone, UpgradeOpened, UpgradeResult, UpgradeSession,
    updates_apply_open, updates_gate, updates_worker,
};

use std::fmt;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use nix::fcntl::OFlag;
use serde::{Deserialize, Serialize};

use crate::model::recipe::{self, RecipeError};
use crate::model::{API_VERSION, ErrorCode};

/// Respuesta de error de cualquier caso de uso.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub api_version: u32,
    pub error: ErrorDetail,
}

/// `code` falta cuando la causa aún no tiene código en §9 (p. ej. no se puede leer el fichero
/// indicado, DA-10). `path` es la ruta del campo; `line` y `column` empiezan en 1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorDetail {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<ErrorCode>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<usize>,
}

impl ErrorResponse {
    fn new(detail: ErrorDetail) -> Self {
        ErrorResponse {
            api_version: API_VERSION,
            error: detail,
        }
    }
}

impl From<RecipeError> for ErrorResponse {
    fn from(e: RecipeError) -> Self {
        ErrorResponse::new(ErrorDetail {
            code: Some(e.code),
            message: e.message,
            path: e.path,
            line: e.line,
            column: e.column,
        })
    }
}

/// De dónde sale la receta de `plan` y `apply` (DA-07): un fichero (la CLI) o su texto (la TUI,
/// plan de P2, §2.11). Los dos pasan por el mismo límite de tamaño y el mismo `recipe::parse`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecipeSource {
    File(PathBuf),
    Inline(String),
}

impl RecipeSource {
    fn bytes(&self) -> Result<Vec<u8>, ErrorResponse> {
        match self {
            RecipeSource::File(file) => read_recipe(file),
            RecipeSource::Inline(text) => Ok(text.as_bytes().to_vec()),
        }
    }
}

/// Cómo se nombra en los mensajes: la ruta del fichero, o de dónde vino el texto.
impl fmt::Display for RecipeSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RecipeSource::File(file) => write!(f, "{}", file.display()),
            RecipeSource::Inline(_) => f.write_str("the recipe edited in the terminal interface"),
        }
    }
}

/// `config.validate` (glosario §5): lee una receta sin efectos sobre el sistema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidateRequest {
    pub file: PathBuf,
}

/// La receta cumple el subconjunto YAML, la estructura y los tipos de su `schema_version`. No
/// dice nada de sus valores frente a un sistema objetivo (`model::recipe`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidateResponse {
    pub api_version: u32,
    pub schema_version: u32,
}

pub fn validate(request: &ValidateRequest) -> Result<ValidateResponse, ErrorResponse> {
    let bytes = read_recipe(&request.file)?;
    let recipe = recipe::parse(&bytes)?;
    Ok(ValidateResponse {
        api_version: API_VERSION,
        schema_version: recipe.schema_version,
    })
}

/// Solo lee ficheros regulares: una FIFO, un dispositivo o un directorio son bloqueo previo. Se
/// abre con `O_NONBLOCK` para que abrir una FIFO sin escritor no se quede esperando (en un fichero
/// regular no cambia nada) y el tipo se comprueba sobre el descriptor abierto, no sobre la ruta.
/// Lee hasta un byte más que `recipe::MAX_BYTES`, para que `recipe::parse` rechace el exceso sin
/// cargar en memoria un fichero arbitrariamente grande.
fn read_recipe(file: &Path) -> Result<Vec<u8>, ErrorResponse> {
    let cannot_read = |reason: String| {
        ErrorResponse::new(ErrorDetail {
            code: None,
            message: format!("cannot read the file: {reason}"),
            path: None,
            line: None,
            column: None,
        })
    };
    let handle = OpenOptions::new()
        .read(true)
        .custom_flags(OFlag::O_NONBLOCK.bits())
        .open(file)
        .map_err(|e| cannot_read(e.to_string()))?;
    let metadata = handle.metadata().map_err(|e| cannot_read(e.to_string()))?;
    if !metadata.file_type().is_file() {
        return Err(cannot_read("it is not a regular file".to_owned()));
    }
    let limit = u64::try_from(recipe::MAX_BYTES + 1).unwrap_or(u64::MAX);
    let mut bytes = Vec::new();
    handle
        .take(limit)
        .read_to_end(&mut bytes)
        .map_err(|e| cannot_read(e.to_string()))?;
    Ok(bytes)
}
