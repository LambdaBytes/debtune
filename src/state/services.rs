//! El registro de una transacción de servicios (plan de P4, P4-4): una acción sobre una unidad
//! `.service`, lo que se vio antes y hasta dónde llegó. No hay vuelta atrás automática: estas
//! transacciones acaban en `committed`, `failed`, `partial` o `unverified`, nunca en `rolled_back`.

use serde::{Deserialize, Serialize};

/// Los verbos de `services` (glosario §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAction {
    Start,
    Stop,
    Restart,
    Reload,
    Enable,
    Disable,
}

impl ServiceAction {
    pub const ALL: [ServiceAction; 6] = [
        ServiceAction::Start,
        ServiceAction::Stop,
        ServiceAction::Restart,
        ServiceAction::Reload,
        ServiceAction::Enable,
        ServiceAction::Disable,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            ServiceAction::Start => "start",
            ServiceAction::Stop => "stop",
            ServiceAction::Restart => "restart",
            ServiceAction::Reload => "reload",
            ServiceAction::Enable => "enable",
            ServiceAction::Disable => "disable",
        }
    }

    /// Si cambia los enlaces de arranque en vez del estado en marcha.
    pub fn links(self) -> bool {
        matches!(self, ServiceAction::Enable | ServiceAction::Disable)
    }
}

impl std::fmt::Display for ServiceAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lo que se guarda de una unidad: lo que la identifica en un momento y lo que se compara.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnitState {
    pub id: String,
    pub active_state: String,
    pub sub_state: String,
    /// Vacío si systemd no la tiene en marcha o ya la descargó.
    pub invocation_id: String,
    /// `UnitFileState`; vacío si systemd no lo da.
    pub unit_file_state: String,
}

/// Un enlace de habilitación que la acción crea o quita, en `/etc/systemd/system`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkChange {
    /// `true`: se crea; `false`: se quita.
    pub create: bool,
    /// La ruta absoluta del enlace.
    pub path: String,
    /// Su destino: el `FragmentPath` de la unidad.
    pub target: String,
}

/// Hasta dónde llegó la acción.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServicePhase {
    /// Armada: la orden o los enlaces pueden haberse aplicado.
    Acting,
    /// La orden acabó y se comprueba lo que quedó.
    Verifying,
}

impl std::fmt::Display for ServicePhase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ServicePhase::Acting => "acting",
            ServicePhase::Verifying => "verifying",
        })
    }
}

/// El proceso que envía la orden a systemd: con el `pid`, `starttime` lo identifica.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Client {
    pub pid: i32,
    pub starttime: u64,
}

/// Cómo acabó una orden de `systemctl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "end", rename_all = "snake_case", deny_unknown_fields)]
pub enum UnitRun {
    /// No llegó a ejecutarse: no se envió nada.
    Spawn { error: String },
    /// Acabó con este código; `stderr`, en una línea.
    Exit { code: i32, stderr: String },
    /// La mató una señal: la petición puede haberse enviado.
    Signal { signal: i32 },
    /// Venció su plazo y se mató: la petición puede haberse enviado.
    Deadline,
}

impl UnitRun {
    /// Si la orden pudo llegar a systemd.
    pub fn maybe_sent(&self) -> bool {
        !matches!(self, UnitRun::Spawn { .. })
    }

    pub fn succeeded(&self) -> bool {
        matches!(self, UnitRun::Exit { code: 0, .. })
    }
}

/// `transaction.json` de una transacción de servicios (desde `state_version` 6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceRecord {
    pub action: ServiceAction,
    /// El `Id` de la unidad, no el alias pedido.
    pub unit: String,
    pub before: UnitState,
    /// Las unidades que la acción puede arrastrar: sus jobs reservan el target.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reach: Vec<String>,
    /// Los enlaces autorizados (`enable` y `disable`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<LinkChange>,
    pub phase: ServicePhase,
    /// La orden siguió en systemd tras su plazo o su señal: el target queda reservado.
    #[serde(default)]
    pub waiting: bool,
    /// El arranque en que se armó: con otro, ningún job suyo sigue.
    pub boot_id: String,
    /// `CLOCK_MONOTONIC` en µs justo antes de dar paso a la orden.
    #[serde(default)]
    pub sent_at_us: Option<u64>,
    #[serde(default)]
    pub client: Option<Client>,
    #[serde(default)]
    pub run: Option<UnitRun>,
    /// `systemctl daemon-reload` tras los enlaces.
    #[serde(default)]
    pub reload_run: Option<UnitRun>,
    /// Los enlaces que se llegaron a cambiar.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links_done: Vec<LinkChange>,
    #[serde(default)]
    pub after: Option<UnitState>,
}
