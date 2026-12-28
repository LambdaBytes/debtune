//! `updates.plan` (plan de P4, P4-3, objetivo B): lo que haría un modo de APT como un plan, con su
//! identidad (`plan_id`), su riesgo y lo que impide autorizarlo. No cambia nada ni necesita root.

use serde::Serialize;

use super::query::{Collection, collection, target};
use super::{ErrorDetail, ErrorResponse};
use crate::adapters::Cause;
use crate::executor::packages::{self, PackageAction, PackageSpace};
use crate::inventory::{self, AptMode, AptSource, Sources};
use crate::model::{API_VERSION, PlanStatus, Reversibility, Target};
use crate::planner::{Risk, digest};
pub use crate::state::UpgradeMode;

impl UpgradeMode {
    fn apt(self) -> AptMode {
        match self {
            UpgradeMode::Upgrade => AptMode::Upgrade,
            UpgradeMode::FullUpgrade => AptMode::DistUpgrade,
        }
    }
}

/// `updates.plan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpdatesPlan {
    pub api_version: u32,
    pub target: Target,
    /// Cuándo se leyó (UTC); las listas no se refrescan.
    pub checked_at: String,
    pub mode: UpgradeMode,
    /// La SHA-256 de lo que se autorizaría: el target, el modo, las acciones con la SHA-256 de cada
    /// `.deb`, los retenidos y la huella del estado de dpkg.
    pub plan_id: String,
    pub status: PlanStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked: Vec<Cause>,
    /// Por paquete y arquitectura.
    pub actions: Vec<PackageAction>,
    #[serde(flatten)]
    pub space: PackageSpace,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sources: Option<Vec<AptSource>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpkg_audit: Option<String>,
    pub risk: Risk,
    /// Siempre `irreversible`: APT no tiene rollback (glosario:152).
    pub reversibility: Reversibility,
    pub collection: Collection,
}

/// Lo que identifica un plan de paquetes: lo que se autoriza y el estado que vio.
#[derive(Serialize)]
struct Authorized<'a> {
    target: &'a Target,
    mode: UpgradeMode,
    actions: &'a [PackageAction],
    held: &'a Option<Vec<String>>,
    dpkg_status: &'a Option<String>,
}

/// `updates.plan` de `mode`. Sin la simulación no hay plan: es un error sin código (DA-10: exit 4).
/// Lo que impide autorizarlo lo deja `blocked`, con su causa.
pub fn updates_plan(
    sources: &Sources<'_>,
    mode: UpgradeMode,
) -> Result<UpdatesPlan, ErrorResponse> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    let (reading, warnings) = inventory::plan_reading(sources, mode.apt(), now);
    let Some(simulation) = reading.simulation.as_deref() else {
        return Err(ErrorResponse::new(ErrorDetail {
            code: None,
            message: format!("there is no plan: {}", warnings.join("; ")),
            path: None,
            line: None,
            column: None,
        }));
    };
    let mut blocked: Vec<String> = Vec::new();
    if reading.simulation_problems > 0 {
        blocked.push(format!(
            "apt-get -s {} printed {} errors or warnings: it may have left out part of the APT \
             configuration, such as a file this user cannot read; run it to see them",
            mode.apt().command(),
            reading.simulation_problems
        ));
    }
    let known = match reading.installed.as_deref() {
        Some(text) => packages::installed(text),
        None => {
            blocked.push("dpkg-query could not list the packages dpkg knows".to_owned());
            Vec::new()
        }
    };
    let mut simulated = packages::simulated(simulation, &known);
    blocked.append(&mut simulated.blocked);
    let mut actions = simulated.actions;
    for a in &mut actions {
        a.origins.retain(|o| reading.known_origins.contains(o));
    }
    let specs: Vec<String> = actions
        .iter()
        .filter_map(PackageAction::index_spec)
        .collect();
    let index = if specs.is_empty() {
        Vec::new()
    } else {
        match sources.tools().apt_cache_show(&specs) {
            Ok(out) => {
                if out.problems > 0 {
                    blocked.push(format!(
                        "apt-cache show printed {} errors or warnings: run it to see them",
                        out.problems
                    ));
                }
                packages::records(&out.stdout)
            }
            Err(e) => {
                blocked.push(format!("the package index could not be read: {e}"));
                Vec::new()
            }
        }
    };
    // La segunda huella, después de la última lectura (el índice): si cambió, no se ata nada.
    let dpkg_status = match (reading.dpkg_status_before, inventory::dpkg_status(sources)) {
        (Some(before), Ok(after)) if before == after => Some(after),
        (Some(_), Ok(_)) => {
            blocked.push(
                "the state of dpkg changed while the plan was read: another process changed \
                 packages; plan again"
                    .to_owned(),
            );
            None
        }
        (None, _) | (_, Err(_)) => {
            blocked.push("the state of dpkg could not be read".to_owned());
            None
        }
    };
    let (space, mut unindexed) = packages::attach(&mut actions, &index, &known);
    blocked.append(&mut unindexed);
    match reading.dpkg_audit.as_deref().map(str::trim) {
        Some("") => {}
        Some(_) => blocked.push(
            "dpkg --audit reports unfinished or pending work: run sudo dpkg --configure -a"
                .to_owned(),
        ),
        None => blocked.push("dpkg --audit could not be run".to_owned()),
    }
    let target = target(sources);
    let plan_id = digest(&Authorized {
        target: &target,
        mode,
        actions: &actions,
        held: &reading.held,
        dpkg_status: &dpkg_status,
    });
    let status = if !blocked.is_empty() {
        PlanStatus::Blocked
    } else if actions.is_empty() {
        PlanStatus::NoChanges
    } else {
        PlanStatus::Planned
    };
    Ok(UpdatesPlan {
        api_version: API_VERSION,
        target,
        checked_at: crate::state::time::rfc3339(now),
        mode,
        plan_id,
        status,
        blocked: blocked
            .into_iter()
            .map(|m| Cause::new(None, None, m))
            .collect(),
        risk: packages::risk(&actions),
        actions,
        space,
        held: reading.held,
        sources: reading.sources,
        dpkg_audit: reading.dpkg_audit,
        reversibility: Reversibility::Irreversible,
        collection: collection(warnings),
    })
}

#[cfg(test)]
mod tests;
