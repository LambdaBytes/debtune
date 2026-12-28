//! Los perfiles del NetworkManager de Raspberry Pi OS (plan de P3, §2.10, §3 y §4): DebTune
//! escribe el perfil de `/run` (la entrada) y NetworkManager, al cargarlo, escribe su YAML de
//! `/etc/netplan` (el objeto).
//!
//! `APPLY` aplica cada perfil entero antes de escribir el siguiente, porque la carga de uno
//! regenera todos los `netplan-*` de `/run`: revalida las reglas que pueden cambiar, escribe la
//! entrada, guarda el YAML como `started` con su inodo, la marca y el listado de
//! `/etc/NetworkManager/system-connections`, carga el perfil desde un emisor que retiene el
//! bloqueo, espera a la barrera y comprueba lo que quedó.
//!
//! La reversión restaura el YAML con la regla de la ventana (un YAML que NetworkManager pudo
//! dejar a medias tras una marca de DebTune se le atribuye) y lo publica conservando lo que
//! desplaza; regenera el perfil de `/run`, que nunca se restaura por bytes, y vuelve a cargarlo con
//! el gestor en marcha, o para el gestor, aparta sus residuos y lo arranca. Lo que no se puede
//! escribir deja la transacción pendiente con la causa, nunca `failed`.

use std::path::Path;
use std::time::{Duration, Instant};

use super::network::{left, owner};
use super::{Ctx, Place, apply_one, describe, place, save};
use crate::adapters::network::keyfile;
use crate::adapters::nm::{ETC_NETPLAN, NETPLAN_PREFIX, NM_ETC_DIR, NM_RUN_DIR, RUN_NETPLAN};
use crate::adapters::{NetplanPlanned, PlannedEffect};
use crate::fsops::{Dir, Meta, Root, Stamp, sha256_hex};
use crate::planner::Planned;
use crate::state::{
    Attribution, Conflict, Description, Displaced, EffectStatus, Inode, InterfaceRecord, Listed,
    MAX_LISTED, MAX_MARKS, MAX_RESIDUES, ManagerWritten, Mark, MarkKind, NetplanRecord, Outcome,
    Prediction, Reactivate, Residue, Role, Source, Transaction, Which, bounded,
};

/// La unidad de NetworkManager.
const NM_UNIT: &str = "NetworkManager.service";
/// Lo que pueden tardar `netplan generate`, la carga, la barrera, y parar o arrancar el gestor al
/// revertir.
const LIMIT: Duration = Duration::from_secs(10);
/// Lo que se espera a ver activo a NetworkManager tras arrancarlo, mirando cada `POLL`.
const START_WAIT: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(250);

/// Lo que para una reversión de un perfil de Netplan: un objeto en conflicto, o algo que el
/// operador tiene que arreglar antes de que `debtune rollback` la reanude (la transacción queda
/// pendiente, nunca `failed`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Stop {
    Conflict(Conflict),
    Intervention(String),
}

/// Un perfil de Netplan de una interfaz del registro de red.
pub(super) struct Profile<'a> {
    pub name: &'a str,
    pub file: &'a str,
    pub uuid: &'a str,
    pub record: &'a NetplanRecord,
}

pub(super) fn profile(i: &InterfaceRecord) -> Option<Profile<'_>> {
    match &i.reactivate {
        Some(Reactivate::NetworkManager {
            file,
            uuid,
            netplan: Some(record),
        }) => Some(Profile {
            name: &i.name,
            file,
            uuid,
            record,
        }),
        _ => None,
    }
}

/// Los dos efectos del perfil de la interfaz con campo dueño `field`: su entrada y su YAML.
pub(super) fn pair(tx: &Transaction, field: &str) -> Option<(usize, usize)> {
    let input = tx
        .effects
        .iter()
        .position(|e| e.field == field && e.role == Some(Role::Input))?;
    let yaml = tx
        .effects
        .iter()
        .position(|e| e.field == field && matches!(e.role, Some(Role::ManagerWritten(_))))?;
    Some((input, yaml))
}

/// Si la reversión tiene algo que deshacer del perfil `i` (su entrada) y `j` (su YAML): alguno ya
/// no está `Pending`, o NetworkManager pudo escribir por una carga o un arranque de DebTune (sus
/// marcas). Sin eso, DebTune no tocó nada de él: la reversión no restaura nada suyo ni toca su
/// gestor.
pub(super) fn touched(tx: &Transaction, i: usize, j: usize) -> bool {
    tx.effects[i].status != EffectStatus::Pending
        || tx.effects[j].status != EffectStatus::Pending
        || manager(tx, j).is_ok_and(|m| !m.marks.is_empty())
}

fn manager(tx: &Transaction, j: usize) -> Result<&ManagerWritten, String> {
    match &tx.effects[j].role {
        Some(Role::ManagerWritten(m)) => Ok(m),
        _ => Err(format!(
            "{} is not a YAML written by NetworkManager (internal error)",
            tx.effects[j].object
        )),
    }
}

fn manager_mut(tx: &mut Transaction, j: usize) -> Result<&mut ManagerWritten, String> {
    let object = tx.effects[j].object.clone();
    match &mut tx.effects[j].role {
        Some(Role::ManagerWritten(m)) => Ok(m),
        _ => Err(format!(
            "{object} is not a YAML written by NetworkManager (internal error)"
        )),
    }
}

/// El directorio `path` (absoluto) bajo `root`; `None` si no existe.
fn dir_if_exists(root: &Root, path: &str) -> Result<Option<Dir>, String> {
    match root.dir(Path::new(path.trim_start_matches('/'))) {
        Ok(dir) => Ok(Some(dir)),
        Err(e) if e.errno() == Some(nix::errno::Errno::ENOENT) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

fn entry(root: &Root, object: &str) -> Result<(Dir, String), String> {
    match place(root, object)? {
        Place::Entry { dir, name } => Ok((dir, name)),
        Place::Kernel => Err(format!("{object} is not a file")),
    }
}

/// El listado de `/etc/NetworkManager/system-connections`, con la identidad de cada fichero; vacío
/// si no existe. Más de `MAX_LISTED` entradas es un error.
pub(super) fn listing(root: &Root) -> Result<Vec<Listed>, String> {
    let Some(dir) = dir_if_exists(root, NM_ETC_DIR)? else {
        return Ok(Vec::new());
    };
    let names = dir.entries().map_err(|e| e.to_string())?;
    if names.len() > MAX_LISTED {
        return Err(format!(
            "{NM_ETC_DIR} has {} entries, more than the {MAX_LISTED} DebTune records",
            names.len()
        ));
    }
    names
        .into_iter()
        .map(|n| {
            let identity = dir.identity(&n).map_err(|e| e.to_string())?;
            Ok(Listed::of(&n.to_string_lossy(), identity))
        })
        .collect()
}

/// El primer fichero de `/etc/NetworkManager/system-connections` que no está en `old`.
fn new_entry(root: &Root, old: &[Listed]) -> Result<Option<String>, String> {
    let Some(dir) = dir_if_exists(root, NM_ETC_DIR)? else {
        return Ok(None);
    };
    for n in dir.entries().map_err(|e| e.to_string())? {
        let name = n.to_string_lossy().into_owned();
        let identity = dir.identity(&n).map_err(|e| e.to_string())?;
        if !old.contains(&Listed::of(&name, identity)) {
            return Ok(Some(name));
        }
    }
    Ok(None)
}

/// Los keyfiles de `/etc/NetworkManager/system-connections` que la carga siguiente propagaría al
/// YAML (regla 2): con el uuid del perfil, o con el prefijo de Netplan. Con sus bytes.
fn propagated(root: &Root, uuid: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
    let Some(dir) = dir_if_exists(root, NM_ETC_DIR)? else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for name in dir.entries().map_err(|e| e.to_string())? {
        let name = name.to_string_lossy().into_owned();
        // Un residuo que DebTune aparta con su nombre propio: NetworkManager no lee los ocultos.
        if name.starts_with('.') && name.contains(".debtune-") {
            continue;
        }
        if dir.entry_kind(&name).map_err(|e| e.to_string())? != Some("file") {
            if name.starts_with(NETPLAN_PREFIX) {
                out.push((name, Vec::new()));
            }
            continue;
        }
        let Some((bytes, _)) = dir.read(&name).map_err(|e| e.to_string())? else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        if name.starts_with(NETPLAN_PREFIX)
            || keyfile::value(&text, "connection", "uuid").as_deref() == Some(uuid)
        {
            out.push((name, bytes));
        }
    }
    Ok(out)
}

/// Regla 4c: nada en `/run/netplan` tapa al YAML.
fn run_netplan_clear(root: &Root) -> Result<(), String> {
    let Some(dir) = dir_if_exists(root, RUN_NETPLAN)? else {
        return Ok(());
    };
    let names = dir.entries().map_err(|e| e.to_string())?;
    match names
        .iter()
        .map(|n| n.to_string_lossy())
        .find(|n| n.ends_with(".yaml") || n.ends_with(".yml"))
    {
        Some(yaml) => Err(format!(
            "{RUN_NETPLAN}/{yaml} takes precedence over {ETC_NETPLAN}: what DebTune restores would \
             not be what runs"
        )),
        None => Ok(()),
    }
}

/// Regla 5: el YAML (si existe) y `/etc/netplan` sin marcas que impidan escribirlos, en un
/// sistema de ficheros montado en escritura.
fn writable(ctx: &Ctx<'_>, yaml: &str) -> Result<(), String> {
    let (dir, name) = entry(ctx.root, yaml)?;
    let present = dir.exists(&name).map_err(|e| e.to_string())?;
    let targets: &[&str] = if present {
        &[yaml, ETC_NETPLAN]
    } else {
        &[ETC_NETPLAN]
    };
    for target in targets {
        let flags = ctx
            .actions
            .tools()
            .inode_flags(target)
            .map_err(|e| format!("whether {target} can be written cannot be read: {e}"))?;
        if let Some(flag) = flags.blocking() {
            return Err(format!(
                "{target} is {flag}: remove the flag (chattr) and run debtune rollback again"
            ));
        }
    }
    if dir.read_only().map_err(|e| e.to_string())? {
        return Err(format!(
            "{ETC_NETPLAN} is on a read-only file system: remount it read-write and run debtune \
             rollback again"
        ));
    }
    Ok(())
}

/// Regla 4b: los perfiles de `/run` son lo que `netplan generate` da de los YAML.
fn regenerated(ctx: &Ctx<'_>) -> Result<(), String> {
    let generated = ctx
        .actions
        .tools()
        .netplan_regenerated()
        .map_err(|e| format!("what netplan generate gives cannot be read: {e}"))?;
    let dir = ctx
        .root
        .dir(Path::new(NM_RUN_DIR.trim_start_matches('/')))
        .map_err(|e| e.to_string())?;
    let mut now = Vec::new();
    for name in dir.entries().map_err(|e| e.to_string())? {
        let name = name.to_string_lossy().into_owned();
        if name.starts_with(NETPLAN_PREFIX) && name.ends_with(".nmconnection") {
            now.push((
                name.clone(),
                Description::from(dir.describe(&name).map_err(|e| e.to_string())?),
            ));
        }
    }
    let same = generated.len() == now.len()
        && generated.iter().all(|g| {
            now.iter().any(|(n, d)| {
                *n == g.name
                    && *d
                        == Description::File {
                            sha256: g.sha256.clone(),
                            size: g.size,
                            mode: g.mode,
                            uid: g.uid,
                            gid: g.gid,
                        }
            })
        });
    if same {
        Ok(())
    } else {
        Err(format!(
            "the profiles in {NM_RUN_DIR} are no longer what netplan generate gives from the YAML \
             files"
        ))
    }
}

/// Regla 6 de un perfil suelto: su interfaz sigue siendo la única Ethernet (76.9).
fn only_ethernet(ctx: &Ctx<'_>, name: &str) -> Result<(), String> {
    let state = ctx.actions.network()?;
    for (other, link) in &state.links {
        if other == name || link.loopback {
            continue;
        }
        match &link.ethernet {
            Ok(false) => {}
            Ok(true) => {
                return Err(format!(
                    "{other} appeared: the profile of {name} is not bound to it, so NetworkManager \
                     may apply it to {other} too"
                ));
            }
            Err(e) => return Err(format!("whether {other} is Ethernet cannot be read: {e}")),
        }
    }
    Ok(())
}

fn inode_of(stamp: Option<Stamp>) -> Option<Inode> {
    stamp.map(|s| Inode {
        dev: s.dev,
        ino: s.ino,
    })
}

/// Guarda, antes de que NetworkManager escriba el YAML del efecto `j`, la marca `kind` con la hora
/// y el inodo del YAML. Sin guardarla, no se le hace escribir.
fn mark(ctx: &Ctx<'_>, tx: &mut Transaction, j: usize, kind: MarkKind) -> Result<(), String> {
    let (sec, nsec) = ctx.actions.now_real()?;
    let (dir, name) = entry(ctx.root, &tx.effects[j].object)?;
    let inode = inode_of(dir.stamp(&name).map_err(|e| e.to_string())?);
    let m = manager_mut(tx, j)?;
    if m.marks.len() >= MAX_MARKS {
        return Err(format!(
            "{} has had {MAX_MARKS} writes by NetworkManager in this transaction",
            tx.effects[j].object
        ));
    }
    m.marks.push(Mark {
        kind,
        sec,
        nsec,
        inode,
    });
    ctx.store
        .save(tx)
        .map_err(|e| format!("cannot record the mark before NetworkManager writes: {e}"))
}

/// El perfil de `/run` de `uuid` entre los `netplan-*.nmconnection`: su ruta y su texto (75.11).
fn run_profile(root: &Root, uuid: &str) -> Result<(String, String), String> {
    let dir = root
        .dir(Path::new(NM_RUN_DIR.trim_start_matches('/')))
        .map_err(|e| e.to_string())?;
    let mut found = Vec::new();
    for name in dir.entries().map_err(|e| e.to_string())? {
        let name = name.to_string_lossy().into_owned();
        if !(name.starts_with(NETPLAN_PREFIX) && name.ends_with(".nmconnection")) {
            continue;
        }
        if let Some((bytes, _)) = dir.read(&name).map_err(|e| e.to_string())? {
            let text = String::from_utf8_lossy(&bytes).into_owned();
            if keyfile::value(&text, "connection", "uuid").as_deref() == Some(uuid) {
                found.push((format!("{NM_RUN_DIR}/{name}"), text));
            }
        }
    }
    match found.len() {
        1 => Ok(found.remove(0)),
        0 => Err(format!("{NM_RUN_DIR} has no Netplan profile {uuid}")),
        n => Err(format!("{NM_RUN_DIR} has {n} Netplan profiles {uuid}")),
    }
}

/// Lo que no cambia de la regla 1 a la carga y se revalida antes de escribir nada (§3, paso 1).
fn revalidate(ctx: &Ctx<'_>, p: &Profile<'_>, yaml: &str) -> Result<(), String> {
    let etc = propagated(ctx.root, p.uuid)?;
    if let Some((name, _)) = etc.first() {
        return Err(format!(
            "{NM_ETC_DIR}/{name} appeared: NetworkManager would write it to {yaml}"
        ));
    }
    regenerated(ctx)?;
    run_netplan_clear(ctx.root)?;
    writable(ctx, yaml)?;
    if p.record.unbound {
        only_ethernet(ctx, p.name)?;
    }
    Ok(())
}

/// `APPLY` de un perfil de Netplan (§3): la entrada `i` y su YAML, entero, antes de seguir.
/// `Ok(Err(()))` si hay que revertir, con el motivo en `outcome`.
pub(super) fn apply(
    ctx: &Ctx<'_>,
    tx: &mut Transaction,
    planned: &Planned,
    i: usize,
    until: u64,
    outcome: &mut Outcome,
    warnings: &mut Vec<String>,
) -> Result<Result<(), ()>, super::Cut> {
    let field = tx.effects[i].field.clone();
    let interface = tx
        .network
        .as_ref()
        .and_then(|n| n.interfaces.iter().find(|i| owner(&i.id) == field))
        .cloned();
    let (Some((_, j)), Some(interface)) = (pair(tx, &field), interface) else {
        outcome.error = Some(bounded(&format!(
            "{}: its Netplan profile is not recorded (internal error)",
            tx.effects[i].object
        )));
        return Ok(Err(()));
    };
    let Some(p) = profile(&interface) else {
        outcome.error = Some(bounded(&format!(
            "{}: its Netplan profile is not recorded (internal error)",
            interface.name
        )));
        return Ok(Err(()));
    };
    let yaml = tx.effects[j].object.clone();
    let fail = |outcome: &mut Outcome, why: String| {
        outcome.error = Some(bounded(&format!("{}: {why}", p.name)));
        Ok(Err(()))
    };
    // 1. Lo que puede haber cambiado desde el plan, antes de escribir nada.
    if let Err(why) = revalidate(ctx, &p, &yaml) {
        return fail(outcome, why);
    }
    // 2. La entrada, como cualquier efecto.
    if apply_one(ctx, tx, planned, i, Some(until), outcome, warnings)?.is_err() {
        return Ok(Err(()));
    }
    // 3. El YAML como `started`, con su «antes» comprobado y su inodo.
    let (dir, name) = match entry(ctx.root, &yaml) {
        Ok(e) => e,
        Err(why) => return fail(outcome, why),
    };
    match dir.describe(&name).map(Description::from) {
        Ok(d) if d == tx.effects[j].before => {}
        Ok(_) => {
            outcome.conflicts.push(Conflict {
                object: yaml.clone(),
                reason: "another actor changed it before NetworkManager wrote it".to_owned(),
            });
            return fail(outcome, format!("{yaml} changed during apply"));
        }
        Err(e) => return fail(outcome, e.to_string()),
    }
    let inode = match dir.stamp(&name) {
        Ok(s) => inode_of(s),
        Err(e) => return fail(outcome, e.to_string()),
    };
    match manager_mut(tx, j) {
        Ok(m) => m.inode = inode,
        Err(why) => return fail(outcome, why),
    }
    tx.effects[j].status = EffectStatus::Started;
    if !save(ctx, tx, warnings) {
        tx.effects[j].status = EffectStatus::Pending;
        return fail(outcome, "cannot record that its YAML started".to_owned());
    }
    // 4. La marca, y justo antes de la llamada, las Ethernet, `/etc` y su listado (76.4, 79.5).
    // Cualquier salida antes de enviar quita la marca y, si era el primero, el listado: la
    // reversión no se atribuye lo que haya puesto otro, aunque sea el «después».
    //
    if let Err(why) = mark(ctx, tx, j, MarkKind::ApplyLoad) {
        return fail(outcome, why);
    }
    let first = manager(tx, j).is_ok_and(|m| m.snapshot.is_none());
    let checked = (|| {
        if p.record.unbound {
            only_ethernet(ctx, p.name)?;
        }
        if let Some((name, _)) = propagated(ctx.root, p.uuid)?.first() {
            return Err(format!(
                "{NM_ETC_DIR}/{name} appeared: NetworkManager would write it to {yaml}"
            ));
        }
        listing(ctx.root)
    })();
    let snapshot = match checked {
        Ok(s) => s,
        Err(why) => {
            unmark(ctx, tx, j, first, warnings);
            return fail(outcome, why);
        }
    };
    if first {
        if let Ok(m) = manager_mut(tx, j) {
            m.snapshot = Some(snapshot.clone());
        }
    }
    if !save(ctx, tx, warnings) {
        unmark(ctx, tx, j, first, warnings);
        return fail(
            outcome,
            format!("cannot record the listing of {NM_ETC_DIR}"),
        );
    }
    // El plazo de la carga, antes del último cotejo: vencido, no se envía y la marca se quita.
    //
    let limit = match left(ctx, until) {
        Ok(limit) => limit,
        Err(why) => {
            unmark(ctx, tx, j, first, warnings);
            return fail(outcome, why);
        }
    };
    // Justo antes de enviar, el YAML sigue siendo el comprobado y en su inodo: NetworkManager lo
    // abre por su ruta. Queda la ventana hasta su `open`, como en el
    // `precheck` de cualquier efecto.
    let started_inode = manager(tx, j).ok().and_then(|m| m.inode);
    match (dir.describe(&name).map(Description::from), dir.stamp(&name)) {
        (Ok(d), Ok(s)) if d == tx.effects[j].before && inode_of(s) == started_inode => {}
        (Ok(_), Ok(_)) => {
            unmark(ctx, tx, j, first, warnings);
            outcome.conflicts.push(Conflict {
                object: yaml.clone(),
                reason: "another actor changed it before NetworkManager wrote it".to_owned(),
            });
            return fail(outcome, format!("{yaml} changed during apply"));
        }
        (Err(e), _) | (_, Err(e)) => {
            unmark(ctx, tx, j, first, warnings);
            return fail(outcome, e.to_string());
        }
    }
    super::cut::at(super::cut::Point::BeforeLoad(j))?;
    // El plazo, otra vez justo antes de lanzar la carga: el cotejo también lo gasta.
    //
    let limit = match left(ctx, until) {
        Ok(now) => now.min(limit),
        Err(why) => {
            unmark(ctx, tx, j, first, warnings);
            return fail(outcome, why);
        }
    };
    // 5. La carga, desde un emisor que retiene el bloqueo, y la barrera, también si vence.
    let loaded = ctx.actions.nm_load_holding(p.file, p.uuid, limit, ctx.lock);
    let barrier = left(ctx, until).and_then(|limit| ctx.actions.nm_barrier(limit));
    super::cut::at(super::cut::Point::AfterLoad(j))?;
    // 6. Lo que quedó.
    let content = planned.effects.get(i).and_then(|e| e.content.as_deref());
    let checked = (|| {
        loaded.map_err(|e| format!("loading {}: {e}", p.file))?;
        barrier.map_err(|e| format!("waiting for NetworkManager after the load: {e}"))?;
        let state = ctx.actions.unit_state(NM_UNIT)?;
        if state != "active" {
            return Err(format!("NetworkManager is {state} after the load"));
        }
        if let Some(new) = new_entry(ctx.root, &snapshot)? {
            return Err(format!(
                "NetworkManager left {NM_ETC_DIR}/{new} when it loaded the profile"
            ));
        }
        let d = dir
            .describe(&name)
            .map(Description::from)
            .map_err(|e| e.to_string())?;
        if d != tx.effects[j].after {
            return Err(format!(
                "NetworkManager wrote {yaml}, but not what the plan predicted"
            ));
        }
        let (_, text) = run_profile(ctx.root, p.uuid)?;
        let wanted = content
            .map(|c| keyfile::read_netplan(&String::from_utf8_lossy(c)))
            .ok_or_else(|| format!("no content for {} (internal error)", p.file))?;
        if keyfile::read_netplan(&text) != wanted {
            return Err(format!(
                "the profile NetworkManager regenerated in {NM_RUN_DIR} is not what was written"
            ));
        }
        if p.record.unbound {
            only_ethernet(ctx, p.name)?;
        }
        Ok(())
    })();
    if let Err(why) = checked {
        return fail(outcome, why);
    }
    tx.effects[j].status = EffectStatus::Done;
    if !save(ctx, tx, warnings) {
        return fail(
            outcome,
            "cannot record that its YAML was written".to_owned(),
        );
    }
    Ok(Ok(()))
}

/// Quita la marca de una carga que no se va a enviar y, si era el primero, su listado.
fn unmark(ctx: &Ctx<'_>, tx: &mut Transaction, j: usize, first: bool, warnings: &mut Vec<String>) {
    if let Ok(m) = manager_mut(tx, j) {
        m.marks.pop();
        if first {
            m.snapshot = None;
        }
    }
    save(ctx, tx, warnings);
}

/// Los bytes de una predicción del efecto `j`, comprobados contra su sha256.
fn predicted(
    ctx: &Ctx<'_>,
    tx: &Transaction,
    j: usize,
    which: Prediction,
) -> Result<Vec<u8>, String> {
    let m = manager(tx, j)?;
    let sha = m
        .predicted
        .iter()
        .find(|(p, _)| *p == which)
        .map(|(_, s)| s.as_str())
        .ok_or_else(|| format!("the prediction {which:?} is not recorded"))?;
    let bytes = ctx
        .store
        .snapshot(&tx.transaction_id, j, Which::Predicted(which))
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("the prediction {which:?} is missing"))?;
    if sha256_hex(&bytes) != sha {
        return Err(format!("the prediction {which:?} is damaged"));
    }
    Ok(bytes)
}

/// Un snapshot del efecto `j` (el «antes» o el «después») comprobado contra su descripción.
fn snapshot_of(ctx: &Ctx<'_>, tx: &Transaction, j: usize, which: Which) -> Result<Vec<u8>, String> {
    let e = &tx.effects[j];
    let want = if which == Which::Before {
        &e.before
    } else {
        &e.after
    };
    let bytes = ctx
        .store
        .snapshot(&tx.transaction_id, j, which)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("the snapshot of {} is missing", e.object))?;
    match want {
        Description::File { sha256, size, .. }
            if *size == bytes.len() as u64 && sha256_hex(&bytes) == *sha256 =>
        {
            Ok(bytes)
        }
        _ => Err(format!(
            "the snapshot of {} does not match its record",
            e.object
        )),
    }
}

/// El YAML tal como está: su descripción, sus bytes y su sello; `None` si no existe.
fn current(root: &Root, yaml: &str) -> Result<Option<(Description, Vec<u8>, Stamp)>, String> {
    let (dir, name) = entry(root, yaml)?;
    let Some(stamp) = dir.stamp(&name).map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    let Some((bytes, object)) = dir.read(&name).map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    Ok(Some((Description::from(object), bytes, stamp)))
}

/// La regla de la ventana (§4): si NetworkManager pudo dejar el YAML así, tras una marca de
/// DebTune. Tras la carga de `APPLY`, el «después» o un YAML de una propagación; tras la carga de la
/// reversión o un arranque, el «antes». O un prefijo de uno de ellos, también vacío, con la fecha
/// posterior a la marca: tras una carga, en el inodo de la marca (libnetplan escribe en sitio);
/// tras un arranque, en cualquiera, o ningún YAML (el reparto borra y reescribe).
fn attributable(
    ctx: &Ctx<'_>,
    tx: &Transaction,
    j: usize,
    now: Option<&(Description, Vec<u8>, Stamp)>,
) -> Result<bool, String> {
    let m = manager(tx, j)?;
    let mut states: Vec<(MarkKind, Vec<u8>)> = Vec::new();
    for mark in &m.marks {
        if states.iter().any(|(k, _)| *k == mark.kind) {
            continue;
        }
        match mark.kind {
            MarkKind::ApplyLoad => {
                states.push((mark.kind, snapshot_of(ctx, tx, j, Which::After)?));
                for p in [Prediction::PropagatedBefore, Prediction::PropagatedAfter] {
                    states.push((mark.kind, predicted(ctx, tx, j, p)?));
                }
            }
            MarkKind::RollbackLoad | MarkKind::Start => {
                states.push((mark.kind, snapshot_of(ctx, tx, j, Which::Before)?));
            }
        }
    }
    for mark in &m.marks {
        let candidates = states.iter().filter(|(k, _)| *k == mark.kind);
        let Some((_, bytes, stamp)) = now else {
            if mark.kind == MarkKind::Start {
                return Ok(true);
            }
            continue;
        };
        let later = (stamp.mtime_sec, stamp.mtime_nsec) >= (mark.sec, mark.nsec);
        let same_inode = mark.kind == MarkKind::Start || inode_of(Some(*stamp)) == mark.inode;
        for (_, state) in candidates {
            if state == bytes || (later && same_inode && state.starts_with(bytes)) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// La precomprobación de la reversión del YAML `j` (§4): igual al «antes», nada que restaurar;
/// igual al «después» o atribuible a NetworkManager (anotado, con sus bytes, antes de restaurar),
/// hay que restaurarlo; otra cosa, conflicto. Tras un corte entre `restoring` y la publicación,
/// lo atribuido solo vale si sigue exactamente así (78.8).
pub(super) fn precheck(ctx: &Ctx<'_>, tx: &mut Transaction, j: usize) -> Result<bool, Stop> {
    let yaml = tx.effects[j].object.clone();
    let conflict = |reason: String| {
        Stop::Conflict(Conflict {
            object: yaml.clone(),
            reason: bounded(&reason),
        })
    };
    let now = current(ctx.root, &yaml).map_err(|e| conflict(format!("cannot be read: {e}")))?;
    let desc = now
        .as_ref()
        .map_or(Description::Absent, |(d, _, _)| d.clone());
    let e = &tx.effects[j];
    if desc == e.before {
        // Publicado antes de un corte: lo desplazado puede seguir con el nombre de la copia.
        //
        if e.status == EffectStatus::Restoring {
            reconcile_displaced(ctx, tx, j)?;
        }
        let e = &tx.effects[j];
        tx.effects[j].status = match e.status {
            EffectStatus::Restoring | EffectStatus::Restored => EffectStatus::Restored,
            _ => EffectStatus::Pending,
        };
        return Ok(false);
    }
    let previous = manager(tx, j).map_err(conflict)?.attribution.clone();
    if e.status == EffectStatus::Restoring {
        let still = match (&previous, &now) {
            (Some(a), Some((d, _, s))) => a.description == *d && a.inode == inode_of(Some(*s)),
            (Some(a), None) => a.description == Description::Absent,
            (None, _) => desc == e.after,
        };
        if still {
            return Ok(true);
        }
        return Err(conflict(
            "it changed after DebTune started to restore it".to_owned(),
        ));
    }
    // El «después» es de NetworkManager solo si DebTune lo hizo escribir: con la marca de la carga.
    //
    let loaded = manager(tx, j)
        .map_err(conflict)?
        .marks
        .iter()
        .any(|m| m.kind == MarkKind::ApplyLoad);
    if desc == e.after && loaded {
        tx.effects[j].status = EffectStatus::Done;
        if let Ok(m) = manager_mut(tx, j) {
            m.attribution = None;
        }
        return Ok(true);
    }
    if !attributable(ctx, tx, j, now.as_ref()).map_err(conflict)? {
        return Err(conflict(
            "it is neither what DebTune wrote nor what NetworkManager could leave after DebTune \
             made it write"
                .to_owned(),
        ));
    }
    // Atribuido: se anota, con sus bytes, antes de tocar nada.
    if let Some((_, bytes, _)) = &now {
        ctx.store
            .keep_snapshot(&tx.transaction_id, j, Which::Attributed, bytes)
            .map_err(|e| conflict(format!("cannot keep what it holds: {e}")))?;
    }
    let attribution = Attribution {
        description: desc,
        inode: now.as_ref().and_then(|(_, _, s)| inode_of(Some(*s))),
    };
    manager_mut(tx, j).map_err(conflict)?.attribution = Some(attribution);
    tx.effects[j].status = EffectStatus::Done;
    ctx.store
        .save(tx)
        .map_err(|e| conflict(format!("cannot record what was attributed: {e}")))?;
    Ok(true)
}

/// Publica el «antes» del YAML `j` conservando lo que desplaza (79.4): con el YAML presente,
/// `RENAME_EXCHANGE` de su copia de restauración (o de un temporal desde el snapshot) con él. Lo
/// desplazado se anota antes del intercambio con lo que se espera (lo atribuido o, sin atribución,
/// el «después»), pasa a su propio nombre y no se borra hasta el estado final, por si un escritor lo
/// tenía abierto. Ausente, `RENAME_NOREPLACE`.
fn publish(ctx: &Ctx<'_>, tx: &mut Transaction, j: usize) -> Result<(), Stop> {
    let txid = tx.transaction_id.to_string();
    let object = tx.effects[j].object.clone();
    let conflict = |reason: String| {
        Stop::Conflict(Conflict {
            object: object.clone(),
            reason: bounded(&reason),
        })
    };
    let failed = |why: String| Stop::Intervention(format!("cannot restore {object}: {why}"));
    let (dir, name) = entry(ctx.root, &object).map_err(failed)?;
    // Lo que dejó una pasada cortada, y los conflictos ya anotados, antes de desplazar otra cosa.
    adopt(ctx, tx, j, &dir, &name)?;
    verdicts(tx, j, &dir, &name)?;
    let e = &tx.effects[j];
    let copy = Dir::restore_name(name.as_ref(), &txid);
    let owned = match (&e.restore_copy, super::as_object(&e.before)) {
        (Some(identity), Some(before)) => {
            dir.identity(&copy).ok().flatten().as_ref() == Some(identity)
                && dir.describe(&copy).ok().as_ref() == Some(&before)
        }
        _ => false,
    };
    let (source, kind) = if owned {
        (copy, Source::Copy)
    } else {
        let Description::File { mode, uid, gid, .. } = &e.before else {
            return Err(failed("its previous content is not a file".to_owned()));
        };
        let meta = Meta {
            mode: *mode,
            uid: *uid,
            gid: *gid,
        };
        let bytes = snapshot_of(ctx, tx, j, Which::Before).map_err(failed)?;
        let temp = Dir::temp_name(name.as_ref(), &format!("{txid}-undo"));
        let _ = dir.remove(&temp);
        dir.create_file(&temp, &bytes, meta)
            .map_err(|e| failed(e.to_string()))?;
        (temp, Source::Undo)
    };
    // La operación sale de lo que se comprobó, no de lo que haya ahora.
    let expected = expected(tx, j).clone();
    if expected == Description::Absent {
        return dir
            .rename(&source, &name, false)
            .map_err(|err| match err.errno() {
                Some(nix::errno::Errno::EEXIST) => {
                    conflict("it appeared while DebTune restored it".to_owned())
                }
                _ => failed(err.to_string()),
            });
    }
    let m = manager_mut(tx, j).map_err(failed)?;
    let k = m.displaced.len();
    if k >= MAX_MARKS {
        return Err(failed(format!(
            "it was restored {MAX_MARKS} times in this transaction"
        )));
    }
    let kept = kept_name(&name, &txid, k);
    let source_inode = inode_of(dir.stamp(&source).map_err(|e| failed(e.to_string()))?);
    let m = manager_mut(tx, j).map_err(failed)?;
    m.displaced.push(Displaced {
        source: kind,
        source_inode,
        expected,
        description: None,
    });
    ctx.store
        .save(tx)
        .map_err(|e| failed(format!("cannot record what it will displace: {e}")))?;
    dir.exchange(&source, &name)
        .map_err(|err| match err.errno() {
            Some(nix::errno::Errno::ENOENT) => {
                conflict("it disappeared while DebTune restored it".to_owned())
            }
            _ => failed(err.to_string()),
        })?;
    dir.rename(&source, &kept, false)
        .map_err(|e| failed(e.to_string()))?;
    adopt(ctx, tx, j, &dir, &name)?;
    verdicts(tx, j, &dir, &name)
}

/// Lo que se espera desplazar al publicar el YAML `j`: lo atribuido o, sin atribución, el
/// «después».
fn expected(tx: &Transaction, j: usize) -> &Description {
    match &tx.effects[j].role {
        Some(Role::ManagerWritten(m)) => m
            .attribution
            .as_ref()
            .map_or(&tx.effects[j].after, |a| &a.description),
        _ => &tx.effects[j].after,
    }
}

/// El nombre de la fuente `source` de una publicación del YAML `name`.
fn source_name(name: &str, txid: &str, source: Source) -> std::ffi::OsString {
    match source {
        Source::Copy => Dir::restore_name(name.as_ref(), txid),
        Source::Undo => Dir::temp_name(name.as_ref(), &format!("{txid}-undo")),
    }
}

/// El nombre propio del desplazado `k` del YAML `name`.
fn kept_name(name: &str, txid: &str, k: usize) -> String {
    Dir::temp_name(name.as_ref(), &format!("{txid}-displaced-{k}"))
        .to_string_lossy()
        .into_owned()
}

/// Lee y anota cada desplazado anotado sin leer: con su nombre o, si un corte llegó antes de
/// apartarlo, con el de su fuente, que se aparta a él si ya no es la fuente (otro inodo). Uno cuyo
/// intercambio no llegó a hacerse no desplazó nada y se quita.
fn adopt(ctx: &Ctx<'_>, tx: &mut Transaction, j: usize, dir: &Dir, name: &str) -> Result<(), Stop> {
    let txid = tx.transaction_id.to_string();
    let object = tx.effects[j].object.clone();
    let failed = |why: String| Stop::Intervention(format!("cannot restore {object}: {why}"));
    loop {
        let m = manager(tx, j).map_err(failed)?;
        let Some(k) = m.displaced.iter().position(|d| d.description.is_none()) else {
            return Ok(());
        };
        let (kind, was) = (m.displaced[k].source, m.displaced[k].source_inode);
        let kept = kept_name(name, &txid, k);
        let source = source_name(name, &txid, kind);
        if !dir.exists(&kept).map_err(|e| failed(e.to_string()))?
            && dir.exists(&source).map_err(|e| failed(e.to_string()))?
        {
            let now = inode_of(dir.stamp(&source).map_err(|e| failed(e.to_string()))?);
            let exchanged = match (was, now) {
                (Some(was), Some(now)) => was != now,
                _ => {
                    Description::from(dir.describe(&source).map_err(|e| failed(e.to_string()))?)
                        != tx.effects[j].before
                }
            };
            if exchanged {
                dir.rename(&source, &kept, false)
                    .map_err(|e| failed(e.to_string()))?;
            }
        }
        match dir.read(&kept).map_err(|e| failed(e.to_string()))? {
            Some((bytes, desc)) => {
                ctx.store
                    .keep_snapshot(&tx.transaction_id, j, Which::Displaced(k), &bytes)
                    .map_err(|e| failed(format!("cannot keep what it displaced: {e}")))?;
                manager_mut(tx, j).map_err(failed)?.displaced[k].description =
                    Some(Description::from(desc));
            }
            None => {
                manager_mut(tx, j).map_err(failed)?.displaced.remove(k);
            }
        }
        ctx.store
            .save(tx)
            .map_err(|e| failed(format!("cannot record what it displaced: {e}")))?;
    }
}

/// El conflicto de un desplazado que no era lo esperado cuando se publicó y que sigue con su
/// nombre: quitarlo de ahí, tras mirarlo, es como lo da por visto el operador.
fn verdicts(tx: &Transaction, j: usize, dir: &Dir, name: &str) -> Result<(), Stop> {
    let Ok(m) = manager(tx, j) else {
        return Ok(());
    };
    let txid = tx.transaction_id.as_str();
    for (k, d) in m.displaced.iter().enumerate() {
        let Some(desc) = &d.description else {
            continue;
        };
        let kept = kept_name(name, txid, k);
        if *desc == d.expected || !dir.exists(&kept).unwrap_or(true) {
            continue;
        }
        return Err(Stop::Conflict(Conflict {
            object: tx.effects[j].object.clone(),
            reason: bounded(&format!(
                "it changed between the check and the restore: what it held is left as {} \
                 (and kept in /var/lib/debtune/transactions/{txid}/snapshots/{j}.displaced-{k}); \
                 move it away and run debtune rollback again",
                dir.path().join(&kept).display()
            )),
        }));
    }
    Ok(())
}

/// Al reanudar con el YAML ya publicado: lo que desplazó se adopta y se coteja.
///
fn reconcile_displaced(ctx: &Ctx<'_>, tx: &mut Transaction, j: usize) -> Result<(), Stop> {
    let object = tx.effects[j].object.clone();
    let failed = |why: String| Stop::Intervention(format!("cannot restore {object}: {why}"));
    let (dir, name) = entry(ctx.root, &object).map_err(failed)?;
    adopt(ctx, tx, j, &dir, &name)?;
    verdicts(tx, j, &dir, &name)
}

/// Al llegar al estado final: cada desplazado que era lo esperado y sigue como se anotó se quita;
/// el resto se deja con un aviso (decisión del
/// usuario: el límite de cualquier sustitución con `rename`).
pub(super) fn tidy(root: &Root, tx: &Transaction) -> Vec<String> {
    let mut warnings = Vec::new();
    for e in &tx.effects {
        let Some(Role::ManagerWritten(m)) = &e.role else {
            continue;
        };
        let Ok((dir, name)) = entry(root, &e.object) else {
            continue;
        };
        for (k, d) in m.displaced.iter().enumerate() {
            let kept = kept_name(&name, tx.transaction_id.as_str(), k);
            let path = dir.path().join(&kept);
            match dir.describe(&kept).map(Description::from) {
                Ok(Description::Absent) => {}
                Ok(now) if Some(&now) == d.description.as_ref() && now == d.expected => {
                    if let Err(err) = dir.remove(&kept) {
                        warnings.push(format!("cannot remove {}: {err}", path.display()));
                    }
                }
                Ok(_) => warnings.push(format!(
                    "{} holds what DebTune displaced from {}: it is left there",
                    path.display(),
                    e.object
                )),
                Err(err) => warnings.push(format!("{}: {err}", path.display())),
            }
        }
    }
    warnings
}

/// Restaura el YAML `j` con `restoring` y `restored` persistidos alrededor.
fn restore_yaml(
    ctx: &Ctx<'_>,
    tx: &mut Transaction,
    j: usize,
    warnings: &mut Vec<String>,
) -> Result<Result<(), Stop>, super::Cut> {
    super::cut::at(super::cut::Point::BeforeRestore(j))?;
    let object = tx.effects[j].object.clone();
    (ctx.progress)(super::Progress::Restore { object: &object });
    tx.effects[j].status = EffectStatus::Restoring;
    save(ctx, tx, warnings);
    let published = publish(ctx, tx, j);
    super::cut::at(super::cut::Point::AfterRestore(j))?;
    if let Err(stop) = published {
        return Ok(Err(stop));
    }
    tx.effects[j].status = EffectStatus::Restored;
    save(ctx, tx, warnings);
    super::cut::at(super::cut::Point::AfterRestored(j))?;
    Ok(Ok(()))
}

/// Si `name` es uno de los que deja NetworkManager al abortar (`p34c.residues`):
/// `<connection.id>.nmconnection` o `<connection.id>-<uuid>[-<N>].nmconnection`.
fn residue_name(name: &str, record: &NetplanRecord, uuid: &str) -> bool {
    let Some(stem) = name.strip_suffix(".nmconnection") else {
        return false;
    };
    if stem == record.connection_id {
        return true;
    }
    let Some(rest) = stem
        .strip_prefix(&record.connection_id)
        .and_then(|r| r.strip_prefix('-'))
        .and_then(|r| r.strip_prefix(uuid))
    else {
        return false;
    };
    rest.is_empty()
        || rest
            .strip_prefix('-')
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Aparta los residuos de NetworkManager del perfil `p` (§4, «Residuos»), con el gestor parado:
/// un keyfile de la regla 2 que no estaba en `ARM` ni en el listado de la carga, con uno de los
/// nombres que deja, el uuid del perfil y los bytes de una de las dos normalizaciones. El
/// inventario se guarda antes del primer movimiento y solo crece. Lo que no cumple los criterios
/// es una intervención: no se toca.
fn move_residues(
    ctx: &Ctx<'_>,
    tx: &mut Transaction,
    j: usize,
    p: &Profile<'_>,
    others: &[String],
) -> Result<(), Stop> {
    let yaml = tx.effects[j].object.clone();
    let failed = |why: String| Stop::Intervention(bounded(&format!("{yaml}: {why}")));
    let found = propagated(ctx.root, p.uuid).map_err(failed)?;
    if found.is_empty()
        && manager(tx, j)
            .map_err(failed)?
            .residues
            .iter()
            .all(|r| r.moved)
    {
        return Ok(());
    }
    let normalized = [
        predicted(ctx, tx, j, Prediction::NormalizedBefore).map_err(failed)?,
        predicted(ctx, tx, j, Prediction::NormalizedAfter).map_err(failed)?,
    ];
    let txid = tx.transaction_id.to_string();
    let m = manager(tx, j).map_err(failed)?;
    let dir = dir_if_exists(ctx.root, NM_ETC_DIR).map_err(failed)?;
    let mut foreign = Vec::new();
    let mut new = Vec::new();
    for (name, bytes) in &found {
        let identity = dir.as_ref().and_then(|d| d.identity(name).ok().flatten());
        let listed = Listed::of(name, identity);
        let before =
            m.armed.contains(&listed) || m.snapshot.as_ref().is_some_and(|s| s.contains(&listed));
        let text = String::from_utf8_lossy(bytes);
        let uuid = keyfile::value(&text, "connection", "uuid");
        // De otro perfil de la transacción: lo aparta su pasada.
        if uuid.as_ref().is_some_and(|u| others.contains(u)) {
            continue;
        }
        // Sin el listado de la carga persistido, la carga no se envió: nada es un residuo suyo.
        //
        let residue = m.snapshot.is_some()
            && !m.marks.is_empty()
            && !before
            && residue_name(name, p.record, p.uuid)
            && uuid.as_deref() == Some(p.uuid)
            && normalized.iter().any(|n| n == bytes);
        let sha = sha256_hex(bytes);
        if !residue {
            foreign.push(name.clone());
        } else if !m.residues.iter().enumerate().any(|(n, r)| {
            // Uno pendiente que ya está apartado o archivado es otro ejemplar: el visible es nuevo.
            //
            !r.moved
                && r.name == *name
                && r.sha256 == sha
                && !dir
                    .as_ref()
                    .is_some_and(|d| d.exists(held_name(&txid, j, n)).unwrap_or(true))
                && !archived(ctx, tx, j, n, &r.sha256).unwrap_or(true)
        }) {
            new.push(Residue {
                name: name.clone(),
                sha256: sha,
                moved: false,
            });
        }
    }
    if !foreign.is_empty() {
        return Err(failed(format!(
            "{NM_ETC_DIR} has {}, which NetworkManager would write to it and DebTune did not \
             see it leave: move it away and run debtune rollback again",
            foreign.join(", ")
        )));
    }
    let m = manager_mut(tx, j).map_err(failed)?;
    if m.residues.len() + new.len() > MAX_RESIDUES {
        return Err(failed(format!(
            "NetworkManager left more than {MAX_RESIDUES} files in {NM_ETC_DIR}"
        )));
    }
    m.residues.extend(new);
    ctx.store
        .save(tx)
        .map_err(|e| failed(format!("cannot record the files NetworkManager left: {e}")))?;
    let dir = dir.ok_or_else(|| failed(format!("{NM_ETC_DIR} disappeared")))?;
    let pending: Vec<(usize, Residue)> = manager(tx, j)
        .map_err(failed)?
        .residues
        .iter()
        .cloned()
        .enumerate()
        .filter(|(_, r)| !r.moved)
        .collect();
    for (n, r) in pending {
        // Con nombres acotados, que no dependen del del residuo.
        let kept_name = archive_name(j, n);
        let held = held_name(&txid, j, n);
        // Primero lo ya archivado, después lo apartado y solo entonces el visible: un corte a mitad
        // no hace que esta entrada reclame otro ejemplar.
        if archived(ctx, tx, j, n, &r.sha256).map_err(failed)? {
            if dir
                .read(&held)
                .map_err(|e| failed(e.to_string()))?
                .is_some_and(|(b, _)| sha256_hex(&b) == r.sha256)
            {
                dir.remove(&held).map_err(|e| failed(e.to_string()))?;
            }
            if let Ok(m) = manager_mut(tx, j) {
                m.residues[n].moved = true;
            }
            ctx.store
                .save(tx)
                .map_err(|e| failed(format!("cannot record that {} was moved: {e}", r.name)))?;
            continue;
        }
        // Se aparta con un `rename` a un nombre propio, que NetworkManager no lee, y se decide
        // sobre lo apartado: lo que se borra es lo que se comprobó.
        if !dir.exists(&held).map_err(|e| failed(e.to_string()))?
            && dir.exists(&r.name).map_err(|e| failed(e.to_string()))?
        {
            dir.rename(&r.name, &held, false)
                .map_err(|e| failed(e.to_string()))?;
        }
        match dir.read(&held).map_err(|e| failed(e.to_string()))? {
            Some((bytes, _)) if sha256_hex(&bytes) == r.sha256 => {
                ctx.store
                    .keep_residue(&tx.transaction_id, &kept_name, &bytes)
                    .map_err(|e| failed(format!("cannot keep {}: {e}", r.name)))?;
                dir.remove(&held).map_err(|e| failed(e.to_string()))?;
            }
            Some(_) => {
                // No es lo inventariado: se devuelve, o se queda apartado si su nombre ya está
                // ocupado.
                let back = dir.rename(&held, &r.name, false);
                return Err(failed(format!(
                    "{NM_ETC_DIR}/{} changed before DebTune moved it{}",
                    r.name,
                    if back.is_ok() {
                        String::new()
                    } else {
                        format!("; it is kept as {}", dir.path().join(&held).display())
                    }
                )));
            }
            // Ni archivado, ni apartado, ni visible.
            None => {
                return Err(failed(format!(
                    "{NM_ETC_DIR}/{} disappeared before DebTune moved it",
                    r.name
                )));
            }
        }
        if let Ok(m) = manager_mut(tx, j) {
            m.residues[n].moved = true;
        }
        ctx.store
            .save(tx)
            .map_err(|e| failed(format!("cannot record that {} was moved: {e}", r.name)))?;
    }
    Ok(())
}

/// El nombre propio, oculto, con el que se aparta el residuo `n` del YAML `j` antes de decidir
/// sobre él: sin el del residuo, que podría pasar de `NAME_MAX`, y con el efecto, que distingue
/// los de dos perfiles.
fn held_name(txid: &str, j: usize, n: usize) -> String {
    format!(".debtune-{txid}-residue-{j}-{n}")
}

/// El nombre del residuo `n` del YAML `j` en `transactions/<id>/residue/`.
fn archive_name(j: usize, n: usize) -> String {
    format!("{j}-{n}")
}

/// Si el residuo `n` del YAML `j` ya está archivado con esos bytes.
fn archived(
    ctx: &Ctx<'_>,
    tx: &Transaction,
    j: usize,
    n: usize,
    sha: &str,
) -> Result<bool, String> {
    Ok(ctx
        .store
        .residue(&tx.transaction_id, &archive_name(j, n))
        .map_err(|e| e.to_string())?
        .is_some_and(|b| sha256_hex(&b) == sha))
}

/// Aparta los residuos de todos los perfiles de Netplan de la transacción, cada uno contra los
/// suyos, antes de arrancar el gestor, que propagaría los que quedaran.
fn move_all(ctx: &Ctx<'_>, tx: &mut Transaction) -> Result<(), Stop> {
    let interfaces: Vec<InterfaceRecord> = tx
        .network
        .iter()
        .flat_map(|n| n.interfaces.clone())
        .collect();
    let uuids: Vec<String> = interfaces
        .iter()
        .filter_map(profile)
        .map(|p| p.uuid.to_owned())
        .collect();
    for interface in &interfaces {
        let Some(p) = profile(interface) else {
            continue;
        };
        let Some((_, j)) = pair(tx, &owner(&interface.id)) else {
            continue;
        };
        let others: Vec<String> = uuids.iter().filter(|u| *u != p.uuid).cloned().collect();
        move_residues(ctx, tx, j, &p, &others)?;
    }
    Ok(())
}

/// Antes de arrancar NetworkManager, que reescribe todos los YAML: cada YAML de Netplan de la
/// transacción se puede escribir, nada en `/run/netplan` lo tapa, y cada uno lleva la marca del
/// arranque.
fn start_marks(ctx: &Ctx<'_>, tx: &mut Transaction) -> Result<(), String> {
    run_netplan_clear(ctx.root)?;
    let yamls: Vec<(usize, String)> = tx
        .effects
        .iter()
        .enumerate()
        .filter(|(_, e)| matches!(e.role, Some(Role::ManagerWritten(_))))
        .map(|(j, e)| (j, e.object.clone()))
        .collect();
    for (_, yaml) in &yamls {
        writable(ctx, yaml).map_err(|why| format!("{yaml}: {why}"))?;
    }
    for (j, _) in yamls {
        mark(ctx, tx, j, MarkKind::Start)?;
    }
    Ok(())
}

/// Espera a que NetworkManager esté activo tras arrancarlo.
fn started(ctx: &Ctx<'_>) -> Result<(), String> {
    let start = Instant::now();
    loop {
        let state = ctx.actions.unit_state(NM_UNIT)?;
        if state == "active" {
            return Ok(());
        }
        if start.elapsed() >= START_WAIT || state == "failed" {
            return Err(format!("NetworkManager is {state} after starting it"));
        }
        ctx.actions.sleep(POLL);
    }
}

/// La reversión del perfil `p` (§4): su entrada `i` y su YAML `j`, que la precomprobación dejó
/// en `done` si hay que restaurarlo. Con el gestor en marcha y sin residuos, restaura el YAML,
/// regenera y carga; si no, para el gestor, aparta los residuos, restaura, regenera y lo arranca.
/// Sin un YAML y un `/etc/netplan` que se puedan escribir, pendiente con la causa.
pub(super) fn revert(
    ctx: &Ctx<'_>,
    tx: &mut Transaction,
    i: usize,
    j: usize,
    interface: &InterfaceRecord,
    warnings: &mut Vec<String>,
) -> Result<Result<(), Stop>, super::Cut> {
    let Some(p) = profile(interface) else {
        return Ok(Err(Stop::Intervention(format!(
            "{}: its Netplan profile is not recorded (internal error)",
            interface.name
        ))));
    };
    let yaml = tx.effects[j].object.clone();
    if !touched(tx, i, j) {
        return Ok(Ok(()));
    }
    let intervention = |why: String| Stop::Intervention(bounded(&format!("{yaml}: {why}")));
    let active = match ctx.actions.unit_state(NM_UNIT) {
        Ok(state) => state == "active",
        Err(e) => return Ok(Err(intervention(e))),
    };
    // Regla 5 y 4c, antes de tocar nada; un gestor en el bucle de reinicios se para antes de
    // pedir la intervención, porque solo volvería a abortar y a dejar residuos (78.9).
    if let Err(why) = writable(ctx, &yaml).and_then(|()| run_netplan_clear(ctx.root)) {
        if !active {
            if let Err(e) = ctx.actions.nm_stop(LIMIT) {
                warnings.push(format!("cannot stop NetworkManager: {e}"));
            } else if let Err(
                Stop::Intervention(more) | Stop::Conflict(Conflict { reason: more, .. }),
            ) = move_all(ctx, tx)
            {
                warnings.push(more);
            }
        }
        return Ok(Err(intervention(why)));
    }
    let residues = match propagated(ctx.root, p.uuid) {
        Ok(found) => !found.is_empty(),
        Err(e) => return Ok(Err(intervention(e))),
    };
    let restore = tx.effects[j].status == EffectStatus::Done
        || tx.effects[j].status == EffectStatus::Restoring;
    if active && !residues {
        // La rama con el gestor en marcha.
        if restore {
            if let Err(stop) = restore_yaml(ctx, tx, j, warnings)? {
                return Ok(Err(stop));
            }
        }
        // Siempre se regenera y se carga: con el perfil tocado, NetworkManager puede tener en
        // memoria el editado aunque el YAML y `/run` ya sean los de antes (un corte tras
        // `generate`). Cargar el de antes otra vez lo deja igual.
        let loaded = (|| {
            ctx.actions.netplan_generate(LIMIT)?;
            let (file, _) = run_profile(ctx.root, p.uuid)?;
            mark(ctx, tx, j, MarkKind::RollbackLoad)?;
            let loaded = ctx.actions.nm_load_holding(&file, p.uuid, LIMIT, ctx.lock);
            let barrier = ctx.actions.nm_barrier(LIMIT);
            loaded.map_err(|e| format!("loading {file}: {e}"))?;
            barrier.map_err(|e| format!("waiting for NetworkManager: {e}"))
        })();
        if let Err(why) = loaded {
            return Ok(Err(Stop::Intervention(bounded(&format!(
                "{}: {why}",
                p.name
            )))));
        }
    } else {
        // La rama con el gestor parado (E9, `p34c.residues`).
        if let Err(e) = ctx.actions.nm_stop(LIMIT) {
            return Ok(Err(intervention(format!(
                "cannot stop NetworkManager: {e}"
            ))));
        }
        if let Err(stop) = move_all(ctx, tx) {
            return Ok(Err(stop));
        }
        if restore {
            if let Err(stop) = restore_yaml(ctx, tx, j, warnings)? {
                return Ok(Err(stop));
            }
        }
        // El arranque reescribe todos los YAML (`0012-fix-netplan`): antes, cada YAML de la
        // transacción tiene que poder escribirse y lleva su marca.
        if let Err(why) = start_marks(ctx, tx) {
            return Ok(Err(intervention(why)));
        }
        let started = (|| {
            ctx.actions.netplan_generate(LIMIT)?;
            ctx.actions.nm_start(LIMIT)?;
            started(ctx)?;
            ctx.actions.nm_barrier(LIMIT)
        })();
        if let Err(why) = started {
            return Ok(Err(intervention(why)));
        }
    }
    // Lo que tiene que quedar: el «antes», sin residuos, y el perfil de `/run` regenerado.
    let checked = (|| {
        let now = place(ctx.root, &yaml).and_then(|p| describe(ctx, &p))?;
        if now != tx.effects[j].before {
            return Err(format!("{yaml} is not what it was after restoring it"));
        }
        if let Some((name, _)) = propagated(ctx.root, p.uuid)?.first() {
            return Err(format!("{NM_ETC_DIR}/{name} is still there"));
        }
        let input = &tx.effects[i];
        let run_now = place(ctx.root, &input.object).and_then(|p| describe(ctx, &p))?;
        if run_now != input.before {
            return Err(format!(
                "{} is not what netplan generate gave before the change",
                input.object
            ));
        }
        Ok(())
    })();
    if let Err(why) = checked {
        return Ok(Err(Stop::Intervention(bounded(&format!(
            "{}: {why}",
            p.name
        )))));
    }
    tx.effects[i].status = EffectStatus::Restored;
    if tx.effects[j].status != EffectStatus::Pending {
        tx.effects[j].status = EffectStatus::Restored;
    }
    save(ctx, tx, warnings);
    Ok(Ok(()))
}

/// `--boot` de un perfil de Netplan (§4, «Al arrancar»), antes de NetworkManager: aparta los
/// residuos, restaura el YAML con la regla de la ventana y guarda la marca del arranque que
/// sigue. El perfil de `/run` no existe: lo regenera el arranque.
pub(super) fn restore_at_boot(
    ctx: &Ctx<'_>,
    tx: &mut Transaction,
    j: usize,
    interface: &InterfaceRecord,
    warnings: &mut Vec<String>,
) -> Result<Result<(), String>, super::Cut> {
    if profile(interface).is_none() {
        return Ok(Err(format!(
            "{}: its Netplan profile is not recorded",
            interface.name
        )));
    }
    let text = |stop: Stop| match stop {
        Stop::Conflict(c) => format!("{}: {}", c.object, c.reason),
        Stop::Intervention(why) => why,
    };
    let yaml = tx.effects[j].object.clone();
    if let Err(why) = writable(ctx, &yaml) {
        return Ok(Err(format!("{yaml}: {why}")));
    }
    if let Err(stop) = move_all(ctx, tx) {
        return Ok(Err(text(stop)));
    }
    match precheck(ctx, tx, j) {
        Ok(true) => {
            if let Err(stop) = restore_yaml(ctx, tx, j, warnings)? {
                return Ok(Err(text(stop)));
            }
        }
        Ok(false) => {}
        Err(stop) => return Ok(Err(text(stop))),
    }
    if let Err(why) = mark(ctx, tx, j, MarkKind::Start) {
        return Ok(Err(why));
    }
    Ok(Ok(()))
}

/// Lo que `ARM` anota del YAML de un perfil de Netplan: el sha256 de cada predicción y el listado
/// de `/etc/NetworkManager/system-connections` (§5).
pub(super) fn armed(root: &Root, e: &PlannedEffect) -> Result<Option<Role>, String> {
    Ok(match &e.netplan {
        None => None,
        Some(NetplanPlanned::Input) => Some(Role::Input),
        Some(NetplanPlanned::ManagerWritten { predictions, .. }) => {
            Some(Role::ManagerWritten(Box::new(ManagerWritten {
                predicted: predictions
                    .iter()
                    .map(|(p, bytes)| (*p, sha256_hex(bytes)))
                    .collect(),
                armed: listing(root)?,
                ..ManagerWritten::default()
            })))
        }
    })
}

/// Las predicciones del YAML del efecto planificado `e`, para guardarlas como snapshots en `ARM`.
pub(super) fn predictions(e: &PlannedEffect) -> &[(Prediction, Vec<u8>)] {
    match &e.netplan {
        Some(NetplanPlanned::ManagerWritten { predictions, .. }) => predictions,
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::residue_name;
    use crate::state::NetplanRecord;

    #[test]
    fn residue_names_are_those_networkmanager_leaves() {
        let record = NetplanRecord {
            yaml: String::new(),
            id: "ens3".to_owned(),
            connection_id: "netplan-ens3".to_owned(),
            unbound: false,
        };
        let uuid = "88fe0a39-a16b-33aa-8f14-2252a9a3cd74";
        for good in [
            "netplan-ens3.nmconnection".to_owned(),
            format!("netplan-ens3-{uuid}.nmconnection"),
            format!("netplan-ens3-{uuid}-12.nmconnection"),
        ] {
            assert!(residue_name(&good, &record, uuid), "{good}");
        }
        for bad in [
            "netplan-ens3".to_owned(),
            "respaldo.nmconnection".to_owned(),
            format!("netplan-ens3-{uuid}-.nmconnection"),
            format!("netplan-ens3-{uuid}-1a.nmconnection"),
            format!("netplan-ens4-{uuid}.nmconnection"),
            "netplan-ens3-other.nmconnection".to_owned(),
        ] {
            assert!(!residue_name(&bad, &record, uuid), "{bad}");
        }
    }
}
