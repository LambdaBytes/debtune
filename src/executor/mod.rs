//! El executor de `apply` y `rollback` (plan de P2, §2.4, §2.5 y §2.9): `ARM`, `APPLY`, `VERIFY`,
//! el estado final y la reversión, sobre `state::Store`, `fsops` y `Actions`.
//!
//! Solo escribe en los objetos del plan y en el estado, y nunca un objeto sin su registro
//! `started` persistido, su snapshot comprobado y su copia de restauración preparada. Lo que crea
//! fuera de `/var/lib/debtune` solo lo borra si su creación consta en el registro con su identidad
//! (§2.9). Los cortes de `cut` salen sin limpiar nada, como una muerte del proceso.

pub mod cut;
mod netplan;
mod network;
pub mod packages;
pub mod services;
#[cfg(test)]
pub(crate) mod tests;

use std::collections::BTreeSet;
use std::path::Path;

use crate::adapters::{Actions, Compile, Field, PlannedEffect, hostname, hosts, locale};
use crate::fsops::{Dir, FsError, Identity, Meta, Mounts, Object, Root};
use crate::model::{TargetKind, TransactionState, Verification};
use crate::planner::{ChangeKind, Observation, Plan, Planned};
use crate::state::{
    Batch, Change, Check, CheckResult, Conflict, Description, EffectRecord, EffectStatus,
    FieldRecord, FieldResult, Holder, InterfaceRecord, NetworkRecord, Operation, Outcome, Partial,
    Previous, Role, Stage, StateError, Store, Transaction, TransactionId, Value, Which, bounded,
};

/// La unidad de NetworkManager.
const NM_UNIT: &str = "NetworkManager.service";
use cut::{Cut, Point};
use nix::errno::Errno;

/// Lo que el executor necesita del sistema y del estado, ya bajo el bloqueo de DA-06.
pub struct Ctx<'a> {
    pub root: &'a Root,
    pub store: &'a Store,
    pub actions: &'a dyn Actions,
    pub mounts: &'a Mounts,
    /// Avisos de avance; no cambian el resultado (un fallo al mostrarlos no detiene nada).
    pub progress: &'a dyn Fn(Progress<'_>),
    /// El bloqueo de DA-06, que hereda el emisor de la carga de un perfil de Netplan (plan de P3,
    /// §2.10, §3, paso 5); `None` en las pruebas que no lo toman.
    pub lock: Option<&'a crate::lock::LiveLock>,
}

/// Avance de una transacción, para mostrarlo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress<'a> {
    Effect {
        index: usize,
        total: usize,
        object: &'a str,
    },
    Verifying,
    RollingBack,
    Restore {
        object: &'a str,
    },
    Finished(TransactionState),
}

/// Por qué `ARM` no llegó a publicar la transacción. En todos los casos no se ha escrito ningún
/// objeto: es un bloqueo previo (DA-10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArmError {
    /// Un objeto ya no es el del plan: `PLAN_STALE`.
    Stale(String),
    /// No cabe la reserva, un snapshot o una copia, o no se pudo armar la recuperación de la red:
    /// `ROLLBACK_UNAVAILABLE`.
    NoSpace(String),
    /// Cualquier otro error, sin código.
    Failed(String),
}

/// Una transacción que llegó a un estado final, o que quedó como estaba en el disco si su estado
/// final no se pudo guardar (`warnings` lo dice).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    pub transaction: Transaction,
    pub warnings: Vec<String>,
}

/// Un objeto en conflicto impide revertir con `debtune rollback`: bloqueo previo, la transacción
/// sigue sin estado final (DA-06).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blocked {
    pub conflicts: Vec<Conflict>,
    pub warnings: Vec<String>,
}

/// El objeto de un efecto: una entrada de un directorio, o el nombre del núcleo.
enum Place {
    Entry { dir: Dir, name: String },
    Kernel,
}

fn place(root: &Root, object: &str) -> Result<Place, String> {
    if object == hostname::KERNEL {
        return Ok(Place::Kernel);
    }
    let path = Path::new(
        object
            .strip_prefix('/')
            .ok_or_else(|| format!("{object} is not an absolute path"))?,
    );
    let (Some(parent), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str()))
    else {
        return Err(format!("{object} does not name an entry"));
    };
    let dir = root.dir(parent).map_err(|e| e.to_string())?;
    Ok(Place::Entry {
        dir,
        name: name.to_owned(),
    })
}

fn describe(ctx: &Ctx<'_>, place: &Place) -> Result<Description, String> {
    match place {
        Place::Entry { dir, name } => dir
            .describe(name)
            .map(Description::from)
            .map_err(|e| e.to_string()),
        Place::Kernel => ctx
            .actions
            .kernel_hostname()
            .map(|value| Description::Value { value }),
    }
}

/// El `Object` de una descripción de fichero, enlace o ausencia.
fn as_object(d: &Description) -> Option<Object> {
    match d {
        Description::Absent => Some(Object::Absent),
        Description::File {
            sha256,
            size,
            mode,
            uid,
            gid,
        } => Some(Object::File {
            sha256: sha256.clone(),
            size: *size,
            mode: *mode,
            uid: *uid,
            gid: *gid,
        }),
        Description::Symlink { target } => Some(Object::Symlink {
            target: target.clone(),
        }),
        Description::Value { .. } => None,
    }
}

fn no_space(errno: Option<Errno>) -> bool {
    matches!(errno, Some(Errno::ENOSPC | Errno::EDQUOT))
}

fn state_arm_error(e: StateError) -> ArmError {
    match &e {
        StateError::NoSpace(_) => ArmError::NoSpace(e.to_string()),
        StateError::Fs(fs) if no_space(fs.errno()) => ArmError::NoSpace(e.to_string()),
        _ => ArmError::Failed(e.to_string()),
    }
}

fn fs_arm_error(e: FsError) -> ArmError {
    if no_space(e.errno()) {
        ArmError::NoSpace(e.to_string())
    } else {
        ArmError::Failed(e.to_string())
    }
}

/// El nombre cuya resolución se compara al revertir el hostname: el persistido, o si no hay, el
/// del núcleo.
fn hostname_name(previous: &Previous) -> Option<&str> {
    match (&previous.persisted, &previous.effective) {
        (Some(Value::Text(name)), _) | (None, Some(Value::Text(name))) => Some(name),
        _ => None,
    }
}

/// Los registros de campo de `ARM`: lo que había y lo que se escribe. Para revertir se guardan
/// además, en el hostname, si el nombre anterior resolvía, y en la zona, sus offsets (§2.9).
fn field_records(ctx: &Ctx<'_>, plan: &Plan) -> Result<Vec<FieldRecord>, String> {
    let mut out = Vec::new();
    for c in &plan.changes {
        // Un campo de red guarda lo persistido y lo efectivo de su cambio; lo efectivo de su
        // interfaz para revertir va en el registro de red (plan de P3, §2.8).
        let mut previous = Previous {
            persisted: c.before.clone(),
            effective: c.before_effective.clone(),
            resolvable: None,
        };
        if let (ChangeKind::Set, Some(field)) = (c.kind, c.id.system()) {
            match field {
                Field::Hostname => {
                    previous.resolvable =
                        hostname_name(&previous).map(|name| ctx.actions.resolves(name).is_ok());
                }
                Field::Timezone => {
                    let offsets = ctx
                        .actions
                        .zone_offsets(None)
                        .map_err(|e| format!("cannot record the effective time zone: {e}"))?;
                    previous.effective = Some(Value::Text(offsets));
                }
                Field::LocaleDefault | Field::LocaleGenerate => {}
            }
        }
        out.push(FieldRecord {
            field: c.id.path(),
            change: match c.kind {
                ChangeKind::Set => Change::Set,
                ChangeKind::Adopt => Change::Adopt,
                ChangeKind::Unmanage => Change::Unmanage,
            },
            previous,
            written: match c.kind {
                ChangeKind::Unmanage => None,
                ChangeKind::Set | ChangeKind::Adopt => c.after.clone(),
            },
            result: None,
        });
    }
    Ok(out)
}

/// Lo que este `ARM` creó fuera del estado, para borrarlo si no se publica.
enum Made {
    /// La copia de restauración de un efecto, con la descripción que se comparó.
    Copy {
        effect: usize,
        identity: Option<Identity>,
        object: Object,
    },
    /// La preparación del archivo de locales.
    Prep { identity: Option<Identity> },
}

/// El directorio de preparación del archivo de locales de la transacción `txid`, junto a él en
/// `/usr/lib/locale` (plan de P2, §2.9).
fn prep_name(txid: &str) -> String {
    format!(".debtune-{txid}-prep")
}

/// El directorio del archivo dentro de la preparación, donde `localedef --prefix` lo escribe.
fn prep_archive_dir(prep: &Dir) -> Result<Dir, FsError> {
    prep.subdir("usr")?.subdir("lib")?.subdir("locale")
}

/// El prefijo de las unidades del temporizador de la red: `debtune-recover-<id>` en `ARM`, y
/// `debtune-recover-<id>-<ms>` cuando `recover` lo rearma (plan de P3, §2.8).
pub const TIMER_PREFIX: &str = "debtune-recover-";

/// La hora límite de la red contada desde ahora (plan de P3, §2.3): los 60 s de `APPLY` y
/// `VERIFY` más la espera de confirmar, en `CLOCK_MONOTONIC` y en UTC, y los ms hasta ella.
fn network_deadline(ctx: &Ctx<'_>, planned: &Planned) -> Result<(u64, String, u64), String> {
    let recovery = planned
        .plan
        .recovery
        .ok_or("a network change without the deadlines of its recovery")?;
    let total = u64::from(recovery.apply_seconds) + u64::from(recovery.confirm_seconds);
    let now = ctx.actions.now_mono()?;
    let deadline = ctx.store.time_in(total).map_err(|e| e.to_string())?;
    Ok((now + total * 1000, deadline, total * 1000))
}

/// El registro de red de `ARM` (plan de P3, §2.8): el arranque y una hora límite provisional (la
/// fija `arm` al armar el temporizador), este `apply` como titular, si el cambio afecta al acceso
/// remoto, y las interfaces en el orden de `APPLY` (primero las que pierden su fuente de ruta por
/// defecto) con lo efectivo de antes. `None` sin interfaces que cambiar.
fn network_record(ctx: &Ctx<'_>, planned: &Planned) -> Result<Option<NetworkRecord>, String> {
    if planned.network.is_empty() {
        return Ok(None);
    }
    let (deadline_mono, deadline, _) = network_deadline(ctx, planned)?;
    let boot_id = ctx.actions.boot_id()?;
    let (pid, starttime) = crate::procfs::this_process()?;
    let batch = |b: Batch| planned.network.iter().filter(move |n| n.record.batch == b);
    Ok(Some(NetworkRecord {
        boot_id: boot_id.clone(),
        deadline_mono,
        deadline,
        timer: None,
        applied_boot: None,
        remote: planned.network.iter().any(|n| n.remote),
        holder: Some(Holder {
            pid,
            starttime,
            boot_id,
            operation: Operation::Apply,
        }),
        interfaces: batch(Batch::LosesDefault)
            .chain(batch(Batch::Other))
            .map(|n| n.record.clone())
            .collect(),
    }))
}

/// `ARM` (§2.9): prepara la transacción `id` en `.partial` con los snapshots y las copias de
/// restauración comprobados, y la publica. Si no llega a publicarla, no ha escrito ningún objeto.
///
/// Con red (plan de P3, §2.8, paso 1), además: el registro de red y la marca antes de escribir
/// nada, y antes de publicar, el temporizador que ejecuta `debtune recover` a la hora límite. Si no
/// se puede armar, no se publica (`ROLLBACK_UNAVAILABLE`); si publicar falla antes del `rename`, se
/// para; con `Unsynced` (publicada sin `fsync`) se queda, y `recover` la cierra al vencer.
pub fn arm(ctx: &Ctx<'_>, id: TransactionId, planned: &Planned) -> Result<Transaction, ArmError> {
    let fields = field_records(ctx, &planned.plan).map_err(ArmError::Failed)?;
    let network = network_record(ctx, planned).map_err(|e| {
        ArmError::NoSpace(format!(
            "cannot prepare the recovery of the network change: {e}"
        ))
    })?;
    let mut effects = Vec::new();
    for (e, field) in planned.effects.iter().zip(&planned.owners) {
        let after = match &e.after {
            Some(after) => after.clone(),
            // El archivo de locales: su «después» es el de la preparación, que `prepare_archive`
            // anota antes de publicar la transacción; hasta entonces no se usa.
            None if e.object == locale::ARCHIVE => Description::Absent,
            None => {
                return Err(ArmError::Failed(format!(
                    "{}: its result is only known when it is prepared",
                    e.object
                )));
            }
        };
        effects.push(EffectRecord {
            field: field.path(),
            object: e.object.clone(),
            before: e.before.clone(),
            after,
            status: EffectStatus::Pending,
            restore_copy: None,
            prep: None,
            role: netplan::armed(ctx.root, e).map_err(ArmError::Failed)?,
        });
    }
    let unit = format!("{TIMER_PREFIX}{id}");
    let mut partial = ctx
        .store
        .arm_with(id, TargetKind::Live, &planned.plan.plan_id, fields, effects)
        .map_err(state_arm_error)?;
    let mut made = Vec::new();
    let mut armed = false;
    let prepared = (|| {
        if let Some(net) = &network {
            partial
                .update(|tx| tx.network = Some(net.clone()))
                .map_err(state_arm_error)?;
            ctx.store.mark_network_pending().map_err(state_arm_error)?;
        }
        prepare(ctx, &mut partial, &planned.effects, &mut made)?;
        if network.is_some() {
            let no_recovery =
                |why: String| ArmError::NoSpace(format!("cannot arm the network recovery: {why}"));
            // La hora límite se fija aquí, al armar el temporizador, y no al empezar `ARM`: compilar
            // el archivo de locales no es parte de los 60 s de `APPLY` y `VERIFY`, y puede tardar
            // más que el plazo entero (unos 212 s con 18 locales en una Raspberry Pi 3B+). Hasta
            // aquí no se ha aplicado ningún efecto ni publicado la transacción: no hay nada que la
            // hora límite tenga que cubrir (plan de P3, §2.3).
            let (deadline_mono, deadline, after_ms) =
                network_deadline(ctx, planned).map_err(no_recovery)?;
            ctx.actions
                .arm_timer(
                    &unit,
                    after_ms,
                    partial.transaction().transaction_id.as_str(),
                )
                .map_err(no_recovery)?;
            armed = true;
            partial
                .update(|tx| {
                    if let Some(n) = tx.network.as_mut() {
                        n.deadline_mono = deadline_mono;
                        n.deadline = deadline.clone();
                        n.timer = Some(unit.clone());
                    }
                })
                .map_err(state_arm_error)?;
        }
        Ok(())
    })();
    // Lo que se armó para la red y no se publica, se deshace: el temporizador, que no encontraría
    // la transacción, y la marca, si no queda otra transacción de red.
    let unarm = |warn: &mut Vec<String>| {
        if armed {
            if let Err(e) = ctx.actions.stop_timer(&unit) {
                warn.push(format!("cannot stop {unit}.timer: {e}"));
            }
        }
        if network.is_some() {
            if let Err(e) = ctx.store.clear_network_pending() {
                warn.push(format!(
                    "cannot remove /var/lib/debtune/network-pending: {e}"
                ));
            }
        }
    };
    match prepared {
        Ok(()) => {
            let id = partial.transaction().transaction_id.clone();
            partial.publish().map_err(|e| match e {
                // Publicada: no se aplica nada sin que sea duradera, y la cierra `rollback` (o, con
                // red, `recover` al vencer: el temporizador se queda).
                StateError::Unsynced(e) => ArmError::Failed(format!(
                    "transaction {id} was published but could not be synced ({e}): nothing \
                     was applied, and it reserves the target until debtune rollback {id}"
                )),
                e => {
                    let mut notes = Vec::new();
                    unarm(&mut notes);
                    let mut message = format!("cannot publish the transaction: {e}");
                    for n in notes {
                        message.push_str("; ");
                        message.push_str(&n);
                    }
                    ArmError::Failed(message)
                }
            })
        }
        Err(e) => {
            let mut notes = Vec::new();
            unarm(&mut notes);
            let e = notes.iter().fold(e, |e, n| with_note(e, n));
            let kept = remove_made(ctx.root, partial.transaction(), &made);
            if kept.is_empty() {
                if let Err(d) = partial.discard() {
                    return Err(with_note(e, &format!("its .partial was left: {d}")));
                }
                return Err(e);
            }
            // Lo que no se pudo borrar queda con su registro, para la limpieza siguiente.
            Err(with_note(
                e,
                &format!(
                    "left with its record for the next cleanup: {}",
                    kept.join(", ")
                ),
            ))
        }
    }
}

fn with_note(e: ArmError, note: &str) -> ArmError {
    match e {
        ArmError::Stale(m) => ArmError::Stale(format!("{m}; {note}")),
        ArmError::NoSpace(m) => ArmError::NoSpace(format!("{m}; {note}")),
        ArmError::Failed(m) => ArmError::Failed(format!("{m}; {note}")),
    }
}

fn prepare(
    ctx: &Ctx<'_>,
    partial: &mut Partial<'_>,
    planned: &[PlannedEffect],
    made: &mut Vec<Made>,
) -> Result<(), ArmError> {
    let txid = partial.transaction().transaction_id.to_string();
    for (i, e) in planned.iter().enumerate() {
        let stale = |why: &str| ArmError::Stale(format!("{} {why} since it was planned", e.object));
        match place(ctx.root, &e.object).map_err(ArmError::Failed)? {
            Place::Kernel => {
                if describe(ctx, &Place::Kernel).map_err(ArmError::Failed)? != e.before {
                    return Err(stale("changed"));
                }
            }
            Place::Entry { dir, name } => {
                let archive = e.object == locale::ARCHIVE;
                if archive {
                    snapshot_archive(partial, i, e, &dir, &name)?;
                } else if let Description::File { sha256, size, .. } = &e.before {
                    // El snapshot es una copia privada (0600, de root): se compara por contenido;
                    // los metadatos del original quedan en el «antes» del registro.
                    let Some((bytes, object)) = dir.read(&name).map_err(fs_arm_error)? else {
                        return Err(stale("disappeared"));
                    };
                    if Description::from(object) != e.before {
                        return Err(stale("changed"));
                    }
                    let snap = partial
                        .snapshot(i, Which::Before, &bytes)
                        .map_err(state_arm_error)?;
                    if !matches!(&snap, Object::File { sha256: s, size: z, .. } if s == sha256 && z == size)
                    {
                        return Err(ArmError::Failed(format!(
                            "the snapshot of {} does not match what was read",
                            e.object
                        )));
                    }
                } else if Description::from(dir.describe(&name).map_err(fs_arm_error)?) != e.before
                {
                    return Err(stale("changed"));
                }
                if let Some(content) = &e.content {
                    partial
                        .snapshot(i, Which::After, content)
                        .map_err(state_arm_error)?;
                }
                // Las predicciones de un YAML que escribe NetworkManager (plan de P3, §2.10).
                for (p, bytes) in netplan::predictions(e) {
                    let snap = partial
                        .snapshot(i, Which::Predicted(*p), bytes)
                        .map_err(state_arm_error)?;
                    let sha = crate::fsops::sha256_hex(bytes);
                    if !matches!(&snap, Object::File { sha256, .. } if *sha256 == sha) {
                        return Err(ArmError::Failed(format!(
                            "the snapshot of a prediction of {} does not match it",
                            e.object
                        )));
                    }
                }
                if e.before != Description::Absent {
                    let (copy, identity) =
                        dir.prepare_restore(&name, &txid).map_err(fs_arm_error)?;
                    made.push(Made::Copy {
                        effect: i,
                        identity,
                        object: copy.clone(),
                    });
                    if Description::from(copy) != e.before {
                        return Err(stale("changed"));
                    }
                    // La identidad se anota antes de seguir: es lo que prueba que es de DebTune.
                    partial
                        .update(|tx| tx.effects[i].restore_copy = identity)
                        .map_err(state_arm_error)?;
                }
                if archive {
                    prepare_archive(ctx, partial, i, e, &dir, &name, made)?;
                }
            }
        }
    }
    Ok(())
}

/// El snapshot «antes» del archivo de locales: copiado sin cargarlo en memoria (puede pasar de
/// `MAX_READ`) y comparado con el plan por sha256 y tamaño; sus metadatos, con `describe`.
fn snapshot_archive(
    partial: &Partial<'_>,
    i: usize,
    e: &PlannedEffect,
    dir: &Dir,
    name: &str,
) -> Result<(), ArmError> {
    let stale = || ArmError::Stale(format!("{} changed since it was planned", e.object));
    if Description::from(dir.describe(name).map_err(fs_arm_error)?) != e.before {
        return Err(stale());
    }
    let Description::File { sha256, size, .. } = &e.before else {
        return Ok(());
    };
    let snap = partial
        .snapshot_copy(i, Which::Before, dir, name)
        .map_err(state_arm_error)?;
    if !matches!(&snap, Object::File { sha256: s, size: z, .. } if s == sha256 && z == size) {
        return Err(stale());
    }
    Ok(())
}

/// La preparación del archivo de locales en `ARM` (plan de P2, §2.2 y §2.9): el directorio del
/// intento, con su identidad anotada antes de seguir; la copia del archivo vivo, si existe; cada
/// locale que falta, compilado en ella; la prueba de que lista lo anterior más lo añadido; su
/// `fsync`, y su descripción como «después» del efecto. `localedef` solo escribe aquí. Un fallo es
/// un bloqueo previo sin código: no se ha escrito ningún objeto.
fn prepare_archive(
    ctx: &Ctx<'_>,
    partial: &mut Partial<'_>,
    i: usize,
    e: &PlannedEffect,
    dir: &Dir,
    name: &str,
    made: &mut Vec<Made>,
) -> Result<(), ArmError> {
    let failed = |why: String| ArmError::Failed(format!("cannot prepare {}: {why}", e.object));
    let fs = |err: FsError| failed(err.to_string());
    let txid = partial.transaction().transaction_id.to_string();
    let (prep, identity) = dir.create_private_subdir(prep_name(&txid)).map_err(fs)?;
    made.push(Made::Prep { identity });
    partial
        .update(|tx| tx.effects[i].prep = identity)
        .map_err(state_arm_error)?;
    let lib = prep
        .private_subdir("usr")
        .and_then(|d| d.private_subdir("lib"))
        .and_then(|d| d.private_subdir("locale"))
        .map_err(fs)?;
    let cwd = prep.private_subdir("cwd").map_err(fs)?;
    let prepared = lib.path().join(name);
    let mut expected: BTreeSet<String> = match &e.before {
        Description::File {
            sha256,
            size,
            mode,
            uid,
            gid,
        } => {
            let meta = Meta {
                mode: *mode,
                uid: *uid,
                gid: *gid,
            };
            let copied = lib.copy_into(name, dir, name, meta).map_err(fs)?;
            if !matches!(&copied, Object::File { sha256: s, size: z, .. } if s == sha256 && z == size)
            {
                return Err(ArmError::Stale(format!(
                    "{} changed since it was planned",
                    e.object
                )));
            }
            ctx.actions
                .list_archive(&prepared)
                .map_err(failed)?
                .into_iter()
                .collect()
        }
        _ => BTreeSet::new(),
    };
    let base = ctx.root.path();
    let alias = base.join(locale::ALIAS.trim_start_matches('/'));
    for b in &e.builds {
        let source = base
            .join(locale::SOURCES.trim_start_matches('/'))
            .join(&b.source);
        ctx.actions
            .compile_locale(&Compile {
                prefix: prep.path(),
                cwd: cwd.path(),
                source: &source,
                charset: &b.charset,
                alias: &alias,
                name: &b.name,
            })
            .map_err(failed)?;
    }
    // La prueba es la lista de la preparación, no el exit code de `localedef` (§2.9).
    expected.extend(e.builds.iter().map(|b| locale::normalized(&b.name)));
    let listed: BTreeSet<String> = ctx
        .actions
        .list_archive(&prepared)
        .map_err(failed)?
        .into_iter()
        .collect();
    if listed != expected {
        let missing: Vec<&String> = expected.difference(&listed).collect();
        let extra: Vec<&String> = listed.difference(&expected).collect();
        return Err(failed(format!(
            "the prepared archive lacks {missing:?} and has {extra:?} besides what was planned"
        )));
    }
    // `localedef` no sincroniza lo que escribe: un corte tras publicar tiene que encontrar en el
    // disco exactamente el «después».
    lib.sync_entry(name).map_err(fs)?;
    lib.sync().map_err(fs)?;
    let object = lib.describe(name).map_err(fs)?;
    if !matches!(object, Object::File { .. }) {
        return Err(failed("localedef left no archive".to_owned()));
    }
    partial
        .update(|tx| tx.effects[i].after = Description::from(object))
        .map_err(state_arm_error)
}

/// Borra lo de `made` que se puede probar como propio; devuelve las rutas que quedan.
fn remove_made(root: &Root, tx: &Transaction, made: &[Made]) -> Vec<String> {
    let txid = tx.transaction_id.as_str();
    let mut kept = Vec::new();
    for m in made {
        let (object, identity) = match m {
            Made::Copy {
                effect, identity, ..
            } => (tx.effects[*effect].object.as_str(), identity),
            Made::Prep { identity } => (locale::ARCHIVE, identity),
        };
        let Ok(Place::Entry { dir, name }) = place(root, object) else {
            kept.push(format!("{object} (what DebTune prepared for it)"));
            continue;
        };
        let (entry, removed) = match m {
            Made::Copy { object, .. } => {
                let copy = Dir::restore_name(name.as_ref(), txid);
                let removed = identity
                    .as_ref()
                    .map(|id| dir.remove_owned(&copy, id, object));
                (copy, removed)
            }
            Made::Prep { .. } => {
                let prep = prep_name(txid);
                let removed = identity.as_ref().map(|id| dir.remove_owned_tree(&prep, id));
                (prep.into(), removed)
            }
        };
        if !matches!(removed, Some(Ok(true))) {
            kept.push(dir.path().join(&entry).display().to_string());
        }
    }
    kept
}

/// Borra las copias de restauración y la preparación del archivo de locales que `tx` anotó como
/// creadas y que siguen siendo esas (§2.9). Devuelve un aviso por cada una que queda.
pub fn remove_recorded_copies(root: &Root, tx: &Transaction) -> Vec<String> {
    let txid = tx.transaction_id.as_str();
    let mut warnings = Vec::new();
    for e in &tx.effects {
        if e.object == locale::ARCHIVE {
            warnings.extend(remove_prep(root, txid, e));
        }
        let Some(object) = as_object(&e.before).filter(|o| *o != Object::Absent) else {
            continue;
        };
        // Lo que no se puede inspeccionar tampoco se da por limpio: se avisa, y `clean`
        // conserva el registro.
        let (dir, name) = match place(root, &e.object) {
            Ok(Place::Entry { dir, name }) => (dir, name),
            Ok(Place::Kernel) => continue,
            Err(err) => {
                warnings.push(format!(
                    "the restore copy of {} was left unchecked: {err}",
                    e.object
                ));
                continue;
            }
        };
        let copy = Dir::restore_name(name.as_ref(), txid);
        let path = dir.path().join(&copy);
        let left = |why: &str| format!("{} was left: {why}", path.display());
        let remains = |why: &str, warnings: &mut Vec<String>| match dir.describe(&copy) {
            Ok(Object::Absent) => {}
            Ok(_) => warnings.push(left(why)),
            Err(err) => warnings.push(left(&format!("it cannot be inspected: {err}"))),
        };
        let Some(identity) = &e.restore_copy else {
            // Sin identidad anotada (sin `btime`, o un corte antes de anotarla) no se prueba
            // nada: si hay algo con ese nombre, se deja y se dice.
            remains(
                "its identity was not recorded, so it is not provably the copy DebTune created",
                &mut warnings,
            );
            continue;
        };
        match dir.remove_owned(&copy, identity, &object) {
            Ok(true) => {}
            // Ya no está (la reversión la publicó) o no es la que DebTune creó: no se toca.
            Ok(false) => remains("it is not provably the copy DebTune created", &mut warnings),
            Err(err) => warnings.push(left(&err.to_string())),
        }
    }
    warnings
}

/// Borra la preparación del archivo de locales si su identidad es la anotada (§2.9); un aviso si
/// queda algo con su nombre que no se puede probar como propio.
fn remove_prep(root: &Root, txid: &str, e: &EffectRecord) -> Option<String> {
    let name = prep_name(txid);
    let dir = match place(root, &e.object) {
        Ok(Place::Entry { dir, .. }) => dir,
        Ok(Place::Kernel) => return None,
        Err(err) => {
            return Some(format!(
                "the preparation of {} was left unchecked: {err}",
                e.object
            ));
        }
    };
    let path = dir.path().join(&name);
    let left = |why: &str| match dir.entry_kind(&name) {
        Ok(None) => None,
        Ok(Some(_)) => Some(format!("{} was left: {why}", path.display())),
        Err(err) => Some(format!(
            "{} was left: it cannot be inspected: {err}",
            path.display()
        )),
    };
    let Some(identity) = &e.prep else {
        return left(
            "its identity was not recorded, so it is not provably the preparation DebTune created",
        );
    };
    match dir.remove_owned_tree(&name, identity) {
        Ok(true) => None,
        Ok(false) => left("it is not provably the preparation DebTune created"),
        Err(err) => Some(format!("{} was left: {err}", path.display())),
    }
}

/// La limpieza del paso 3 de `apply` y de `rollback` (§2.9): retira lo que dejaron las
/// preparaciones cortadas y las transacciones finales, solo si su registro prueba que es de
/// DebTune. `keep` es la transacción sin estado final que se va a recuperar: sus copias se usan.
pub fn clean(root: &Root, store: &Store) -> Result<Vec<String>, StateError> {
    let mut warnings = Vec::new();
    for (id, tx) in store.partials()? {
        match tx {
            Some(tx) => {
                let left = remove_recorded_copies(root, &tx);
                if left.is_empty() {
                    store.remove_partial(&id)?;
                    warnings.push(format!(
                        "removed the preparation of transaction {id}, which a cut interrupted"
                    ));
                } else {
                    // Su registro se conserva: es lo que prueba de quién son esas entradas.
                    warnings.extend(left);
                }
            }
            None => {
                store.remove_partial(&id)?;
                warnings.push(format!(
                    "removed the unreadable preparation of transaction {id}; anything it created \
                     outside /var/lib/debtune is left"
                ));
            }
        }
    }
    for id in store.transactions()? {
        let tx = store.load(&id)?;
        if tx.is_final() {
            warnings.extend(remove_recorded_copies(root, &tx));
        }
    }
    // La marca de red que dejó un corte entre el estado final y su limpieza (plan de P3, §2.8): sin transacciones de red sin estado final, sobra.
    //
    if store.network_pending()? && store.clear_network_pending()? {
        warnings.push(
            "removed /var/lib/debtune/network-pending, which a cut left with no unfinished \
             network transaction"
                .to_owned(),
        );
    }
    Ok(warnings)
}

/// Aplica un efecto. `content` son los bytes de un fichero; `tag`, la etiqueta de su temporal.
fn apply_effect(
    ctx: &Ctx<'_>,
    place: &Place,
    after: &Description,
    content: Option<&[u8]>,
    tag: &str,
) -> Result<(), String> {
    match (place, after) {
        (Place::Entry { dir, name }, Description::File { mode, uid, gid, .. }) => {
            let content =
                content.ok_or_else(|| format!("no content to write for {}", name.as_str()))?;
            dir.write_file(
                name,
                content,
                crate::fsops::Meta {
                    mode: *mode,
                    uid: *uid,
                    gid: *gid,
                },
                tag,
            )
            .map_err(|e| e.to_string())
        }
        (Place::Entry { dir, name }, Description::Symlink { target }) => dir
            .write_symlink(name, target, tag)
            .map_err(|e| e.to_string()),
        (Place::Entry { dir, name }, Description::Absent) => {
            dir.remove(name).map(drop).map_err(|e| e.to_string())
        }
        (Place::Kernel, Description::Value { value }) => ctx.actions.set_hostname(value),
        _ => Err("an effect this build does not apply".to_owned()),
    }
}

/// Publica la preparación del archivo de locales sobre el archivo vivo con `renameat` (§2.9): solo
/// si es lo que se preparó (su descripción es el «después» registrado) y, con la identidad
/// anotada, desde el directorio de preparación que DebTune creó.
fn publish_archive(place: &Place, e: &EffectRecord, txid: &str) -> Result<(), String> {
    let Place::Entry { dir, name } = place else {
        return Err(format!("{} is not an entry of a directory", e.object));
    };
    let prep = prep_name(txid);
    if let Some(identity) = &e.prep {
        if dir.identity(&prep).map_err(|e| e.to_string())?.as_ref() != Some(identity) {
            return Err(format!(
                "{} is not the preparation DebTune created",
                dir.path().join(&prep).display()
            ));
        }
    }
    let lib = dir
        .subdir(&prep)
        .and_then(|p| prep_archive_dir(&p))
        .map_err(|e| e.to_string())?;
    if Description::from(lib.describe(name).map_err(|e| e.to_string())?) != e.after {
        return Err("its preparation is not what was prepared".to_owned());
    }
    dir.move_into(name, &lib, name).map_err(|e| e.to_string())
}

/// Bloquea SIGINT, SIGTERM y SIGHUP hasta soltarla (§2.9): una sesión que se corta no deja la
/// transacción a medias. Quien muestra el resultado la mantiene hasta después de mostrarlo: una
/// señal pendiente se entrega al soltarla.
pub struct Signals(Option<nix::sys::signal::SigSet>);

impl Signals {
    pub fn block() -> Signals {
        use nix::sys::signal::{SigSet, SigmaskHow, Signal, pthread_sigmask};
        let mut set = SigSet::empty();
        for s in [Signal::SIGINT, Signal::SIGTERM, Signal::SIGHUP] {
            set.add(s);
        }
        let mut old = SigSet::empty();
        match pthread_sigmask(SigmaskHow::SIG_BLOCK, Some(&set), Some(&mut old)) {
            Ok(()) => Signals(Some(old)),
            Err(_) => Signals(None),
        }
    }
}

impl Drop for Signals {
    fn drop(&mut self) {
        if let Some(old) = &self.0 {
            let _ = nix::sys::signal::pthread_sigmask(
                nix::sys::signal::SigmaskHow::SIG_SETMASK,
                Some(old),
                None,
            );
        }
    }
}

/// Guarda `tx`; un error se anota en `outcome` (la transacción sigue en memoria).
fn save(ctx: &Ctx<'_>, tx: &Transaction, warnings: &mut Vec<String>) -> bool {
    match ctx.store.save(tx) {
        Ok(()) => true,
        Err(e) => {
            warnings.push(format!(
                "cannot save transaction {}: {e}",
                tx.transaction_id
            ));
            false
        }
    }
}

/// `APPLY`, `VERIFY` y el estado final de una transacción recién publicada, o la reversión.
pub fn execute(ctx: &Ctx<'_>, mut tx: Transaction, planned: &Planned) -> Result<Run, Cut> {
    let _signals = Signals::block();
    cut::at(Point::AfterPublish)?;
    let mut warnings = Vec::new();
    let mut outcome = Outcome::default();
    if let Err(e) = ctx.store.transition(&mut tx, TransactionState::Applying) {
        outcome.error = Some(bounded(&format!("cannot record applying: {e}")));
        return rollback_in_apply(ctx, tx, outcome, warnings);
    }
    let total = tx.effects.len();
    let network = tx.network.clone();
    let owners: Vec<String> = network
        .iter()
        .flat_map(|n| n.interfaces.iter().map(|i| network::owner(&i.id)))
        .collect();
    // Primero los efectos de sistema, como en P2.
    for i in 0..total {
        if owners.contains(&tx.effects[i].field) {
            continue;
        }
        if apply_one(ctx, &mut tx, planned, i, None, &mut outcome, &mut warnings)?.is_err() {
            return rollback_in_apply(ctx, tx, outcome, warnings);
        }
    }
    // Después la red, por tandas (plan de P3, §2.8, paso 2): las interfaces que pierden su fuente
    // de ruta por defecto primero, con su reactivación y la comprobación de que la dejan; después
    // las demás. Todo antes de `ARM` + 60 s.
    let until = network.as_ref().zip(planned.plan.recovery).map(|(n, r)| {
        n.deadline_mono
            .saturating_sub(u64::from(r.confirm_seconds) * 1000)
    });
    if let (Some(net), Some(until)) = (&network, until) {
        for (b, batch) in network::APPLY.into_iter().enumerate() {
            let interfaces: Vec<&InterfaceRecord> =
                net.interfaces.iter().filter(|i| i.batch == batch).collect();
            let mine: Vec<String> = interfaces.iter().map(|i| network::owner(&i.id)).collect();
            for i in 0..total {
                if !mine.contains(&tx.effects[i].field) {
                    continue;
                }
                // Un perfil de Netplan se aplica entero desde su entrada, antes de seguir con el
                // siguiente: su carga regenera todos los perfiles de `/run` (plan de P3, §2.10, §3).
                let applied = match tx.effects[i].role {
                    Some(Role::Input) => netplan::apply(
                        ctx,
                        &mut tx,
                        planned,
                        i,
                        until,
                        &mut outcome,
                        &mut warnings,
                    )?,
                    Some(Role::ManagerWritten(_)) => continue,
                    None => apply_one(
                        ctx,
                        &mut tx,
                        planned,
                        i,
                        Some(until),
                        &mut outcome,
                        &mut warnings,
                    )?,
                };
                if applied.is_err() {
                    return rollback_in_apply(ctx, tx, outcome, warnings);
                }
            }
            cut::at(Point::BeforeActivate(b))?;
            if let Err(e) = network::activate(ctx, &interfaces, batch, until) {
                outcome.error = Some(bounded(&e));
                return rollback_in_apply(ctx, tx, outcome, warnings);
            }
        }
        // Lo que una sesión de `confirm` tiene que ser posterior.
        match ctx.actions.now_boot() {
            Ok(now) => {
                if let Some(n) = tx.network.as_mut() {
                    n.applied_boot = Some(now);
                }
                if !save(ctx, &tx, &mut warnings) {
                    outcome.error = Some(bounded("cannot record when APPLY finished"));
                    return rollback_in_apply(ctx, tx, outcome, warnings);
                }
            }
            Err(e) => {
                outcome.error = Some(bounded(&format!("cannot read the clock: {e}")));
                return rollback_in_apply(ctx, tx, outcome, warnings);
            }
        }
    }

    cut::at(Point::BeforeVerify)?;
    (ctx.progress)(Progress::Verifying);
    if let Err(e) = ctx.store.transition(&mut tx, TransactionState::Verifying) {
        outcome.error = Some(bounded(&format!("cannot record verifying: {e}")));
        return rollback_in_apply(ctx, tx, outcome, warnings);
    }
    outcome.checks = verify_apply(ctx, &tx);
    if let Some(until) = until {
        // Hasta que pasen las de red o hasta `ARM` + 60 s (DHCP), §2.8, paso 3.
        outcome
            .checks
            .extend(network::verify_apply(ctx, &planned.network, until));
    }
    // Con red, lo que no se pudo comprobar también revierte: un cambio `high` nunca termina en
    // `unverified` (§2.3).
    let failed: Vec<&Check> = outcome
        .checks
        .iter()
        .filter(|c| {
            c.result == CheckResult::Failed
                || (until.is_some() && c.result == CheckResult::Unavailable)
        })
        .collect();
    if !failed.is_empty() {
        let names: Vec<String> = failed
            .iter()
            .map(|c| format!("{} {}", c.field, c.check))
            .collect();
        outcome.error = Some(bounded(&format!("VERIFY_FAILED: {}", names.join(", "))));
        return rollback_in_apply(ctx, tx, outcome, warnings);
    }
    if let Some(until) = until {
        // `APPLY` y `VERIFY` terminan antes de `ARM` + 60 s: una lectura que llega tarde acortaría
        // la espera de confirmar que se autorizó (§2.3).
        match ctx.actions.now_mono() {
            Ok(now) if now < until => {}
            Ok(_) => {
                outcome.error = Some(bounded(
                    "VERIFY_FAILED: the 60 s of APPLY and VERIFY ran out before VERIFY finished",
                ));
                return rollback_in_apply(ctx, tx, outcome, warnings);
            }
            Err(e) => {
                outcome.error = Some(bounded(&format!("cannot read the clock: {e}")));
                return rollback_in_apply(ctx, tx, outcome, warnings);
            }
        }
        // Verificado: espera a `debtune confirm` desde una sesión nueva (§2.8, paso 4). El
        // `outcome` es provisional hasta el estado final, y los campos ya dicen lo verificado; la reserva y el target siguen tomados.
        //
        cut::at(Point::BeforeAwait)?;
        classify(&mut tx, true, &outcome.conflicts);
        tx.outcome = Some(outcome);
        if let Err(e) = ctx
            .store
            .transition(&mut tx, TransactionState::AwaitingConfirmation)
        {
            let mut outcome = tx.outcome.take().unwrap_or_default();
            outcome.error = Some(bounded(&format!(
                "cannot record awaiting_confirmation: {e}"
            )));
            return rollback_in_apply(ctx, tx, outcome, warnings);
        }
        (ctx.progress)(Progress::Finished(TransactionState::AwaitingConfirmation));
        return Ok(Run {
            transaction: tx,
            warnings,
        });
    }
    let state = if outcome
        .checks
        .iter()
        .any(|c| c.result == CheckResult::Unavailable)
    {
        TransactionState::Unverified
    } else {
        TransactionState::Committed
    };
    finish(ctx, tx, state, outcome, warnings)
}

/// Aplica el efecto `i` (§2.4, paso 8): comprueba que el objeto sigue como estaba, persiste
/// `started`, lo escribe y persiste `done`. Un efecto de red lleva `until` (`ARM` + 60 s) y no se
/// escribe pasado ese momento. `Ok(Err(()))` si hay que revertir, con el motivo en `outcome`.
fn apply_one(
    ctx: &Ctx<'_>,
    tx: &mut Transaction,
    planned: &Planned,
    i: usize,
    until: Option<u64>,
    outcome: &mut Outcome,
    warnings: &mut Vec<String>,
) -> Result<Result<(), ()>, Cut> {
    // El progreso numera lo que escribe DebTune: el YAML de un perfil de Netplan lo escribe
    // NetworkManager al cargarlo, sin anunciarse.
    let shown = |e: &EffectRecord| !matches!(e.role, Some(Role::ManagerWritten(_)));
    let total = tx.effects.iter().filter(|e| shown(e)).count();
    let index = tx.effects[..i].iter().filter(|e| shown(e)).count();
    let tag = tx.transaction_id.to_string();
    cut::at(Point::BeforeEffect(i))?;
    let object = tx.effects[i].object.clone();
    (ctx.progress)(Progress::Effect {
        index,
        total,
        object: &object,
    });
    let place = match place(ctx.root, &object) {
        Ok(p) => p,
        Err(e) => {
            outcome.error = Some(bounded(&e));
            return Ok(Err(()));
        }
    };
    // Justo antes de escribir, el objeto tiene que seguir como estaba (§2.4, paso 8).
    match describe(ctx, &place) {
        Ok(current) if current == tx.effects[i].before => {}
        Ok(_) => {
            outcome.conflicts.push(Conflict {
                object: object.clone(),
                reason: "another actor changed it before DebTune wrote it".to_owned(),
            });
            outcome.error = Some(bounded(&format!("{object} changed during apply")));
            return Ok(Err(()));
        }
        Err(e) => {
            outcome.error = Some(bounded(&e));
            return Ok(Err(()));
        }
    }
    tx.effects[i].status = EffectStatus::Started;
    if !save(ctx, tx, warnings) {
        tx.effects[i].status = EffectStatus::Pending;
        outcome.error = Some(bounded("cannot record that an effect started"));
        return Ok(Err(()));
    }
    // Un efecto de red no empieza a escribirse si, mirado justo antes, ya pasó `ARM` + 60 s
    // (§2.3): el temporizador pudo vencer mientras `apply` estaba parado entre armarlo y publicar,
    // sin encontrar la transacción, y no vuelve; lo escrito después no tendría recuperación en
    // caliente. Si pasa la comprobación, el temporizador vence como mínimo 60 s más tarde, y si
    // `apply` se para entre mirarlo y escribir, la transacción ya está publicada y `recover` la
    // cubre. Sin escribir, vuelve a `pending`; si eso no se guarda, la
    // reversión lo encuentra como estaba.
    if let Some(until) = until {
        if let Err(e) = network::left(ctx, until) {
            tx.effects[i].status = EffectStatus::Pending;
            save(ctx, tx, warnings);
            outcome.error = Some(bounded(&format!("{e} before {object} was written")));
            return Ok(Err(()));
        }
    }
    let content = planned.effects.get(i).and_then(|e| e.content.as_deref());
    let applied = if object == locale::ARCHIVE {
        publish_archive(&place, &tx.effects[i], &tag)
    } else {
        apply_effect(ctx, &place, &tx.effects[i].after, content, &tag)
    };
    cut::at(Point::AfterEffect(i))?;
    if let Err(e) = applied {
        // Lo que haya quedado decide: hecho, no hecho o conflicto (§2.5).
        match describe(ctx, &place) {
            Ok(d) if d == tx.effects[i].after => tx.effects[i].status = EffectStatus::Done,
            Ok(d) if d == tx.effects[i].before => tx.effects[i].status = EffectStatus::Pending,
            Ok(_) | Err(_) => {}
        }
        save(ctx, tx, warnings);
        outcome.error = Some(bounded(&format!("{object}: {e}")));
        return Ok(Err(()));
    }
    tx.effects[i].status = EffectStatus::Done;
    if !save(ctx, tx, warnings) {
        outcome.error = Some(bounded("cannot record that an effect was done"));
        return Ok(Err(()));
    }
    cut::at(Point::AfterDone(i))?;
    Ok(Ok(()))
}

/// `debtune confirm` (plan de P3, §2.8): con las condiciones de acceso ya comprobadas bajo el
/// bloqueo, guarda `committed` con `checks` (las de `confirm`) añadidas a las de `VERIFY`, y
/// después libera la reserva, para el temporizador y borra la marca (`finish`): si se corta entre
/// las dos cosas, el temporizador encuentra `committed` y no hace nada.
pub fn confirm(ctx: &Ctx<'_>, mut tx: Transaction, checks: Vec<Check>) -> Result<Run, Cut> {
    let _signals = Signals::block();
    let mut outcome = tx.outcome.take().unwrap_or_default();
    outcome.checks.extend(checks);
    finish(ctx, tx, TransactionState::Committed, outcome, Vec::new())
}

/// El resultado de cada campo antes del estado final (§2.9). Un efecto ya hecho cuyo objeto está
/// en conflicto deja su campo en `unknown`: lo que hay no es lo que DebTune escribió.
fn classify(tx: &mut Transaction, verified: bool, conflicts: &[Conflict]) {
    let statuses: Vec<(String, EffectStatus)> = tx
        .effects
        .iter()
        .map(|e| {
            let touched = e.status != EffectStatus::Pending;
            if touched && conflicts.iter().any(|c| c.object == e.object) {
                // Un estado que la clasificación nunca da por bueno.
                (e.field.clone(), EffectStatus::Started)
            } else {
                (e.field.clone(), e.status)
            }
        })
        .collect();
    for f in &mut tx.fields {
        if f.change != Change::Set {
            f.result = Some(FieldResult::Written);
            continue;
        }
        // Un campo de red no tiene efectos propios: los de su interfaz son de su campo dueño
        // (`match.name`, P3-3a), y su resultado es el de ese fichero.
        let owner = network::owner_of(&f.field).unwrap_or_else(|| f.field.clone());
        let mine: Vec<EffectStatus> = statuses
            .iter()
            .filter(|(field, _)| *field == owner)
            .map(|(_, s)| *s)
            .collect();
        let all = |s: EffectStatus| mine.iter().all(|m| *m == s);
        f.result = if !mine.is_empty() && all(EffectStatus::Done) {
            Some(if verified {
                FieldResult::Verified
            } else {
                FieldResult::Written
            })
        } else if all(EffectStatus::Pending) {
            None
        } else if mine
            .iter()
            .all(|m| matches!(m, EffectStatus::Pending | EffectStatus::Restored))
        {
            Some(FieldResult::Restored)
        } else {
            Some(FieldResult::Unknown)
        };
    }
}

/// El estado final con su `outcome`, la limpieza de lo que esta transacción creó y el índice.
fn finish(
    ctx: &Ctx<'_>,
    mut tx: Transaction,
    state: TransactionState,
    outcome: Outcome,
    mut warnings: Vec<String>,
) -> Result<Run, Cut> {
    cut::at(Point::BeforeFinal)?;
    classify(
        &mut tx,
        state == TransactionState::Committed,
        &outcome.conflicts,
    );
    tx.outcome = Some(outcome);
    if let Err(e) = ctx.store.transition(&mut tx, state) {
        // El resultado es lo guardado (§2.9): según dónde falló, el disco tiene el estado
        // anterior o ya el final (un `fsync` tras el `rename`). Se vuelve a leer.
        warnings.push(format!(
            "saving the final state {state} of transaction {} failed ({e}): the result is what \
             was saved; see debtune status",
            tx.transaction_id
        ));
        match ctx.store.load(&tx.transaction_id) {
            Ok(saved) => tx = saved,
            Err(load) => {
                tx.history.pop();
                tx.outcome = None;
                warnings.push(format!(
                    "transaction {} cannot be read back ({load}): its state is unknown",
                    tx.transaction_id
                ));
            }
        }
        return Ok(Run {
            transaction: tx,
            warnings,
        });
    }
    cut::at(Point::AfterFinal)?;
    warnings.extend(remove_recorded_copies(ctx.root, &tx));
    warnings.extend(netplan::tidy(ctx.root, &tx));
    if let Err(e) = ctx.store.release_reserve(&tx.transaction_id) {
        warnings.push(format!("cannot release the reserve: {e}"));
    }
    if let Some(net) = &tx.network {
        // Con el estado final guardado, el temporizador no tiene nada que hacer: si no se para,
        // `recover` encuentra la transacción final y sale (§2.8). Uno transitorio solo existe en
        // el arranque en que se armó.
        let this_boot = ctx.actions.boot_id().is_ok_and(|b| b == net.boot_id);
        if let (Some(unit), true) = (&net.timer, this_boot) {
            // Al apagar no se para: el apagado ya lo para. Desde su propio servicio (el `recover`
            // que disparó), `systemctl stop` esperaría a que este proceso saliera, porque el timer
            // va `Before=` su servicio, y agotaría su límite (VM `nd`, 20-11-2026). Sin poder leer
            // `SystemState`, se para como siempre: si systemd no responde, lo dice `stop_timer`.
            if !matches!(ctx.actions.system_stopping(), Ok(true)) {
                if let Err(e) = ctx.actions.stop_timer(unit) {
                    warnings.push(format!("cannot stop {unit}.timer: {e}"));
                }
            }
        }
        if let Err(e) = ctx.store.clear_network_pending() {
            warnings.push(format!(
                "cannot remove /var/lib/debtune/network-pending ({e}): the boot units find no \
                 network transaction to recover"
            ));
        }
    }
    cut::at(Point::BeforeIndex)?;
    if let Err(e) = ctx.store.sync_index() {
        warnings.push(format!(
            "cannot update managed.json ({e}): the next write rebuilds it"
        ));
    }
    (ctx.progress)(Progress::Finished(state));
    Ok(Run {
        transaction: tx,
        warnings,
    })
}

/// `debtune rollback` (la recuperación de DA-06): revierte una transacción publicada sin estado
/// final. Un objeto en conflicto es un bloqueo previo: no se toca nada y la transacción sigue sin
/// estado final.
pub fn rollback(ctx: &Ctx<'_>, mut tx: Transaction) -> Result<Result<Run, Blocked>, Cut> {
    let _signals = Signals::block();
    let mut warnings = Vec::new();
    start_rollback(ctx, &mut tx, &mut warnings);
    match precheck(ctx, &mut tx, &mut warnings) {
        Ok(to_restore) => restore_all(ctx, tx, to_restore, Outcome::default(), warnings).map(Ok),
        Err(Halt::Conflicts(conflicts)) => Ok(Err(Blocked {
            conflicts,
            warnings,
        })),
        Err(Halt::Intervention(why)) => Ok(Ok(intervention(
            ctx,
            tx,
            Outcome::default(),
            warnings,
            &why,
        ))),
    }
}

/// La reversión dentro de `apply`: un conflicto termina en `failed` (§7).
fn rollback_in_apply(
    ctx: &Ctx<'_>,
    mut tx: Transaction,
    mut outcome: Outcome,
    mut warnings: Vec<String>,
) -> Result<Run, Cut> {
    start_rollback(ctx, &mut tx, &mut warnings);
    match precheck(ctx, &mut tx, &mut warnings) {
        Ok(to_restore) => restore_all(ctx, tx, to_restore, outcome, warnings),
        Err(Halt::Conflicts(conflicts)) => {
            outcome.conflicts.extend(conflicts);
            finish(ctx, tx, TransactionState::Failed, outcome, warnings)
        }
        Err(Halt::Intervention(why)) => Ok(intervention(ctx, tx, outcome, warnings, &why)),
    }
}

/// Lo que para la precomprobación de la reversión.
enum Halt {
    Conflicts(Vec<Conflict>),
    /// Algo que el operador tiene que arreglar (un YAML de Netplan que no se puede escribir, un
    /// NetworkManager que no responde): la transacción queda pendiente, nunca `failed`, y
    /// `debtune rollback` la reanuda (plan de P3, §2.10, §4).
    Intervention(String),
}

/// La reversión queda pendiente en `rolling_back` con la causa, como la deja `recover --boot`, y
/// `debtune rollback` la reanuda cuando se arregle (plan de P3, §2.10, §4, 77.9).
fn intervention(
    ctx: &Ctx<'_>,
    mut tx: Transaction,
    mut outcome: Outcome,
    mut warnings: Vec<String>,
    why: &str,
) -> Run {
    let note = format!(
        "INTERVENTION_REQUIRED: {why}; debtune rollback {} resumes the rollback",
        tx.transaction_id
    );
    outcome.error = Some(bounded(&match outcome.error.take() {
        Some(before) => format!("{note}; {before}"),
        None => note,
    }));
    tx.outcome = Some(outcome);
    save(ctx, &tx, &mut warnings);
    Run {
        transaction: tx,
        warnings,
    }
}

/// La reversión de `debtune recover` (plan de P3, §2.8): como la de `apply`, un conflicto termina
/// en `failed` sin tocar nada, porque nadie espera a que el operador lo resuelva. `why` es lo que
/// llevó a revertir (el plazo vencido, el proceso que aplicaba muerto).
pub fn recover(ctx: &Ctx<'_>, tx: Transaction, why: &str) -> Result<Run, Cut> {
    let _signals = Signals::block();
    let outcome = Outcome {
        error: Some(bounded(why)),
        ..Outcome::default()
    };
    rollback_in_apply(ctx, tx, outcome, Vec::new())
}

/// `debtune recover --boot` (plan de P3, §2.8, D17): antes de que arranque el gestor de red,
/// restaura los ficheros de red de `tx` en el orden de las tandas de la reversión (primero los de
/// las interfaces que recibieron una fuente de ruta por defecto: un gestor que arranque a mitad lee
/// como mucho cero fuentes, nunca dos), cada uno con `rename`, sin reactivar nada. La deja en
/// `rolling_back` con una nota; `recover --verify` la termina y verifica lo efectivo. `Ok(Err)` con
/// lo que no se pudo restaurar (un fichero que no es ni el de antes ni el escrito: lo decide
/// `--verify`).
pub fn restore_at_boot(ctx: &Ctx<'_>, mut tx: Transaction) -> Result<Result<(), String>, Cut> {
    let _signals = Signals::block();
    let Some(net) = tx.network.clone() else {
        return Ok(Ok(()));
    };
    let mut warnings = Vec::new();
    start_rollback(ctx, &mut tx, &mut warnings);
    let note = "the system restarted with this network change unfinished: debtune recover --boot \
                restored its files before the network started, and debtune recover --verify \
                checks what runs";
    tx.outcome = Some(Outcome {
        error: Some(note.to_owned()),
        ..tx.outcome.take().unwrap_or_default()
    });
    save(ctx, &tx, &mut warnings);
    let mut left = Vec::new();
    for batch in network::REVERSE {
        // Con algo sin restaurar en una tanda, la siguiente no se toca: la que recibió la ruta por
        // defecto podría seguir dándola con la que la perdió ya restaurada, y `Before=` deja
        // arrancar al gestor aunque esta unidad falle.
        if !left.is_empty() {
            break;
        }
        for interface in network::batch(&net, batch) {
            let owner = network::owner(&interface.id);
            for i in (0..tx.effects.len()).rev() {
                if tx.effects[i].field != owner {
                    continue;
                }
                // El YAML de un perfil de Netplan, con sus residuos y la regla de la ventana; su
                // entrada vive en `/run` y la regenera el arranque (plan de P3, §2.10, §4).
                match tx.effects[i].role {
                    Some(Role::Input) => continue,
                    Some(Role::ManagerWritten(_)) => {
                        if let Err(why) =
                            netplan::restore_at_boot(ctx, &mut tx, i, interface, &mut warnings)?
                        {
                            left.push(why);
                        }
                        continue;
                    }
                    None => {}
                }
                let e = &tx.effects[i];
                match place(ctx.root, &e.object).and_then(|p| describe(ctx, &p)) {
                    Ok(d) if d == e.after => {
                        if let Err(why) = restore_one(ctx, &mut tx, i, &mut warnings)? {
                            left.push(why);
                        }
                    }
                    Ok(d) if d == e.before => {}
                    Ok(_) => left.push(format!(
                        "{} is neither what DebTune wrote nor what was there before",
                        e.object
                    )),
                    Err(why) => left.push(format!("{}: {why}", e.object)),
                }
            }
        }
    }
    left.extend(warnings);
    if left.is_empty() {
        Ok(Ok(()))
    } else {
        Ok(Err(left.join("; ")))
    }
}

/// Libera la reserva, que deja sitio a los registros de la reversión (§2.5), y registra
/// `rolling_back`.
fn start_rollback(ctx: &Ctx<'_>, tx: &mut Transaction, warnings: &mut Vec<String>) {
    if let Err(e) = ctx.store.release_reserve(&tx.transaction_id) {
        warnings.push(format!("cannot release the reserve: {e}"));
    }
    (ctx.progress)(Progress::RollingBack);
    if tx.state() != Some(TransactionState::RollingBack) {
        if let Err(e) = ctx.store.transition(tx, TransactionState::RollingBack) {
            warnings.push(format!("cannot record rolling_back: {e}"));
        }
    }
}

/// Precomprobación de la reversión (§2.5), del último efecto al primero: igual al «después», hay
/// que restaurarlo; igual al «antes» (también tras un `restoring` cortado), nada que hacer; otra
/// cosa, conflicto. Devuelve los efectos que restaurar, en ese orden, o los conflictos.
fn precheck(
    ctx: &Ctx<'_>,
    tx: &mut Transaction,
    warnings: &mut Vec<String>,
) -> Result<Vec<usize>, Halt> {
    let mut to_restore = Vec::new();
    let mut conflicts = Vec::new();
    // Con un perfil de Netplan y NetworkManager en marcha, la barrera antes de leer nada: una
    // carga vencida que siga en curso escribiría después (plan de P3, §2.10, §4, 76.2).
    // Solo si DebTune tocó algún perfil: sin eso no hay
    // carga suya en curso que esperar, y parar un gestor que arranca lo dejaría parado, porque
    // `netplan::revert` no arranca el de un perfil sin tocar. Su YAML se sigue mirando: cambiado
    // por otro, es un conflicto, como cualquier objeto.
    let netplan = tx
        .network
        .iter()
        .flat_map(|n| &n.interfaces)
        .filter(|i| netplan::profile(i).is_some())
        .any(|i| {
            netplan::pair(tx, &network::owner(&i.id))
                .is_none_or(|(a, b)| netplan::touched(tx, a, b))
        });
    // Sin poder saber si corre, o arrancando, parándose o en su bucle de reinicios (cada arranque
    // reescribe los YAML), no se lee: pendiente, o se para antes.
    if netplan {
        match ctx.actions.unit_state(NM_UNIT) {
            Err(e) => {
                return Err(Halt::Intervention(format!(
                    "cannot tell whether NetworkManager runs, so it may be writing: {e}"
                )));
            }
            Ok(state) if state == "active" => {
                if let Err(e) = ctx.actions.nm_barrier(network::REACTIVATE_LIMIT) {
                    return Err(Halt::Intervention(format!(
                        "NetworkManager does not answer, so it may still be writing: {e}"
                    )));
                }
            }
            Ok(state) if state == "inactive" || state == "failed" => {}
            Ok(state) => {
                if let Err(e) = ctx.actions.nm_stop(network::REACTIVATE_LIMIT) {
                    return Err(Halt::Intervention(format!(
                        "NetworkManager is {state} and cannot be stopped: {e}"
                    )));
                }
            }
        }
    }
    for i in (0..tx.effects.len()).rev() {
        match &tx.effects[i].role {
            // Se regenera con su YAML: nunca es un conflicto.
            Some(Role::Input) => continue,
            Some(Role::ManagerWritten(_)) => {
                match netplan::precheck(ctx, tx, i) {
                    Ok(true) => to_restore.push(i),
                    Ok(false) => {}
                    Err(netplan::Stop::Conflict(c)) => conflicts.push(c),
                    Err(netplan::Stop::Intervention(why)) => {
                        save(ctx, tx, warnings);
                        return Err(Halt::Intervention(why));
                    }
                }
                continue;
            }
            None => {}
        }
        let e = &tx.effects[i];
        let current = place(ctx.root, &e.object).and_then(|p| describe(ctx, &p));
        match current {
            Ok(d) if d == e.after => {
                tx.effects[i].status = EffectStatus::Done;
                to_restore.push(i);
            }
            Ok(d) if d == e.before => {
                tx.effects[i].status = match e.status {
                    EffectStatus::Restoring | EffectStatus::Restored => EffectStatus::Restored,
                    _ => EffectStatus::Pending,
                };
            }
            Ok(_) => conflicts.push(Conflict {
                object: e.object.clone(),
                reason: "it is neither what DebTune wrote nor what was there before".to_owned(),
            }),
            Err(err) => conflicts.push(Conflict {
                object: e.object.clone(),
                reason: bounded(&format!("cannot be read: {err}")),
            }),
        }
    }
    save(ctx, tx, warnings);
    if conflicts.is_empty() {
        Ok(to_restore)
    } else {
        Err(Halt::Conflicts(conflicts))
    }
}

/// Restaura `to_restore`, verifica contra lo guardado en `ARM` y llega al estado final. Con red,
/// primero sus tandas en el orden inverso al de `APPLY`, cada una con su reactivación
/// (`network`), y después los efectos de sistema, como en P2.
fn restore_all(
    ctx: &Ctx<'_>,
    mut tx: Transaction,
    to_restore: Vec<usize>,
    mut outcome: Outcome,
    mut warnings: Vec<String>,
) -> Result<Run, Cut> {
    let mut networked = BTreeSet::new();
    if let Some(net) = tx.network.clone() {
        // Antes de `APPLY` no se escribió ni se reactivó nada: no hay que reactivar.
        let applied = tx
            .history
            .iter()
            .any(|h| h.state == TransactionState::Applying);
        for (b, batch) in network::REVERSE.into_iter().enumerate() {
            let interfaces = network::batch(&net, batch);
            let owners: Vec<String> = interfaces.iter().map(|i| network::owner(&i.id)).collect();
            networked.extend(owners.iter().cloned());
            let mine: Vec<usize> = to_restore
                .iter()
                .copied()
                .filter(|&i| owners.contains(&tx.effects[i].field))
                .filter(|&i| tx.effects[i].role.is_none())
                .collect();
            for i in mine {
                if let Err(e) = restore_one(ctx, &mut tx, i, &mut warnings)? {
                    outcome.error = Some(e);
                    return finish(ctx, tx, TransactionState::Failed, outcome, warnings);
                }
            }
            // Cada perfil de Netplan, por su rama (plan de P3, §2.10, §4).
            for interface in &interfaces {
                let Some((i, j)) = netplan::pair(&tx, &network::owner(&interface.id)) else {
                    continue;
                };
                match netplan::revert(ctx, &mut tx, i, j, interface, &mut warnings)? {
                    Ok(()) => {}
                    Err(netplan::Stop::Conflict(c)) => {
                        outcome.error = Some(bounded(&format!("{}: {}", c.object, c.reason)));
                        outcome.conflicts.push(c);
                        return finish(ctx, tx, TransactionState::Failed, outcome, warnings);
                    }
                    Err(netplan::Stop::Intervention(why)) => {
                        return Ok(intervention(ctx, tx, outcome, warnings, &why));
                    }
                }
            }
            cut::at(Point::BeforeReactivate(b))?;
            if applied {
                if let Err((state, why)) = network::reactivate(ctx, &interfaces, batch) {
                    outcome.error = Some(bounded(&why));
                    if shutting_down(ctx, &mut warnings) {
                        return Ok(defer_to_boot(ctx, tx, outcome, warnings));
                    }
                    return finish(ctx, tx, state, outcome, warnings);
                }
            }
        }
    }
    for i in to_restore {
        if networked.contains(&tx.effects[i].field) {
            continue;
        }
        if let Err(e) = restore_one(ctx, &mut tx, i, &mut warnings)? {
            outcome.error = Some(e);
            return finish(ctx, tx, TransactionState::Failed, outcome, warnings);
        }
    }
    let mut checks = verify_rollback(ctx, &tx);
    if let Some(net) = &tx.network {
        checks.extend(network::verify_rollback(ctx, net));
    }
    let state = if checks.iter().any(|c| c.result == CheckResult::Failed) {
        TransactionState::Failed
    } else if checks.iter().any(|c| c.result == CheckResult::Unavailable) {
        TransactionState::Unknown
    } else {
        TransactionState::RolledBack
    };
    outcome.checks.extend(checks);
    if state != TransactionState::RolledBack
        && tx.network.is_some()
        && shutting_down(ctx, &mut warnings)
    {
        return Ok(defer_to_boot(ctx, tx, outcome, warnings));
    }
    finish(ctx, tx, state, outcome, warnings)
}

/// Si el sistema se apaga. Sin poder saberlo, como si no: la reversión se cierra como siempre,
/// con un aviso.
fn shutting_down(ctx: &Ctx<'_>, warnings: &mut Vec<String>) -> bool {
    match ctx.actions.system_stopping() {
        Ok(stopping) => stopping,
        Err(e) => {
            warnings.push(format!(
                "cannot tell whether the system is shutting down: {e}"
            ));
            false
        }
    }
}

/// Una reversión de red que no termina verificada mientras el sistema se apaga no se cierra
/// (plan de P3, §2.8): lo que falló puede ser la pila de red parándose (D-Bus, resolved,
/// networkd), no la reversión. Un proceso sin orden respecto a ella (un TTY de `systemd-run
/// --pty`, fuera de una sesión) sigue a la vez que se para. Queda en `rolling_back` con la marca,
/// el temporizador y el `outcome` provisional, como la deja `recover --boot`, y la terminan las
/// unidades de arranque.
fn defer_to_boot(
    ctx: &Ctx<'_>,
    mut tx: Transaction,
    mut outcome: Outcome,
    mut warnings: Vec<String>,
) -> Run {
    let note = "the system is shutting down: debtune recover --boot and --verify finish this \
                rollback at the next boot";
    // La nota va delante: `bounded` corta por el final, y el motivo puede ocupar ya `MAX_DETAIL`.
    outcome.error = Some(bounded(&match outcome.error.take() {
        Some(why) => format!("{note}; {why}"),
        None => note.to_owned(),
    }));
    tx.outcome = Some(outcome);
    save(ctx, &tx, &mut warnings);
    Run {
        transaction: tx,
        warnings,
    }
}

/// Restaura el efecto `i`, con `restoring` y `restored` persistidos alrededor; `Ok(Err)` con el
/// motivo si no se pudo.
fn restore_one(
    ctx: &Ctx<'_>,
    tx: &mut Transaction,
    i: usize,
    warnings: &mut Vec<String>,
) -> Result<Result<(), String>, Cut> {
    cut::at(Point::BeforeRestore(i))?;
    let object = tx.effects[i].object.clone();
    (ctx.progress)(Progress::Restore { object: &object });
    tx.effects[i].status = EffectStatus::Restoring;
    save(ctx, tx, warnings);
    let restored = restore_effect(ctx, tx, i);
    cut::at(Point::AfterRestore(i))?;
    if let Err(e) = restored {
        return Ok(Err(bounded(&format!("cannot restore {object}: {e}"))));
    }
    tx.effects[i].status = EffectStatus::Restored;
    save(ctx, tx, warnings);
    cut::at(Point::AfterRestored(i))?;
    Ok(Ok(()))
}

/// Devuelve el objeto del efecto `i` a su «antes»: publica su copia si es la que DebTune creó,
/// o lo rehace desde el snapshot sin tocar esa entrada (§2.9).
fn restore_effect(ctx: &Ctx<'_>, tx: &Transaction, i: usize) -> Result<(), String> {
    let e = &tx.effects[i];
    let txid = tx.transaction_id.as_str();
    match place(ctx.root, &e.object)? {
        Place::Kernel => match &e.before {
            Description::Value { value } => ctx.actions.set_hostname(value),
            _ => Err("the previous kernel hostname is not recorded".to_owned()),
        },
        Place::Entry { dir, name } => {
            if e.before == Description::Absent {
                return dir.remove(&name).map(drop).map_err(|e| e.to_string());
            }
            let copy = Dir::restore_name(name.as_ref(), txid);
            let owned = match (&e.restore_copy, as_object(&e.before)) {
                (Some(identity), Some(before)) => {
                    dir.identity(&copy).ok().flatten().as_ref() == Some(identity)
                        && dir.describe(&copy).ok().as_ref() == Some(&before)
                }
                _ => false,
            };
            if owned {
                return dir.restore(&name, txid).map_err(|e| e.to_string());
            }
            // Sin una copia que se pueda probar como propia, se rehace desde el snapshot.
            let undo = format!("{txid}-undo");
            match &e.before {
                Description::File {
                    sha256,
                    size,
                    mode,
                    uid,
                    gid,
                } if e.object == locale::ARCHIVE => {
                    // El archivo puede pasar de `MAX_READ`: se copia del snapshot sin cargarlo, a un
                    // temporal que solo se publica si es el «antes».
                    let temp = Dir::temp_name(name.as_ref(), &undo);
                    let meta = Meta {
                        mode: *mode,
                        uid: *uid,
                        gid: *gid,
                    };
                    let copied = ctx
                        .store
                        .copy_snapshot(&tx.transaction_id, i, Which::Before, &dir, &temp, meta)
                        .map_err(|e| e.to_string())?;
                    let published = if matches!(&copied, Object::File { sha256: s, size: z, .. } if s == sha256 && z == size)
                    {
                        dir.rename(&temp, &name, true).map_err(|e| e.to_string())
                    } else {
                        Err("its snapshot does not match what was there".to_owned())
                    };
                    if published.is_err() {
                        // El temporal es el que esta llamada acaba de crear (`O_EXCL`): no se deja.
                        let _ = dir.remove(&temp);
                    }
                    published
                }
                Description::File { mode, uid, gid, .. } => {
                    let bytes = ctx
                        .store
                        .snapshot(&tx.transaction_id, i, Which::Before)
                        .map_err(|e| e.to_string())?
                        .ok_or_else(|| "its snapshot is missing".to_owned())?;
                    // El snapshot tiene que ser el «antes»: uno dañado no se publica.
                    if let Description::File { sha256, size, .. } = &e.before {
                        if bytes.len() as u64 != *size
                            || crate::fsops::sha256_hex(&bytes) != *sha256
                        {
                            return Err("its snapshot does not match what was there".to_owned());
                        }
                    }
                    dir.write_file(
                        &name,
                        &bytes,
                        crate::fsops::Meta {
                            mode: *mode,
                            uid: *uid,
                            gid: *gid,
                        },
                        &undo,
                    )
                    .map_err(|e| e.to_string())
                }
                Description::Symlink { target } => dir
                    .write_symlink(&name, target, &undo)
                    .map_err(|e| e.to_string()),
                _ => Err("an effect this build does not restore".to_owned()),
            }
        }
    }
}

fn check(field: &str, stage: Stage, v: Verification, result: Result<(), Fail>) -> Check {
    let (result, detail) = match result {
        Ok(()) => (CheckResult::Passed, None),
        Err(Fail::No(why)) => (CheckResult::Failed, Some(bounded(&why))),
        Err(Fail::Unavailable(why)) => (CheckResult::Unavailable, Some(bounded(&why))),
    };
    Check {
        field: field.to_owned(),
        stage,
        check: v,
        result,
        detail,
    }
}

/// Por qué no pasa una comprobación: no se cumple, o no se pudo ejecutar.
enum Fail {
    No(String),
    Unavailable(String),
}

/// `VERIFY` (§2.9): las verificaciones del plan de cada campo con `set`, contra lo escrito.
fn verify_apply(ctx: &Ctx<'_>, tx: &Transaction) -> Vec<Check> {
    let mut out = Vec::new();
    for f in tx.fields.iter().filter(|f| f.change == Change::Set) {
        let Some(field) = Field::parse(&f.field) else {
            continue;
        };
        if let (Field::LocaleGenerate, Some(Value::List(names))) = (field, &f.written) {
            out.push(check(
                &f.field,
                Stage::Apply,
                Verification::LocalesGenerated,
                locales_generated(ctx, names),
            ));
            continue;
        }
        let Some(Value::Text(want)) = &f.written else {
            continue;
        };
        let obs = Observation::of(ctx.root, ctx.actions.effects(), ctx.mounts, &[field]);
        let current = obs.current(field, None);
        let unreadable = obs.unreadable(field);
        let persisted = || match &current.value {
            Some(Value::Text(v)) if v == want => Ok(()),
            _ if !unreadable.is_empty() => Err(Fail::Unavailable(unreadable.join("; "))),
            other => Err(Fail::No(format!("it is {other:?}"))),
        };
        let stage = Stage::Apply;
        match field {
            Field::Hostname => {
                out.push(check(
                    &f.field,
                    stage,
                    Verification::HostnamePersisted,
                    persisted(),
                ));
                let effective = match ctx.actions.kernel_hostname() {
                    Ok(k) if k == *want => Ok(()),
                    Ok(k) => Err(Fail::No(format!("the kernel name is {k}"))),
                    Err(e) => Err(Fail::Unavailable(e)),
                };
                out.push(check(
                    &f.field,
                    stage,
                    Verification::HostnameEffective,
                    effective,
                ));
                out.push(check(
                    &f.field,
                    stage,
                    Verification::HostnameResolvable,
                    resolvable(ctx, want),
                ));
            }
            Field::Timezone => {
                out.push(check(
                    &f.field,
                    stage,
                    Verification::TimezonePersisted,
                    persisted(),
                ));
                let effective = match (
                    ctx.actions.zone_offsets(None),
                    ctx.actions.zone_offsets(Some(want)),
                ) {
                    (Ok(system), Ok(zone)) if system == zone => Ok(()),
                    (Ok(system), Ok(zone)) => Err(Fail::No(format!(
                        "a new process gets {system}, {want} is {zone}"
                    ))),
                    (Err(e), _) | (_, Err(e)) => Err(Fail::Unavailable(e)),
                };
                out.push(check(
                    &f.field,
                    stage,
                    Verification::TimezoneEffective,
                    effective,
                ));
            }
            Field::LocaleDefault => {
                let generated = persisted().and_then(|()| default_generated(&obs, want));
                out.push(check(
                    &f.field,
                    stage,
                    Verification::DefaultLocalePersisted,
                    generated,
                ));
            }
            Field::LocaleGenerate => {}
        }
    }
    out
}

/// `locales_generated` (§2.9): cada locale está activo en `/etc/locale.gen` y en el archivo
/// publicado (`--list-archive`), y `locale -a` lo lista.
fn locales_generated(ctx: &Ctx<'_>, names: &[String]) -> Result<(), Fail> {
    let field = Field::LocaleGenerate;
    let obs = Observation::of(ctx.root, ctx.actions.effects(), ctx.mounts, &[field]);
    let Some(Value::List(present)) = obs.current(field, Some(&Value::List(names.to_vec()))).value
    else {
        let why = obs.unreadable(field);
        return Err(Fail::Unavailable(if why.is_empty() {
            "the generated locales cannot be read".to_owned()
        } else {
            why.join("; ")
        }));
    };
    let missing: Vec<&str> = names
        .iter()
        .filter(|n| !present.contains(n))
        .map(String::as_str)
        .collect();
    if !missing.is_empty() {
        return Err(Fail::No(format!(
            "not active in /etc/locale.gen and compiled: {}",
            missing.join(", ")
        )));
    }
    let listed = ctx.actions.locale_a().map_err(Fail::Unavailable)?;
    let missing: Vec<&str> = names
        .iter()
        .filter(|n| !listed.contains(&locale::normalized(n)))
        .map(String::as_str)
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(Fail::No(format!(
            "locale -a does not list {}",
            missing.join(", ")
        )))
    }
}

/// Que el predeterminado esté generado (§2.2): `C.UTF-8` (de libc-bin, fuera del archivo), o activo
/// en `/etc/locale.gen` y compilado.
fn default_generated(obs: &Observation, want: &str) -> Result<(), Fail> {
    if want == "C.UTF-8" {
        return Ok(());
    }
    let field = Field::LocaleGenerate;
    match obs
        .current(field, Some(&Value::List(vec![want.to_owned()])))
        .value
    {
        Some(Value::List(present)) if !present.is_empty() => Ok(()),
        Some(_) => Err(Fail::No(format!(
            "{want} is not active in /etc/locale.gen and compiled"
        ))),
        None => Err(Fail::Unavailable(obs.unreadable(field).join("; "))),
    }
}

/// `hostname_resolvable`: la línea `127.0.1.1` de `/etc/hosts` lleva el nombre y resuelve.
fn resolvable(ctx: &Ctx<'_>, name: &str) -> Result<(), Fail> {
    let hosts = ctx
        .root
        .dir(Path::new("etc"))
        .and_then(|d| d.read("hosts"))
        .map_err(|e| Fail::Unavailable(e.to_string()))?
        .map(|(bytes, _)| bytes)
        .unwrap_or_default();
    match hosts::with_hostname(&hosts, &[], name) {
        Ok(same) if same == hosts => {}
        Ok(_) => {
            return Err(Fail::No(format!(
                "the 127.0.1.1 line of /etc/hosts does not name {name}"
            )));
        }
        Err(e) => {
            return Err(Fail::No(format!(
                "/etc/hosts has several 127.0.1.1 lines (lines {:?})",
                e.0
            )));
        }
    }
    ctx.actions.resolves(name).map_err(Fail::No)
}

/// La verificación de la reversión (§2.9): cada objeto es su «antes», y los efectivos son lo que
/// se guardó en `ARM`.
fn verify_rollback(ctx: &Ctx<'_>, tx: &Transaction) -> Vec<Check> {
    let mut out = Vec::new();
    let stage = Stage::Rollback;
    for f in tx.fields.iter().filter(|f| f.change == Change::Set) {
        let Some(field) = Field::parse(&f.field) else {
            continue;
        };
        // Los ficheros y enlaces del campo, iguales a su «antes».
        let mut persisted = Ok(());
        for e in tx
            .effects
            .iter()
            .filter(|e| e.field == f.field && e.object != hostname::KERNEL)
        {
            match place(ctx.root, &e.object).and_then(|p| describe(ctx, &p)) {
                Ok(d) if d == e.before => {}
                Ok(_) => {
                    persisted = Err(Fail::No(format!("{} is not as it was", e.object)));
                    break;
                }
                Err(err) => {
                    persisted = Err(Fail::Unavailable(err));
                    break;
                }
            }
        }
        match field {
            Field::Hostname => {
                out.push(check(
                    &f.field,
                    stage,
                    Verification::HostnamePersisted,
                    persisted,
                ));
                let effective = match (&f.previous.effective, ctx.actions.kernel_hostname()) {
                    (Some(Value::Text(old)), Ok(k)) if *old == k => Ok(()),
                    (Some(Value::Text(_)), Ok(k)) => {
                        Err(Fail::No(format!("the kernel name is {k}")))
                    }
                    (_, Err(e)) => Err(Fail::Unavailable(e)),
                    (_, Ok(_)) => Err(Fail::Unavailable(
                        "the previous kernel name was not recorded".to_owned(),
                    )),
                };
                out.push(check(
                    &f.field,
                    stage,
                    Verification::HostnameEffective,
                    effective,
                ));
                let resolves = match (hostname_name(&f.previous), f.previous.resolvable) {
                    (Some(name), Some(before)) => {
                        let now = ctx.actions.resolves(name).is_ok();
                        if now == before {
                            Ok(())
                        } else {
                            Err(Fail::No(format!(
                                "{name} resolved {before} before and resolves {now} now"
                            )))
                        }
                    }
                    _ => Err(Fail::Unavailable(
                        "whether the previous name resolved was not recorded".to_owned(),
                    )),
                };
                out.push(check(
                    &f.field,
                    stage,
                    Verification::HostnameResolvable,
                    resolves,
                ));
            }
            Field::Timezone => {
                out.push(check(
                    &f.field,
                    stage,
                    Verification::TimezonePersisted,
                    persisted,
                ));
                let effective = match (&f.previous.effective, ctx.actions.zone_offsets(None)) {
                    (Some(Value::Text(old)), Ok(now)) if *old == now => Ok(()),
                    (Some(Value::Text(old)), Ok(now)) => Err(Fail::No(format!(
                        "a new process gets {now}, it got {old} before"
                    ))),
                    (_, Err(e)) => Err(Fail::Unavailable(e)),
                    (_, Ok(_)) => Err(Fail::Unavailable(
                        "the previous effective zone was not recorded".to_owned(),
                    )),
                };
                out.push(check(
                    &f.field,
                    stage,
                    Verification::TimezoneEffective,
                    effective,
                ));
            }
            Field::LocaleDefault => out.push(check(
                &f.field,
                stage,
                Verification::DefaultLocalePersisted,
                persisted,
            )),
            Field::LocaleGenerate => out.push(check(
                &f.field,
                stage,
                Verification::LocalesGenerated,
                persisted,
            )),
        }
    }
    out
}
