//! El modelo de las acciones sobre servicios (plan de P4, P4-4): una unidad `.service`, lo que
//! systemd arrastraría con ella, a quién deja sin acceso, los enlaces de `enable` y `disable`, y
//! qué estado final prueba lo observado. Sin efectos: lo que lee lo recibe hecho.

use std::collections::{BTreeMap, BTreeSet};

pub use crate::state::{LinkChange, ServiceAction, UnitRun, UnitState};

use crate::model::{RiskLevel, RiskReason, TransactionState};
use crate::planner::Risk;

/// Las propiedades de `systemctl show` que usa el modelo.
pub const PROPERTIES: [&str; 39] = [
    "Id",
    "Names",
    "LoadState",
    "ActiveState",
    "SubState",
    "Result",
    "UnitFileState",
    "Type",
    "RemainAfterExit",
    "InvocationID",
    "CanStart",
    "CanStop",
    "CanReload",
    "RefuseManualStart",
    "RefuseManualStop",
    "TriggeredBy",
    "NeedDaemonReload",
    "FragmentPath",
    "DropInPaths",
    "InactiveExitTimestampMonotonic",
    "ActiveEnterTimestampMonotonic",
    "InactiveEnterTimestampMonotonic",
    "RequiredBy",
    "RequisiteOf",
    "BoundBy",
    "ConsistsOf",
    "PropagatesStopTo",
    "PropagatesReloadTo",
    "Conflicts",
    "ConflictedBy",
    "Requires",
    "Wants",
    "BindsTo",
    "Requisite",
    "Upholds",
    "OnSuccess",
    "OnFailure",
    "OnSuccessJobMode",
    "OnFailureJobMode",
];

/// Las relaciones por las que la parada o el reinicio de una unidad para o reinicia otras
/// (systemd.unit(5); spike de P4-4, punto 4).
const STOP_EDGES: [&str; 5] = [
    "RequiredBy",
    "RequisiteOf",
    "BoundBy",
    "ConsistsOf",
    "PropagatesStopTo",
];
/// Por las que systemd propaga un `restart` como `try-restart`; `PropagatesStopTo` solo para.
const RESTART_EDGES: [&str; 4] = ["RequiredBy", "RequisiteOf", "BoundBy", "ConsistsOf"];
/// Las que un arranque sigue hacia delante.
const START_EDGES: [&str; 5] = ["Requires", "Wants", "BindsTo", "Requisite", "Upholds"];
/// Las que activa una unidad al acabar, según cómo acabe.
const HOOK_EDGES: [&str; 2] = ["OnSuccess", "OnFailure"];
const CONFLICT_EDGES: [&str; 2] = ["Conflicts", "ConflictedBy"];

/// Cuántas unidades se miran como mucho al calcular lo que arrastra una acción.
pub const MAX_REACH: usize = 256;

/// Las unidades por las que se entra a la máquina o que lo sostienen (glosario §13): por SSH no se
/// paran, deshabilitan ni reinician.
const ACCESS: [&str; 9] = [
    "ssh.service",
    "NetworkManager.service",
    "systemd-networkd.service",
    "networking.service",
    "wpa_supplicant.service",
    "iwd.service",
    "dbus.service",
    "dbus-broker.service",
    "systemd-logind.service",
];
/// Las plantillas cuyas instancias también lo son.
const ACCESS_TEMPLATES: [&str; 3] = ["ssh@", "sshd@", "wpa_supplicant@"];

/// El prefijo de las unidades de DebTune: no se tocan desde `services`.
const OWN_PREFIX: &str = "debtune-";

/// Donde se crean y se quitan los enlaces de habilitación.
pub const UNIT_DIR: &str = "/etc/systemd/system";

/// Lo que da `systemctl show` de una unidad.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Unit {
    pub id: String,
    pub names: Vec<String>,
    pub load_state: String,
    pub active_state: String,
    pub sub_state: String,
    pub result: String,
    pub unit_file_state: String,
    pub kind: String,
    pub remain_after_exit: bool,
    pub invocation_id: String,
    pub can_start: bool,
    pub can_stop: bool,
    pub can_reload: bool,
    pub refuse_manual_start: bool,
    pub refuse_manual_stop: bool,
    pub triggered_by: Vec<String>,
    pub need_daemon_reload: bool,
    pub fragment_path: String,
    pub drop_in_paths: Vec<String>,
    /// µs de `CLOCK_MONOTONIC`; 0 si systemd no lo tiene (descargada o nunca).
    pub inactive_exit_us: u64,
    pub active_enter_us: u64,
    pub inactive_enter_us: u64,
    /// El modo del job de `OnSuccess=` y `OnFailure=` (`replace`, `isolate`...).
    pub on_success_job_mode: String,
    pub on_failure_job_mode: String,
    /// Las relaciones de `STOP_EDGES`, `START_EDGES`, `HOOK_EDGES`, `CONFLICT_EDGES` y
    /// `PropagatesReloadTo`, por su nombre.
    pub relations: BTreeMap<String, Vec<String>>,
}

impl Unit {
    fn related(&self, edge: &str) -> &[String] {
        self.relations.get(edge).map_or(&[], Vec::as_slice)
    }

    /// Si está en marcha o cambiando: lo que una parada pararía.
    pub fn running(&self) -> bool {
        !matches!(self.active_state.as_str(), "inactive" | "failed")
    }

    /// Si systemd la arrancaría: el arranque de una unidad sin cargar (`not-found`, `masked`…) lo
    /// rechaza, o lo ignora si llega por `Wants=`.
    fn loaded(&self) -> bool {
        self.load_state == "loaded"
    }

    /// Lo que se guarda de ella.
    pub fn state(&self) -> UnitState {
        UnitState {
            id: self.id.clone(),
            active_state: self.active_state.clone(),
            sub_state: self.sub_state.clone(),
            invocation_id: self.invocation_id.clone(),
            unit_file_state: self.unit_file_state.clone(),
        }
    }

    /// Si es de acceso: algún nombre en `ACCESS`, de una plantilla de `ACCESS_TEMPLATES`, o la
    /// del servidor de esta sesión.
    pub fn is_access(&self, server: Option<&str>) -> bool {
        self.names.iter().chain(std::iter::once(&self.id)).any(|n| {
            ACCESS.contains(&n.as_str())
                || ACCESS_TEMPLATES
                    .iter()
                    .any(|t| n.starts_with(t) && n.ends_with(".service"))
                || server == Some(n.as_str())
        })
    }

    /// Si es de DebTune.
    pub fn is_own(&self) -> bool {
        self.names
            .iter()
            .chain(std::iter::once(&self.id))
            .any(|n| n.starts_with(OWN_PREFIX))
    }
}

/// Los bloques de `systemctl show -p PROPERTIES`, separados por una línea vacía, en el orden en que
/// se pidieron. Uno sin `Id` no es de una unidad.
pub fn parse_units(text: &str) -> Result<Vec<Unit>, String> {
    text.split("\n\n")
        .filter(|block| !block.trim().is_empty())
        .map(parse_unit)
        .collect()
}

fn parse_unit(block: &str) -> Result<Unit, String> {
    let mut values: BTreeMap<&str, &str> = BTreeMap::new();
    for line in block.lines() {
        if let Some((key, value)) = line.split_once('=') {
            values.insert(key, value);
        }
    }
    let text = |key: &str| values.get(key).copied().unwrap_or("").to_owned();
    let yes = |key: &str| values.get(key).copied() == Some("yes");
    let list = |key: &str| -> Result<Vec<String>, String> {
        values.get(key).map_or(Ok(Vec::new()), |v| {
            words(v).ok_or_else(|| format!("systemctl show gives {key}={v}, not a list"))
        })
    };
    let micros = |key: &str| -> Result<u64, String> {
        match values.get(key) {
            None | Some(&"") => Ok(0),
            Some(v) => v
                .parse()
                .map_err(|_| format!("systemctl show gives {key}={v}, not a number")),
        }
    };
    let id = text("Id");
    if id.is_empty() {
        return Err("systemctl show printed a block without Id".to_owned());
    }
    let relations = STOP_EDGES
        .iter()
        .chain(&START_EDGES)
        .chain(&HOOK_EDGES)
        .chain(&CONFLICT_EDGES)
        .chain(&["PropagatesReloadTo"])
        .map(|edge| Ok(((*edge).to_owned(), list(edge)?)))
        .collect::<Result<_, String>>()?;
    Ok(Unit {
        names: list("Names")?,
        load_state: text("LoadState"),
        active_state: text("ActiveState"),
        sub_state: text("SubState"),
        result: text("Result"),
        unit_file_state: text("UnitFileState"),
        kind: text("Type"),
        remain_after_exit: yes("RemainAfterExit"),
        invocation_id: text("InvocationID"),
        can_start: yes("CanStart"),
        can_stop: yes("CanStop"),
        can_reload: yes("CanReload"),
        refuse_manual_start: yes("RefuseManualStart"),
        refuse_manual_stop: yes("RefuseManualStop"),
        triggered_by: list("TriggeredBy")?,
        need_daemon_reload: yes("NeedDaemonReload"),
        fragment_path: text("FragmentPath"),
        drop_in_paths: list("DropInPaths")?,
        inactive_exit_us: micros("InactiveExitTimestampMonotonic")?,
        active_enter_us: micros("ActiveEnterTimestampMonotonic")?,
        inactive_enter_us: micros("InactiveEnterTimestampMonotonic")?,
        on_success_job_mode: text("OnSuccessJobMode"),
        on_failure_job_mode: text("OnFailureJobMode"),
        relations,
        id,
    })
}

/// Los elementos de una lista de `systemctl show`: systemd 257 pone entre comillas, con `\` ante
/// `"`, `\`, `` ` `` y `$`, los que llevan caracteres especiales (`"dev-disk-by\\x2d….device"`).
fn words(value: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut word = String::new();
    let (mut open, mut quoted) = (false, false);
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => (open, quoted) = (true, !quoted),
            '\\' if quoted => word.push(chars.next()?),
            c if c.is_whitespace() && !quoted => {
                if open {
                    out.push(std::mem::take(&mut word));
                    open = false;
                }
            }
            c => {
                word.push(c);
                open = true;
            }
        }
    }
    if quoted {
        return None;
    }
    if open {
        out.push(word);
    }
    Some(out)
}

/// Los tipos de unidad de systemd.unit(5).
const UNIT_TYPES: [&str; 11] = [
    "service",
    "socket",
    "device",
    "mount",
    "automount",
    "swap",
    "target",
    "path",
    "timer",
    "slice",
    "scope",
];

/// El nombre de la unidad que se pide: sin sufijo es un `.service`. Solo `.service`, con la
/// sintaxis de systemd.unit(5), y una plantilla con instancia (sin ella, `systemctl` no la acepta).
pub fn unit_name(arg: &str) -> Result<String, String> {
    // Como `systemctl`: `.service` si lo que sigue al último punto no es un tipo de unidad.
    let typed = arg
        .rsplit_once('.')
        .is_some_and(|(_, suffix)| UNIT_TYPES.contains(&suffix));
    let name = if typed {
        arg.to_owned()
    } else {
        format!("{arg}.service")
    };
    let Some(stem) = name.strip_suffix(".service") else {
        return Err(format!(
            "{arg} is not a service: DebTune acts on .service units only"
        ));
    };
    let valid = |c: char| c.is_ascii_alphanumeric() || ":-_.\\@".contains(c);
    if stem.is_empty() || name.len() > 255 || !stem.chars().all(valid) {
        return Err(format!("{arg} is not a valid unit name"));
    }
    match stem.split_once('@') {
        Some((_, "")) => Err(format!(
            "{arg} is a template: name one instance, like {stem}NAME.service"
        )),
        Some((prefix, instance)) if prefix.is_empty() || instance.contains('@') => {
            Err(format!("{arg} is not a valid unit name"))
        }
        _ => Ok(name),
    }
}

/// Desde dónde se actúa y si lo que corte el acceso se puede reconocer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Access {
    /// La consola local: lo de acceso se permite por CLI escribiendo el nombre de la unidad.
    Console,
    /// Por SSH, con la unidad de su servidor (punto 5 del spike) y entrando por una interfaz que
    /// se conoce, sin túneles.
    Ssh { server: String },
    /// No se puede decir por dónde se entra: nada que pare, deshabilite o reinicie se permite.
    Inconclusive(String),
}

/// Lo que se sabe de la sesión, para `classify`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionFacts {
    Console,
    Ssh {
        /// La unidad del cgroup del `sshd` que acepta las conexiones; `None` si no tiene.
        server: Option<String>,
        /// Si la dirección local de la conexión es de una interfaz Ethernet o Wi-Fi del
        /// inventario con gestor conocido.
        known_interface: bool,
        /// Las interfaces de túnel levantadas.
        tunnels: Vec<String>,
    },
    /// No se sabe la sesión: el motivo.
    Unknown(String),
}

/// La clasificación de la sesión (decisiones 2 y 4 del usuario). Con la consola, los túneles no
/// cuentan: no se entra por ellos.
pub fn classify(facts: &SessionFacts) -> Access {
    match facts {
        SessionFacts::Console => Access::Console,
        SessionFacts::Unknown(why) => Access::Inconclusive(format!(
            "DebTune cannot tell where this session comes from ({why})"
        )),
        SessionFacts::Ssh { server: None, .. } => {
            Access::Inconclusive("the SSH server of this session has no systemd unit".to_owned())
        }
        SessionFacts::Ssh {
            known_interface: false,
            ..
        } => Access::Inconclusive(
            "the SSH connection does not come through an Ethernet or Wi-Fi interface DebTune \
             knows"
                .to_owned(),
        ),
        SessionFacts::Ssh { tunnels, .. } if !tunnels.is_empty() => Access::Inconclusive(format!(
            "tunnel interfaces are up ({}): the SSH connection may come through them",
            tunnels.join(", ")
        )),
        SessionFacts::Ssh {
            server: Some(server),
            ..
        } => Access::Ssh {
            server: server.clone(),
        },
    }
}

/// Lo que una acción arrastra, sin la propia unidad.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reach {
    /// En marcha y que se pararían o reiniciarían.
    pub cut: BTreeSet<String>,
    /// Paradas que se arrancarían.
    pub starts: BTreeSet<String>,
    /// Las que recibirían la recarga.
    pub reloads: BTreeSet<String>,
    /// Todas las unidades cuyos jobs pueden ser de esta acción, también la propia.
    pub watch: BTreeSet<String>,
}

/// Una lectura de `systemctl show` de unos nombres, un bloque por nombre en su orden.
pub type ReadUnits<'r> = dyn FnMut(&[String]) -> Result<Vec<Unit>, String> + 'r;

/// Lo que se lee al calcular el arrastre: las unidades ya leídas y una lectura por nivel.
struct Graph<'a> {
    known: BTreeMap<String, Unit>,
    read: &'a mut ReadUnits<'a>,
}

impl Graph<'_> {
    /// Lee las de `names` que faltan, en una sola orden; con más de `MAX_REACH` en total, error.
    fn load(&mut self, names: &BTreeSet<String>) -> Result<(), String> {
        let missing: Vec<String> = names
            .iter()
            .filter(|n| !self.known.contains_key(*n))
            .cloned()
            .collect();
        if missing.is_empty() {
            return Ok(());
        }
        if self.known.len() + missing.len() > MAX_REACH {
            return Err(format!("it would involve more than {MAX_REACH} units"));
        }
        let units = (self.read)(&missing)?;
        if units.len() != missing.len() {
            return Err(format!(
                "systemctl show gave {} units for {} names",
                units.len(),
                missing.len()
            ));
        }
        for (name, unit) in missing.into_iter().zip(units) {
            self.known.insert(unit.id.clone(), unit.clone());
            self.known.insert(name, unit);
        }
        Ok(())
    }

    fn get(&self, name: &str) -> &Unit {
        &self.known[name]
    }

    /// Las unidades (por `Id`) a las que se llega desde `seeds` por `edges` pasando solo por las
    /// que cumplen `through`, que son también las únicas que se devuelven.
    fn closure(
        &mut self,
        seeds: &BTreeSet<String>,
        edges: &[&str],
        through: &dyn Fn(&Unit) -> bool,
    ) -> Result<BTreeSet<String>, String> {
        let mut visited = BTreeSet::new();
        let mut found = BTreeSet::new();
        let mut level = seeds.clone();
        while !level.is_empty() {
            self.load(&level)?;
            let mut next = BTreeSet::new();
            for name in &level {
                let unit = self.get(name);
                if !visited.insert(unit.id.clone()) || !through(unit) {
                    continue;
                }
                found.insert(unit.id.clone());
                next.extend(edges.iter().flat_map(|e| unit.related(e).iter().cloned()));
            }
            level = next;
        }
        Ok(found)
    }

    fn ids_of(&self, names: &BTreeSet<String>) -> BTreeSet<String> {
        names.iter().map(|n| self.get(n).id.clone()).collect()
    }

    fn related(&self, names: &BTreeSet<String>, edges: &[&str]) -> BTreeSet<String> {
        names
            .iter()
            .flat_map(|n| {
                let unit = self.get(n);
                edges
                    .iter()
                    .flat_map(|e| unit.related(e).iter().cloned())
                    .collect::<Vec<_>>()
            })
            .collect()
    }
}

/// Lo que arrastra `action` sobre `unit` (plan de P4-4, «Arrastre»): las paradas por
/// `STOP_EDGES`; los arranques por `START_EDGES` y sus conflictos; la recarga por
/// `PropagatesReloadTo`; y en todas, lo que activarían `OnSuccess=` y `OnFailure=`, porque no se
/// sabe cómo acabará. `read` da los bloques de `systemctl show` de unos nombres.
pub fn reach(
    action: ServiceAction,
    unit: &Unit,
    read: &mut ReadUnits<'_>,
) -> Result<Reach, String> {
    if action.links() {
        return Ok(Reach {
            watch: BTreeSet::from([unit.id.clone()]),
            ..Reach::default()
        });
    }
    let mut g = Graph {
        known: BTreeMap::from([(unit.id.clone(), unit.clone())]),
        read,
    };
    let me = BTreeSet::from([unit.id.clone()]);
    let mut cut = BTreeSet::new();
    let mut starting = BTreeSet::new();
    let mut reloads = BTreeSet::new();
    match action {
        ServiceAction::Stop => cut = g.closure(&me, &STOP_EDGES, &Unit::running)?,
        ServiceAction::Restart => {
            cut = g.closure(&me, &STOP_EDGES, &Unit::running)?;
            // systemd reinicia también lo que depende de ella, y esos reinicios arrastran sus
            // propios arranques (`systemctl restart -T`, systemd 257).
            starting = g.closure(&me, &RESTART_EDGES, &Unit::running)?;
            starting.insert(unit.id.clone());
        }
        ServiceAction::Start => starting = me.clone(),
        ServiceAction::Reload => reloads = g.closure(&me, &["PropagatesReloadTo"], &|_| true)?,
        ServiceAction::Enable | ServiceAction::Disable => {}
    }
    let mut starts: BTreeSet<String> = BTreeSet::new();
    loop {
        let before = (cut.len(), starts.len(), starting.len());
        // Lo que se arranca y lo que su arranque arrastra hacia delante. systemd suelta el job de una
        // unidad ya activa y con él lo que solo ella arrastraba: el cierre no pasa por las activas,
        // salvo las que la acción para, que pueden volver a arrancar.
        let stopping = cut.clone();
        let would_start = |u: &Unit| u.active_state != "active" || stopping.contains(&u.id);
        let seeds: BTreeSet<String> = starting.union(&starts).cloned().collect();
        let direct = g.related(&seeds, &START_EDGES);
        for id in g.closure(&direct, &START_EDGES, &would_start)? {
            if id != unit.id {
                starts.insert(id);
            }
        }
        // Lo que esos arranques paran por `Conflicts=`, y lo que esas paradas arrastran.
        let arriving: BTreeSet<String> = starting.union(&starts).cloned().collect();
        let conflicting = g.related(&arriving, &CONFLICT_EDGES);
        g.load(&conflicting)?;
        let running: BTreeSet<String> = g
            .ids_of(&conflicting)
            .into_iter()
            .filter(|n| g.get(n).running())
            .collect();
        cut.extend(g.closure(&running, &STOP_EDGES, &Unit::running)?);
        // Lo que activaría el final de cualquiera de ellas.
        let ending: BTreeSet<String> = me
            .iter()
            .chain(&cut)
            .chain(&starts)
            .chain(&reloads)
            .cloned()
            .collect();
        // Un job en modo `isolate` para lo que su destino no quiera: eso no se calcula.
        for name in &ending {
            let u = g.get(name);
            for (edge, mode) in [
                ("OnSuccess", &u.on_success_job_mode),
                ("OnFailure", &u.on_failure_job_mode),
            ] {
                if mode == "isolate" && !u.related(edge).is_empty() {
                    return Err(format!(
                        "{} isolates {} when it ends ({edge}JobMode=isolate), which stops whatever \
                         that does not want",
                        u.id,
                        u.related(edge).join(", ")
                    ));
                }
            }
        }
        let hooks = g.related(&ending, &HOOK_EDGES);
        g.load(&hooks)?;
        for id in g.ids_of(&hooks) {
            if id == unit.id {
                // Un hook que la reactiva tras pararla la arranca otra vez, con lo que arrastra.
                if action == ServiceAction::Stop {
                    starting.insert(id);
                }
            } else if !g.get(&id).running() || cut.contains(&id) {
                starts.insert(id);
            }
        }
        if (cut.len(), starts.len(), starting.len()) == before {
            break;
        }
    }
    cut.remove(&unit.id);
    reloads.remove(&unit.id);
    let watch = me
        .iter()
        .chain(&cut)
        .chain(&starts)
        .chain(&reloads)
        .cloned()
        .collect();
    // Una sin cargar no arranca, pero se vigila: systemd la vuelve a cargar al encolar si su
    // fichero aparece.
    starts.retain(|id| g.get(id).loaded());
    Ok(Reach {
        cut,
        starts,
        reloads,
        watch,
    })
}

/// La sección `[Install]` de una unidad, del fichero y de sus drop-ins en su orden: una asignación
/// vacía vacía la lista, como en systemd.unit(5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Install {
    pub wanted_by: Vec<String>,
    pub required_by: Vec<String>,
    pub upheld_by: Vec<String>,
    pub alias: Vec<String>,
    pub also: Vec<String>,
    pub default_instance: Option<String>,
    /// Alguna línea sigue en la siguiente (`\` al final).
    pub continued: bool,
}

pub fn install_section(texts: &[String]) -> Install {
    let mut install = Install::default();
    for text in texts {
        let mut inside = false;
        let mut carried = false;
        for line in text.lines() {
            let line = line.trim();
            // Lo que sigue a una línea con `\` al final es parte de ella: ni cabecera ni clave.
            // Un comentario en medio se salta y la continuación sigue.
            if carried {
                if line.starts_with('[') || inside {
                    install.continued = true;
                }
                carried = line.ends_with('\\') || line.starts_with('#') || line.starts_with(';');
                continue;
            }
            // Un comentario suelto no sigue en la siguiente línea.
            carried = !line.starts_with('#') && !line.starts_with(';') && line.ends_with('\\');
            if line.starts_with('[') {
                inside = line == "[Install]";
                continue;
            }
            if !inside || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if line.ends_with('\\') {
                install.continued = true;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let list = match key.trim() {
                "WantedBy" => &mut install.wanted_by,
                "RequiredBy" => &mut install.required_by,
                "UpheldBy" => &mut install.upheld_by,
                "Alias" => &mut install.alias,
                "Also" => &mut install.also,
                "DefaultInstance" => {
                    let value = value.trim();
                    install.default_instance = (!value.is_empty()).then(|| value.to_owned());
                    continue;
                }
                _ => continue,
            };
            let value = value.trim();
            if value.is_empty() {
                list.clear();
            } else {
                list.extend(value.split_whitespace().map(str::to_owned));
            }
        }
    }
    install
}

/// Los enlaces que hace el `[Install]` de `unit`, ruta → destino (su `FragmentPath`), en
/// `UNIT_DIR`. Lo que DebTune no haría igual que `systemctl enable` lo bloquea.
pub fn install_links(unit: &Unit, install: &Install) -> Result<BTreeMap<String, String>, String> {
    if install.continued {
        return Err("its [Install] section continues a line on the next: use systemctl".to_owned());
    }
    if !install.also.is_empty() {
        return Err(format!(
            "its [Install] section also enables or disables {}: use systemctl",
            install.also.join(", ")
        ));
    }
    let values = install
        .wanted_by
        .iter()
        .chain(&install.required_by)
        .chain(&install.upheld_by)
        .chain(&install.alias);
    if values.clone().any(|v| v.contains('%') || v.contains('/'))
        || install.default_instance.is_some()
    {
        return Err("its [Install] section uses specifiers or instances: use systemctl".to_owned());
    }
    if values.clone().next().is_none() {
        return Err("its [Install] section names no target to enable it for".to_owned());
    }
    if unit.fragment_path.is_empty() {
        return Err("systemd gives no unit file for it".to_owned());
    }
    let mut links = BTreeMap::new();
    for (targets, dir) in [
        (&install.wanted_by, "wants"),
        (&install.required_by, "requires"),
        (&install.upheld_by, "upholds"),
    ] {
        for t in targets {
            links.insert(
                format!("{UNIT_DIR}/{t}.{dir}/{}", unit.id),
                unit.fragment_path.clone(),
            );
        }
    }
    for alias in &install.alias {
        links.insert(format!("{UNIT_DIR}/{alias}"), unit.fragment_path.clone());
    }
    Ok(links)
}

/// Una entrada de `UNIT_DIR` o de sus subdirectorios.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    Link(String),
    Other,
}

fn base(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Si `path` se llama como `unit`.
fn named(unit: &Unit, path: &str) -> bool {
    let n = base(path);
    n == unit.id || unit.names.iter().any(|m| m == n)
}

/// Si el enlace `path` → `target` apunta al fichero de `unit`: su `FragmentPath`, también por
/// `/lib` (`/usr` fusionado); un destino relativo, desde el directorio del enlace.
fn to_fragment(unit: &Unit, path: &str, target: &str) -> bool {
    let merged = |p: &str| -> String {
        p.strip_prefix("/usr")
            .filter(|r| r.starts_with("/lib/"))
            .unwrap_or(p)
            .to_owned()
    };
    let absolute = if target.starts_with('/') {
        target.to_owned()
    } else {
        let dir = path.rsplit_once('/').map_or("", |(d, _)| d);
        let mut parts: Vec<&str> = dir.split('/').filter(|p| !p.is_empty()).collect();
        for part in target.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                p => parts.push(p),
            }
        }
        format!("/{}", parts.join("/"))
    };
    merged(&absolute) == merged(&unit.fragment_path)
}

/// Las entradas de `UNIT_DIR` que son de `unit`: las que se llaman como ella y los enlaces a su
/// fichero. Los temporales de DebTune (`.NOMBRE.debtune-ETIQUETA`) no cuentan.
pub fn unit_links(unit: &Unit, entries: &BTreeMap<String, Entry>) -> BTreeMap<String, Entry> {
    entries
        .iter()
        .filter(|(path, entry)| {
            !(base(path).starts_with('.') && base(path).contains(".debtune-"))
                && (named(unit, path)
                    || matches!(entry, Entry::Link(t) if to_fragment(unit, path, t)))
        })
        .map(|(p, e)| (p.clone(), e.clone()))
        .collect()
}

/// Los enlaces que crea `enable` o quita `disable`, de los de `[Install]` y de lo que hay en
/// `UNIT_DIR` (`entries`, ruta → entrada). `disable` con un enlace a la unidad que su
/// `[Install]` no haría se bloquea: `systemctl disable` lo borraría, y DebTune no sabe quién lo
/// puso (plan de P4-4).
pub fn link_changes(
    action: ServiceAction,
    unit: &Unit,
    expected: &BTreeMap<String, String>,
    entries: &BTreeMap<String, Entry>,
) -> Result<Vec<LinkChange>, String> {
    let mut changes = Vec::new();
    match action {
        ServiceAction::Enable => {
            for (path, target) in expected {
                match entries.get(path) {
                    None => changes.push(LinkChange {
                        create: true,
                        path: path.clone(),
                        target: target.clone(),
                    }),
                    Some(Entry::Link(t)) if named(unit, path) && to_fragment(unit, path, t) => {}
                    Some(_) => {
                        return Err(format!(
                            "{path} exists and is not a link to {}",
                            unit.fragment_path
                        ));
                    }
                }
            }
        }
        ServiceAction::Disable => {
            let mut foreign = Vec::new();
            for (path, entry) in entries {
                let Entry::Link(target) = entry else {
                    continue;
                };
                if !named(unit, path) {
                    continue;
                }
                if !to_fragment(unit, path, target) {
                    return Err(format!(
                        "{path} links to {target}, not to {}",
                        unit.fragment_path
                    ));
                }
                if expected.contains_key(path) {
                    changes.push(LinkChange {
                        create: false,
                        path: path.clone(),
                        target: target.clone(),
                    });
                } else {
                    foreign.push(path.as_str());
                }
            }
            if !foreign.is_empty() {
                return Err(format!(
                    "it has links its [Install] section does not make, which systemctl disable \
                     would also remove: {}",
                    foreign.join(", ")
                ));
            }
        }
        _ => {}
    }
    Ok(changes)
}

/// Lo que se decide al planificar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assessment {
    /// Nada que hacer: ya está como pide la acción.
    pub no_changes: bool,
    /// Por qué no se puede autorizar; vacío si se puede.
    pub blocked: Vec<Block>,
    pub warnings: Vec<String>,
    pub risk: Risk,
    /// Si la acción toca una unidad de acceso: desde la consola hay que escribir su nombre.
    pub access: bool,
}

/// Una causa de bloqueo; `missing` es la unidad que no existe (`MISSING_DEPENDENCY`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub missing: bool,
    pub message: String,
}

impl Block {
    fn new(message: impl Into<String>) -> Self {
        Block {
            missing: false,
            message: message.into(),
        }
    }
}

/// Lo que se juzga de una acción antes de autorizarla.
pub struct Facts<'a> {
    pub action: ServiceAction,
    pub unit: &'a Unit,
    /// El arrastre, o por qué no se pudo calcular.
    pub reach: &'a Result<Reach, String>,
    /// Las unidades leídas del arrastre, por `Id`.
    pub reached: &'a BTreeMap<String, Unit>,
    /// Los enlaces que cambiaría, o por qué no se puede (`enable` y `disable`).
    pub links: &'a Result<Vec<LinkChange>, String>,
    /// Las unidades cargadas con `NeedDaemonReload=yes` (`enable` y `disable`).
    pub pending_reload: &'a [String],
    pub access: &'a Access,
}

/// Lo que se puede autorizar de `facts` (plan de P4-4, «Bloqueos», «no_changes», «Unidades de
/// acceso» y «Clasificación de la sesión»).
pub fn assess(f: &Facts<'_>) -> Assessment {
    let u = f.unit;
    let mut blocked = Vec::new();
    let mut warnings = Vec::new();
    let mut no_changes = false;
    match u.load_state.as_str() {
        "loaded" => {}
        "not-found" => blocked.push(Block {
            missing: true,
            message: format!("{} is not installed", u.id),
        }),
        "masked" => blocked.push(Block::new(format!(
            "{} is masked: DebTune does not unmask units",
            u.id
        ))),
        other => blocked.push(Block::new(format!(
            "systemd did not load {} ({other})",
            u.id
        ))),
    }
    if !blocked.is_empty() {
        return Assessment {
            no_changes,
            blocked,
            warnings,
            risk: low(),
            access: false,
        };
    }
    if u.is_own() {
        blocked.push(Block::new(format!(
            "{} belongs to DebTune: services does not act on it",
            u.id
        )));
    }
    if u.need_daemon_reload {
        blocked.push(Block::new(format!(
            "the unit file of {} changed on disk: run systemctl daemon-reload first",
            u.id
        )));
    }
    let changing = matches!(
        u.active_state.as_str(),
        "activating" | "deactivating" | "reloading" | "refreshing"
    );
    match f.action {
        ServiceAction::Start => {
            if u.active_state == "active" {
                no_changes = true;
            }
            if u.refuse_manual_start || !u.can_start {
                blocked.push(Block::new(format!("{} cannot be started by hand", u.id)));
            }
        }
        ServiceAction::Stop => {
            if !u.running() {
                no_changes = true;
            }
            if u.refuse_manual_stop || !u.can_stop {
                blocked.push(Block::new(format!("{} cannot be stopped by hand", u.id)));
            }
            if !u.triggered_by.is_empty() {
                warnings.push(format!(
                    "{} can start it again: {}",
                    if u.triggered_by.len() == 1 {
                        "its trigger"
                    } else {
                        "its triggers"
                    },
                    u.triggered_by.join(", ")
                ));
            }
        }
        ServiceAction::Restart | ServiceAction::Reload => {
            if !u.running() {
                blocked.push(Block::new(format!(
                    "{} is not running: start it instead",
                    u.id
                )));
            }
            let refused = u.refuse_manual_start || u.refuse_manual_stop || !u.can_start;
            if f.action == ServiceAction::Restart && refused {
                blocked.push(Block::new(format!("{} cannot be restarted by hand", u.id)));
            }
            if f.action == ServiceAction::Reload && !u.can_reload {
                blocked.push(Block::new(format!("{} cannot reload", u.id)));
            }
        }
        ServiceAction::Enable | ServiceAction::Disable => {
            let want = if f.action == ServiceAction::Enable {
                "enabled"
            } else {
                "disabled"
            };
            match u.unit_file_state.as_str() {
                s if s == want => no_changes = true,
                "enabled" | "disabled" => {}
                other => blocked.push(Block::new(format!(
                    "{} is {other}: DebTune only enables or disables units that are enabled or \
                     disabled",
                    u.id
                ))),
            }
            if !no_changes {
                if let Err(why) = f.links {
                    blocked.push(Block::new(why.clone()));
                }
                if !f.pending_reload.is_empty() {
                    blocked.push(Block::new(format!(
                        "systemd's reload would also apply what changed on disk for {}: run \
                         systemctl daemon-reload first",
                        f.pending_reload.join(", ")
                    )));
                }
            }
        }
    }
    let oneshot = u.kind == "oneshot" && !u.remain_after_exit;
    if oneshot && matches!(f.action, ServiceAction::Start | ServiceAction::Restart) && !no_changes {
        blocked.push(Block::new(format!(
            "{} runs once and ends: DebTune cannot check it",
            u.id
        )));
    }
    if changing && !no_changes {
        blocked.push(Block::new(format!(
            "{} is {}: try again when it settles",
            u.id, u.active_state
        )));
    }
    if no_changes {
        return Assessment {
            no_changes,
            blocked,
            warnings,
            risk: low(),
            access: false,
        };
    }
    // Lo que la acción para, reinicia o deshabilita, y si alguna es de acceso o de DebTune.
    let server = match f.access {
        Access::Ssh { server } => Some(server.as_str()),
        _ => None,
    };
    let mut affected: Vec<&Unit> = Vec::new();
    if matches!(
        f.action,
        ServiceAction::Stop | ServiceAction::Restart | ServiceAction::Disable
    ) {
        affected.push(u);
    }
    match f.reach {
        Ok(reach) => {
            // Todo lo vigilado, también lo que no se anuncia porque aún no está cargado.
            let own = reach
                .watch
                .iter()
                .filter(|n| **n != u.id)
                .filter_map(|n| f.reached.get(n))
                .filter(|r| r.is_own());
            for r in own {
                blocked.push(Block::new(format!(
                    "it would also act on {}, which belongs to DebTune",
                    r.id
                )));
            }
            affected.extend(reach.cut.iter().filter_map(|n| f.reached.get(n)));
        }
        Err(why) => blocked.push(Block::new(format!(
            "DebTune cannot tell what else it would stop or start: {why}"
        ))),
    }
    let access_units: Vec<&str> = affected
        .iter()
        .filter(|a| a.is_access(server))
        .map(|a| a.id.as_str())
        .collect();
    match f.access {
        Access::Ssh { .. } if !access_units.is_empty() => blocked.push(Block::new(format!(
            "it would stop, disable or restart {}, which this SSH session may depend on: do it \
             from the local console with sudo debtune services",
            access_units.join(", ")
        ))),
        Access::Inconclusive(why) if !affected.is_empty() => blocked.push(Block::new(format!(
            "{why}, so DebTune does not stop, disable or restart anything from it: run it \
             directly over SSH or from the local console"
        ))),
        _ => {}
    }
    let access = !access_units.is_empty();
    Assessment {
        no_changes,
        blocked,
        warnings,
        risk: if access {
            Risk {
                level: RiskLevel::High,
                reasons: vec![RiskReason::AccessServiceWillChange],
            }
        } else {
            low()
        },
        access,
    }
}

fn low() -> Risk {
    Risk {
        level: RiskLevel::Low,
        reasons: Vec::new(),
    }
}

/// Lo que se vio al aplicar, para `verdict`.
pub struct Observed<'a> {
    pub run: &'a UnitRun,
    /// `systemctl daemon-reload` (`enable` y `disable`).
    pub reload_run: Option<&'a UnitRun>,
    /// `CLOCK_MONOTONIC` en µs justo antes de dar paso a la orden.
    pub sent_at_us: u64,
    pub after: &'a Unit,
    /// La segunda lectura, a los 3 s (`start` y `restart`).
    pub settled: Option<&'a Unit>,
    /// Las unidades del arrastre antes y después, por `Id`: estado y invocación.
    pub reach_before: &'a BTreeMap<String, (String, String)>,
    pub reach_after: &'a BTreeMap<String, (String, String)>,
    /// `enable` y `disable`: los enlaces que se cambiaron, y si quedaron exactamente los del plan.
    pub links_done: &'a [LinkChange],
    pub links_exact: bool,
}

/// Los rechazos de systemd antes de crear ningún job (spike de P4-4, punto 2): con ellos no cambió
/// nada.
const REFUSALS: [&str; 5] = [
    "Operation refused",
    "is destructive",
    "is not applicable",
    "is masked",
    "not found",
];

/// El estado final y su nota (plan de P4-4, «Qué certifica cada verbo» y «Estados finales»).
pub fn verdict(
    action: ServiceAction,
    before: &Unit,
    o: &Observed<'_>,
) -> (TransactionState, String) {
    let after = o.after;
    let t0 = o.sent_at_us;
    if action.links() {
        let state = if action == ServiceAction::Enable {
            "enabled"
        } else {
            "disabled"
        };
        let reloaded = o.reload_run.is_some_and(UnitRun::succeeded);
        if o.links_exact && reloaded && after.unit_file_state == state {
            return (TransactionState::Committed, String::new());
        }
        let why = match o.reload_run {
            // Sin recarga, la orden es el cambio de enlaces que falló.
            None => match o.run {
                UnitRun::Spawn { error } => error.clone(),
                other => describe(other),
            },
            Some(reload) if !reload.succeeded() => {
                format!(
                    "systemctl daemon-reload did not end well: {}",
                    describe(reload)
                )
            }
            Some(_) if !o.links_exact => "the links are not the ones planned".to_owned(),
            Some(_) => format!("systemd says {} is {}", after.id, after.unit_file_state),
        };
        if o.links_done.is_empty() {
            return (
                TransactionState::Failed,
                format!(
                    "no link was changed ({why}): {} is still {}",
                    after.id, after.unit_file_state
                ),
            );
        }
        let undo: Vec<String> = o
            .links_done
            .iter()
            .map(|l| {
                if l.create {
                    format!("rm {}", l.path)
                } else {
                    format!("ln -s {} {}", l.target, l.path)
                }
            })
            .collect();
        return (
            TransactionState::Partial,
            format!(
                "{why}; to undo the links by hand: {}, then systemctl daemon-reload",
                undo.join("; ")
            ),
        );
    }
    let ok = o.run.succeeded();
    let settled_same = o
        .settled
        .is_some_and(|s| s.active_state == "active" && s.invocation_id == after.invocation_id);
    let since_t0 = after.inactive_exit_us >= t0 && after.active_enter_us >= t0;
    let passed = ok
        && match action {
            ServiceAction::Start => after.active_state == "active" && since_t0 && settled_same,
            ServiceAction::Stop => {
                after.active_state == "inactive"
                    && (after.inactive_enter_us >= t0
                        || (after.inactive_enter_us == 0 && after.invocation_id.is_empty()))
            }
            ServiceAction::Restart => {
                after.active_state == "active"
                    && after.invocation_id != before.invocation_id
                    && since_t0
                    && settled_same
            }
            ServiceAction::Reload => {
                after.active_state == "active" && after.invocation_id == before.invocation_id
            }
            ServiceAction::Enable | ServiceAction::Disable => false,
        };
    if passed {
        return (TransactionState::Committed, String::new());
    }
    let main_changed =
        after.active_state != before.active_state || after.invocation_id != before.invocation_id;
    let reach_changed: Vec<&str> = o
        .reach_before
        .iter()
        .filter(|(id, seen)| o.reach_after.get(*id) != Some(*seen))
        .map(|(id, _)| id.as_str())
        .collect();
    let refused = match o.run {
        UnitRun::Exit { code, stderr } => *code != 0 && REFUSALS.iter().any(|r| stderr.contains(r)),
        UnitRun::Spawn { .. } => true,
        _ => false,
    };
    let now = format!(
        "{} is {} ({})",
        after.id,
        after.active_state,
        if after.sub_state.is_empty() {
            "-"
        } else {
            &after.sub_state
        }
    );
    let run = describe(o.run);
    if refused && !main_changed && reach_changed.is_empty() {
        let who = if matches!(o.run, UnitRun::Spawn { .. }) {
            "nothing reached systemd"
        } else {
            "systemd refused it"
        };
        return (
            TransactionState::Failed,
            format!("{who}, nothing was changed: {run}"),
        );
    }
    // Activa desde antes del envío: otro actor la arrancó entre la revalidación y la orden.
    let early = matches!(action, ServiceAction::Start | ServiceAction::Restart)
        && after.running()
        && after.inactive_exit_us != 0
        && after.inactive_exit_us < t0;
    if early {
        return (
            TransactionState::Unverified,
            format!(
                "{now}, but it was already starting or running when the command started: \
                 DebTune cannot tell what its command changed"
            ),
        );
    }
    if main_changed || !reach_changed.is_empty() {
        let also = if reach_changed.is_empty() {
            String::new()
        } else {
            format!("; also changed: {}", reach_changed.join(", "))
        };
        return (
            TransactionState::Partial,
            format!(
                "{run}; {now}{also}: DebTune does not undo it, see systemctl status {}",
                after.id
            ),
        );
    }
    (
        TransactionState::Unverified,
        format!(
            "{run}; {now}: nothing shows what changed, see systemctl status {}",
            after.id
        ),
    )
}

/// Una línea sobre cómo acabó una orden.
pub fn describe(run: &UnitRun) -> String {
    match run {
        UnitRun::Spawn { error } => format!("systemctl did not run ({error})"),
        UnitRun::Exit { code: 0, .. } => "systemctl ended well".to_owned(),
        UnitRun::Exit { code, stderr } if stderr.is_empty() => format!("systemctl exited {code}"),
        UnitRun::Exit { code, stderr } => format!("systemctl exited {code}: {stderr}"),
        UnitRun::Signal { signal } => format!("systemctl was killed by signal {signal}"),
        UnitRun::Deadline => "systemctl did not end in time".to_owned(),
    }
}

#[cfg(test)]
mod tests;
