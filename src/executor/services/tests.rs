use std::collections::{BTreeMap, BTreeSet};

use super::*;

/// Una unidad cargada, en marcha o parada, con sus relaciones.
fn unit(id: &str, active: &str, rel: &[(&str, &[&str])]) -> Unit {
    let mut u = Unit {
        id: id.to_owned(),
        names: vec![id.to_owned()],
        load_state: "loaded".to_owned(),
        active_state: active.to_owned(),
        sub_state: if active == "active" {
            "running"
        } else {
            "dead"
        }
        .to_owned(),
        unit_file_state: "disabled".to_owned(),
        kind: "simple".to_owned(),
        can_start: true,
        can_stop: true,
        can_reload: true,
        fragment_path: format!("/usr/lib/systemd/system/{id}"),
        invocation_id: if active == "active" {
            "i0".to_owned()
        } else {
            String::new()
        },
        ..Unit::default()
    };
    for (edge, names) in rel {
        u.relations.insert(
            (*edge).to_owned(),
            names.iter().map(|n| (*n).to_owned()).collect(),
        );
    }
    u
}

/// Un grafo de unidades que `reach` lee por nombre, contando las lecturas.
struct Fake {
    units: BTreeMap<String, Unit>,
    reads: usize,
}

impl Fake {
    fn new(units: Vec<Unit>) -> Self {
        Fake {
            units: units.into_iter().map(|u| (u.id.clone(), u)).collect(),
            reads: 0,
        }
    }

    fn reach(&mut self, action: ServiceAction, id: &str) -> Result<Reach, String> {
        let me = self.units[id].clone();
        let units = self.units.clone();
        let reads = &mut self.reads;
        let mut read = |names: &[String]| -> Result<Vec<Unit>, String> {
            *reads += 1;
            names
                .iter()
                .map(|n| units.get(n).cloned().ok_or_else(|| format!("no unit {n}")))
                .collect()
        };
        reach(action, &me, &mut read)
    }
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

#[test]
fn systemctl_show_blocks_are_read_with_their_relations_and_marks() {
    let text = "Id=ssh.service\nNames=ssh.service sshd.service\nLoadState=loaded\n\
                ActiveState=active\nSubState=running\nResult=success\nUnitFileState=enabled\n\
                Type=notify\nRemainAfterExit=no\nInvocationID=c129\nCanReload=yes\n\
                CanStart=yes\nCanStop=yes\nRefuseManualStart=no\nRefuseManualStop=no\n\
                TriggeredBy=\nNeedDaemonReload=no\nFragmentPath=/usr/lib/systemd/system/ssh.service\n\
                DropInPaths=\nInactiveExitTimestampMonotonic=284172230000\n\
                ActiveEnterTimestampMonotonic=284172268850\nInactiveEnterTimestampMonotonic=0\n\
                RequiredBy=\nConflicts=shutdown.target\n\
                BindsTo=\"dev-disk-by\\\\x2dlabel-r.device\"\n\n\
                Id=nope.service\nNames=nope.service\nLoadState=not-found\nActiveState=inactive\n";
    let units = parse_units(text).unwrap();
    assert_eq!(units.len(), 2);
    let ssh = &units[0];
    assert_eq!(ssh.names, ["ssh.service", "sshd.service"]);
    assert_eq!(ssh.kind, "notify");
    assert!(ssh.can_reload && !ssh.remain_after_exit && !ssh.need_daemon_reload);
    assert_eq!(ssh.active_enter_us, 284_172_268_850);
    assert_eq!(ssh.inactive_enter_us, 0);
    assert_eq!(ssh.related("Conflicts"), ["shutdown.target"]);
    assert_eq!(
        ssh.related("BindsTo"),
        ["dev-disk-by\\x2dlabel-r.device"],
        "systemctl quotes the names with a backslash"
    );
    assert!(ssh.related("RequiredBy").is_empty());
    assert_eq!(units[1].load_state, "not-found");
    assert!(
        parse_units("LoadState=loaded\n").is_err(),
        "a block without Id"
    );
    assert!(parse_units("Id=a.service\nActiveEnterTimestampMonotonic=x\n").is_err());
    assert!(parse_units("Id=a.service\nWants=\"b\\x2dc.service\n").is_err());
}

#[test]
fn unit_names_are_services_with_systemd_syntax() {
    assert_eq!(unit_name("cups").unwrap(), "cups.service");
    assert_eq!(unit_name("getty@tty1").unwrap(), "getty@tty1.service");
    assert_eq!(unit_name("-.service").unwrap(), "-.service");
    assert_eq!(unit_name("php8.4-fpm").unwrap(), "php8.4-fpm.service");
    assert_eq!(unit_name("a.b.service").unwrap(), "a.b.service");
    assert!(
        unit_name("ssh.socket")
            .unwrap_err()
            .contains(".service units only")
    );
    assert!(
        unit_name("getty@.service")
            .unwrap_err()
            .contains("template")
    );
    assert!(unit_name("a b").is_err());
    assert!(unit_name("@x.service").is_err());
    assert!(unit_name(&"a".repeat(300)).is_err());
}

#[test]
fn access_units_are_matched_by_every_name_and_the_session_server() {
    let mut ssh = unit("ssh.service", "active", &[]);
    ssh.names.push("sshd.service".to_owned());
    assert!(ssh.is_access(None));
    let mut alias_only = unit("openssh.service", "active", &[]);
    alias_only.names.push("ssh.service".to_owned());
    assert!(alias_only.is_access(None), "an alias in the list counts");
    assert!(unit("sshd@3-10.0.3.15:22-10.0.3.2:5555.service", "active", &[]).is_access(None));
    assert!(unit("wpa_supplicant@wlan0.service", "active", &[]).is_access(None));
    let dropbear = unit("dropbear.service", "active", &[]);
    assert!(!dropbear.is_access(None));
    assert!(dropbear.is_access(Some("dropbear.service")));
    assert!(!unit("cups.service", "active", &[]).is_access(None));
    assert!(unit("debtune-recover.service", "inactive", &[]).is_own());
}

#[test]
fn sessions_are_classified_and_tunnels_only_count_over_ssh() {
    assert_eq!(classify(&SessionFacts::Console), Access::Console);
    let ssh = |server: Option<&str>, known: bool, tunnels: &[&str]| SessionFacts::Ssh {
        server: server.map(str::to_owned),
        known_interface: known,
        tunnels: tunnels.iter().map(|t| (*t).to_owned()).collect(),
    };
    assert_eq!(
        classify(&ssh(Some("ssh.service"), true, &[])),
        Access::Ssh {
            server: "ssh.service".to_owned()
        }
    );
    for facts in [
        ssh(None, true, &[]),
        ssh(Some("ssh.service"), false, &[]),
        ssh(Some("ssh.service"), true, &["wg0"]),
        SessionFacts::Unknown("tmux".to_owned()),
    ] {
        assert!(
            matches!(classify(&facts), Access::Inconclusive(_)),
            "{facts:?}"
        );
    }
    let Access::Inconclusive(why) = classify(&ssh(Some("ssh.service"), true, &["wg0", "tun0"]))
    else {
        panic!()
    };
    assert!(why.contains("wg0, tun0"), "{why}");
}

/// Spike de P4-4, punto 4: `ok` con sus dependientes por cada relación de parada.
fn stop_graph() -> Fake {
    Fake::new(vec![
        unit(
            "ok.service",
            "active",
            &[
                ("RequiredBy", &["req.service", "idle.service"]),
                ("BoundBy", &["bind.service"]),
                ("ConsistsOf", &["part.service"]),
                ("PropagatesStopTo", &["prop.service"]),
            ],
        ),
        unit(
            "req.service",
            "active",
            &[("BoundBy", &["deep.service"]), ("Wants", &["side.service"])],
        ),
        unit("side.service", "inactive", &[]),
        unit("deep.service", "active", &[]),
        unit(
            "idle.service",
            "inactive",
            &[("RequiredBy", &["never.service"])],
        ),
        unit("never.service", "active", &[]),
        unit("bind.service", "active", &[]),
        unit("part.service", "active", &[]),
        unit("prop.service", "active", &[("Wants", &["quiet.service"])]),
        unit("quiet.service", "inactive", &[]),
    ])
}

#[test]
fn stop_and_restart_reach_every_running_dependent_transitively() {
    let mut g = stop_graph();
    let r = g.reach(ServiceAction::Stop, "ok.service").unwrap();
    assert_eq!(
        r.cut,
        set(&[
            "bind.service",
            "deep.service",
            "part.service",
            "prop.service",
            "req.service"
        ]),
        "a stopped dependent does not carry the stop further"
    );
    assert!(r.starts.is_empty());
    assert!(r.watch.contains("ok.service") && r.watch.contains("deep.service"));
    let r = g.reach(ServiceAction::Restart, "ok.service").unwrap();
    assert!(r.cut.contains("prop.service"));
    // `req` se reinicia con ella y arranca lo que quiere; `prop` solo se para
    // (`systemctl restart -T`, systemd 257; spike de P4-4, punto 4).
    assert_eq!(r.starts, set(&["side.service"]));
}

#[test]
fn start_follows_its_dependencies_forward_and_stops_what_they_conflict_with() {
    // `app` no conflictúa con nada, pero arrastra `helper`, que conflictúa con `ssh`. `db` ya está
    // activa: systemd suelta su job y no arranca `disk` (`systemctl start -T`, systemd 257).
    let mut g = Fake::new(vec![
        unit(
            "app.service",
            "inactive",
            &[("Wants", &["helper.service", "db.service"])],
        ),
        unit(
            "helper.service",
            "inactive",
            &[
                ("Conflicts", &["ssh.service", "shutdown.target"]),
                ("Requires", &["lib.service"]),
            ],
        ),
        unit("lib.service", "inactive", &[]),
        unit("db.service", "active", &[("Requires", &["disk.service"])]),
        unit("disk.service", "inactive", &[]),
        unit(
            "ssh.service",
            "active",
            &[("RequiredBy", &["tunnel.service"])],
        ),
        unit("tunnel.service", "active", &[]),
        unit("shutdown.target", "inactive", &[]),
    ]);
    let r = g.reach(ServiceAction::Start, "app.service").unwrap();
    assert_eq!(r.starts, set(&["helper.service", "lib.service"]));
    assert_eq!(r.cut, set(&["ssh.service", "tunnel.service"]));
    let r = g.reach(ServiceAction::Restart, "db.service").unwrap();
    assert_eq!(
        r.starts,
        set(&["disk.service"]),
        "a restart pulls in what it needs"
    );
}

#[test]
fn units_that_are_not_loaded_get_no_start_job() {
    // `nd`: netplan-ovs-cleanup quiere ovsdb-server, que no existe, y systemd 257 no le encola
    // nada (`systemctl start -T`).
    let mut ghost = unit("ghost.service", "inactive", &[]);
    ghost.load_state = "not-found".to_owned();
    let mut masked = unit("masked.service", "inactive", &[]);
    masked.load_state = "masked".to_owned();
    let mut g = Fake::new(vec![
        unit(
            "app.service",
            "inactive",
            &[
                ("Wants", &["ghost.service", "lib.service"]),
                ("OnFailure", &["masked.service"]),
            ],
        ),
        unit("lib.service", "inactive", &[]),
        ghost,
        masked,
    ]);
    let r = g.reach(ServiceAction::Start, "app.service").unwrap();
    assert_eq!(r.starts, set(&["lib.service"]));
    // Sus jobs sí se vigilan: si su fichero aparece, systemd la carga al encolar.
    assert!(r.watch.contains("ghost.service") && r.watch.contains("masked.service"));
}

#[test]
fn an_own_unit_that_is_not_loaded_still_blocks_the_action() {
    // No sale en «Also starts», pero si su fichero aparece, systemd la arrancaría al acabar `ok`.
    let mut own = unit("debtune-alarm.service", "inactive", &[]);
    own.load_state = "not-found".to_owned();
    let ok = unit(
        "ok.service",
        "active",
        &[("OnFailure", &["debtune-alarm.service"])],
    );
    let mut g = Fake::new(vec![ok.clone(), own.clone()]);
    let reach = g.reach(ServiceAction::Restart, "ok.service").unwrap();
    assert!(reach.starts.is_empty());
    let mut case = Case::new(ServiceAction::Restart, ok);
    case.reach = Ok(reach);
    case.reached = BTreeMap::from([(own.id.clone(), own)]);
    assert!(
        case.blocked().contains("belongs to DebTune"),
        "{}",
        case.blocked()
    );
}

#[test]
fn what_ending_would_activate_counts_for_every_verb() {
    let mut g = Fake::new(vec![
        unit(
            "job.service",
            "active",
            &[
                ("OnFailure", &["alarm.service"]),
                ("PropagatesReloadTo", &["side.service"]),
            ],
        ),
        unit(
            "side.service",
            "active",
            &[("OnSuccess", &["note.service"])],
        ),
        unit(
            "alarm.service",
            "inactive",
            &[("ConflictedBy", &["ssh.service"])],
        ),
        unit("note.service", "inactive", &[]),
        unit("ssh.service", "active", &[]),
    ]);
    let r = g.reach(ServiceAction::Reload, "job.service").unwrap();
    assert_eq!(r.reloads, set(&["side.service"]));
    assert_eq!(r.starts, set(&["alarm.service", "note.service"]));
    assert_eq!(r.cut, set(&["ssh.service"]), "a hook's conflict stops ssh");
    let r = g.reach(ServiceAction::Stop, "job.service").unwrap();
    assert!(r.starts.contains("alarm.service") && r.cut.contains("ssh.service"));
}

#[test]
fn a_hook_can_start_again_what_the_action_stops() {
    // `stop a` para `b` (`PartOf=a`) y su `OnSuccess=b` la vuelve a arrancar, con lo que quiere.
    let mut g = Fake::new(vec![
        unit(
            "a.service",
            "active",
            &[
                ("ConsistsOf", &["b.service"]),
                ("OnSuccess", &["b.service"]),
            ],
        ),
        unit("b.service", "active", &[("Wants", &["c.service"])]),
        unit("c.service", "inactive", &[("Conflicts", &["ssh.service"])]),
        unit("ssh.service", "active", &[]),
    ]);
    let r = g.reach(ServiceAction::Stop, "a.service").unwrap();
    assert_eq!(r.starts, set(&["b.service", "c.service"]));
    assert_eq!(r.cut, set(&["b.service", "ssh.service"]));
}

#[test]
fn a_hook_can_start_again_the_unit_that_is_stopped() {
    // `stop a` para `b` (`PartOf=a`), y el `OnSuccess=a` de `b` la arranca otra vez, con lo que quiere.
    let mut g = Fake::new(vec![
        unit(
            "a.service",
            "active",
            &[("ConsistsOf", &["b.service"]), ("Wants", &["c.service"])],
        ),
        unit("b.service", "active", &[("OnSuccess", &["a.service"])]),
        unit("c.service", "inactive", &[("Conflicts", &["ssh.service"])]),
        unit("ssh.service", "active", &[]),
    ]);
    let r = g.reach(ServiceAction::Stop, "a.service").unwrap();
    assert_eq!(r.starts, set(&["c.service"]));
    assert_eq!(r.cut, set(&["b.service", "ssh.service"]));
}

#[test]
fn a_hook_that_isolates_cannot_be_followed() {
    let mut job = unit(
        "job.service",
        "inactive",
        &[("OnFailure", &["rescue.target"])],
    );
    job.on_failure_job_mode = "isolate".to_owned();
    let mut g = Fake::new(vec![job, unit("rescue.target", "inactive", &[])]);
    let err = g.reach(ServiceAction::Start, "job.service").unwrap_err();
    assert!(err.contains("OnFailureJobMode=isolate"), "{err}");
}

#[test]
fn reach_fails_beyond_its_bound_or_when_a_read_fails() {
    let many: Vec<String> = (0..MAX_REACH).map(|i| format!("d{i}.service")).collect();
    let names: Vec<&str> = many.iter().map(String::as_str).collect();
    let mut units = vec![unit("big.service", "active", &[("RequiredBy", &names)])];
    units.extend(names.iter().map(|n| unit(n, "active", &[])));
    let mut g = Fake::new(units);
    let err = g.reach(ServiceAction::Stop, "big.service").unwrap_err();
    assert!(err.contains("more than 256 units"), "{err}");
    let mut g = Fake::new(vec![unit(
        "a.service",
        "active",
        &[("RequiredBy", &["gone.service"])],
    )]);
    assert!(
        g.reach(ServiceAction::Stop, "a.service")
            .unwrap_err()
            .contains("gone.service")
    );
    let mut g = Fake::new(vec![unit("a.service", "disabled", &[])]);
    assert_eq!(
        g.reach(ServiceAction::Enable, "a.service").unwrap().watch,
        set(&["a.service"])
    );
    assert_eq!(g.reads, 0, "enable reads nothing else");
}

#[test]
fn the_install_section_follows_drop_ins_and_resets() {
    let install = install_section(&[
        "[Unit]\nWantedBy=wrong.target\n[Install]\nWantedBy=multi-user.target\nAlias=a.service\n"
            .to_owned(),
        "[Install]\nWantedBy=\nWantedBy=graphical.target\nRequiredBy=x.target\n# Also=b\n"
            .to_owned(),
    ]);
    assert_eq!(install.wanted_by, ["graphical.target"]);
    assert_eq!(install.required_by, ["x.target"]);
    assert_eq!(install.alias, ["a.service"]);
    assert!(install.also.is_empty());
    assert!(!install.continued);
    // Una línea que sigue en la siguiente: DebTune no la interpreta, se bloquea.
    let install = install_section(&["[Install]\nWantedBy=a.target \\\n  b.target\n".to_owned()]);
    let u = unit("ok.service", "inactive", &[]);
    let err = install_links(&u, &install).unwrap_err();
    assert!(err.contains("continues a line"), "{err}");
    // Una cabecera tras una línea que sigue es parte de esa línea para systemd.
    let install = install_section(&[
        "[Unit]\nDescription=ok \\\n[Install]\nWantedBy=multi-user.target\n".to_owned(),
    ]);
    assert!(install.continued);
    // Una continuación fuera de `[Install]` no la toca.
    let install = install_section(&[
        "[Service]\nExecStart=/bin/true \\\n  --x\n[Install]\nWantedBy=multi-user.target\n"
            .to_owned(),
    ]);
    assert!(!install.continued);
    assert_eq!(install.wanted_by, ["multi-user.target"]);
    // Un comentario suelto con `\` al final no sigue en la siguiente (systemd 257).
    let install = install_section(&[
        "[Unit]\n# a \\\n[Install]\n# b \\\nWantedBy=multi-user.target\n".to_owned(),
    ]);
    assert!(!install.continued);
    assert_eq!(install.wanted_by, ["multi-user.target"]);
}

#[test]
fn install_links_are_what_systemctl_enable_makes_or_blocked() {
    let u = unit("ok.service", "inactive", &[]);
    let links = install_links(
        &u,
        &Install {
            wanted_by: vec!["multi-user.target".to_owned()],
            upheld_by: vec!["u.target".to_owned()],
            alias: vec!["okay.service".to_owned()],
            ..Install::default()
        },
    )
    .unwrap();
    assert_eq!(
        links.keys().collect::<Vec<_>>(),
        [
            "/etc/systemd/system/multi-user.target.wants/ok.service",
            "/etc/systemd/system/okay.service",
            "/etc/systemd/system/u.target.upholds/ok.service",
        ]
    );
    assert!(
        links
            .values()
            .all(|t| t == "/usr/lib/systemd/system/ok.service")
    );
    let blocked = |i: Install| install_links(&u, &i).unwrap_err();
    assert!(
        blocked(Install {
            wanted_by: vec!["m.target".to_owned()],
            also: vec!["s.socket".to_owned()],
            ..Install::default()
        })
        .contains("also enables")
    );
    assert!(
        blocked(Install {
            wanted_by: vec!["%i.target".to_owned()],
            ..Install::default()
        })
        .contains("specifiers")
    );
    assert!(blocked(Install::default()).contains("no target"));
}

/// Spike de P4-4, punto 6: `disable` borraría también el enlace puesto a mano.
#[test]
fn disable_refuses_links_its_install_section_does_not_make() {
    let mut u = unit("ok.service", "active", &[]);
    u.fragment_path = "/etc/systemd/system/ok.service".to_owned();
    let wants = "/etc/systemd/system/multi-user.target.wants/ok.service";
    let manual = "/etc/systemd/system/graphical.target.wants/ok.service";
    let expected = BTreeMap::from([(wants.to_owned(), u.fragment_path.clone())]);
    let link = Entry::Link(u.fragment_path.clone());
    let mut entries = BTreeMap::from([
        (wants.to_owned(), link.clone()),
        (
            "/etc/systemd/system/multi-user.target.wants/other.service".to_owned(),
            Entry::Link("/usr/lib/systemd/system/other.service".to_owned()),
        ),
    ]);
    assert_eq!(
        link_changes(ServiceAction::Disable, &u, &expected, &entries).unwrap(),
        [LinkChange {
            create: false,
            path: wants.to_owned(),
            target: u.fragment_path.clone(),
        }]
    );
    entries.insert(manual.to_owned(), link);
    let err = link_changes(ServiceAction::Disable, &u, &expected, &entries).unwrap_err();
    assert!(err.contains(manual), "{err}");
    // `enable`: lo que falta se crea, lo que ya está se deja, y otra cosa en la ruta lo bloquea.
    entries.remove(wants);
    let created = link_changes(ServiceAction::Enable, &u, &expected, &entries).unwrap();
    assert!(created[0].create && created[0].path == wants);
    entries.insert(wants.to_owned(), Entry::Other);
    assert!(link_changes(ServiceAction::Enable, &u, &expected, &entries).is_err());
}

#[test]
fn links_named_like_the_unit_count_only_if_they_point_to_its_file() {
    let u = unit("ok.service", "active", &[]);
    let wants = "/etc/systemd/system/multi-user.target.wants/ok.service";
    let expected = BTreeMap::from([(wants.to_owned(), u.fragment_path.clone())]);
    // El de antes de fusionar `/usr` es el mismo fichero.
    let old = BTreeMap::from([(
        wants.to_owned(),
        Entry::Link("/lib/systemd/system/ok.service".to_owned()),
    )]);
    let removed = link_changes(ServiceAction::Disable, &u, &expected, &old).unwrap();
    assert_eq!(removed[0].target, "/lib/systemd/system/ok.service");
    // Otro fichero con el mismo nombre no se quita ni se da por bueno.
    let other = BTreeMap::from([(
        wants.to_owned(),
        Entry::Link("/opt/other/ok.service".to_owned()),
    )]);
    let err = link_changes(ServiceAction::Disable, &u, &expected, &other).unwrap_err();
    assert!(err.contains("links to /opt/other/ok.service"), "{err}");
    assert!(link_changes(ServiceAction::Enable, &u, &expected, &other).is_err());
    // Un destino relativo se lee desde el directorio del enlace.
    let mut local = unit("ok.service", "active", &[]);
    local.fragment_path = "/etc/systemd/system/ok.service".to_owned();
    let relative = BTreeMap::from([
        (wants.to_owned(), Entry::Link("../ok.service".to_owned())),
        (
            "/etc/systemd/system/okay.service".to_owned(),
            Entry::Link("ok.service".to_owned()),
        ),
        (
            "/etc/systemd/system/multi-user.target.wants/.ok.service.debtune-debtune".to_owned(),
            Entry::Link(local.fragment_path.clone()),
        ),
        (
            "/etc/systemd/system/.hidden.service".to_owned(),
            Entry::Link(local.fragment_path.clone()),
        ),
    ]);
    let expected = BTreeMap::from([(wants.to_owned(), local.fragment_path.clone())]);
    let removed = link_changes(ServiceAction::Disable, &local, &expected, &relative).unwrap();
    assert_eq!(removed.len(), 1);
    // Los de la unidad: el alias relativo y el oculto cuentan; el temporal de DebTune no.
    assert_eq!(
        unit_links(&local, &relative).keys().collect::<Vec<_>>(),
        [
            "/etc/systemd/system/.hidden.service",
            "/etc/systemd/system/multi-user.target.wants/ok.service",
            "/etc/systemd/system/okay.service"
        ]
    );
}

struct Case {
    action: ServiceAction,
    unit: Unit,
    reach: Result<Reach, String>,
    reached: BTreeMap<String, Unit>,
    links: Result<Vec<LinkChange>, String>,
    pending: Vec<String>,
    access: Access,
}

impl Case {
    fn new(action: ServiceAction, unit: Unit) -> Self {
        Case {
            action,
            unit,
            reach: Ok(Reach::default()),
            reached: BTreeMap::new(),
            links: Ok(Vec::new()),
            pending: Vec::new(),
            access: Access::Ssh {
                server: "ssh.service".to_owned(),
            },
        }
    }

    fn assess(&self) -> Assessment {
        assess(&Facts {
            action: self.action,
            unit: &self.unit,
            reach: &self.reach,
            reached: &self.reached,
            links: &self.links,
            pending_reload: &self.pending,
            access: &self.access,
        })
    }

    fn blocked(&self) -> String {
        let a = self.assess();
        assert!(!a.blocked.is_empty(), "not blocked: {a:?}");
        a.blocked
            .iter()
            .map(|b| b.message.as_str())
            .collect::<Vec<_>>()
            .join(" | ")
    }
}

#[test]
fn plans_with_nothing_to_do_are_no_changes() {
    let active = unit("cups.service", "active", &[]);
    let inactive = unit("cups.service", "inactive", &[]);
    assert!(
        Case::new(ServiceAction::Start, active.clone())
            .assess()
            .no_changes
    );
    assert!(
        Case::new(ServiceAction::Stop, inactive.clone())
            .assess()
            .no_changes
    );
    let mut failed = inactive.clone();
    failed.active_state = "failed".to_owned();
    assert!(Case::new(ServiceAction::Stop, failed).assess().no_changes);
    let mut enabled = active;
    enabled.unit_file_state = "enabled".to_owned();
    assert!(
        Case::new(ServiceAction::Enable, enabled)
            .assess()
            .no_changes
    );
    assert!(
        Case::new(ServiceAction::Disable, inactive)
            .assess()
            .no_changes
    );
}

#[test]
fn each_block_says_why() {
    let base = unit("cups.service", "active", &[]);
    let with = |f: &dyn Fn(&mut Unit)| {
        let mut u = base.clone();
        f(&mut u);
        u
    };
    let missing = Case::new(
        ServiceAction::Start,
        with(&|u| {
            u.load_state = "not-found".to_owned();
            u.active_state = "inactive".to_owned();
        }),
    )
    .assess();
    assert!(missing.blocked[0].missing, "MISSING_DEPENDENCY");
    let cases: Vec<(Case, &str)> = vec![
        (
            Case::new(
                ServiceAction::Stop,
                with(&|u| u.load_state = "masked".to_owned()),
            ),
            "masked",
        ),
        (
            Case::new(
                ServiceAction::Stop,
                unit("debtune-recover.service", "active", &[]),
            ),
            "belongs to DebTune",
        ),
        (
            Case::new(ServiceAction::Stop, with(&|u| u.need_daemon_reload = true)),
            "daemon-reload",
        ),
        (
            Case::new(ServiceAction::Stop, with(&|u| u.refuse_manual_stop = true)),
            "cannot be stopped by hand",
        ),
        (
            Case::new(
                ServiceAction::Restart,
                with(&|u| u.active_state = "inactive".to_owned()),
            ),
            "start it instead",
        ),
        (
            Case::new(ServiceAction::Reload, with(&|u| u.can_reload = false)),
            "cannot reload",
        ),
        (
            Case::new(
                ServiceAction::Start,
                with(&|u| {
                    u.active_state = "inactive".to_owned();
                    u.kind = "oneshot".to_owned();
                }),
            ),
            "runs once",
        ),
        (
            Case::new(
                ServiceAction::Enable,
                with(&|u| u.unit_file_state = "static".to_owned()),
            ),
            "is static",
        ),
        (
            Case::new(
                ServiceAction::Start,
                with(&|u| u.active_state = "activating".to_owned()),
            ),
            "settles",
        ),
    ];
    for (case, want) in cases {
        let got = case.blocked();
        assert!(got.contains(want), "{want}: {got}");
    }
    let mut pending = Case::new(ServiceAction::Enable, base.clone());
    pending.pending = vec!["x.service".to_owned()];
    assert!(pending.blocked().contains("x.service"));
    let mut links = Case::new(
        ServiceAction::Disable,
        with(&|u| u.unit_file_state = "enabled".to_owned()),
    );
    links.links = Err("it has links its [Install] section does not make".to_owned());
    assert!(links.blocked().contains("does not make"));
    let mut unknown = Case::new(ServiceAction::Stop, base.clone());
    unknown.reach = Err("no unit gone.service".to_owned());
    assert!(unknown.blocked().contains("cannot tell what else"));
    // Un `oneshot` con `RemainAfterExit` sí se comprueba.
    let rae = with(&|u| {
        u.active_state = "inactive".to_owned();
        u.kind = "oneshot".to_owned();
        u.remain_after_exit = true;
    });
    assert!(
        Case::new(ServiceAction::Start, rae)
            .assess()
            .blocked
            .is_empty()
    );
}

#[test]
fn access_units_are_blocked_over_ssh_and_high_risk_from_the_console() {
    let ssh = unit("ssh.service", "active", &[]);
    for action in [ServiceAction::Stop, ServiceAction::Restart] {
        assert!(
            Case::new(action, ssh.clone())
                .blocked()
                .contains("local console")
        );
    }
    let mut enabled = ssh.clone();
    enabled.unit_file_state = "enabled".to_owned();
    assert!(
        Case::new(ServiceAction::Disable, enabled.clone())
            .blocked()
            .contains("local console"),
        "disable counts though it stops nothing"
    );
    for action in [ServiceAction::Reload, ServiceAction::Enable] {
        let mut c = Case::new(
            action,
            if action == ServiceAction::Enable {
                let mut u = ssh.clone();
                u.unit_file_state = "disabled".to_owned();
                u
            } else {
                ssh.clone()
            },
        );
        c.access = Access::Ssh {
            server: "ssh.service".to_owned(),
        };
        assert!(c.assess().blocked.is_empty(), "{action}");
    }
    // Lo que se para por arrastre cuenta igual.
    let mut dragged = Case::new(ServiceAction::Stop, unit("ok.service", "active", &[]));
    dragged.reach = Ok(Reach {
        cut: set(&["ssh.service"]),
        ..Reach::default()
    });
    dragged.reached = BTreeMap::from([("ssh.service".to_owned(), ssh.clone())]);
    assert!(dragged.blocked().contains("ssh.service"));
    // La unidad del servidor de la sesión, aunque no esté en la lista.
    let mut dropbear = Case::new(ServiceAction::Stop, unit("dropbear.service", "active", &[]));
    dropbear.access = Access::Ssh {
        server: "dropbear.service".to_owned(),
    };
    assert!(dropbear.blocked().contains("dropbear.service"));
    // Desde la consola: se permite, con riesgo alto y el nombre escrito.
    let mut console = Case::new(ServiceAction::Stop, ssh);
    console.access = Access::Console;
    let a = console.assess();
    assert!(a.blocked.is_empty() && a.access, "{a:?}");
    assert_eq!(a.risk.level, RiskLevel::High);
    assert_eq!(a.risk.reasons, [RiskReason::AccessServiceWillChange]);
    dragged.access = Access::Console;
    assert!(dragged.assess().access);
}

#[test]
fn an_inconclusive_session_blocks_whatever_stops_disables_or_restarts() {
    let inconclusive = Access::Inconclusive("tunnel interfaces are up (wg0)".to_owned());
    let mut stop = Case::new(ServiceAction::Stop, unit("cups.service", "active", &[]));
    stop.access = inconclusive.clone();
    assert!(stop.blocked().contains("wg0"));
    let mut start = Case::new(ServiceAction::Start, unit("cups.service", "inactive", &[]));
    start.access = inconclusive.clone();
    assert!(
        start.assess().blocked.is_empty(),
        "a start that stops nothing"
    );
    start.reach = Ok(Reach {
        cut: set(&["other.service"]),
        ..Reach::default()
    });
    start.reached = BTreeMap::from([(
        "other.service".to_owned(),
        unit("other.service", "active", &[]),
    )]);
    assert!(
        start.blocked().contains("directly over SSH"),
        "a start that stops something"
    );
}

#[test]
fn stopping_a_triggered_unit_warns() {
    let mut u = unit("dt-svc-sock.service", "active", &[]);
    u.triggered_by = vec!["dt-svc-sock.socket".to_owned()];
    let a = Case::new(ServiceAction::Stop, u).assess();
    assert!(a.blocked.is_empty());
    assert!(
        a.warnings[0].contains("dt-svc-sock.socket"),
        "{:?}",
        a.warnings
    );
}

const T0: u64 = 1_000_000;

fn ran(code: i32, stderr: &str) -> UnitRun {
    UnitRun::Exit {
        code,
        stderr: stderr.to_owned(),
    }
}

struct Seen {
    run: UnitRun,
    reload_run: Option<UnitRun>,
    after: Unit,
    settled: Option<Unit>,
    reach_before: BTreeMap<String, (String, String)>,
    reach_after: BTreeMap<String, (String, String)>,
    links_done: Vec<LinkChange>,
    links_exact: bool,
}

impl Seen {
    fn new(after: Unit) -> Self {
        Seen {
            run: ran(0, ""),
            reload_run: None,
            settled: Some(after.clone()),
            after,
            reach_before: BTreeMap::new(),
            reach_after: BTreeMap::new(),
            links_done: Vec::new(),
            links_exact: false,
        }
    }

    fn verdict(&self, action: ServiceAction, before: &Unit) -> (TransactionState, String) {
        verdict(
            action,
            before,
            &Observed {
                run: &self.run,
                reload_run: self.reload_run.as_ref(),
                sent_at_us: T0,
                after: &self.after,
                settled: self.settled.as_ref(),
                reach_before: &self.reach_before,
                reach_after: &self.reach_after,
                links_done: &self.links_done,
                links_exact: self.links_exact,
            },
        )
    }
}

fn started(invocation: &str, exit_us: u64) -> Unit {
    let mut u = unit("ok.service", "active", &[]);
    u.invocation_id = invocation.to_owned();
    u.inactive_exit_us = exit_us;
    u.active_enter_us = exit_us + 10;
    u
}

#[test]
fn start_is_committed_only_for_an_activation_after_the_command_that_stays() {
    let before = unit("ok.service", "inactive", &[]);
    let ok = Seen::new(started("i1", T0 + 5));
    assert_eq!(
        ok.verdict(ServiceAction::Start, &before).0,
        TransactionState::Committed
    );
    // Spike, punto 2: `Type=simple` que muere al arrancar: exit 0 y `active`, y a los 3 s `failed`.
    let mut dies = Seen::new(started("i1", T0 + 5));
    let mut failed = started("i1", T0 + 5);
    failed.active_state = "failed".to_owned();
    dies.settled = Some(failed);
    assert_eq!(
        dies.verdict(ServiceAction::Start, &before).0,
        TransactionState::Partial
    );
    // Un bucle de `Restart=`: otra invocación a los 3 s.
    let mut loops = Seen::new(started("i1", T0 + 5));
    loops.settled = Some(started("i2", T0 + 900));
    assert_eq!(
        loops.verdict(ServiceAction::Start, &before).0,
        TransactionState::Partial
    );
    // Otro actor la arrancó entre la revalidación y la orden.
    let early = Seen::new(started("i1", T0 - 5));
    let (state, note) = early.verdict(ServiceAction::Start, &before);
    assert_eq!(state, TransactionState::Unverified);
    assert!(note.contains("already starting"), "{note}");
}

#[test]
fn failed_needs_a_refusal_before_any_job_and_no_change() {
    let before = unit("ok.service", "active", &[]);
    let mut refused = Seen::new(before.clone());
    refused.run = ran(
        4,
        "Failed to stop ok.service: Operation refused, unit ok.service may be requested by dependency only",
    );
    assert_eq!(
        refused.verdict(ServiceAction::Stop, &before).0,
        TransactionState::Failed
    );
    // Un dependiente cambió: aunque systemd dijera que no, algo cambió.
    refused.reach_before = BTreeMap::from([(
        "dep.service".to_owned(),
        ("inactive".to_owned(), String::new()),
    )]);
    refused.reach_after = BTreeMap::from([(
        "dep.service".to_owned(),
        ("active".to_owned(), "i9".to_owned()),
    )]);
    let (state, note) = refused.verdict(ServiceAction::Stop, &before);
    assert_eq!(state, TransactionState::Partial);
    assert!(note.contains("dep.service"), "{note}");
    // Un exit que no es un rechazo, sin cambio observado: no hay pruebas.
    let mut odd = Seen::new(before.clone());
    odd.run = ran(1, "Job failed");
    assert_eq!(
        odd.verdict(ServiceAction::Stop, &before).0,
        TransactionState::Unverified
    );
    let mut late = Seen::new(before.clone());
    late.run = UnitRun::Deadline;
    assert_eq!(
        late.verdict(ServiceAction::Stop, &before).0,
        TransactionState::Unverified
    );
    let mut spawn = Seen::new(before.clone());
    spawn.run = UnitRun::Spawn {
        error: "ENOENT".to_owned(),
    };
    let (state, note) = spawn.verdict(ServiceAction::Stop, &before);
    assert_eq!(state, TransactionState::Failed);
    assert!(note.starts_with("nothing reached systemd"), "{note}");
    assert!(
        refused_note(&before).starts_with("systemd refused it"),
        "a refusal says so"
    );
}

fn refused_note(before: &Unit) -> String {
    let mut seen = Seen::new(before.clone());
    seen.run = ran(4, "Operation refused");
    seen.verdict(ServiceAction::Stop, before).1
}

#[test]
fn stop_restart_and_reload_check_what_they_promise() {
    let before = started("i1", 10);
    // Parada y descarga: marcas a 0 e invocación vacía (spike, punto 8).
    let gone = unit("ok.service", "inactive", &[]);
    assert_eq!(
        Seen::new(gone).verdict(ServiceAction::Stop, &before).0,
        TransactionState::Committed
    );
    let mut kept = unit("ok.service", "inactive", &[]);
    kept.invocation_id = "i1".to_owned();
    kept.inactive_enter_us = T0 + 3;
    assert_eq!(
        Seen::new(kept.clone())
            .verdict(ServiceAction::Stop, &before)
            .0,
        TransactionState::Committed
    );
    // Parada, pero `failed`: no es la parada que se certifica.
    kept.active_state = "failed".to_owned();
    assert_eq!(
        Seen::new(kept).verdict(ServiceAction::Stop, &before).0,
        TransactionState::Partial
    );
    // Su socket la arrancó otra vez: otra invocación.
    let again = Seen::new(started("i2", T0 + 50));
    assert_eq!(
        again.verdict(ServiceAction::Stop, &before).0,
        TransactionState::Partial
    );
    let restarted = Seen::new(started("i2", T0 + 5));
    assert_eq!(
        restarted.verdict(ServiceAction::Restart, &before).0,
        TransactionState::Committed
    );
    let same = Seen::new(before.clone());
    assert_eq!(
        same.verdict(ServiceAction::Restart, &before).0,
        TransactionState::Unverified
    );
    assert_eq!(
        same.verdict(ServiceAction::Reload, &before).0,
        TransactionState::Committed
    );
    let mut bad_reload = Seen::new(before.clone());
    bad_reload.run = ran(1, "Job for ok.service failed");
    let mut down = before.clone();
    down.active_state = "failed".to_owned();
    bad_reload.after = down;
    assert_eq!(
        bad_reload.verdict(ServiceAction::Reload, &before).0,
        TransactionState::Partial
    );
}

#[test]
fn links_are_committed_only_exact_and_reloaded() {
    let before = unit("ok.service", "inactive", &[]);
    let mut enabled = before.clone();
    enabled.unit_file_state = "enabled".to_owned();
    let link = LinkChange {
        create: true,
        path: "/etc/systemd/system/multi-user.target.wants/ok.service".to_owned(),
        target: "/usr/lib/systemd/system/ok.service".to_owned(),
    };
    let mut done = Seen::new(enabled);
    done.links_done = vec![link.clone()];
    done.links_exact = true;
    done.reload_run = Some(ran(0, ""));
    assert_eq!(
        done.verdict(ServiceAction::Enable, &before).0,
        TransactionState::Committed
    );
    done.reload_run = Some(ran(1, "Failed to reload daemon"));
    let (state, note) = done.verdict(ServiceAction::Enable, &before);
    assert_eq!(state, TransactionState::Partial);
    assert!(note.contains(&format!("rm {}", link.path)), "{note}");
    done.reload_run = Some(ran(0, ""));
    done.links_exact = false;
    assert_eq!(
        done.verdict(ServiceAction::Enable, &before).0,
        TransactionState::Partial
    );
    let nothing = Seen::new(before.clone());
    assert_eq!(
        nothing.verdict(ServiceAction::Enable, &before).0,
        TransactionState::Failed
    );
}
