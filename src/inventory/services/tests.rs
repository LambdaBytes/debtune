use std::cell::RefCell;
use std::fs;

use super::{ServiceUnit, Services, services};
use crate::fsops::tests::TempRoot;
use crate::inventory::{BusProperty, LiveKernel, Sources, Tools, Warnings};

/// Las respuestas de `systemctl list-units`, `list-unit-files` y `show`, y los nombres que se le
/// pasaron a las dos últimas; el resto no se pregunta.
struct Systemd {
    listed: Result<&'static str, &'static str>,
    files: Result<&'static str, &'static str>,
    shown: Result<&'static str, &'static str>,
    asked_files: RefCell<Option<Vec<String>>>,
    asked_shown: RefCell<Option<Vec<String>>>,
}

fn systemd(listed: &'static str, files: &'static str, shown: &'static str) -> Systemd {
    Systemd {
        listed: Ok(listed),
        files: Ok(files),
        shown: Ok(shown),
        asked_files: RefCell::new(None),
        asked_shown: RefCell::new(None),
    }
}

impl Tools for Systemd {
    fn unit_active(&self, unit: &str) -> Result<bool, String> {
        panic!("unexpected systemctl is-active {unit}")
    }
    fn networkctl_list(&self) -> Result<String, String> {
        panic!("unexpected networkctl")
    }
    fn nmcli_devices(&self) -> Result<String, String> {
        panic!("unexpected nmcli")
    }
    fn nmcli_connections(&self) -> Result<String, String> {
        panic!("unexpected nmcli")
    }
    fn ip_addresses(&self) -> Result<String, String> {
        panic!("unexpected ip")
    }
    fn ip_routes(&self) -> Result<String, String> {
        panic!("unexpected ip")
    }
    fn bus_property(&self, _property: BusProperty) -> Result<String, String> {
        panic!("unexpected busctl")
    }
    fn recovery_problem(&self) -> Option<String> {
        None
    }
    fn service_units(&self) -> Result<String, String> {
        self.listed.map(str::to_owned).map_err(str::to_owned)
    }
    fn unit_files(&self, units: &[&str]) -> Result<String, String> {
        let asked = units.iter().map(|u| (*u).to_owned()).collect();
        assert!(self.asked_files.replace(Some(asked)).is_none());
        self.files.map(str::to_owned).map_err(str::to_owned)
    }
    fn unit_properties(&self, units: &[&str]) -> Result<String, String> {
        let asked = units.iter().map(|u| (*u).to_owned()).collect();
        assert!(self.asked_shown.replace(Some(asked)).is_none());
        self.shown.map(str::to_owned).map_err(str::to_owned)
    }
}

fn read(tools: &Systemd, running: bool) -> (Option<Services>, Vec<String>) {
    let root = TempRoot::new("services");
    if running {
        fs::create_dir_all(root.abs("run/systemd/system")).unwrap();
    }
    let sources = Sources::new(root.path(), &LiveKernel).with_tools(tools);
    let mut w = Warnings::default();
    let got = services(&sources, &mut w);
    (got, w.0)
}

fn unit(id: &str, load: &str, active: &str, sub: &str, file: Option<&str>) -> ServiceUnit {
    ServiceUnit {
        id: id.to_owned(),
        description: None,
        load_state: load.to_owned(),
        active_state: active.to_owned(),
        sub_state: sub.to_owned(),
        unit_file_state: file.map(str::to_owned),
    }
}

/// Con la forma de `systemctl list-units --type=service --all --output=json` de systemd 257
/// (host, 10-12-2026), desordenadas: una fallida, una instancia, una enmascarada y dos sin
/// fichero, una inactiva y otra que falló.
const LISTED: &str = r#"[
{"unit":"nginx.service","load":"loaded","active":"failed","sub":"failed",
 "description":"A high performance web server"},
{"unit":"cron.service","load":"loaded","active":"active","sub":"running",
 "description":"Regular background program processing daemon"},
{"unit":"getty@tty1.service","load":"loaded","active":"active","sub":"running",
 "description":"Getty on tty1"},
{"unit":"old.service","load":"not-found","active":"inactive","sub":"dead",
 "description":"old.service"},
{"unit":"gone.service","load":"not-found","active":"failed","sub":"failed","description":""},
{"unit":"apt-daily.service","load":"masked","active":"inactive","sub":"dead",
 "description":"apt-daily.service"}
]"#;

/// `list-unit-files` con esas unidades por patrón: sin la instancia, habilitada por un enlace en
/// `getty.target.wants/`, ni la que no tiene fichero.
const FILES: &str = r#"[{"unit_file":"apt-daily.service","state":"masked","preset":"enabled"},
{"unit_file":"cron.service","state":"enabled","preset":"enabled"},
{"unit_file":"nginx.service","state":"enabled","preset":"enabled"}]"#;

/// `systemctl show -p Id,LoadState,ActiveState,UnitFileState` de las dos que faltan.
const SHOWN: &str = "Id=getty@tty1.service\nLoadState=loaded\nActiveState=active\n\
                     UnitFileState=enabled\n\n\
                     Id=gone.service\nLoadState=not-found\nActiveState=failed\nUnitFileState=\n";

#[test]
fn every_unit_has_its_states_and_an_instance_its_own_file_state() {
    let tools = systemd(LISTED, FILES, SHOWN);
    let (got, warnings) = read(&tools, true);
    assert_eq!(warnings, Vec::<String>::new());
    let got = got.unwrap();
    let described = |mut u: ServiceUnit, d: &str| {
        u.description = Some(d.to_owned());
        u
    };
    assert_eq!(
        got.units,
        [
            described(
                unit(
                    "apt-daily.service",
                    "masked",
                    "inactive",
                    "dead",
                    Some("masked")
                ),
                "apt-daily.service"
            ),
            described(
                unit(
                    "cron.service",
                    "loaded",
                    "active",
                    "running",
                    Some("enabled")
                ),
                "Regular background program processing daemon"
            ),
            described(
                unit(
                    "getty@tty1.service",
                    "loaded",
                    "active",
                    "running",
                    Some("enabled")
                ),
                "Getty on tty1"
            ),
            // Sin fichero, systemd no le da estado, y no es un aviso.
            unit("gone.service", "not-found", "failed", "failed", None),
            described(
                unit(
                    "nginx.service",
                    "loaded",
                    "failed",
                    "failed",
                    Some("enabled")
                ),
                "A high performance web server"
            ),
        ]
    );
    let failed: Vec<&str> = got.failed().map(|u| u.id.as_str()).collect();
    assert_eq!(failed, ["gone.service", "nginx.service"]);
    assert_eq!(
        tools.asked_files.into_inner().unwrap(),
        [
            "apt-daily.service",
            "cron.service",
            "getty@tty1.service",
            "gone.service",
            "nginx.service"
        ]
    );
    assert_eq!(
        tools.asked_shown.into_inner().unwrap(),
        ["getty@tty1.service", "gone.service"]
    );
}

#[test]
fn without_systemd_nothing_is_asked() {
    let tools = Systemd {
        listed: Err("unexpected systemctl list-units"),
        ..systemd("", "", "")
    };
    let (got, warnings) = read(&tools, false);
    assert_eq!(got, None);
    assert_eq!(
        warnings,
        ["systemd is not running, so the services are not read"]
    );
}

#[test]
fn without_units_the_unit_files_are_not_listed() {
    // Sin patrones, `list-unit-files` daría todos los ficheros.
    let tools = systemd("[]", "", "");
    let (got, warnings) = read(&tools, true);
    assert_eq!(got, Some(Services { units: Vec::new() }));
    assert_eq!(warnings, Vec::<String>::new());
    assert_eq!(tools.asked_files.into_inner(), None);
    assert_eq!(tools.asked_shown.into_inner(), None);
}

#[test]
fn json_of_another_form_or_a_failure_leaves_no_services() {
    // El aviso lleva el error de serde: qué campo falta o qué tipo esperaba, y dónde.
    for (listed, warning) in [
        (
            Ok(r#"{"unit":"cron.service"}"#),
            "systemctl list-units printed JSON of another form: invalid type: map, expected a sequence",
        ),
        (
            Ok(r#"[{"unit":"cron.service","load":"loaded"}]"#),
            "systemctl list-units printed JSON of another form: missing field `active`",
        ),
        (
            Err("/usr/bin/systemctl list-units did not answer in 2 s"),
            "/usr/bin/systemctl list-units did not answer in 2 s",
        ),
    ] {
        let tools = Systemd {
            listed,
            ..systemd("", "", "")
        };
        let (got, warnings) = read(&tools, true);
        assert_eq!(got, None);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].starts_with(warning), "{warnings:?}");
    }
}

#[test]
fn a_failed_file_listing_leaves_every_file_state_unknown_with_one_short_warning() {
    let listed = r#"[{"unit":"b.service","load":"loaded","active":"active","sub":"running"},
{"unit":"a.service","load":"loaded","active":"active","sub":"exited"}]"#;
    let tools = Systemd {
        files: Err(
            "/usr/bin/systemctl list-unit-files --type=service --output=json --no-pager -- \
             a.service b.service did not answer in 2 s",
        ),
        ..systemd(listed, "", "")
    };
    let (got, warnings) = read(&tools, true);
    assert_eq!(
        got.unwrap().units,
        [
            unit("a.service", "loaded", "active", "exited", None),
            unit("b.service", "loaded", "active", "running", None),
        ]
    );
    assert_eq!(
        warnings,
        [
            "/usr/bin/systemctl list-unit-files --type=service --output=json --no-pager -- \
             <2 units> did not answer in 2 s"
        ]
    );
    assert_eq!(tools.asked_shown.into_inner(), None);
}

#[test]
fn a_loaded_unit_without_a_file_state_is_unknown_with_its_warning() {
    let listed = r#"[{"unit":"a.service","load":"loaded","active":"active","sub":"running"},
{"unit":"b@x.service","load":"loaded","active":"active","sub":"running"},
{"unit":"c@y.service","load":"loaded","active":"inactive","sub":"dead"}]"#;
    // `a` tiene fila; `b` sale en `show` sin estado y `c` no sale.
    let shown = "Id=b@x.service\nLoadState=loaded\nActiveState=active\nUnitFileState=\n";
    let tools = systemd(
        listed,
        r#"[{"unit_file":"a.service","state":"static"}]"#,
        shown,
    );
    let (got, warnings) = read(&tools, true);
    let states: Vec<Option<String>> = got
        .unwrap()
        .units
        .into_iter()
        .map(|u| u.unit_file_state)
        .collect();
    assert_eq!(states, [Some("static".to_owned()), None, None]);
    assert_eq!(
        warnings,
        [
            "systemctl gives no unit file state for b@x.service",
            "systemctl show did not print the unit c@y.service",
        ]
    );
}

#[test]
fn a_failed_show_is_one_short_warning() {
    let listed = r#"[{"unit":"a@x.service","load":"loaded","active":"active","sub":"running"},
{"unit":"a@y.service","load":"loaded","active":"active","sub":"running"}]"#;
    let tools = Systemd {
        shown: Err(
            "/usr/bin/systemctl show -p Id,LoadState,ActiveState,UnitFileState -- a@x.service \
             a@y.service failed (exit status: 1): Failed to connect to bus",
        ),
        ..systemd(listed, "[]", "")
    };
    let (got, warnings) = read(&tools, true);
    assert!(
        got.unwrap()
            .units
            .iter()
            .all(|u| u.unit_file_state.is_none())
    );
    assert_eq!(
        warnings,
        [
            "/usr/bin/systemctl show -p Id,LoadState,ActiveState,UnitFileState -- <2 units> \
             failed (exit status: 1): Failed to connect to bus"
        ]
    );
}
