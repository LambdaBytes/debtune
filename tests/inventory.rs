//! Inventario y estado sobre árboles de fixtures con un kernel de test: ningún test de aquí lee el
//! sistema ni consulta el kernel real. Se ejercen a través de `app`, la misma API que usan la CLI y
//! la TUI.

mod common;

use std::fs;

use common::board::*;
use debtune::app::{self, FsStats, Sources};
use serde_json::json;

#[test]
fn a_complete_board_is_collected_without_warnings() {
    // Con systemd como init, que tiene sus servicios: sin él, no se leen (`NO_SYSTEMD`).
    let tree = debian_board("complete");
    tree.dir("/run/systemd/system");
    let got = inventory(&tree, &board_kernel());
    let expected = json!({
        "api_version": 1,
        "target": {"kind": "live", "root": tree.root()},
        "system": {
            "os": {
                "id": "debian",
                "version_id": "13",
                "codename": "trixie",
                "pretty_name": "Debian GNU/Linux 13 (trixie)"
            },
            "hostname": "bd-gateway",
            "architecture": "aarch64",
            "kernel": "6.12.48+deb13-arm64",
            "uptime_seconds": 310_200,
            "hardware": {"model": "Radxa CM3 IO"},
            "memory": {"total_bytes": 4_027_580_u64 * 1024, "available_bytes": 2_929_876_u64 * 1024},
            "rootfs": {"total_bytes": 7_602_176_u64 * 4096, "available_bytes": 6_103_515_u64 * 4096},
            "timezone": "Europe/Madrid",
            "locale": {"default": "en_US.UTF-8", "generate": ["en_US.UTF-8", "es_ES.UTF-8"]}
        },
        "network": {"interfaces": [
            {
                "name": "end0",
                "mac_current": "02:11:22:33:44:55",
                "link": "up",
                "ipv4": ["192.0.2.50/24", "198.51.100.7/32"],
                "owner": {"backend": "unknown"}
            },
            {
                "name": "lo",
                "mac_current": "00:00:00:00:00:00",
                "link": "unknown",
                "ipv4": ["127.0.0.1/8"],
                "owner": {"backend": "unknown"}
            }
        ]},
        "ssh": {"installed": false},
        "services": {"units": []},
        "reboot": {"marker": false, "packages": []},
        // Con systemd, lo que no depende de otro paquete se puede escribir.
        "capabilities": {
            "hostname": "supported",
            "timezone": "supported",
            "locale": "unavailable",
            "network": board_network()
        },
        "collection": {"status": "complete", "warnings": []}
    });
    assert_eq!(got, expected);
}

#[test]
fn status_identifies_the_system_with_the_same_detectors() {
    let tree = debian_board("status");
    let got = status(&tree, &board_kernel());
    let expected = json!({
        "api_version": 1,
        "target": {"kind": "live", "root": tree.root()},
        "system": {
            "os": {
                "id": "debian",
                "version_id": "13",
                "codename": "trixie",
                "pretty_name": "Debian GNU/Linux 13 (trixie)"
            },
            "hostname": "bd-gateway",
            "architecture": "aarch64"
        },
        "capabilities": board_capabilities(),
        "collection": {"status": "complete", "warnings": []},
        // Sin estado de DebTune en el target: nada gestionado ni en curso.
        "managed": [],
        "drift": [],
        "transaction": null,
        "last_transaction": null
    });
    assert_eq!(got, expected);
}

#[test]
fn status_takes_the_desired_values_from_the_system_recipe() {
    use debtune::fsops::Root;
    use debtune::model::{TargetKind, TransactionState};
    use debtune::state::{Change, FieldRecord, FieldResult, Previous, Store, Value as Applied};
    let tree = debian_board("status-recipe");
    tree.dir("/var/lib");
    let root = Root::open(&tree.0, nix::unistd::geteuid()).unwrap();
    let store = Store::open(&root).unwrap();
    let record = FieldRecord {
        field: "system.hostname".to_owned(),
        change: Change::Set,
        previous: Previous {
            persisted: None,
            effective: None,
            resolvable: None,
        },
        written: Some(Applied::Text("applied".to_owned())),
        result: Some(FieldResult::Verified),
    };
    let mut tx = store
        .arm(TargetKind::Live, "plan", vec![record], vec![])
        .unwrap()
        .publish()
        .unwrap();
    store
        .transition(&mut tx, TransactionState::Committed)
        .unwrap();
    store.release_reserve(&tx.transaction_id).unwrap();
    store.sync_index().unwrap();
    let id = tx.transaction_id.to_string();

    tree.file(
        "/etc/debtune/config.yaml",
        "schema_version: 1\nsystem:\n  hostname: wanted\n",
    );
    let got = status(&tree, &board_kernel());
    assert_eq!(
        got["managed"],
        json!([{"field": "system.hostname", "value": "applied", "transaction_id": id}])
    );
    assert_eq!(
        got["drift"],
        json!([{
            "field": "system.hostname",
            "desired": "wanted",
            "last_applied": "applied",
            "current": null,
            "current_effective": "bd-gateway"
        }])
    );
    assert_eq!(got["collection"]["status"], "complete", "{got:#}");
    assert_eq!(
        got["last_transaction"],
        json!({"transaction_id": id, "state": "committed", "deadline": null})
    );

    // Una receta del sistema inválida no oculta la deriva: solo falta el deseado.
    tree.file("/etc/debtune/config.yaml", "schema_version: 1\nsystem: [\n");
    let got = status(&tree, &board_kernel());
    assert_eq!(got["drift"][0]["desired"], json!(null));
    assert_eq!(got["drift"][0]["last_applied"], "applied");
    assert_eq!(got["collection"]["status"], "partial");
    assert!(
        warnings(&got)[0].contains("config.yaml is not a valid recipe"),
        "{got:#}"
    );
}

#[test]
fn an_empty_tree_is_partial_and_nothing_is_invented() {
    let tree = Tree::new("empty");
    let got = inventory(&tree, &board_kernel());
    // Solo lo que da el kernel; cada campo que falta tiene su aviso.
    assert_eq!(
        got["system"],
        json!({
            "architecture": "aarch64",
            "rootfs": {"total_bytes": 7_602_176_u64 * 4096, "available_bytes": 6_103_515_u64 * 4096}
        })
    );
    assert!(got.get("network").is_none(), "{got:#}");
    assert_eq!(got["collection"]["status"], "partial");
    let enoent = "No such file or directory (os error 2)";
    assert_eq!(
        warnings(&got),
        [
            format!("/etc/os-release does not exist and cannot read /usr/lib/os-release: {enoent}"),
            format!("cannot read /proc/sys/kernel/hostname: {enoent}"),
            format!("cannot read /proc/sys/kernel/osrelease: {enoent}"),
            format!("cannot read /proc/uptime: {enoent}"),
            "no hardware model in /proc/device-tree/model or /sys/class/dmi/id/product_name"
                .to_owned(),
            format!("cannot read /proc/meminfo: {enoent}"),
            "/etc/localtime does not exist".to_owned(),
            "/etc/default/locale does not exist".to_owned(),
            format!("cannot read /etc/locale.gen: {enoent}"),
            format!("cannot read /sys/class/net: {enoent}"),
            NO_SYSTEMD.to_owned(),
        ]
    );
}

#[test]
fn nothing_collected_is_an_error_without_code() {
    let tree = Tree::new("nothing");
    let kernel = failing_kernel();
    let sources = Sources::new(&tree.0, &kernel);
    for (operation, result) in [
        ("inventory", app::inventory(&sources).map(|_| ())),
        ("status", app::status(&sources).map(|_| ())),
    ] {
        let e = result.expect_err(operation);
        assert_eq!(e.api_version, 1);
        assert_eq!(e.error.code, None, "{operation}");
        assert!(
            e.error
                .message
                .starts_with("nothing could be collected: /etc/os-release does not exist"),
            "{operation}: {}",
            e.error.message
        );
        assert!(
            e.error
                .message
                .contains("cannot query the machine of the kernel (uname): denied by the test"),
            "{operation}: {}",
            e.error.message
        );
    }
}

#[test]
fn status_with_only_the_kernel_is_partial() {
    let tree = Tree::new("status-partial");
    let got = status(&tree, &board_kernel());
    assert_eq!(got["system"], json!({"architecture": "aarch64"}));
    assert_eq!(got["collection"]["status"], "partial");
    // Sin os-release ni nombre, y sin `/sys/class/net` para la capacidad de red.
    assert_eq!(warnings(&got).len(), 3, "{got:#}");
    assert_eq!(got["capabilities"].get("network"), None, "{got:#}");
}

#[test]
fn os_release_in_etc_takes_precedence_and_missing_fields_are_warned() {
    let tree = debian_board("os-etc");
    fs::remove_file(tree.at("/etc/os-release")).unwrap();
    tree.file(
        "/etc/os-release",
        "# local\nID='debian'\nPRETTY_NAME=\"Debian \\\"local\\\" \\$build\"\nVERSION_ID=\nbroken line\n",
    );
    let got = inventory(&tree, &board_kernel());
    assert_eq!(
        got["system"]["os"],
        json!({"id": "debian", "pretty_name": "Debian \"local\" $build"})
    );
    assert_eq!(
        warnings(&got),
        [
            "/etc/os-release sets VERSION_ID to an empty value",
            "/etc/os-release does not set VERSION_CODENAME",
            NO_SYSTEMD,
        ]
    );
}

#[test]
fn os_release_falls_back_to_usr_lib_only_when_etc_does_not_exist() {
    let missing = debian_board("os-fallback");
    fs::remove_file(missing.at("/etc/os-release")).unwrap();
    let got = inventory(&missing, &board_kernel());
    assert_eq!(got["system"]["os"]["id"], "debian");
    assert_eq!(warnings(&got), [NO_SYSTEMD]);

    // Si /etc/os-release existe pero no se puede leer, no se usa otro.
    let unreadable = debian_board("os-unreadable");
    fs::remove_file(unreadable.at("/etc/os-release")).unwrap();
    unreadable.dir("/etc/os-release");
    let got = inventory(&unreadable, &board_kernel());
    assert!(got["system"].get("os").is_none(), "{got:#}");
    assert_eq!(
        warnings(&got),
        [
            "cannot read /etc/os-release: Is a directory (os error 21)",
            NO_SYSTEMD
        ]
    );
}

#[test]
fn dmi_names_the_hardware_when_the_device_tree_has_no_model() {
    let tree = debian_board("dmi");
    tree.file("/proc/device-tree/model", "\0")
        .file("/sys/class/dmi/id/sys_vendor", "QEMU\n")
        .file(
            "/sys/class/dmi/id/product_name",
            "Standard PC (Q35 + ICH9, 2009)\n",
        );
    let got = inventory(&tree, &board_kernel());
    assert_eq!(
        got["system"]["hardware"],
        json!({"model": "QEMU Standard PC (Q35 + ICH9, 2009)"})
    );

    fs::remove_file(tree.at("/sys/class/dmi/id/sys_vendor")).unwrap();
    let got = inventory(&tree, &board_kernel());
    assert_eq!(
        got["system"]["hardware"],
        json!({"model": "Standard PC (Q35 + ICH9, 2009)"})
    );

    // El fabricante solo no es un modelo.
    tree.file("/sys/class/dmi/id/sys_vendor", "ACME\n");
    fs::remove_file(tree.at("/sys/class/dmi/id/product_name")).unwrap();
    let got = inventory(&tree, &board_kernel());
    assert!(got["system"].get("hardware").is_none(), "{got:#}");
    assert_eq!(
        warnings(&got),
        [
            "no hardware model in /proc/device-tree/model or /sys/class/dmi/id/product_name",
            NO_SYSTEMD
        ]
    );
}

#[test]
fn the_timezone_is_named_only_by_a_link_to_an_installed_zone() {
    let tree = debian_board("timezone");
    tree.file("/usr/share/zoneinfo/America/New_York", TZIF)
        .file("/usr/share/zoneinfo/Etc/UTC", TZIF)
        .file("/usr/share/zoneinfo/Europe/Paris", "not a zone file")
        .file("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n");
    let cases: [(&str, Result<&str, &str>); 8] = [
        (
            "../usr/share/zoneinfo/America/New_York",
            Ok("America/New_York"),
        ),
        ("/usr/share/zoneinfo/Etc/UTC", Ok("Etc/UTC")),
        (
            "/opt/zones/Europe/Madrid",
            Err("/etc/localtime does not point into /usr/share/zoneinfo: /opt/zones/Europe/Madrid"),
        ),
        (
            "/usr/share/zoneinfo/",
            Err("/etc/localtime points to an invalid zone name: /usr/share/zoneinfo/"),
        ),
        // Un nombre que sale de la base de zonas, o una zona que no está instalada.
        (
            "/usr/share/zoneinfo/../../../etc/passwd",
            Err(
                "/etc/localtime points to an invalid zone name: /usr/share/zoneinfo/../../../etc/passwd",
            ),
        ),
        (
            "/usr/share/zoneinfo/Mars/Olympus_Mons",
            Err(
                "/etc/localtime points to Mars/Olympus_Mons, which is not an installed zone: \
                 No such file or directory (os error 2)",
            ),
        ),
        (
            "/usr/share/zoneinfo/Europe",
            Err(
                "/etc/localtime points to Europe, which is not an installed zone: \
                 it is not a regular file",
            ),
        ),
        (
            "/usr/share/zoneinfo/Europe/Paris",
            Err(
                "/etc/localtime points to Europe/Paris, which is not an installed zone: \
                 it does not start with TZif",
            ),
        ),
    ];
    for (target, expected) in cases {
        fs::remove_file(tree.at("/etc/localtime")).unwrap();
        tree.link("/etc/localtime", target);
        let got = inventory(&tree, &board_kernel());
        match expected {
            Ok(zone) => {
                assert_eq!(got["system"]["timezone"], zone, "{target}");
                assert_eq!(warnings(&got), [NO_SYSTEMD], "{target}: {got:#}");
            }
            Err(warning) => {
                assert!(got["system"].get("timezone").is_none(), "{target}");
                assert_eq!(warnings(&got), [warning, NO_SYSTEMD], "{target}");
            }
        }
    }
    // Una copia del fichero de zona no dice cuál es.
    fs::remove_file(tree.at("/etc/localtime")).unwrap();
    tree.file("/etc/localtime", "TZif2...");
    let got = inventory(&tree, &board_kernel());
    assert!(got["system"].get("timezone").is_none());
    assert_eq!(
        warnings(&got),
        [
            "/etc/localtime is not a symbolic link, so it does not name its zone",
            NO_SYSTEMD
        ]
    );
}

#[test]
fn locales_are_the_configured_ones() {
    let tree = debian_board("locale");
    tree.file(
        "/etc/default/locale",
        "LANG=\"es_ES.UTF-8\"\nLANGUAGE=\"es_ES:es\"\nLANG=C.UTF-8\n",
    )
    .file("/etc/locale.gen", "# en_US.UTF-8 UTF-8\n");
    let got = inventory(&tree, &board_kernel());
    // La última asignación manda; un locale.gen sin líneas activas no genera ninguno.
    assert_eq!(
        got["system"]["locale"],
        json!({"default": "C.UTF-8", "generate": []})
    );
    assert_eq!(warnings(&got), [NO_SYSTEMD], "{got:#}");

    tree.file("/etc/default/locale", "LC_TIME=en_GB.UTF-8\n");
    fs::remove_file(tree.at("/etc/locale.gen")).unwrap();
    let got = inventory(&tree, &board_kernel());
    assert!(got["system"].get("locale").is_none(), "{got:#}");
    assert_eq!(
        warnings(&got),
        [
            "/etc/default/locale does not set LANG",
            "cannot read /etc/locale.gen: No such file or directory (os error 2)",
            NO_SYSTEMD,
        ]
    );
}

#[test]
fn a_later_assignment_that_empties_or_breaks_lang_hides_the_earlier_one() {
    // La última asignación manda aunque no deje valor.
    let tree = debian_board("lang-last");
    for (content, warning) in [
        (
            "LANG=en_US.UTF-8\nLANG=\"\"\n",
            "/etc/default/locale sets LANG to an empty value",
        ),
        (
            "LANG=en_US.UTF-8\nLANG=two words\n",
            "cannot parse the value of LANG in /etc/default/locale",
        ),
    ] {
        tree.file("/etc/default/locale", content);
        let got = inventory(&tree, &board_kernel());
        assert!(got["system"]["locale"].get("default").is_none(), "{got:#}");
        assert_eq!(warnings(&got), [warning, NO_SYSTEMD], "{content:?}");
    }
}

#[test]
fn locale_gen_entries_without_charset_are_skipped_like_locale_gen_does() {
    // `locale-gen` de Debian descarta la línea sin charset («Bad entry»).
    let tree = debian_board("locale-gen");
    tree.file(
        "/etc/locale.gen",
        "en_US.UTF-8\n#de_DE.UTF-8 UTF-8\nes_ES.UTF-8 UTF-8\n",
    );
    let got = inventory(&tree, &board_kernel());
    assert_eq!(got["system"]["locale"]["generate"], json!(["es_ES.UTF-8"]));
    assert_eq!(
        warnings(&got),
        [
            "/etc/locale.gen: the entry en_US.UTF-8 has no charset, so locale-gen skips it",
            NO_SYSTEMD
        ]
    );
}

#[test]
fn malformed_proc_files_are_warned_and_left_out() {
    let tree = debian_board("proc");
    tree.file("/proc/uptime", "soon\n")
        .file(
            "/proc/meminfo",
            "MemTotal: 4027580 kB\nMemAvailable: 12 MB\n",
        )
        .file("/proc/sys/kernel/hostname", "\n");
    let got = inventory(&tree, &board_kernel());
    for field in ["uptime_seconds", "memory", "hostname"] {
        assert!(got["system"].get(field).is_none(), "{field}: {got:#}");
    }
    assert_eq!(
        warnings(&got),
        [
            "/proc/sys/kernel/hostname is empty",
            "unexpected content in /proc/uptime: \"soon\"",
            "/proc/meminfo has no valid MemAvailable line",
            NO_SYSTEMD,
        ]
    );
}

#[test]
fn a_root_filesystem_too_large_for_64_bits_is_not_reported() {
    let tree = debian_board("rootfs");
    let kernel = FakeKernel {
        root_fs: Some(FsStats {
            fragment_size: 1 << 20,
            blocks: u64::MAX / 2,
            blocks_available: 1,
        }),
        ..board_kernel()
    };
    let got = inventory(&tree, &kernel);
    assert!(got["system"].get("rootfs").is_none());
    assert_eq!(
        warnings(&got),
        [
            "the size of the root filesystem does not fit in 64 bits",
            NO_SYSTEMD
        ]
    );
}

#[test]
fn interfaces_keep_only_what_the_kernel_states() {
    let tree = debian_board("interfaces");
    tree.file("/sys/class/net/tun0/address", "\n")
        .file("/sys/class/net/tun0/operstate", "sleeping\n");
    let kernel = FakeKernel {
        addresses: Some(vec![
            entry("end0", [192, 0, 2, 50], Some([255, 255, 255, 0])),
            entry("end0", [192, 0, 2, 51], Some([255, 0, 255, 0])),
            entry("tun0", [10, 8, 0, 2], None),
            entry("ghost0", [203, 0, 113, 9], Some([255, 255, 255, 0])),
        ]),
        ..board_kernel()
    };
    let got = inventory(&tree, &kernel);
    assert_eq!(
        got["network"]["interfaces"][2],
        json!({"name": "tun0", "ipv4": [], "owner": {"backend": "unknown"}})
    );
    assert_eq!(
        got["network"]["interfaces"][0]["ipv4"],
        json!(["192.0.2.50/24"])
    );
    assert_eq!(got["network"]["interfaces"][1]["ipv4"], json!([]));
    assert_eq!(
        warnings(&got),
        [
            "ghost0 has the IPv4 address 203.0.113.9, but /sys/class/net does not list it",
            "end0: the netmask 255.0.255.0 of 192.0.2.51 is not a prefix",
            "tun0 has no hardware address (/sys/class/net/tun0/address is empty)",
            "unexpected value in /sys/class/net/tun0/operstate: \"sleeping\"",
            "tun0: the IPv4 address 10.8.0.2 has no netmask",
            NO_SYSTEMD,
        ]
    );
}

#[test]
fn without_addresses_from_the_kernel_no_interface_has_ipv4() {
    let tree = debian_board("no-addresses");
    let kernel = FakeKernel {
        addresses: None,
        ..board_kernel()
    };
    let got = inventory(&tree, &kernel);
    for interface in got["network"]["interfaces"].as_array().unwrap() {
        assert!(interface.get("ipv4").is_none(), "{interface}");
    }
    assert_eq!(
        warnings(&got),
        [
            "cannot query the IPv4 addresses (getifaddrs): denied by the test",
            NO_SYSTEMD
        ]
    );
}

/// Capacidades por contexto y campo (plan de P2, §2.10, decisión D10).
mod capabilities {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use serde_json::{Value, json};

    use super::common::board::*;

    /// `debian_board` con systemd como init, tzdata y el paquete `locales`, sin cloud-init.
    fn board(name: &str) -> Tree {
        let tree = debian_board(name);
        tree.dir("/run/systemd/system")
            .file("/usr/bin/localedef", "")
            .file("/usr/share/i18n/SUPPORTED", "en_US.UTF-8 UTF-8\n");
        tree
    }

    fn remove(tree: &Tree, path: &str) {
        let path = tree.0.join(path.trim_start_matches('/'));
        let removed = if path.is_dir() {
            fs::remove_dir_all(&path)
        } else {
            fs::remove_file(&path)
        };
        removed.unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    }

    /// Las de `inventory`, comprobando que `status` da las mismas.
    fn of(tree: &Tree) -> Value {
        let got = inventory(tree, &board_kernel())["capabilities"].clone();
        assert_eq!(status(tree, &board_kernel())["capabilities"], got, "status");
        got
    }

    fn caps(hostname: &str, timezone: &str, locale: &str) -> Value {
        json!({
            "hostname": hostname,
            "timezone": timezone,
            "locale": locale,
            "network": board_network(),
        })
    }

    #[test]
    fn with_systemd_and_the_dependencies_every_field_is_supported() {
        assert_eq!(
            of(&board("caps-supported")),
            caps("supported", "supported", "supported")
        );
        // cloud-init desactivado, o sin su configuración, no fija el nombre.
        let tree = board("caps-cloud-off");
        tree.file("/etc/cloud/cloud.cfg", "")
            .file("/etc/cloud/cloud-init.disabled", "");
        assert_eq!(of(&tree), caps("supported", "supported", "supported"));
        let tree = board("caps-cloud-no-cfg");
        tree.dir("/etc/cloud");
        assert_eq!(of(&tree), caps("supported", "supported", "supported"));
    }

    #[test]
    fn without_systemd_as_init_every_field_is_read_only() {
        let tree = board("caps-no-systemd");
        remove(&tree, "/run/systemd/system");
        assert_eq!(of(&tree), caps("read_only", "read_only", "read_only"));
        let tree = board("caps-no-run");
        remove(&tree, "/run");
        assert_eq!(of(&tree), caps("read_only", "read_only", "read_only"));
    }

    /// Fuera de Debian 13 nada se cambia (DA-01): lo que sería `supported` es `read_only`, y
    /// `unknown` sin os-release que leer. Lo que ya era más concreto se queda.
    #[test]
    fn outside_debian_13_every_field_is_read_only() {
        let ubuntu = "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\n";
        let tree = board("caps-ubuntu");
        tree.file("/usr/lib/os-release", ubuntu);
        assert_eq!(of(&tree), caps("read_only", "read_only", "read_only"));
        remove(&tree, "/usr/bin/localedef");
        assert_eq!(of(&tree), caps("read_only", "read_only", "unavailable"));
        let tree = board("caps-bookworm");
        tree.file("/usr/lib/os-release", "ID=debian\nVERSION_ID=\"12\"\n");
        assert_eq!(of(&tree), caps("read_only", "read_only", "read_only"));
        let tree = board("caps-no-os-release");
        remove(&tree, "/etc/os-release");
        remove(&tree, "/usr/lib/os-release");
        assert_eq!(of(&tree), caps("unknown", "unknown", "unknown"));
    }

    #[test]
    fn active_cloud_init_makes_the_hostname_ambiguous_even_without_systemd() {
        let tree = board("caps-cloud-on");
        tree.file("/etc/cloud/cloud.cfg", "");
        assert_eq!(of(&tree), caps("ambiguous", "supported", "supported"));
        remove(&tree, "/run/systemd/system");
        assert_eq!(of(&tree), caps("ambiguous", "read_only", "read_only"));
    }

    #[test]
    fn a_missing_dependency_is_unavailable_even_without_systemd() {
        let tree = board("caps-no-tzdata");
        remove(&tree, "/usr/share/zoneinfo");
        assert_eq!(of(&tree), caps("supported", "unavailable", "supported"));
        remove(&tree, "/run/systemd/system");
        assert_eq!(of(&tree), caps("read_only", "unavailable", "read_only"));
        let tree = board("caps-no-localedef");
        remove(&tree, "/usr/bin/localedef");
        assert_eq!(of(&tree), caps("supported", "supported", "unavailable"));
        let tree = board("caps-no-supported");
        remove(&tree, "/usr/share/i18n/SUPPORTED");
        assert_eq!(of(&tree), caps("supported", "supported", "unavailable"));
        // Sin /usr/share/i18n tampoco está SUPPORTED.
        remove(&tree, "/usr/share/i18n");
        assert_eq!(of(&tree), caps("supported", "supported", "unavailable"));
    }

    #[test]
    fn an_unreadable_check_is_unknown_before_any_other_answer() {
        // Un enlace donde se espera un directorio no se sigue (fsops): la comprobación falla.
        let tree = board("caps-cloud-link");
        tree.link("/etc/cloud", "/tmp");
        assert_eq!(of(&tree), caps("unknown", "supported", "supported"));
        let tree = board("caps-zoneinfo-link");
        remove(&tree, "/usr/share/zoneinfo");
        tree.link("/usr/share/zoneinfo", "/tmp");
        assert_eq!(of(&tree), caps("supported", "unknown", "supported"));
        // Un SUPPORTED que no es un fichero regular: `plan` no lo lee y bloquea.
        let tree = board("caps-supported-link");
        remove(&tree, "/usr/share/i18n/SUPPORTED");
        tree.link("/usr/share/i18n/SUPPORTED", "/tmp");
        assert_eq!(of(&tree), caps("supported", "supported", "unknown"));
        // Un error que no es ENOENT (aquí, EACCES sin root) no dice que falte la dependencia.
        assert!(!nix::unistd::geteuid().is_root(), "esta prueba es sin root");
        let tree = board("caps-zoneinfo-denied");
        let zoneinfo = tree.0.join("usr/share/zoneinfo");
        let mode = |m| {
            fs::set_permissions(&zoneinfo, fs::Permissions::from_mode(m))
                .unwrap_or_else(|e| panic!("{}: {e}", zoneinfo.display()));
        };
        mode(0o000);
        let got = of(&tree);
        mode(0o755); // Para que `Tree::new` pueda borrarlo en la próxima ejecución.
        assert_eq!(got, caps("supported", "unknown", "supported"));
        // Ilegible gana a que falte la otra dependencia.
        let tree = board("caps-bin-link");
        remove(&tree, "/usr/bin");
        remove(&tree, "/usr/share/i18n/SUPPORTED");
        tree.link("/usr/bin", "/tmp");
        assert_eq!(of(&tree), caps("supported", "supported", "unknown"));
        // Sin saber si systemd es el init, ningún campo tiene respuesta.
        let tree = board("caps-systemd-link");
        remove(&tree, "/run/systemd");
        tree.link("/run/systemd", "/tmp");
        assert_eq!(of(&tree), caps("unknown", "unknown", "unknown"));
        // También frente a una dependencia que falta o a cloud-init activo.
        remove(&tree, "/usr/share/zoneinfo");
        tree.file("/etc/cloud/cloud.cfg", "");
        assert_eq!(of(&tree), caps("unknown", "unknown", "unknown"));
    }

    #[test]
    fn a_root_that_cannot_be_opened_is_unknown_in_every_field() {
        // fsops no admite una raíz escribible por su grupo.
        let tree = board("caps-root-writable");
        fs::set_permissions(&tree.0, fs::Permissions::from_mode(0o775))
            .unwrap_or_else(|e| panic!("{}: {e}", tree.0.display()));
        let got = inventory(&tree, &board_kernel());
        assert_eq!(got["capabilities"], caps("unknown", "unknown", "unknown"));
    }
}

/// Los fixtures crean sus directorios desde tests en paralelo que comparten antecesores (el de
/// `CARGO_TARGET_TMPDIR`): si uno lo crea mientras otro lo ve ausente, ninguno falla, y el
/// compartido queda en 0755.
#[test]
fn fixture_directories_can_be_created_from_parallel_tests() {
    use std::os::unix::fs::PermissionsExt;
    let base = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("mkdirs-race");
    let _ = std::fs::remove_dir_all(&base);
    let threads: Vec<_> = (0..16)
        .map(|i| {
            let dir = base.join("shared").join(i.to_string());
            std::thread::spawn(move || common::board::mkdirs(&dir))
        })
        .collect();
    for t in threads {
        assert!(t.join().is_ok(), "un hilo falló al crear su directorio");
    }
    let mode = std::fs::metadata(base.join("shared"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o7777, 0o755);
}
