//! Las capacidades con montajes (plan de P2, §2.10). Aquí y no en `tests/inventory.rs`: allí
//! `inventory` y `status` leen los montajes reales del proceso, y aquí se dan con `Mounts::given`.

use std::path::PathBuf;

use nix::errno::Errno;

use super::{LocaleChoice, capabilities, locale_catalog, zone_catalog};
use crate::fsops::tests::TempRoot;
use crate::fsops::{FsError, Mounts};
use crate::inventory::{LiveKernel, Sources};
use crate::model::Capability::{self, Ambiguous, ReadOnly, Supported, Unavailable, Unknown};

/// systemd como init, tzdata y el paquete `locales`, sin cloud-init: sin montajes, los tres
/// campos son `supported`.
fn board(name: &str) -> TempRoot {
    let t = TempRoot::new(name);
    for d in [
        "run/systemd",
        "run/systemd/system",
        "usr/bin",
        "usr/share/i18n",
    ] {
        t.mkdir_mode(d, 0o755);
    }
    t.write("usr/bin/localedef", b"", 0o755);
    t.write("usr/share/i18n/SUPPORTED", b"en_US.UTF-8 UTF-8\n", 0o644);
    t
}

/// Hostname, zona y locales con los montajes `points`.
fn of(t: &TempRoot, points: Result<Vec<PathBuf>, FsError>) -> [Capability; 3] {
    let c = capabilities(&Sources::new(t.path(), &LiveKernel), &Mounts::given(points));
    [c.hostname, c.timezone, c.locale]
}

#[test]
fn a_mounted_file_that_apply_replaces_makes_its_field_read_only() {
    let t = board("caps-mounted");
    assert_eq!(of(&t, Ok(Vec::new())), [Supported; 3]);
    for (rel, want) in [
        ("etc/hostname", [ReadOnly, Supported, Supported]),
        ("etc/hosts", [ReadOnly, Supported, Supported]),
        ("etc/localtime", [Supported, ReadOnly, Supported]),
        ("etc/timezone", [Supported, ReadOnly, Supported]),
        ("etc/locale.gen", [Supported, Supported, ReadOnly]),
        (
            "usr/lib/locale/locale-archive",
            [Supported, Supported, ReadOnly],
        ),
        ("etc/locale.conf", [Supported, Supported, ReadOnly]),
        ("etc/default/locale", [Supported, Supported, ReadOnly]),
        // Un montaje que `apply` no sustituye no cambia nada.
        ("etc/resolv.conf", [Supported; 3]),
    ] {
        assert_eq!(of(&t, Ok(vec![t.abs(rel)])), want, "{rel}");
    }
}

#[test]
fn unreadable_mounts_are_unknown_but_a_mount_does_not_hide_the_earlier_answers() {
    let t = board("caps-mounts-unreadable");
    let unreadable = FsError::Sys {
        path: "/proc/self/mountinfo".into(),
        op: "read",
        errno: Errno::EACCES,
    };
    assert_eq!(of(&t, Err(unreadable)), [Unknown; 3]);
    // Con cloud-init activo, sin tzdata y sin localedef, montados o no, el campo dice quién manda
    // o lo que falta.
    let t = board("caps-mounted-order");
    std::fs::remove_dir(t.abs("usr/share/zoneinfo")).unwrap();
    std::fs::remove_file(t.abs("usr/bin/localedef")).unwrap();
    t.mkdir_mode("etc/cloud", 0o755);
    t.write("etc/cloud/cloud.cfg", b"", 0o644);
    let mounted = ["etc/hostname", "etc/localtime", "etc/locale.gen"].map(|rel| t.abs(rel));
    assert_eq!(
        of(&t, Ok(mounted.to_vec())),
        [Ambiguous, Unavailable, Unavailable]
    );
}

/// Los catálogos de la TUI por `app` (plan de P2, §2.11): los locales con su nombre legible y las
/// zonas instaladas de la raíz de `Sources`; sin `SUPPORTED` ni base de zonas, `None`.
#[test]
fn the_catalogs_come_from_the_root_of_the_sources() {
    let t = board("catalogs");
    t.write(
        "usr/share/i18n/SUPPORTED",
        b"de_DE.UTF-8 UTF-8\nen_US.UTF-8 UTF-8\n",
        0o644,
    );
    t.mkdir_mode("usr/share/i18n/locales", 0o755);
    t.write(
        "usr/share/i18n/locales/de_DE",
        b"LC_IDENTIFICATION\nlanguage \"German\"\nterritory \"Germany\"\nEND LC_IDENTIFICATION\n",
        0o644,
    );
    t.mkdir_mode("usr/share/zoneinfo/Europe", 0o755);
    t.write("usr/share/zoneinfo/Europe/Madrid", b"TZif2mad", 0o644);
    let sources = Sources::new(t.path(), &LiveKernel);
    let choice = |name: &str, language: Option<&str>, territory: Option<&str>| LocaleChoice {
        name: name.to_owned(),
        language: language.map(str::to_owned),
        territory: territory.map(str::to_owned),
    };
    assert_eq!(
        locale_catalog(&sources).unwrap(),
        Some(vec![
            choice("de_DE.UTF-8", Some("German"), Some("Germany")),
            choice("en_US.UTF-8", None, None),
        ])
    );
    assert_eq!(
        zone_catalog(&sources).unwrap(),
        Some(vec!["Europe/Madrid".to_owned()])
    );
    std::fs::remove_file(t.abs("usr/share/i18n/SUPPORTED")).unwrap();
    std::fs::remove_file(t.abs("usr/share/zoneinfo/Europe/Madrid")).unwrap();
    std::fs::remove_dir(t.abs("usr/share/zoneinfo/Europe")).unwrap();
    std::fs::remove_dir(t.abs("usr/share/zoneinfo")).unwrap();
    assert_eq!(locale_catalog(&sources).unwrap(), None);
    assert_eq!(zone_catalog(&sources).unwrap(), None);
}

/// networkd y NetworkManager `confirmed`: `supported` solo con la reversión de arranque armada
/// (plan de P3, §2.7 y §2.9).
#[test]
fn a_confirmed_interface_is_supported_only_with_the_boot_recovery_armed() {
    use crate::inventory::Owner;
    use crate::model::{NetworkBackend, OwnerConfidence};
    let owner = |backend| Owner {
        backend,
        confidence: Some(OwnerConfidence::Confirmed),
        evidence: Vec::new(),
    };
    let networkd = owner(NetworkBackend::SystemdNetworkd);
    let nm = owner(NetworkBackend::NetworkManager);
    let of = |armed| -> Vec<(String, Capability)> {
        super::network_capabilities([("ens3", &networkd), ("ens4", &nm)].into_iter(), &[], armed)
            .into_iter()
            .map(|c| (c.interface, c.capability))
            .collect()
    };
    assert_eq!(
        of(true),
        [
            ("ens3".to_owned(), Supported),
            ("ens4".to_owned(), Supported)
        ]
    );
    assert_eq!(
        of(false),
        [("ens3".to_owned(), ReadOnly), ("ens4".to_owned(), ReadOnly)]
    );
}

/// La plataforma de una raíz con `etc` (os-release en `etc` si se da) y `usr/lib` (si se da).
fn platform_of(name: &str, etc: Option<&str>, usr_lib: Option<&str>) -> super::Platform {
    let t = TempRoot::new(name);
    for d in ["etc", "usr", "usr/lib"] {
        t.mkdir_mode(d, 0o755);
    }
    if let Some(text) = etc {
        t.write("etc/os-release", text.as_bytes(), 0o644);
    }
    if let Some(text) = usr_lib {
        t.write("usr/lib/os-release", text.as_bytes(), 0o644);
    }
    super::platform(&Sources::new(t.path(), &LiveKernel))
}

const DEBIAN_13: &str = "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nNAME=\"Debian GNU/Linux\"\n\
                         VERSION_ID=\"13\"\nVERSION=\"13 (trixie)\"\nVERSION_CODENAME=trixie\n\
                         DEBIAN_VERSION_FULL=13.1\nID=debian\n";

/// Solo `ID=debian` con `VERSION_ID=13` es Debian 13 (DA-01): ni otra versión, ni testing, que no
/// tiene `VERSION_ID`, ni un derivado con `ID_LIKE=debian`.
#[test]
fn only_debian_13_is_the_platform() {
    use super::Platform::{Debian13, Other, Unknown};
    assert_eq!(platform_of("pf-13", Some(DEBIAN_13), None), Debian13);
    assert_eq!(platform_of("pf-usr-lib", None, Some(DEBIAN_13)), Debian13);
    let other = |name, text| match platform_of(name, Some(text), None) {
        Other(found) => found,
        p => panic!("{name}: {p:?}"),
    };
    assert_eq!(
        other("pf-12", "ID=debian\nVERSION_ID=\"12\"\n"),
        r#"ID="debian", VERSION_ID="12""#
    );
    assert_eq!(
        other("pf-13.1", "ID=debian\nVERSION_ID=13.1\n"),
        r#"ID="debian", VERSION_ID="13.1""#
    );
    assert_eq!(
        other("pf-testing", "ID=debian\nVERSION_CODENAME=forky\n"),
        r#"ID="debian", VERSION_ID=unset"#
    );
    assert_eq!(
        other(
            "pf-ubuntu",
            "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\n"
        ),
        r#"ID="ubuntu", VERSION_ID="24.04""#
    );
    // Un control del fichero sale escapado, no llega al terminal.
    assert_eq!(
        other("pf-escape", "ID=\"deb\x1bian\"\nVERSION_ID=13\n"),
        r#"ID="deb\u{1b}ian", VERSION_ID="13""#
    );
    assert!(matches!(platform_of("pf-none", None, None), Unknown(_)));
}

/// El rechazo dice qué se encontró y que no se cambió nada.
#[test]
fn outside_debian_13_the_refusal_says_what_os_release_says() {
    let t = TempRoot::new("pf-refusal");
    t.mkdir_mode("etc", 0o755);
    t.write("etc/os-release", DEBIAN_13.as_bytes(), 0o644);
    assert_eq!(
        super::off_platform(&Sources::new(t.path(), &LiveKernel)),
        None
    );
    t.write(
        "etc/os-release",
        b"ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\n",
        0o644,
    );
    assert_eq!(
        super::off_platform(&Sources::new(t.path(), &LiveKernel)).as_deref(),
        Some(
            "DebTune changes the system only on Debian 13 for now, and os-release says \
             ID=\"ubuntu\", VERSION_ID=\"24.04\""
        )
    );
}

/// En Networking, fuera de Debian 13 la plataforma es el motivo de no escribir una interfaz (y la
/// TUI no la edita); un motivo que ya había, más concreto, se queda.
#[test]
fn outside_debian_13_networking_gives_the_platform_as_the_cause() {
    use super::{Platform, restrict_views};
    use crate::app::{BackendNotice, InterfaceView, Management};
    let view = |name: &str, cause: Option<&str>| InterfaceView {
        name: name.to_owned(),
        notice: BackendNotice::Owned,
        capability: Supported,
        management: Management::Unmanaged,
        cause: cause.map(str::to_owned),
        netplan: false,
        configured_read: true,
        fields: Vec::new(),
        routes: Vec::new(),
        routes_locked: None,
        running_routes: None,
    };
    let armed = "the boot recovery is not armed";
    let mut views = vec![view("ens3", None), view("ens4", Some(armed))];
    restrict_views(&mut views, &Platform::Debian13);
    assert_eq!(views, [view("ens3", None), view("ens4", Some(armed))]);
    restrict_views(
        &mut views,
        &Platform::Other(r#"ID="ubuntu", VERSION_ID="24.04""#.to_owned()),
    );
    assert_eq!(
        [views[0].capability, views[1].capability],
        [ReadOnly, ReadOnly]
    );
    assert_eq!(
        views[0].cause.as_deref(),
        Some(
            "DebTune changes the system only on Debian 13 for now, and os-release says \
             ID=\"ubuntu\", VERSION_ID=\"24.04\""
        )
    );
    assert_eq!(views[1].cause.as_deref(), Some(armed));
}

/// Fuera de Debian 13, `supported` pasa a `read_only` (o a `unknown` sin saber la plataforma), en
/// los campos y en cada interfaz; lo que ya era más concreto se queda.
#[test]
fn outside_debian_13_what_would_be_supported_is_read_only() {
    use super::{Capabilities, InterfaceCapability, Platform, restrict};
    let interface = |name: &str, capability| InterfaceCapability {
        interface: name.to_owned(),
        capability,
    };
    let caps = || Capabilities {
        hostname: Supported,
        timezone: Unavailable,
        locale: Supported,
        network: Some(vec![
            interface("ens3", Supported),
            interface("ens4", Ambiguous),
        ]),
    };
    let on = |platform: Platform| {
        let mut c = caps();
        restrict(&mut c, &platform);
        c
    };
    assert_eq!(on(Platform::Debian13), caps());
    let other = on(Platform::Other(String::new()));
    assert_eq!(
        [other.hostname, other.timezone, other.locale],
        [ReadOnly, Unavailable, ReadOnly]
    );
    assert_eq!(
        other.network,
        Some(vec![
            interface("ens3", ReadOnly),
            interface("ens4", Ambiguous)
        ])
    );
    let unknown = on(Platform::Unknown(String::new()));
    assert_eq!(
        [unknown.hostname, unknown.timezone, unknown.locale],
        [Unknown, Unavailable, Unknown]
    );
    assert_eq!(
        unknown.network,
        Some(vec![
            interface("ens3", Unknown),
            interface("ens4", Ambiguous)
        ])
    );
}

/// Sin nada que leer de APT, dpkg ni el marcador de reinicio, `updates check` es un error sin
/// código (DA-10: exit 4).
#[test]
fn updates_check_with_nothing_read_is_an_error_without_code() {
    use std::os::unix::fs::PermissionsExt;
    let root = TempRoot::new("updates-nothing");
    // `NoServices` no ejecuta APT ni dpkg, y `run` ilegible no deja mirar el marcador.
    std::fs::set_permissions(root.abs("run"), std::fs::Permissions::from_mode(0o000)).unwrap();
    let read = super::updates_check(&Sources::new(root.path(), &LiveKernel));
    std::fs::set_permissions(root.abs("run"), std::fs::Permissions::from_mode(0o755)).unwrap();
    if nix::unistd::geteuid().is_root() {
        return; // root lee igual: nada que comprobar.
    }
    let e = read.unwrap_err();
    assert_eq!(e.error.code, None);
    assert!(
        e.error.message.starts_with("nothing could be collected: "),
        "{}",
        e.error.message
    );
}
