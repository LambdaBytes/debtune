use super::{
    ActionKind, GateStep, IndexRecord, Installed, PackageAction, PackageSpace, Seen, attach,
    closing, gate_check, gate_debs, gate_steps, installed, records, risk, simulated, unsettled,
};
use crate::model::TransactionState;
use crate::model::{RiskLevel, RiskReason};

/// `apt-get -s dist-upgrade` del banco de P4-3 (VM `nd`, APT 3.0.4), sin las líneas de cabecera.
const DIST_UPGRADE: &str = "\
Reading package lists...
Building dependency tree...
Calculating upgrade...
The following packages will be REMOVED:
  dt-old
Remv dt-old [1.0]
Inst dt-a [1.0] (1.1 DebTuneBench:bench [amd64])
Inst dt-new (1.0 DebTuneBench:bench [all])
Inst dt-b [1.0] (1.1 DebTuneBench:bench [all])
Conf dt-a (1.1 DebTuneBench:bench [amd64])
Conf dt-new (1.0 DebTuneBench:bench [all])
Conf dt-b (1.1 DebTuneBench:bench [all])
";

/// `dpkg-query -W -f INSTALLED_FORMAT` de ese sistema (con la tabulación real).
fn known() -> Vec<Installed> {
    installed(
        "dt-old\tall\t1.0\tno\tno\t7\tii\n\
         dt-a\tamd64\t1.0\tno\tno\t8\tii\n\
         dt-b\tall\t1.0\tno\tno\t\tii\n\
         dt-ess\tall\t1.0\tyes\tno\t3\tii\n\
         dt-prot\tall\t1.0\tno\tyes\t3\tii\n\
         libx\tamd64\t2\tno\tno\t10\tii\n\
         libx\ti386\t2\tno\tno\t10\tii\n\
         dt-gone2\tamd64\t1\tno\tno\t1\tii\n\
         dt-gone2\ti386\t1\tno\tno\t\trc\n\
         a line without its fields\n",
    )
}

fn action(
    kind: ActionKind,
    package: &str,
    arch: &str,
    old: Option<&str>,
    new: Option<&str>,
) -> PackageAction {
    PackageAction {
        action: kind,
        package: package.to_owned(),
        architecture: arch.to_owned(),
        installed: old.map(str::to_owned),
        version: new.map(str::to_owned),
        sha256: None,
        origins: Vec::new(),
    }
}

#[test]
fn dpkg_fields_are_read_by_tab_and_a_short_line_is_left_out() {
    let k = known();
    assert_eq!(k.len(), 9);
    assert!(k[3].essential && !k[3].protected);
    assert!(k[4].protected);
    assert_eq!(k[2].installed_size, None);
    assert_eq!(k[0].status, "ii");
}

#[test]
fn the_actions_of_a_simulation_are_exact_and_in_order() {
    let s = simulated(DIST_UPGRADE, &known());
    assert_eq!(s.blocked, Vec::<String>::new());
    let mut a = action(
        ActionKind::Upgrade,
        "dt-a",
        "amd64",
        Some("1.0"),
        Some("1.1"),
    );
    a.origins = vec!["DebTuneBench:bench".to_owned()];
    let mut b = action(ActionKind::Upgrade, "dt-b", "all", Some("1.0"), Some("1.1"));
    b.origins = a.origins.clone();
    let mut new = action(ActionKind::Install, "dt-new", "all", None, Some("1.0"));
    new.origins = a.origins.clone();
    // La baja toma su arquitectura de dpkg: `Remv` no la dice.
    let old = action(ActionKind::Remove, "dt-old", "all", Some("1.0"), None);
    assert_eq!(s.actions, vec![a, b, new, old]);
    assert_eq!(s.actions[0].index_spec().as_deref(), Some("dt-a:amd64"));
    assert_eq!(s.actions[3].index_spec(), None);
}

/// Cada una sola bloquea, con su motivo y sin copiar la línea.
#[test]
fn what_cannot_be_authorized_blocks_the_plan() {
    let k = known();
    let blocked = |text: &str| simulated(text, &k).blocked;
    assert_eq!(
        blocked("Purg dt-old [1.0]\n"),
        ["the plan would purge dt-old: DebTune does not purge packages"]
    );
    assert_eq!(
        blocked("Inst dt-a [1.0] (http://user:secret@host/ x)\nInst nope\n"),
        ["apt-get -s printed 2 action lines that are not understood"]
    );
    assert_eq!(
        blocked("Inst dt-a:i386 [1.0] (1.1 o [amd64])\n"),
        ["apt-get -s printed 1 action lines that are not understood"]
    );
    assert!(
        blocked("Conf dt-b (1.1 DebTuneBench:bench [all])\n")[0]
            .starts_with("the plan configures dt-b:all 1.1, which it does not install")
    );
    assert_eq!(
        blocked("Inst dt-a [1.0] (1.1 o [amd64])\nInst dt-a [1.0] (1.2 o [amd64])\n"),
        ["the plan has two actions on dt-a:amd64"]
    );
    assert_eq!(
        blocked("Remv dt-ess [1.0]\nRemv dt-prot [1.0]\n"),
        [
            "the plan removes dt-ess:all, which is essential or protected",
            "the plan removes dt-prot:all, which is essential or protected",
        ]
    );
    assert_eq!(
        blocked("Remv libx [2]\n"),
        ["the plan removes libx, and dpkg lists it for more than one architecture"]
    );
    assert_eq!(
        blocked("Remv dt-old [1.0\nRemv dt-old [1.0] junk\nPurg dt-old\n"),
        ["apt-get -s printed 3 action lines that are not understood"]
    );
    assert_eq!(blocked("Remv dt-old [1.0] [dt-a ]\n"), Vec::<String>::new());
    assert_eq!(
        blocked("Remv dt-old [1.0] [dt-a [junk]\n"),
        ["apt-get -s printed 1 action lines that are not understood"]
    );
    assert_eq!(
        blocked("Remv dt-gone [1]\n"),
        ["the plan removes dt-gone, which dpkg does not list as installed"]
    );
    // Lo que dpkg solo recuerda (`rc`) no es otro paquete instalado.
    let s = simulated("Remv dt-gone2 [1]\n", &k);
    assert_eq!(s.blocked, Vec::<String>::new());
    assert_eq!(s.actions[0].architecture, "amd64");
    // Con `:arch`, la baja de multiarch es única.
    let s = simulated("Remv libx:i386 [2]\n", &k);
    assert_eq!(s.blocked, Vec::<String>::new());
    assert_eq!(s.actions[0].architecture, "i386");
}

const SHA_A: &str = "8c0b662b8db73b29689cf870facadad8c1d2836dbd86f13153aa3dbf87b3b8dd";
const SHA_B: &str = "3dd1224b1c0870c3387373e1c1831de310342dd5176c013a3d7666231239593d";

#[test]
fn index_records_keep_their_identity_hash_and_sizes() {
    let text = format!(
        "Package: dt-a\nArchitecture: amd64\nVersion: 1.1\nDescription: x\n continued: line\n\
         Filename: ./dt-a_1.1_amd64.deb\nSize: 780\nInstalled-Size: 9\nSHA256: {SHA_A}\n\n\
         Package: dt-new\nArchitecture: all\nVersion: 1.0\nFilename: ./dt-new_1.0_all.deb\n\
         Size: 700\n"
    );
    let all = records(&format!(
        "{text}\nPackage: dt-a\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0\n"
    ));
    // El de dpkg no lleva `Filename`: no se descarga.
    assert!(!all[2].downloadable && all[0].downloadable);
    let r = all[..2].to_vec();
    assert_eq!(
        r,
        vec![
            IndexRecord {
                downloadable: true,
                package: "dt-a".into(),
                architecture: "amd64".into(),
                version: "1.1".into(),
                sha256: Some(SHA_A.into()),
                size: Some(780),
                installed_size: Some(9),
            },
            IndexRecord {
                downloadable: true,
                package: "dt-new".into(),
                architecture: "all".into(),
                version: "1.0".into(),
                sha256: None,
                size: Some(700),
                installed_size: None,
            },
        ]
    );
}

fn record(package: &str, arch: &str, version: &str, sha: &str, size: u64, kib: u64) -> IndexRecord {
    IndexRecord {
        downloadable: true,
        package: package.into(),
        architecture: arch.into(),
        version: version.into(),
        sha256: Some(sha.into()),
        size: Some(size),
        installed_size: Some(kib),
    }
}

#[test]
fn each_new_package_gets_its_sha256_and_the_space_is_summed() {
    let k = known();
    let mut actions = vec![
        action(
            ActionKind::Upgrade,
            "dt-a",
            "amd64",
            Some("1.0"),
            Some("1.1"),
        ),
        action(ActionKind::Remove, "dt-old", "all", Some("1.0"), None),
    ];
    // El mismo `.deb` en dos fuentes es un solo fichero.
    let index = [
        record("dt-a", "amd64", "1.1", SHA_A, 780, 9),
        record("dt-a", "amd64", "1.1", SHA_A, 780, 9),
        record("dt-a", "amd64", "1.0", SHA_B, 1, 1),
    ];
    let (space, blocked) = attach(&mut actions, &index, &k);
    assert_eq!(blocked, Vec::<String>::new());
    assert_eq!(actions[0].sha256.as_deref(), Some(SHA_A));
    assert_eq!(actions[1].sha256, None);
    // 9 nuevos menos 8 del dt-a de antes y 7 del dt-old que se va.
    assert_eq!(
        space,
        PackageSpace {
            download_bytes: Some(780),
            installed_change_kib: Some(-6),
        }
    );
}

#[test]
fn a_package_without_one_sha256_in_the_index_blocks() {
    let k = known();
    let up = || {
        vec![action(
            ActionKind::Upgrade,
            "dt-a",
            "amd64",
            Some("1.0"),
            Some("1.1"),
        )]
    };
    let mut a = up();
    let (_, blocked) = attach(&mut a, &[], &k);
    assert_eq!(
        blocked,
        ["the package index has no record of dt-a:amd64 1.1"]
    );
    let mut a = up();
    let two = [
        record("dt-a", "amd64", "1.1", SHA_A, 1, 1),
        record("dt-a", "amd64", "1.1", SHA_B, 1, 1),
    ];
    let (_, blocked) = attach(&mut a, &two, &k);
    assert_eq!(
        blocked,
        ["the package index gives 2 different files for dt-a:amd64 1.1"]
    );
    let mut a = up();
    let bad = [record("dt-a", "amd64", "1.1", "ABC", 1, 1)];
    let (_, blocked) = attach(&mut a, &bad, &k);
    assert_eq!(
        blocked,
        ["the package index gives a SHA-256 for dt-a:amd64 1.1 that is not one"]
    );
    // Otra arquitectura no vale.
    let mut a = up();
    let (_, blocked) = attach(&mut a, &[record("dt-a", "i386", "1.1", SHA_A, 1, 1)], &k);
    assert_eq!(blocked.len(), 1);
    // Una fuente sin SHA-256 (solo SHA-512): APT podría descargar la suya.
    let mut a = up();
    let mut no_sha = record("dt-a", "amd64", "1.1", SHA_A, 1, 1);
    no_sha.sha256 = None;
    let both = [record("dt-a", "amd64", "1.1", SHA_A, 1, 1), no_sha];
    let (_, blocked) = attach(&mut a, &both, &k);
    assert_eq!(blocked, ["a source of dt-a:amd64 1.1 gives no SHA-256"]);
    // El registro de dpkg (sin `Filename`) no se descarga: no cuenta.
    let mut a = up();
    let mut from_dpkg = record("dt-a", "amd64", "1.1", SHA_A, 1, 1);
    from_dpkg.downloadable = false;
    from_dpkg.sha256 = None;
    let with_dpkg = [record("dt-a", "amd64", "1.1", SHA_A, 1, 1), from_dpkg];
    let (_, blocked) = attach(&mut a, &with_dpkg, &k);
    assert_eq!(blocked, Vec::<String>::new());
    assert_eq!(a[0].sha256.as_deref(), Some(SHA_A));
}

#[test]
fn a_package_that_changes_architecture_keeps_its_old_size() {
    // dt-old 1.0 es `all`; su 2.0, `amd64`.
    let up = action(
        ActionKind::Upgrade,
        "dt-old",
        "amd64",
        Some("1.0"),
        Some("2.0"),
    );
    let index = [record("dt-old", "amd64", "2.0", SHA_A, 5, 10)];
    let (space, _) = attach(&mut [up], &index, &known());
    assert_eq!(space.installed_change_kib, Some(3));
}

#[test]
fn a_status_record_with_a_filename_is_downloadable_and_needs_its_sha256() {
    // Un índice que trae `Status` sigue siendo descargable: sin SHA-256, bloquea.
    let text = format!(
        "Package: dt-a\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.1\n\
         Filename: ./a.deb\nSHA512: abc\n\nPackage: dt-a\nArchitecture: amd64\nVersion: 1.1\n\
         Filename: ./b.deb\nSHA256: {SHA_A}\n"
    );
    let mut a = vec![action(
        ActionKind::Upgrade,
        "dt-a",
        "amd64",
        Some("1.0"),
        Some("1.1"),
    )];
    let (_, blocked) = attach(&mut a, &records(&text), &known());
    assert_eq!(blocked, ["a source of dt-a:amd64 1.1 gives no SHA-256"]);
}

#[test]
fn fields_are_read_as_deb822_whatever_their_case_or_separator() {
    // `filename:` en minúsculas y `Filename:` con tabulador: APT 3.0.3 los conserva así, y elige
    // esa fuente, que solo da SHA-512.
    for filename in ["filename: ./a.deb", "Filename:\t./a.deb"] {
        // Con una continuación de `Description` de un espacio y un U+00A0 antes de `Filename`.
        let text = format!(
            "package: dt-a\narchitecture: amd64\nversion: 1.1\nDescription: x\n \u{a0}\n\
             {filename}\nSHA512: abc\n\n\
             Package:\tdt-a\nArchitecture: amd64\nVersion: 1.1\nFilename: ./b.deb\n\
             sha256:\t{SHA_A}\n"
        );
        let r = records(&text);
        assert!(
            r.iter().all(|r| r.downloadable && r.package == "dt-a"),
            "{r:?}"
        );
        assert_eq!(r[1].sha256.as_deref(), Some(SHA_A));
        let mut a = vec![action(
            ActionKind::Upgrade,
            "dt-a",
            "amd64",
            Some("1.0"),
            Some("1.1"),
        )];
        let (_, blocked) = attach(&mut a, &r, &known());
        assert_eq!(
            blocked,
            ["a source of dt-a:amd64 1.1 gives no SHA-256"],
            "{filename}"
        );
    }
}

#[test]
fn what_dpkg_only_remembers_does_not_hide_the_old_size() {
    // dt-x 1.0 `all` instalado y su `i386` en `rc`; el 2.0 es `amd64`.
    let known = installed("dt-x\tall\t1.0\tno\tno\t6\tii\ndt-x\ti386\t1.0\tno\tno\t\trc\n");
    let mut a = vec![action(
        ActionKind::Upgrade,
        "dt-x",
        "amd64",
        Some("1.0"),
        Some("2.0"),
    )];
    let (space, _) = attach(
        &mut a,
        &[record("dt-x", "amd64", "2.0", SHA_A, 5, 10)],
        &known,
    );
    assert_eq!(space.installed_change_kib, Some(4));
}

#[test]
fn the_space_is_unknown_when_a_size_is() {
    let k = known();
    // dt-b no tiene `Installed-Size` en dpkg.
    let mut actions = vec![action(
        ActionKind::Upgrade,
        "dt-b",
        "all",
        Some("1.0"),
        Some("1.1"),
    )];
    let index = [record("dt-b", "all", "1.1", SHA_A, 5, 5)];
    let (space, _) = attach(&mut actions, &index, &k);
    assert_eq!(space.download_bytes, Some(5));
    assert_eq!(space.installed_change_kib, None);
}

#[test]
fn removals_and_access_or_boot_packages_are_high_risk() {
    let up = action(
        ActionKind::Upgrade,
        "dt-a",
        "amd64",
        Some("1.0"),
        Some("1.1"),
    );
    assert_eq!(risk(&[up.clone()]).level, RiskLevel::Low);
    assert!(risk(&[up.clone()]).reasons.is_empty());
    let gone = action(ActionKind::Remove, "dt-old", "all", Some("1.0"), None);
    let r = risk(&[up.clone(), gone]);
    assert_eq!(r.level, RiskLevel::High);
    assert_eq!(r.reasons, [RiskReason::PackagesWillBeRemoved]);
    for name in [
        "openssh-server",
        "linux-image-6.12.57+deb13-arm64",
        "raspi-firmware",
    ] {
        let a = action(ActionKind::Upgrade, name, "arm64", Some("1"), Some("2"));
        assert_eq!(
            risk(&[a]).reasons,
            [RiskReason::AccessOrBootPackageWillChange],
            "{name}"
        );
    }
}

/// Lo que recibió la puerta en la VM `nd` (APT 3.0.4) con `dist-upgrade` del banco, abreviado.
const GATE_STDIN: &str = "VERSION 3
APT::Architecture=amd64
APT::Install-Recommends=1
Dir::Etc::sourcelist=/etc/apt/sources.list

dt-old 1.0 all none > - - none **REMOVE**
dt-a 1.0 amd64 none < 1.1 amd64 none /var/cache/apt/archives/dt-a_1.1_amd64.deb
dt-new - - none < 1.0 all none /var/cache/apt/archives/dt-new_1.0_all.deb
dt-a 1.0 amd64 none < 1.1 amd64 none **CONFIGURE**
dt-new - - none < 1.0 all none **CONFIGURE**
";

fn authorized() -> Vec<PackageAction> {
    let mut a = action(
        ActionKind::Upgrade,
        "dt-a",
        "amd64",
        Some("1.0"),
        Some("1.1"),
    );
    a.sha256 = Some(SHA_A.to_owned());
    let mut n = action(ActionKind::Install, "dt-new", "all", None, Some("1.0"));
    n.sha256 = Some(SHA_B.to_owned());
    vec![
        a,
        n,
        action(ActionKind::Remove, "dt-old", "all", Some("1.0"), None),
    ]
}

#[test]
fn the_gate_reads_what_apt_will_do_after_its_configuration() {
    let steps = gate_steps(GATE_STDIN).unwrap();
    assert_eq!(steps.len(), 5);
    assert_eq!(
        steps[0],
        GateStep::Remove {
            package: "dt-old".into(),
            architecture: "all".into(),
            version: "1.0".into(),
        }
    );
    assert_eq!(
        steps[2],
        GateStep::Unpack {
            package: "dt-new".into(),
            architecture: "all".into(),
            version: "1.0".into(),
            installed: None,
            deb: "/var/cache/apt/archives/dt-new_1.0_all.deb".into(),
        }
    );
    assert_eq!(gate_check(&steps, &authorized()), Ok(()));
    assert_eq!(
        gate_debs(&steps, &authorized()),
        [
            ("/var/cache/apt/archives/dt-a_1.1_amd64.deb", Some(SHA_A)),
            ("/var/cache/apt/archives/dt-new_1.0_all.deb", Some(SHA_B)),
        ]
    );
}

#[test]
fn the_gate_refuses_what_it_does_not_understand() {
    let without = |text: &str| gate_steps(text).unwrap_err();
    assert_eq!(
        without("VERSION 2\n\nx\n"),
        "the hook did not get VERSION 3"
    );
    assert_eq!(
        without("VERSION 3\nA=1\n"),
        "the hook got no list of actions"
    );
    assert_eq!(
        without("VERSION 3\n\ndt-a 1.0 amd64 none < 1.1 amd64 none **ERROR**\n"),
        "the hook got an action on dt-a it does not understand"
    );
    assert_eq!(
        without("VERSION 3\n\ndt-a 1.0 amd64\n"),
        "the hook got an action line it does not understand"
    );
    assert_eq!(
        without("VERSION 3\n\ndt-a 1.0 amd64 none < - - none **CONFIGURE**\n"),
        "the hook got an action on dt-a it does not understand"
    );
}

/// Cada una sola veta: lo que dpkg haría tiene que ser exactamente lo autorizado.
#[test]
fn the_gate_vetoes_anything_that_was_not_authorized() {
    let check = |extra: &str| {
        let text = format!("{GATE_STDIN}{extra}");
        gate_check(&gate_steps(&text).unwrap(), &authorized())
    };
    assert_eq!(
        check("dt-b 1.0 all none < 1.1 all none /var/cache/apt/archives/dt-b_1.1_all.deb\n"),
        Err("APT would do something on dt-b:all that was not authorized".into())
    );
    assert_eq!(
        check("dt-c 1.0 all none > - - none **REMOVE**\n"),
        Err("APT would do something on dt-c:all that was not authorized".into())
    );
    // Configurar otra cosa (una configuración pendiente) tampoco.
    assert_eq!(
        check("dt-t 1.1 all none = 1.1 all none **CONFIGURE**\n"),
        Err("APT would do something on dt-t:all that was not authorized".into())
    );
    // Otra versión, otra arquitectura o dos veces el mismo `.deb`.
    let replace = |from: &str, to: &str| {
        gate_check(
            &gate_steps(&GATE_STDIN.replacen(from, to, 1)).unwrap(),
            &authorized(),
        )
    };
    assert!(replace("< 1.1 amd64 none /var", "< 1.2 amd64 none /var").is_err());
    assert!(replace("< 1.0 all none /var", "< 1.0 i386 none /var").is_err());
    assert!(check("dt-a 1.0 amd64 none < 1.1 amd64 none /tmp/dt-a.deb\n").is_err());
    // Desde otra versión instalada que la autorizada, o un alta que ya no lo es.
    assert!(
        replace(
            "dt-a 1.0 amd64 none < 1.1 amd64 none /var",
            "dt-a 1.05 amd64 none < 1.1 amd64 none /var"
        )
        .is_err()
    );
    assert!(
        replace(
            "dt-new - - none < 1.0 all none /var",
            "dt-new 0.9 all none < 1.0 all none /var"
        )
        .is_err()
    );
    assert!(
        replace(
            "dt-a 1.0 amd64 none < 1.1 amd64 none /var",
            "dt-a - - none < 1.1 amd64 none /var"
        )
        .is_err()
    );
    // Lo autorizado que APT deja fuera también veta.
    let short = GATE_STDIN.replace("dt-old 1.0 all none > - - none **REMOVE**\n", "");
    assert_eq!(
        gate_check(&gate_steps(&short).unwrap(), &authorized()),
        Err("APT would leave out dt-old:all, which was authorized".into())
    );
}

#[test]
fn what_dpkg_left_unfinished_is_listed() {
    let k = installed(
        "a\tamd64\t1\tno\tno\t1\tii\nb\tall\t1\tno\tno\t1\trc\nc\tall\t1\tno\tno\t1\tiU\n\
         d\tall\t1\tno\tno\t1\tit\ne\tall\t1\tno\tno\t1\tun\n",
    );
    assert_eq!(unsettled(&k), ["c:all", "d:all"]);
}

/// Cada rama de la regla de cierre, con dpkg antes (`1.0`, `dt-old` instalado) y después.
#[test]
fn a_package_transaction_closes_by_what_dpkg_shows() {
    let actions = authorized();
    let before = installed("dt-a\tamd64\t1.0\tno\tno\t8\tii\ndt-old\tall\t1.0\tno\tno\t7\tii\n");
    let after = installed(
        "dt-a\tamd64\t1.1\tno\tno\t9\tii\ndt-new\tall\t1.0\tno\tno\t4\tii\n\
         dt-old\tall\t1.0\tno\tno\t\trc\n",
    );
    let half = installed("dt-a\tamd64\t1.1\tno\tno\t9\tii\ndt-old\tall\t1.0\tno\tno\t7\tii\n");
    let seen = |gated, exits: (Option<i32>, Option<i32>), audit, known| Seen {
        gated,
        vetoed: None,
        download_exit: exits.0,
        install_exit: exits.1,
        audit,
        known,
    };
    let state = |s: Seen<'_>| closing(&actions, &s).0;
    let ok = (Some(0), Some(0));
    assert_eq!(
        state(seen(true, ok, Some(""), Some(&after))),
        TransactionState::Committed
    );
    // Todo alcanzado, pero APT no acabó bien (un `Post-Invoke` que falla).
    assert_eq!(
        state(seen(true, (Some(0), Some(100)), Some(""), Some(&after))),
        TransactionState::Unverified
    );
    // Sin la marca de la puerta, todo alcanzado no es `committed`.
    assert_eq!(
        state(seen(false, ok, Some(""), Some(&after))),
        TransactionState::Unverified
    );
    assert_eq!(
        state(seen(true, ok, Some(""), Some(&half))),
        TransactionState::Partial
    );
    assert_eq!(
        state(seen(
            true,
            ok,
            Some("dt-fail half configured"),
            Some(&before)
        )),
        TransactionState::Partial
    );
    // Sin puerta ni cambios: dpkg no corrió. Con puerta, no se puede descartar.
    assert_eq!(
        state(seen(false, (Some(100), None), Some(""), Some(&before))),
        TransactionState::Failed
    );
    assert_eq!(
        state(seen(true, ok, Some(""), Some(&before))),
        TransactionState::Unverified
    );
    assert_eq!(
        state(seen(true, ok, None, Some(&after))),
        TransactionState::Unverified
    );
    assert_eq!(
        state(seen(true, ok, Some(""), None)),
        TransactionState::Unverified
    );
}

/// Sin dpkg, el cierre dice por qué: el veto de la puerta, APT antes de dpkg o la descarga.
#[test]
fn a_transaction_without_dpkg_says_why() {
    let actions = authorized();
    let before = installed("dt-a\tamd64\t1.0\tno\tno\t8\tii\ndt-old\tall\t1.0\tno\tno\t7\tii\n");
    let note = |vetoed, exits: (Option<i32>, Option<i32>)| {
        let seen = Seen {
            gated: false,
            vetoed,
            download_exit: exits.0,
            install_exit: exits.1,
            audit: Some(""),
            known: Some(&before),
        };
        let (state, note) = closing(&actions, &seen);
        assert_eq!(state, TransactionState::Failed);
        note
    };
    assert!(
        note(Some("APT would leave out dt-old:all"), (Some(0), Some(100))).starts_with(
            "dpkg was not run: the gate refused what APT would do (APT would leave out"
        )
    );
    assert!(
        note(None, (Some(0), Some(100)))
            .starts_with("dpkg was not run: APT stopped before it (exit 100)")
    );
    assert_eq!(
        note(None, (Some(100), None)),
        "no package was changed: apt-get could not download them (exit 100)"
    );
    assert_eq!(
        note(None, (None, None)),
        "no package was changed: dpkg was not run"
    );
}
