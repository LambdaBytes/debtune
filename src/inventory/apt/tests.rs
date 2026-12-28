use std::fs;

use super::{
    AptIndex, AptMode, AptOutput, Candidate, Expiry, IndexState, REBOOT_PACKAGES_LIMIT, Reboot,
    Removal, Simulation, declared_empty, held, inst, known_origins, reboot, simulation, updates,
};
use crate::fsops::tests::TempRoot;
use crate::inventory::{BusProperty, LiveKernel, Sources, Tools, Warnings};

/// Lo que dirían APT y dpkg; el resto no se pregunta.
struct Apt {
    targets: &'static str,
    /// Cuántas líneas escribe `apt-get` por stderr al acabar bien.
    warnings: usize,
    upgrade: Result<&'static str, &'static str>,
    dist_upgrade: Result<&'static str, &'static str>,
    wants: &'static str,
    audit: &'static str,
}

impl Tools for Apt {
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
    fn apt_index_targets(&self) -> Result<AptOutput, String> {
        Ok(AptOutput {
            stdout: self.targets.to_owned(),
            warnings: self.warnings,
            problems: 0,
        })
    }
    fn apt_simulate(&self, mode: AptMode) -> Result<AptOutput, String> {
        match mode {
            AptMode::Upgrade => self.upgrade,
            AptMode::DistUpgrade => self.dist_upgrade,
        }
        .map(|stdout| AptOutput {
            stdout: stdout.to_owned(),
            warnings: 0,
            problems: 0,
        })
        .map_err(str::to_owned)
    }
    fn package_wants(&self) -> Result<String, String> {
        Ok(self.wants.to_owned())
    }
    fn dpkg_audit(&self) -> Result<String, String> {
        Ok(self.audit.to_owned())
    }
}

const LISTS: &str = "/var/lib/apt/lists/";

/// Dos fuentes como las de la VM `nm` (`apt-get indextargets --no-release-info`, 9-12-2026, solo
/// los campos que se leen): la de seguridad con su `InRelease`, su `Packages` comprimido y un
/// `binary-all` opcional que Debian no publica, y otra sin `Release` ni listas.
const TARGETS: &str = "\
MetaKey: main/source/Sources
Filename: /var/lib/apt/lists/_etc_apt_mirrors_debian-security.list_dists_trixie-security_main_source_Sources
Optional: no
Base-URI: mirror+file:/etc/apt/mirrors/debian-security.list/dists/trixie-security/
Sourcesentry: /etc/apt/sources.list.d/debian.sources:2
Target-Of: deb-src

MetaKey: main/binary-amd64/Packages
Filename: /var/lib/apt/lists/_etc_apt_mirrors_debian-security.list_dists_trixie-security_main_binary-amd64_Packages
Optional: no
Base-URI: mirror+file:/etc/apt/mirrors/debian-security.list/dists/trixie-security/
Sourcesentry: /etc/apt/sources.list.d/debian.sources:2
Target-Of: deb

MetaKey: main/binary-all/Packages
Filename: /var/lib/apt/lists/_etc_apt_mirrors_debian-security.list_dists_trixie-security_main_binary-all_Packages
Optional: yes
Base-URI: mirror+file:/etc/apt/mirrors/debian-security.list/dists/trixie-security/
Sourcesentry: /etc/apt/sources.list.d/debian.sources:2
Target-Of: deb

MetaKey: main/binary-amd64/Packages
Filename: /var/lib/apt/lists/deb.example.org_debian_dists_example_main_binary-amd64_Packages
Optional: no
Base-URI: https://user:secret@deb.example.org/debian/dists/example/
Sourcesentry: /etc/apt/sources.list.d/example.list:1
Target-Of: deb
";
const IN_RELEASE: &str = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nOrigin: Debian\n\
                          Label: Debian-Security\nSuite: stable-security\nVersion: 13\n\
                          Codename: trixie-security\n\
                          Date: Wed, 09 Dec 2026 03:17:19 UTC\n\
                          Valid-Until: Wed, 16 Dec 2026 03:17:19 UTC\n\
                          -----BEGIN PGP SIGNATURE-----\nDate: Thu, 01 Jan 2099 00:00:00 UTC\n";

const UPGRADE: &str = "\
Inst libssl3t64 [3.5.9-1~deb13u1] (3.5.10-1~deb13u1 Debian-Security:13/stable-security [amd64])
Conf libssl3t64 (3.5.10-1~deb13u1 Debian-Security:13/stable-security [amd64])
";
const DIST_UPGRADE: &str = "\
Inst libssl3t64 [3.5.9-1~deb13u1] (3.5.10-1~deb13u1 Debian-Security:13/stable-security [amd64]) []
Inst linux-image-6.12.58+deb13-amd64 (6.12.58-1 Debian:13.8/stable [amd64])
Remv linux-image-6.12.38+deb13-amd64 [6.12.38-1]
Conf libssl3t64 (3.5.10-1~deb13u1 Debian-Security:13/stable-security [amd64])
";

fn apt() -> Apt {
    Apt {
        targets: TARGETS,
        warnings: 0,
        upgrade: Ok(UPGRADE),
        dist_upgrade: Ok(DIST_UPGRADE),
        wants: "install\tlibc6\nhold\tlinux-image-amd64\nhold\tlibfoo:i386\ndeinstall\told\n",
        audit: "",
    }
}

/// 2026-12-10T00:00:00Z: el `Release` de seguridad aún vale.
const NOW: i64 = 1_796_860_800;

fn tree() -> TempRoot {
    let root = TempRoot::new("apt");
    fs::create_dir_all(root.abs("var/lib/apt/lists")).unwrap();
    let lists = |name: &str| root.abs(&format!("{}{name}", &LISTS[1..]));
    fs::write(
        lists("_etc_apt_mirrors_debian-security.list_dists_trixie-security_InRelease"),
        IN_RELEASE,
    )
    .unwrap();
    fs::write(
        lists("_etc_apt_mirrors_debian-security.list_dists_trixie-security_main_binary-amd64_Packages.lz4"),
        "",
    )
    .unwrap();
    root
}

#[test]
fn what_apt_sees_is_read_by_source_and_by_mode() {
    let root = tree();
    fs::write(root.abs("run/reboot-required"), "").unwrap();
    fs::write(
        root.abs("run/reboot-required.pkgs"),
        "linux-image-6.12.58+deb13-amd64\nlibssl3t64\nlibssl3t64\n",
    )
    .unwrap();
    let tools = apt();
    let sources = Sources::new(root.path(), &LiveKernel).with_tools(&tools);
    let mut w = Warnings::default();
    let got = updates(&sources, NOW, &mut w);
    assert_eq!(
        w.0,
        [
            "no Release file of /etc/apt/sources.list.d/example.list:1 is downloaded",
            // `Debian:13.8/stable` no es de ningún `Release` leído.
            "1 origins of candidates are not shown: they name no Release that was read, or one whose fields are not plain names"
        ]
    );

    let s = got.sources.unwrap();
    assert_eq!(s.len(), 2);
    assert_eq!(s[0].label.as_deref(), Some("Debian-Security"));
    assert_eq!(s[0].suite.as_deref(), Some("stable-security"));
    assert_eq!(s[0].codename.as_deref(), Some("trixie-security"));
    // `Date` de los campos, no de lo que va tras la firma.
    assert_eq!(s[0].date.as_deref(), Some("2026-12-09T03:17:19Z"));
    assert_eq!(s[0].valid_until.as_deref(), Some("2026-12-16T03:17:19Z"));
    assert_eq!(s[0].expiry, Expiry::Valid);
    assert_eq!(
        s[0].indexes,
        [AptIndex {
            target: "main/binary-amd64/Packages".to_owned(),
            state: IndexState::Present,
        }]
    );
    // Sin credenciales, sin release, sin fechas y con su lista ausente.
    assert_eq!(
        s[1].entry.as_deref(),
        Some("/etc/apt/sources.list.d/example.list:1")
    );
    assert_eq!(
        (&s[1].label, &s[1].date, s[1].expiry),
        (&None, &None, Expiry::Unknown)
    );
    assert_eq!(s[1].indexes[0].state, IndexState::Missing);

    let upgrade = got.upgrade.unwrap();
    assert_eq!(upgrade.upgrades.len(), 1);
    assert!(upgrade.installs.is_empty() && upgrade.removals.is_empty());
    let full = got.dist_upgrade.unwrap();
    assert_eq!(full.upgrades, upgrade.upgrades);
    assert_eq!(
        full.installs,
        [Candidate {
            package: "linux-image-6.12.58+deb13-amd64".to_owned(),
            architecture: Some("amd64".to_owned()),
            installed: None,
            version: "6.12.58-1".to_owned(),
            origins: vec![],
        }]
    );
    assert_eq!(
        full.removals,
        [Removal {
            package: "linux-image-6.12.38+deb13-amd64".to_owned(),
            installed: Some("6.12.38-1".to_owned()),
        }]
    );
    assert_eq!(
        got.held.unwrap(),
        ["linux-image-amd64".to_owned(), "libfoo:i386".to_owned()]
    );
    assert_eq!(
        got.reboot.unwrap(),
        Reboot {
            marker: true,
            packages: Some(vec![
                "libssl3t64".to_owned(),
                "linux-image-6.12.58+deb13-amd64".to_owned()
            ]),
        }
    );
    assert_eq!(got.dpkg_audit.as_deref(), Some(""));
}

#[test]
fn an_expired_release_and_a_failed_mode_are_said_as_such() {
    let root = tree();
    let tools = Apt {
        dist_upgrade: Err("apt-get -s dist-upgrade failed (exit status: 100): E: broken"),
        ..apt()
    };
    let sources = Sources::new(root.path(), &LiveKernel).with_tools(&tools);
    let mut w = Warnings::default();
    // 2026-12-17: después de `Valid-Until`.
    let got = updates(&sources, NOW + 7 * 86_400, &mut w);
    assert_eq!(got.sources.unwrap()[0].expiry, Expiry::Expired);
    assert!(got.upgrade.is_some());
    assert_eq!(got.dist_upgrade, None);
    assert!(
        w.0.contains(&"apt-get -s dist-upgrade failed (exit status: 100): E: broken".to_owned())
    );
    // Sin marcador: ningún paquete lo pidió.
    assert_eq!(
        got.reboot.unwrap(),
        Reboot {
            marker: false,
            packages: Some(vec![]),
        }
    );
}

/// Lo que APT escribe no sale: ni su stderr ni la URI, que llevan las credenciales.
#[test]
fn neither_apt_messages_nor_uris_are_shown() {
    let root = tree();
    let tools = Apt {
        warnings: 2,
        ..apt()
    };
    let sources = Sources::new(root.path(), &LiveKernel).with_tools(&tools);
    let mut w = Warnings::default();
    let got = updates(&sources, NOW, &mut w);
    assert!(
        w.0.contains(
            &"apt-get indextargets printed 2 warning lines; run apt-get indextargets to see them"
                .to_owned()
        )
    );
    let shown = format!("{}{:?}", serde_json::to_string(&got).unwrap(), w.0);
    // Los nombres de las listas no se muestran.
    assert!(!shown.contains("binary-amd64"), "{shown}");
    assert!(
        !shown.contains("secret") && !shown.contains("deb.example.org"),
        "{shown}"
    );
}

#[test]
fn a_flat_repository_a_release_without_expiry_and_an_unreadable_package_list() {
    let root = tree();
    let lists = |name: &str| root.abs(&format!("var/lib/apt/lists/{name}"));
    fs::write(
        lists("local.example_repo_._Release"),
        "Origin: local\nDate: Wed, 09 Dec 2026 03:17:19 UTC\n",
    )
    .unwrap();
    fs::write(lists("local.example_repo_._Packages"), "").unwrap();
    // El marcador está, pero su lista de paquetes no se puede leer.
    fs::write(root.abs("run/reboot-required"), "").unwrap();
    fs::create_dir(root.abs("run/reboot-required.pkgs")).unwrap();
    let tools = Apt {
        targets: "MetaKey: Packages\n\
                  Filename: /var/lib/apt/lists/local.example_repo_._Packages\n\
                  Optional: no\n\
                  Base-URI: http://local.example/repo/./\n\
                  Target-Of: deb\n",
        ..apt()
    };
    let sources = Sources::new(root.path(), &LiveKernel).with_tools(&tools);
    let mut w = Warnings::default();
    let got = updates(&sources, NOW, &mut w);
    let s = &got.sources.unwrap()[0];
    assert_eq!(s.expiry, Expiry::NotPublished);
    assert_eq!(s.valid_until, None);
    assert_eq!(
        s.indexes,
        [AptIndex {
            target: "Packages".to_owned(),
            state: IndexState::Present,
        }]
    );
    assert_eq!(
        got.reboot.unwrap(),
        Reboot {
            marker: true,
            packages: None,
        }
    );
    // Su `Release` no tiene `Label`: sus orígenes no se muestran.
    assert_eq!(
        w.0[0],
        "3 origins of candidates are not shown: they name no Release that was read, or one whose fields are not plain names"
    );
    assert!(
        w.0[1].starts_with("cannot read /run/reboot-required.pkgs"),
        "{:?}",
        w.0
    );
    assert_eq!(w.0.len(), 2, "{:?}", w.0);
}

/// Un `Release` como el de trixie-security (apt 3.0.3, 9-12-2026): `non-free-firmware` no publica
/// nada para arm64 y lo declara con tamaño 0 en sus sumas; APT no guarda esa lista (#28).
#[test]
fn a_list_its_release_declares_empty_is_not_missing() {
    const MD5: &str = "d41d8cd98f00b204e9800998ecf8427e";
    const SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let sum = |hash: &str, size: u32, name: &str| format!(" {hash} {size} {name}\n");
    let in_release = [
        "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n".to_owned(),
        "Label: Debian-Security\nSuite: stable-security\n".to_owned(),
        "Date: Wed, 09 Dec 2026 03:17:19 UTC\n".to_owned(),
        "Valid-Until: Wed, 16 Dec 2026 03:17:19 UTC\n".to_owned(),
        // Fuera de los campos de sumas no cuenta.
        "Description: no sums\n".to_owned(),
        sum(SHA256, 0, "contrib/binary-amd64/Packages"),
        "MD5Sum:\n".to_owned(),
        sum(MD5, 0, "non-free-firmware/binary-arm64/Packages"),
        sum(MD5, 0, "contrib/binary-arm64/Packages"),
        // Solo con una suma débil, no se da por vacía.
        sum(MD5, 0, "contrib/binary-armhf/Packages"),
        "SHA256:\n".to_owned(),
        sum(SHA256, 0, "non-free-firmware/binary-arm64/Packages"),
        sum("0040f94d", 32, "non-free-firmware/binary-arm64/Packages.xz"),
        sum(SHA256, 0, "main/binary-amd64/Packages"),
        sum("365a1686", 693, "main/binary-arm64/Packages"),
        // Con otra suma de tamaño distinto, tampoco.
        sum("3cb4cc35", 12, "contrib/binary-arm64/Packages"),
        // APT solo lee el primer párrafo.
        "\nSHA512:\n".to_owned(),
        sum(SHA256, 0, "non-free/binary-armhf/Packages"),
        "-----BEGIN PGP SIGNATURE-----\n\n".to_owned(),
        sum(SHA256, 0, "non-free/binary-arm64/Packages"),
        "-----END PGP SIGNATURE-----\n".to_owned(),
    ]
    .concat();
    let root = tree();
    let lists = |name: &str| root.abs(&format!("var/lib/apt/lists/{name}"));
    fs::write(
        lists("_etc_apt_mirrors_debian-security.list_dists_trixie-security_InRelease"),
        in_release,
    )
    .unwrap();
    const BASE: &str = "mirror+file:/etc/apt/mirrors/debian-security.list/dists/trixie-security/";
    let keys = [
        "main/binary-amd64/Packages",
        "main/binary-arm64/Packages",
        "non-free-firmware/binary-arm64/Packages",
        "contrib/binary-arm64/Packages",
        "contrib/binary-amd64/Packages",
        "non-free/binary-arm64/Packages",
        "contrib/binary-armhf/Packages",
        "non-free/binary-armhf/Packages",
    ];
    let targets = keys
        .iter()
        .map(|key| {
            format!(
                "MetaKey: {key}\n\
                 Filename: {LISTS}_etc_apt_mirrors_debian-security.list_dists_trixie-security_{}\n\
                 Optional: no\n\
                 Base-URI: {BASE}\n\
                 Sourcesentry: /etc/apt/sources.list.d/debian.sources:2\n\
                 Target-Of: deb\n\n",
                key.replace('/', "_")
            )
        })
        .collect::<Vec<_>>()
        .concat();
    let tools = Apt {
        targets: targets.leak(),
        ..apt()
    };
    let sources = Sources::new(root.path(), &LiveKernel).with_tools(&tools);
    let mut w = Warnings::default();
    let got = updates(&sources, NOW, &mut w);
    let s = &got.sources.unwrap()[0];
    let states: Vec<(&str, IndexState)> = s
        .indexes
        .iter()
        .map(|i| (i.target.as_str(), i.state))
        .collect();
    assert_eq!(
        states,
        [
            // Con su fichero, está aunque se declare vacía.
            (keys[0], IndexState::Present),
            (keys[1], IndexState::Missing),
            (keys[2], IndexState::Empty),
            (keys[3], IndexState::Missing),
            (keys[4], IndexState::Missing),
            (keys[5], IndexState::Missing),
            (keys[6], IndexState::Missing),
            (keys[7], IndexState::Missing),
        ]
    );
    assert_eq!(
        serde_json::to_string(&IndexState::Empty).unwrap(),
        "\"empty\""
    );
}

/// Solo un `Release` que APT carga, y en la forma de los de Debian, da una lista por vacía: con
/// otro, APT puede descargarla. Banco con apt 3.0.3 y `file:` con `trusted=yes` (9-12-2026): no la
/// guarda con `SHA256` a 0, y sí con solo `MD5Sum` a 0 o con `Valid-Until` en `+0100`.
#[test]
fn only_a_release_apt_loads_and_reads_alike_declares_a_list_empty() {
    const NAME: &str = "main/binary-arm64/Packages";
    const MD5: &str = "d41d8cd98f00b204e9800998ecf8427e";
    const SHA: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const BEGIN: &str = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n";
    const SIGNATURE: &str = "-----BEGIN PGP SIGNATURE-----\n\niQIz\n-----END PGP SIGNATURE-----\n";
    let signed = |body: &str| format!("{BEGIN}{body}{SIGNATURE}");
    let sha = format!("SHA256:\n {SHA} 0 {NAME}\n");
    let md5 = format!("MD5Sum:\n {MD5} 0 {NAME}\n");
    let until = "Valid-Until: Wed, 16 Dec 2026 03:17:19 UTC\n";
    for text in [
        sha.clone(),
        signed(&format!("Date: x\n{until}{md5}{sha}")),
        format!("SHA512:\n {SHA}{SHA} 0 {NAME}\n{md5}"),
        // Con el tamaño alineado, como en Debian.
        format!("SHA256:\n {SHA}        0 {NAME}\n {SHA}     1234 main/i18n/Index\n"),
    ] {
        assert!(declared_empty(&text, NAME), "{text:?}");
    }
    for text in [
        // Sin una suma fuerte APT no carga el `Release`, o la lista solo tiene una débil.
        md5.clone(),
        format!("SHA1:\n {SHA} 0 {NAME}\n"),
        format!("{md5}SHA256:\n {SHA} 12 other/Packages\n"),
        // Un `Valid-Until` que APT no lee.
        format!("Valid-Until: Wed, 16 Dec 2026 03:17:19 +0100\n{sha}"),
        format!("Valid-Until: 16 Dec 2026 03:17:19 UTC\n{sha}"),
        format!("Valid-Until: Wed, 16 Dec 2026\n 03:17:19 UTC\n{sha}"),
        format!("valid-until: Wed, 16 Dec 2026 03:17:19 UTC\n{sha}"),
        // Otro tamaño en otra suma.
        format!("SHA512:\n {SHA} 77 {NAME}\n{sha}"),
        // En la línea del campo, con otra grafía, repetido o vacío.
        format!("SHA256: {SHA} 0 {NAME}\n"),
        format!("sha256:\n {SHA} 0 {NAME}\n"),
        format!("SHA256 :\n {SHA} 0 {NAME}\n"),
        format!("{sha}SHA256:\n {SHA} 77 {NAME}\n"),
        format!("{sha}sha256:\n {SHA} 77 {NAME}\n"),
        format!("SHA512:\n{sha}"),
        format!("{sha}SHA512:\n"),
        // Blancos que APT no parte igual: tabulador, avance de página, CRLF, blancos al final.
        format!("SHA256:\n {SHA}\t0\t{NAME}\n"),
        format!("SHA256:\n a\x0c1\x0cb 5\x0c0 {NAME}\n"),
        format!("SHA256:\r\n {SHA} 0 {NAME}\r\n"),
        format!("{md5} \t\nSHA256:\n {SHA} 0 {NAME}\n"),
        format!("{sha} \nSHA512:\n {SHA} 77 {NAME}\n"),
        format!("SHA256:\n {SHA} 0 {NAME} \n"),
        // Una terna con más palabras, o un tamaño que no es decimal.
        format!("SHA256:\n {SHA} 0 {NAME} extra\n"),
        format!("SHA256:\n {SHA} zero {NAME}\n"),
        format!("SHA256:\n {SHA} +0 {NAME}\n"),
        // Fuera del primer párrafo, o sin la lista.
        format!("Date: x\n\n{sha}"),
        format!("\n{sha}"),
        format!("SHA256:\n {SHA} 0 other/Packages\n"),
        // Un comentario, una línea sin `:` o una continuación sin campo.
        format!("#X: y\n{sha}"),
        format!("X\n{sha}"),
        format!(" x\n{sha}"),
        // Una firma que APT no separa: un escape, la armadura sin cerrar o con un `-`, la firma
        // sin cerrar o con algo tras ella; y un `Release` sin firma con la cabecera de PGP.
        signed(&format!("- Date: x\n{sha}")),
        format!("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n{sha}{SIGNATURE}"),
        format!("-----BEGIN PGP SIGNED MESSAGE-----\n-Hash: SHA256\n\n{sha}{SIGNATURE}"),
        signed(&sha).replace("-----END PGP SIGNATURE-----\n", ""),
        signed(&sha) + "\n",
        format!("{sha}\n-----BEGIN PGP SIGNED MESSAGE-----\n"),
    ] {
        assert!(!declared_empty(&text, NAME), "{text:?}");
    }
}

#[test]
fn simulation_lines_are_parsed_and_the_rest_is_a_warning() {
    // Un origen con espacios (Raspberry Pi OS) y varios orígenes para una versión.
    let rpi = inst(
        "raspi-firmware [1:1.20250430-4] (1:1.20250915-1 Raspberry Pi Foundation:stable/stable, \
         Debian:13.8/stable [all])",
    )
    .unwrap();
    assert_eq!(rpi.installed.as_deref(), Some("1:1.20250430-4"));
    assert_eq!(rpi.version, "1:1.20250915-1");
    assert_eq!(rpi.architecture.as_deref(), Some("all"));
    // Un `Label` con paréntesis, y un `[...]` detrás.
    let lab = inst("tool [1] (2 Review (Lab):1/stable [arm64]) []").unwrap();
    assert_eq!(lab.origins, ["Review (Lab):1/stable"]);
    assert_eq!(lab.architecture.as_deref(), Some("arm64"));
    assert_eq!(
        rpi.origins,
        [
            "Raspberry Pi Foundation:stable/stable",
            "Debian:13.8/stable"
        ]
    );
    let mut w = Warnings::default();
    let s = simulation(
        "NOTE: This is only a simulation!\nInst broken\nRemv \nInst ok [1] (2 Debian:13.8/stable)\n\
         Purg old [3]\n",
        "-s dist-upgrade",
        &mut w,
    );
    // `Purg`, con `APT::Get::Purge`, también es una baja.
    assert_eq!(
        s.removals,
        [Removal {
            package: "old".to_owned(),
            installed: Some("3".to_owned()),
        }]
    );
    assert_eq!(s.upgrades.len(), 1);
    assert_eq!(s.upgrades[0].architecture, None);
    // Una versión o un paquete sin la sintaxis de Debian no se copia.
    let mut v = Warnings::default();
    let odd = simulation(
        "Inst a [1] (https://u:p@host/x Debian:13/stable [all])\nInst Bad [1] (2 X:1/s)\n\
         Remv c [x@y]\nInst libssl3t64:arm64 [3.5.9-1~deb13u1] (1:3.5.10-1~deb13u1 X:1/s [arm64])\n",
        "-s upgrade",
        &mut v,
    );
    assert_eq!(odd.upgrades.len(), 1);
    assert!(odd.removals.is_empty());
    assert_eq!(
        v.0,
        ["apt-get -s upgrade printed 3 lines that are not understood"]
    );
    // Se cuentan, sin copiarlas.
    assert_eq!(
        w.0,
        ["apt-get -s dist-upgrade printed 2 lines that are not understood"]
    );
}

#[test]
fn an_unreadable_list_directory_is_one_warning_per_list_and_no_path() {
    use std::os::unix::fs::PermissionsExt;
    let root = tree();
    let lists = root.abs("var/lib/apt/lists");
    fs::set_permissions(&lists, fs::Permissions::from_mode(0o000)).unwrap();
    let tools = apt();
    let sources = Sources::new(root.path(), &LiveKernel).with_tools(&tools);
    let mut w = Warnings::default();
    let got = updates(&sources, NOW, &mut w);
    fs::set_permissions(&lists, fs::Permissions::from_mode(0o755)).unwrap();
    if nix::unistd::geteuid().is_root() {
        return; // root lee igual: nada que comprobar.
    }
    let states: Vec<IndexState> = got
        .sources
        .unwrap()
        .iter()
        .flat_map(|s| s.indexes.iter().map(|i| i.state))
        .collect();
    assert_eq!(states, [IndexState::Unknown, IndexState::Unknown]);
    let looks =
        w.0.iter()
            .filter(|w| w.starts_with("cannot look at"))
            .count();
    assert_eq!(looks, 2, "{:?}", w.0);
    // Las rutas de la caché salen de la URI: ningún aviso las lleva.
    assert!(
        w.0.iter()
            .all(|w| !w.contains("/var/lib/apt") && !w.contains("example.org")),
        "{:?}",
        w.0
    );
    assert!(
        w.0.contains(
            &"cannot look at a package list of /etc/apt/sources.list.d/debian.sources:2: \
              Permission denied (os error 13)"
                .to_owned()
        )
    );
}

#[test]
fn only_the_exact_origins_of_a_release_that_was_read_are_shown() {
    let mut sim = Simulation {
        upgrades: vec![Candidate {
            package: "a".to_owned(),
            architecture: None,
            installed: Some("1".to_owned()),
            version: "2".to_owned(),
            origins: vec![
                "Review:test".to_owned(),
                "Review:x/test".to_owned(),
                "Debian-Security:13/stable-security".to_owned(),
                "user@host:/test".to_owned(),
            ],
        }],
        ..Simulation::default()
    };
    // Sin `Version`, APT da `Label:Suite`; con ella, `Label:Version/Suite`.
    let known = [
        "Review:test".to_owned(),
        "Debian-Security:13/stable-security".to_owned(),
    ];
    assert_eq!(known_origins(&mut sim, &known), 2);
    assert_eq!(
        sim.upgrades[0].origins,
        ["Review:test", "Debian-Security:13/stable-security"]
    );
}

#[test]
fn an_empty_version_is_none_and_a_uri_is_never_an_origin() {
    let root = tree();
    let lists = |name: &str| root.abs(&format!("var/lib/apt/lists/{name}"));
    fs::write(
        lists("_etc_apt_mirrors_debian-security.list_dists_trixie-security_InRelease"),
        "Label: Review\nSuite: test\nVersion:\nDate: Wed, 09 Dec 2026 03:17:19 UTC\n",
    )
    .unwrap();
    let tools = Apt {
        upgrade: Ok("Inst ab [1] (2 Review:test [all])\n"),
        ..apt()
    };
    let sources = Sources::new(root.path(), &LiveKernel).with_tools(&tools);
    let mut w = Warnings::default();
    let got = updates(&sources, NOW, &mut w);
    // `Version:` vacío: APT da `Review:test`, y se muestra.
    assert_eq!(got.upgrade.unwrap().upgrades[0].origins, ["Review:test"]);
    assert_eq!(got.sources.unwrap()[0].version, None);

    fs::write(
        lists("_etc_apt_mirrors_debian-security.list_dists_trixie-security_InRelease"),
        "Label: Review\nSuite: test\nVersion: file:/review/private\n",
    )
    .unwrap();
    // Una URI sin `//` en `Version`: el origen no sale.
    let tools = Apt {
        upgrade: Ok("Inst ab [1] (2 Review:file:/review/private/test [all])\n"),
        ..apt()
    };
    let sources = Sources::new(root.path(), &LiveKernel).with_tools(&tools);
    let mut w = Warnings::default();
    let got = updates(&sources, NOW, &mut w);
    let shown = serde_json::to_string(&got).unwrap();
    assert!(!shown.contains("file:/review"), "{shown}");
    assert!(
        w.0.iter()
            .any(|w| w.starts_with("1 fields of the Release file of")),
        "{:?}",
        w.0
    );
}

#[test]
fn an_entry_that_is_not_a_sources_file_and_line_is_not_shown() {
    let root = tree();
    // Una línea inyectada por una URI con un salto codificado, antes de la auténtica.
    let tools = Apt {
        targets: "MetaKey: main/binary-amd64/Packages\n\
                  Filename: /var/lib/apt/lists/h_debian_dists_x_main_binary-amd64_Packages\n\
                  Base-URI: file:/u/x\n\
                  Sourcesentry: u:secret@private\n\
                  Sourcesentry: /etc/apt/sources.list.d/a.list:1\n\
                  Target-Of: deb\n\
                  \n\
                  MetaKey: main/binary-amd64/Packages\n\
                  Filename: /var/lib/apt/lists/h_debian_dists_y_main_binary-amd64_Packages\n\
                  Base-URI: file:/u/y\n\
                  Sourcesentry: /etc/apt/sources.list.d/b.sources:12\n\
                  Target-Of: deb\n",
        ..apt()
    };
    let sources = Sources::new(root.path(), &LiveKernel).with_tools(&tools);
    let mut w = Warnings::default();
    let got = updates(&sources, NOW, &mut w).sources.unwrap();
    let entries: Vec<Option<&str>> = got.iter().map(|s| s.entry.as_deref()).collect();
    assert_eq!(
        entries,
        [None, Some("/etc/apt/sources.list.d/b.sources:12")]
    );
    assert!(w.0.iter().all(|w| !w.contains("secret")), "{:?}", w.0);
    assert!(
        w.0.contains(
            &"the entry of an APT source is not shown: APT printed it in a form that is not a \
          sources file and its line"
                .to_owned()
        )
    );
}

#[test]
fn two_entries_with_one_base_uri_are_two_sources() {
    let root = tree();
    let tools = Apt {
        targets: "MetaKey: main/binary-amd64/Packages\n\
                  Filename: /var/lib/apt/lists/h_debian_dists_x_main_binary-amd64_Packages\n\
                  Base-URI: http://h/debian/dists/x/\n\
                  Sourcesentry: /etc/apt/sources.list:1\n\
                  Target-Of: deb\n\
                  \n\
                  MetaKey: contrib/binary-amd64/Packages\n\
                  Filename: /var/lib/apt/lists/h_debian_dists_x_contrib_binary-amd64_Packages\n\
                  Base-URI: http://h/debian/dists/x/\n\
                  Sourcesentry: /etc/apt/sources.list:2\n\
                  Target-Of: deb\n",
        ..apt()
    };
    let sources = Sources::new(root.path(), &LiveKernel).with_tools(&tools);
    let mut w = Warnings::default();
    let got = updates(&sources, NOW, &mut w).sources.unwrap();
    let by_entry: Vec<(Option<&str>, &str)> = got
        .iter()
        .map(|s| (s.entry.as_deref(), s.indexes[0].target.as_str()))
        .collect();
    assert_eq!(
        by_entry,
        [
            (
                Some("/etc/apt/sources.list:1"),
                "main/binary-amd64/Packages"
            ),
            (
                Some("/etc/apt/sources.list:2"),
                "contrib/binary-amd64/Packages"
            )
        ]
    );
}

#[test]
fn held_packages_are_those_dpkg_wants_held() {
    assert_eq!(
        held("hold\ta\ninstall\tb\nhold\tc:arm64\n"),
        ["a", "c:arm64"]
    );
}

/// El inventario lee el marcador antes del primer dibujo de la TUI: un `.pkgs` que es un FIFO sin
/// escritor, un enlace o pasa del tope no lo detiene ni se lee, y el marcador queda.
#[test]
fn a_reboot_package_list_that_is_a_fifo_a_link_or_too_large_keeps_the_marker() {
    let fifo = TempRoot::new("reboot-fifo");
    let large = TempRoot::new("reboot-large");
    for root in [&fifo, &large] {
        fs::create_dir_all(root.abs("run")).unwrap();
        fs::write(root.abs("run/reboot-required"), "").unwrap();
    }
    let broken = TempRoot::new("reboot-broken-link");
    let linked = TempRoot::new("reboot-link");
    for root in [&broken, &linked] {
        fs::create_dir_all(root.abs("run")).unwrap();
        fs::write(root.abs("run/reboot-required"), "").unwrap();
    }
    std::os::unix::fs::symlink("gone", broken.abs("run/reboot-required.pkgs")).unwrap();
    fs::write(linked.abs("run/list"), "linux-image-arm64\n").unwrap();
    std::os::unix::fs::symlink("list", linked.abs("run/reboot-required.pkgs")).unwrap();
    nix::unistd::mkfifo(
        &fifo.abs("run/reboot-required.pkgs"),
        nix::sys::stat::Mode::from_bits_truncate(0o600),
    )
    .unwrap();
    fs::write(
        large.abs("run/reboot-required.pkgs"),
        "linux-image-arm64\n".repeat(REBOOT_PACKAGES_LIMIT / 18 + 1),
    )
    .unwrap();
    for (root, why) in [
        (&fifo, "it is not a regular file"),
        (&large, "it is larger than 64 KiB"),
        // Un enlace roto no es una lista que no existe, y uno que lleva a otro sitio no se sigue.
        (&broken, "it is a symbolic link"),
        (&linked, "it is a symbolic link"),
    ] {
        let sources = Sources::new(root.path(), &LiveKernel);
        let mut w = Warnings::default();
        let got = reboot(&sources, &mut w);
        assert_eq!(
            got,
            Ok(Reboot {
                marker: true,
                packages: None,
            })
        );
        assert_eq!(
            w.0,
            [format!("cannot read /run/reboot-required.pkgs: {why}")]
        );
    }
    // Justo en el tope, se lee.
    let exact = TempRoot::new("reboot-exact");
    fs::create_dir_all(exact.abs("run")).unwrap();
    fs::write(exact.abs("run/reboot-required"), "").unwrap();
    let mut text = "linux-image-arm64\n".to_owned();
    text.push_str(&" ".repeat(REBOOT_PACKAGES_LIMIT - text.len()));
    fs::write(exact.abs("run/reboot-required.pkgs"), text).unwrap();
    let sources = Sources::new(exact.path(), &LiveKernel);
    let mut w = Warnings::default();
    assert_eq!(
        reboot(&sources, &mut w),
        Ok(Reboot {
            marker: true,
            packages: Some(vec!["linux-image-arm64".to_owned()]),
        })
    );
    assert!(w.0.is_empty(), "{:?}", w.0);
}
