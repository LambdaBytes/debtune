//! Pruebas de la TUI sin terminal: render con `TestBackend` contra golden files, contraste de los
//! colores emitidos, selección, elección de tema, teclado y refresco. Usan respuestas fijas de
//! `app`; nada lee el sistema.

use std::path::PathBuf;

use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier};

use super::edit::{Editable, Mode};
use super::input::Key;
use super::review::{Button, Run, Session};
use super::state::{Action, Data, Notice, Screen, State, UpdatesRefresh};
use super::swirl;
use super::theme::{self, Env, Theme, ThemeName, xterm256_rgb};
use super::view;
use crate::app::{
    ApplyResult, BackendNotice, Capabilities, Cause, ChangeEntry, ChangeKind, Collection,
    Description, DriftEntry, EffectEntry, ErrorDetail, ErrorResponse, Evidence, Field,
    FieldOutcome, FieldView, Hardware, Interface, InterfaceView, InventoryResponse, Locale,
    LocaleChoice, Management, Memory, NetKey, Network, Os, Owner, Permissions, Plan, Progress,
    Risk, RollbackInfo, RouteView, ServiceUnit, Services, Space, Ssh, SshConfig, SshUnit, System,
    Target, TransactionState, Value,
};
use crate::app::{
    AptIndex, AptSource, Candidate, Expiry, IndexState, Reboot, Removal, Simulation, Updates,
    UpdatesResponse,
};
use crate::model::{
    Capability, CollectionStatus, ErrorCode, EvidenceKind, LinkState, NetworkBackend,
    OwnerConfidence, PlanStatus, Precondition, Reversibility, RiskLevel, RiskReason, TargetKind,
};

mod network;
mod services;
mod updates;

const GIB: u64 = 1024 * 1024 * 1024;

fn interface(name: &str, link: LinkState, mac: &str, ipv4: &[&str]) -> Interface {
    Interface {
        name: name.into(),
        mac_current: Some(mac.into()),
        link: Some(link),
        ipv4: Some(ipv4.iter().map(|a| (*a).to_owned()).collect()),
        owner: Owner::unknown(),
    }
}

/// `end0` con networkd confirmado (plan de P3, §2.6).
fn networkd_owner() -> Owner {
    let signal = |kind, detail: &str| Evidence {
        backend: NetworkBackend::SystemdNetworkd,
        kind,
        detail: detail.into(),
    };
    Owner {
        backend: NetworkBackend::SystemdNetworkd,
        confidence: Some(OwnerConfidence::Confirmed),
        evidence: vec![
            signal(EvidenceKind::Config, "/etc/systemd/network/20-end0.network"),
            signal(EvidenceKind::Runtime, "networkctl: configured"),
        ],
    }
}

/// Lo que `app::networking` diría de la placa (plan de P3, §2.11, P3-5a): `end0` estática con
/// networkd, gestionada como `uplink`, con una ruta y otra forma de ruta por defecto; `wlan0`,
/// sin gestor.
fn views() -> Vec<InterfaceView> {
    let text = |s: &str| Some(Value::Text(s.to_owned()));
    let list = |items: &[&str]| Some(Value::List(items.iter().map(|s| (*s).to_owned()).collect()));
    let field = |key, configured, running| FieldView {
        key,
        configured,
        running,
        managed: None,
        locked: None,
    };
    let mut addresses = field(
        NetKey::Ipv4Addresses,
        list(&["192.0.2.50/24"]),
        list(&["192.0.2.50/24"]),
    );
    addresses.managed = Some(list(&["192.0.2.50/24"]));
    let mut gateway = field(NetKey::Ipv4Gateway, text("192.0.2.1"), text("192.0.2.1"));
    gateway.managed = Some(None);
    let mut search = field(NetKey::DnsSearch, list(&[]), list(&[]));
    search.locked = Some("[Network] Domains= has the routing domain ~corp".to_owned());
    vec![
        InterfaceView {
            name: "end0".into(),
            notice: BackendNotice::Owned,
            capability: Capability::Supported,
            management: Management::Managed("uplink".into()),
            cause: None,
            netplan: false,
            configured_read: true,
            fields: vec![
                field(NetKey::Ipv4Method, text("static"), text("static")),
                addresses,
                gateway,
                field(NetKey::AcceptDefaultRoute, Some(Value::Bool(true)), None),
                field(NetKey::UseDns, Some(Value::Bool(true)), None),
                field(NetKey::DnsMethod, text("static"), None),
                field(
                    NetKey::DnsServers,
                    list(&["192.0.2.53"]),
                    list(&["192.0.2.53", "1.1.1.1"]),
                ),
                search,
            ],
            routes: vec![
                RouteView {
                    text: "10.0.0.0/8 via 192.0.2.254".into(),
                    locked: None,
                },
                RouteView {
                    text: "0.0.0.0/0 via 192.0.2.9 metric 50 ([Route])".into(),
                    locked: Some("a default route a recipe cannot declare".into()),
                },
            ],
            routes_locked: None,
            running_routes: Some(vec![
                "0.0.0.0/0 via 192.0.2.1".into(),
                "192.0.2.0/24".into(),
            ]),
        },
        InterfaceView {
            name: "wlan0".into(),
            notice: BackendNotice::OtherManaged,
            capability: Capability::Unsupported,
            management: Management::Unmanaged,
            cause: Some(
                "network interface wlan0 (wlan0): no manager configures it, and DebTune does not \
                 create a configuration of its own"
                    .into(),
            ),
            netplan: false,
            configured_read: false,
            fields: Vec::new(),
            routes: Vec::new(),
            routes_locked: None,
            running_routes: Some(Vec::new()),
        },
    ]
}

/// Networking con lo que lee `app::networking`.
fn networking_read() -> State {
    let mut state = opened(Screen::Networking, Ok(board()));
    state.networked(Ok(views()));
    state
}

/// La placa de 03 B1: todo observado.
fn board() -> InventoryResponse {
    InventoryResponse {
        api_version: 1,
        target: Target {
            kind: TargetKind::Live,
            root: PathBuf::from("/"),
        },
        system: System {
            os: Some(Os {
                id: Some("debian".into()),
                version_id: Some("13".into()),
                codename: Some("trixie".into()),
                pretty_name: Some("Debian GNU/Linux 13 (trixie)".into()),
            }),
            hostname: Some("bd-gateway".into()),
            architecture: Some("aarch64".into()),
            kernel: Some("6.12.48+deb13-arm64".into()),
            uptime_seconds: Some(310_200),
            hardware: Some(Hardware {
                model: "Radxa CM3 IO".into(),
            }),
            memory: Some(Memory {
                total_bytes: 4 * GIB,
                available_bytes: 3 * GIB,
            }),
            rootfs: Some(Space {
                total_bytes: 29 * GIB,
                available_bytes: 23 * GIB,
            }),
            timezone: Some("Europe/Madrid".into()),
            locale: Some(Locale {
                default: Some("en_US.UTF-8".into()),
                generate: Some(vec!["en_US.UTF-8".into(), "es_ES.UTF-8".into()]),
            }),
        },
        network: Some(Network {
            interfaces: vec![
                Interface {
                    owner: networkd_owner(),
                    ..interface(
                        "end0",
                        LinkState::Up,
                        "02:11:22:33:44:55",
                        &["192.0.2.50/24"],
                    )
                },
                interface(
                    "lo",
                    LinkState::Unknown,
                    "00:00:00:00:00:00",
                    &["127.0.0.1/8"],
                ),
                interface("wlan0", LinkState::Down, "02:11:22:33:44:66", &[]),
            ],
        }),
        ssh: Some(board_ssh()),
        services: Some(board_services()),
        reboot: Some(Reboot {
            marker: false,
            packages: Some(Vec::new()),
        }),
        capabilities: Capabilities {
            hostname: Capability::ReadOnly,
            timezone: Capability::ReadOnly,
            locale: Capability::ReadOnly,
            network: None,
        },
        collection: Collection {
            status: CollectionStatus::Complete,
            warnings: vec![],
        },
    }
}

/// System Updates abierta con una lectura de APT; `reading`, mientras se lee otra vez.
fn with_updates(reading: bool) -> State {
    let mut s = opened(Screen::Updates, Ok(board()));
    s.updates = Some(Ok(updates_response()));
    s.updates_reading = reading;
    s
}

/// Una lectura de APT como la de la VM `nm` (9-12-2026): una fuente al día y otra caducada.
fn updates_response() -> UpdatesResponse {
    let candidate =
        |package: &str, installed: Option<&str>, version: &str, origin: &str| Candidate {
            package: package.into(),
            architecture: Some("amd64".into()),
            installed: installed.map(Into::into),
            version: version.into(),
            origins: vec![origin.into()],
        };
    let upgrade = candidate(
        "libssl3t64",
        Some("3.5.9-1~deb13u1"),
        "3.5.10-1~deb13u1",
        "Debian-Security:13/stable-security",
    );
    let source = |suite: &str, until: &str, expiry: Expiry| AptSource {
        entry: Some("/etc/apt/sources.list.d/debian.sources:1".into()),
        label: Some("Debian".into()),
        suite: Some(suite.into()),
        codename: None,
        version: None,
        date: Some("2026-12-09T03:17:19Z".into()),
        valid_until: Some(until.into()),
        expiry,
        indexes: vec![AptIndex {
            target: "main/binary-amd64/Packages".into(),
            state: IndexState::Present,
        }],
    };
    UpdatesResponse {
        api_version: 1,
        target: Target {
            kind: TargetKind::Live,
            root: PathBuf::from("/"),
        },
        checked_at: "2026-12-09T22:41:05Z".into(),
        updates: Updates {
            sources: Some(vec![
                source("stable-security", "2026-12-16T03:17:19Z", Expiry::Valid),
                source("stable-backports", "2026-12-08T20:12:33Z", Expiry::Expired),
            ]),
            upgrade: Some(Simulation {
                upgrades: vec![upgrade.clone()],
                installs: vec![],
                removals: vec![],
            }),
            dist_upgrade: Some(Simulation {
                upgrades: vec![upgrade],
                installs: vec![candidate(
                    "linux-image-6.12.58+deb13-amd64",
                    None,
                    "6.12.58-1",
                    "Debian:13.8/stable",
                )],
                removals: vec![Removal {
                    package: "linux-image-6.12.38+deb13-amd64".into(),
                    installed: Some("6.12.38-1".into()),
                }],
            }),
            held: Some(vec!["linux-image-amd64".into()]),
            reboot: Some(Reboot {
                marker: true,
                packages: Some(vec!["libssl3t64".into()]),
            }),
            dpkg_audit: Some(String::new()),
        },
        refresh: None,
        collection: Collection {
            status: CollectionStatus::Complete,
            warnings: vec![],
        },
    }
}

#[test]
fn one_read_of_apt_at_a_time_and_only_in_system_updates() {
    let mut s = opened(Screen::Updates, Ok(board()));
    assert!(s.wants_updates());
    s.updates_reading = true;
    assert!(!s.wants_updates());
    // `r` mientras lee no lanza otra lectura, y lo dice.
    assert_eq!(s.updates_on_refresh(), UpdatesRefresh::Busy);
    assert_eq!(
        s.notice,
        Some(Notice::Warn("Still reading the package lists.".into()))
    );
    // Al acabar, el aviso de que aún leía se va (#28).
    s.updates_read(Ok(updates_response()));
    assert!(!s.updates_reading && !s.wants_updates());
    assert_eq!(s.notice, None);
    assert_eq!(s.updates_on_refresh(), UpdatesRefresh::Read);
    // Otro aviso se queda hasta la siguiente tecla.
    s.updates_reading = true;
    s.notice = Some(Notice::Warn("nothing matches \"x\"".into()));
    s.updates_read(Err("the read of the package lists stopped".into()));
    assert_eq!(s.notice, Some(Notice::Warn("nothing matches \"x\"".into())));
    let mut elsewhere = opened(Screen::Ssh, Ok(board()));
    assert!(!elsewhere.wants_updates());
    assert_eq!(elsewhere.updates_on_refresh(), UpdatesRefresh::Elsewhere);
}

/// El servidor SSH de la placa, leído como root (OpenSSH 10.0p1, VM `nm`).
fn board_ssh() -> Ssh {
    let owned = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let unit = |id: &str, active: &str, file: &str| SshUnit {
        id: id.into(),
        load_state: "loaded".into(),
        active_state: active.into(),
        unit_file_state: file.into(),
    };
    Ssh {
        installed: true,
        version: Some("1:10.0p1-7+deb13u4".into()),
        units: Some(vec![
            unit("ssh.service", "active", "enabled"),
            unit("ssh.socket", "inactive", "disabled"),
        ]),
        config: Some(SshConfig {
            port: owned(&["22"]),
            listen_address: owned(&["[::]:22", "0.0.0.0:22"]),
            permit_root_login: Some("without-password".into()),
            password_authentication: Some("no".into()),
            kbd_interactive_authentication: Some("no".into()),
            pubkey_authentication: Some("yes".into()),
            authentication_methods: Some("any".into()),
            permit_empty_passwords: Some("no".into()),
            authorized_keys_file: Some(".ssh/authorized_keys .ssh/authorized_keys2".into()),
            host_key: owned(&[
                "/etc/ssh/ssh_host_rsa_key",
                "/etc/ssh/ssh_host_ecdsa_key",
                "/etc/ssh/ssh_host_ed25519_key",
            ]),
        }),
    }
}

/// Los servicios de la placa, con uno que falló y otro que falló y ya no tiene fichero.
fn board_services() -> Services {
    let unit =
        |id: &str, load: &str, active: &str, sub: &str, file: Option<&str>, d: &str| ServiceUnit {
            id: id.into(),
            description: (!d.is_empty()).then(|| d.into()),
            load_state: load.into(),
            active_state: active.into(),
            sub_state: sub.into(),
            unit_file_state: file.map(Into::into),
        };
    let running =
        |id: &str, file: &str, d: &str| unit(id, "loaded", "active", "running", Some(file), d);
    Services {
        units: vec![
            unit(
                "apt-daily.service",
                "masked",
                "inactive",
                "dead",
                Some("masked"),
                "",
            ),
            unit(
                "bd-sensor.service",
                "not-found",
                "failed",
                "failed",
                None,
                "",
            ),
            running(
                "cron.service",
                "enabled",
                "Regular background program processing daemon",
            ),
            running("dbus.service", "static", "D-Bus System Message Bus"),
            unit(
                "e2scrub_reap.service",
                "loaded",
                "inactive",
                "dead",
                Some("enabled"),
                "Remove Stale Online ext4 Metadata Check Snapshots",
            ),
            running("getty@tty1.service", "enabled", "Getty on tty1"),
            unit(
                "nginx.service",
                "loaded",
                "failed",
                "failed",
                Some("enabled"),
                "A high performance web server and a reverse proxy server",
            ),
            running("ssh.service", "enabled", "OpenBSD Secure Shell server"),
            running("systemd-journald.service", "static", "Journal Service"),
            running("systemd-logind.service", "static", "User Login Management"),
            running(
                "systemd-networkd.service",
                "enabled",
                "Network Configuration",
            ),
            running(
                "systemd-resolved.service",
                "enabled",
                "Network Name Resolution",
            ),
            running(
                "systemd-timesyncd.service",
                "enabled",
                "Network Time Synchronization",
            ),
            running(
                "systemd-udevd.service",
                "static",
                "Rule-based Manager for Device Events and Files",
            ),
            running(
                "unattended-upgrades.service",
                "enabled",
                "Unattended Upgrades Shutdown",
            ),
            running("user@1000.service", "static", "User Manager for UID 1000"),
        ],
    }
}

/// Un inventario `partial`: faltan memoria, hardware y locales, y los avisos lo explican.
fn partial() -> InventoryResponse {
    let mut r = board();
    r.system.memory = None;
    r.system.hardware = None;
    r.system.locale = None;
    r.network = None;
    r.ssh = Some(Ssh {
        config: None,
        ..board_ssh()
    });
    r.collection = Collection {
        status: CollectionStatus::Partial,
        warnings: vec![
            "cannot read /proc/meminfo: Permission denied (os error 13)".into(),
            "no hardware model in /proc/device-tree/model or /sys/class/dmi/id/product_name".into(),
            "/etc/default/locale does not exist".into(),
            "cannot read /etc/locale.gen: No such file or directory (os error 2)".into(),
            "cannot read /sys/class/net: No such file or directory (os error 2)".into(),
            "the SSH server configuration is read only as root".into(),
        ],
    };
    r
}

fn failure(message: &str) -> ErrorResponse {
    ErrorResponse {
        api_version: 1,
        error: ErrorDetail {
            code: None,
            message: message.into(),
            path: None,
            line: None,
            column: None,
        },
    }
}

fn env(colorterm: Option<&str>, term: &str, lang: &str) -> Env {
    Env {
        colorterm: colorterm.map(str::to_owned),
        term: Some(term.into()),
        no_color: None,
        lc_all: None,
        lc_ctype: None,
        lang: Some(lang.into()),
    }
}

fn truecolor() -> Env {
    env(Some("truecolor"), "xterm-256color", "C.UTF-8")
}

fn render(state: &mut State, theme: &Theme, width: u16, height: u16) -> Buffer {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    view::prepare(state, Rect::new(0, 0, width, height), theme);
    terminal.draw(|f| view::draw(f, state, theme)).unwrap();
    terminal.backend().buffer().clone()
}

fn text(buffer: &Buffer) -> String {
    let width = usize::from(buffer.area.width);
    let mut out = String::new();
    for row in buffer.content().chunks(width) {
        let line: String = row.iter().map(|c| c.symbol()).collect();
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

/// Compara con `tests/fixtures/tui/<name>.txt`. Si difiere, deja lo obtenido en
/// `$CARGO_TARGET_DIR/tui-golden/` para revisarlo y lo anota en `diffs`.
fn golden(name: &str, actual: &str, diffs: &mut Vec<String>) {
    let path = format!(
        "{}/tests/fixtures/tui/{name}.txt",
        env!("CARGO_MANIFEST_DIR")
    );
    let expected = std::fs::read_to_string(&path).unwrap_or_default();
    if expected != actual {
        if let Ok(dir) = std::env::var("CARGO_TARGET_DIR") {
            let out = PathBuf::from(dir).join("tui-golden");
            std::fs::create_dir_all(&out).unwrap();
            std::fs::write(out.join(format!("{name}.txt")), actual).unwrap();
        }
        diffs.push(format!("{name}: distinto de {path}; obtenido:\n{actual}"));
    }
}

fn opened(screen: Screen, data: Result<InventoryResponse, ErrorResponse>) -> State {
    let mut state = State::new(data, ThemeName::Dark);
    state.selected = Screen::ALL.iter().position(|s| *s == screen).unwrap();
    state.open = true;
    state
}

#[test]
fn screens_match_their_golden_files() {
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    let cases: Vec<(&str, State, u16, u16)> = vec![
        (
            "menu-80x24",
            State::new(Ok(board()), ThemeName::Dark),
            80,
            24,
        ),
        (
            "overview-80x24",
            opened(Screen::Overview, Ok(board())),
            80,
            24,
        ),
        (
            "networking-80x24",
            opened(Screen::Networking, Ok(board())),
            80,
            24,
        ),
        (
            "localization-80x24",
            opened(Screen::Localization, Ok(board())),
            80,
            24,
        ),
        ("system-80x24", opened(Screen::System, Ok(board())), 80, 24),
        ("ssh-100x32", opened(Screen::Ssh, Ok(board())), 100, 32),
        ("ssh-80x24", opened(Screen::Ssh, Ok(partial())), 80, 24),
        (
            "services-80x24",
            opened(Screen::Services, Ok(board())),
            80,
            24,
        ),
        (
            "services-100x32",
            opened(Screen::Services, Ok(board())),
            100,
            32,
        ),
        (
            "overview-updates-80x24",
            {
                let mut s = opened(Screen::Overview, Ok(board()));
                s.updates = Some(Ok(updates_response()));
                s
            },
            80,
            24,
        ),
        ("updates-100x32", with_updates(false), 100, 32),
        ("updates-80x24", with_updates(true), 80, 24),
        (
            "updates-reading-80x24",
            {
                let mut s = opened(Screen::Updates, Ok(board()));
                s.updates_reading = true;
                s
            },
            80,
            24,
        ),
        (
            "diagnostics-partial-80x24",
            opened(Screen::Diagnostics, Ok(partial())),
            80,
            24,
        ),
        (
            "overview-partial-80x24",
            opened(Screen::Overview, Ok(partial())),
            80,
            24,
        ),
        ("help-80x24", opened(Screen::Help, Ok(board())), 80, 24),
        (
            "overview-missing-80x24",
            opened(
                Screen::Overview,
                Err(failure("nothing could be collected: x")),
            ),
            80,
            24,
        ),
        (
            "overview-100x32",
            opened(Screen::Overview, Ok(board())),
            100,
            32,
        ),
        (
            "networking-100x32",
            opened(Screen::Networking, Ok(board())),
            100,
            32,
        ),
        ("help-100x32", opened(Screen::Help, Ok(board())), 100, 32),
        ("networking-read-80x24", networking_read(), 80, 24),
        ("networking-read-100x32", networking_read(), 100, 32),
        (
            "too-small-60x18",
            State::new(Ok(board()), ThemeName::Dark),
            60,
            18,
        ),
    ];
    let mut diffs = Vec::new();
    for (name, mut state, width, height) in cases {
        golden(
            name,
            &text(&render(&mut state, &dark, width, height)),
            &mut diffs,
        );
    }
    // Sin UTF-8: bordes, flechas y barras en ASCII, y `Debian` en vez de la espiral.
    let ascii = Theme::resolve(ThemeName::Dark, &env(Some("truecolor"), "xterm", "C"));
    let mut state = opened(Screen::Overview, Ok(board()));
    golden(
        "overview-ascii-100x32",
        &text(&render(&mut state, &ascii, 100, 32)),
        &mut diffs,
    );
    assert!(diffs.is_empty(), "{}", diffs.join("\n"));
}

/// Las dos líneas de estado de Overview, en su primera vista a 80x24 (02:216): sin dato, `unknown`;
/// sin lectura de APT en la sesión, `not read`; con una fallida, `read failed`; con una parcial, el
/// modo que falte `unknown` y `partial`.
#[test]
fn overview_states_services_reboot_and_the_last_apt_read() {
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    let first = |state: &mut State| -> String {
        text(&render(state, &dark, 80, 24))
            .lines()
            .skip(3)
            .take(18)
            .collect::<Vec<_>>()
            .join("\n")
    };
    let mut state = opened(Screen::Overview, Ok(board()));
    let shown = first(&mut state);
    assert!(
        shown.contains("Services 2 failed · Reboot no marker"),
        "{shown}"
    );
    assert!(
        shown.contains("Updates not read: see System Updates"),
        "{shown}"
    );

    state.updates = Some(Err("cannot read the package lists: x".into()));
    let shown = first(&mut state);
    assert!(
        shown.contains("Updates read failed: see System Updates"),
        "{shown}"
    );

    let mut partial = updates_response();
    partial.updates.dist_upgrade = None;
    partial.collection = Collection {
        status: CollectionStatus::Partial,
        warnings: vec!["apt-get -s dist-upgrade did not answer in 120 s".into()],
    };
    state.updates = Some(Ok(partial));
    let shown = first(&mut state);
    assert!(
        shown.contains("Updates 1 upgradable (unknown full) · read 2026-12-09 22:41 UTC, partial"),
        "{shown}"
    );

    let mut r = board();
    r.services = None;
    r.reboot = Some(Reboot {
        marker: true,
        packages: Some(vec!["linux-image-arm64".into()]),
    });
    let mut state = opened(Screen::Overview, Ok(r));
    let shown = first(&mut state);
    assert!(
        shown.contains("Services unknown · Reboot required"),
        "{shown}"
    );
}

/// Services: una unidad sin `Description`, a la que systemd da su nombre, no lo repite; una
/// enmascarada lo dice una vez; y `file state unknown` solo sale en una cargada sin él.
#[test]
fn a_service_line_says_each_state_once() {
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    let unit = |id: &str, load: &str, file: Option<&str>| ServiceUnit {
        id: id.into(),
        description: Some(id.into()),
        load_state: load.into(),
        active_state: "inactive".into(),
        sub_state: "dead".into(),
        unit_file_state: file.map(Into::into),
    };
    let mut r = board();
    r.services = Some(Services {
        units: vec![
            unit("a.service", "masked", Some("masked")),
            unit("b.service", "loaded", None),
            unit("c.service", "not-found", None),
        ],
    });
    let mut state = opened(Screen::Services, Ok(r));
    let shown = text(&render(&mut state, &dark, 100, 32));
    for line in [
        "│a.service inactive (dead), masked ",
        "│b.service inactive (dead), file state unknown ",
        "│c.service inactive (dead), not-found ",
    ] {
        assert!(shown.contains(line), "{line:?} not in:\n{shown}");
    }
    assert!(!shown.contains("· a.service"), "{shown}");
}

/// Una pantalla que no cabe lleva una barra sobre su borde derecho, con el pulgar arriba al abrirla
/// y abajo al final del scroll; una que cabe, no. Sin Unicode, `#` sobre `|` (01 §2, §7; #27).
#[test]
fn a_screen_that_does_not_fit_shows_a_scrollbar() {
    // El borde derecho del panel a 80x24: filas 3 a 20, columna 79.
    let bar = |state: &mut State, theme: &Theme| -> String {
        text(&render(state, theme, 80, 24))
            .lines()
            .skip(3)
            .take(18)
            .map(|l| l.chars().nth(79).unwrap_or(' '))
            .collect()
    };
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    let mut state = opened(Screen::Ssh, Ok(board()));
    let shown = bar(&mut state, &dark);
    assert!(shown.starts_with('█') && shown.ends_with('│'), "{shown}");
    for _ in 0..5 {
        state.key(Key::PageDown);
    }
    let shown = bar(&mut state, &dark);
    assert!(shown.starts_with('│') && shown.ends_with('█'), "{shown}");
    // Fila a fila, el pulgar toca arriba solo al principio y abajo solo al final: con una fila por
    // ver, la barra no dice que se llegó.
    let mut state = opened(Screen::Help, Ok(board()));
    let mut bars = vec![bar(&mut state, &dark)];
    for _ in 0..200 {
        let before = state.scroll;
        state.key(Key::Down);
        let shown = bar(&mut state, &dark);
        if state.scroll == before {
            break;
        }
        bars.push(shown);
    }
    assert!(bars.len() > 3, "{bars:?}");
    for (i, shown) in bars.iter().enumerate() {
        assert_eq!(shown.starts_with('█'), i == 0, "{i}: {shown}");
        assert_eq!(shown.ends_with('█'), i == bars.len() - 1, "{i}: {shown}");
    }
    let mut state = opened(Screen::Ssh, Ok(partial()));
    assert_eq!(bar(&mut state, &dark), "│".repeat(18));
    let ascii = Theme::resolve(ThemeName::Dark, &env(Some("truecolor"), "xterm", "C"));
    let mut state = opened(Screen::Ssh, Ok(board()));
    let shown = bar(&mut state, &ascii);
    assert!(shown.starts_with('#') && shown.ends_with('|'), "{shown}");
}

/// La espiral va centrada en los dos ejes en el hueco bajo el menú (01 §4.1) con cualquier tamaño
/// de dos columnas, también tras cambiar el tamaño del mismo terminal.
#[test]
fn the_swirl_is_centred_below_the_menu_at_any_size() {
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    let mut state = opened(Screen::Overview, Ok(board()));
    let mut terminal = Terminal::new(TestBackend::new(100, 32)).unwrap();
    let braille = |s: &str| {
        s.chars()
            .next()
            .is_some_and(|c| ('\u{2800}'..='\u{28ff}').contains(&c))
    };
    for (width, height) in [(100, 32), (132, 43), (101, 40), (100, 33), (100, 32)] {
        terminal.backend_mut().resize(width, height);
        terminal
            .draw(|f| {
                view::prepare(&mut state, f.area(), &dark);
                view::draw(f, &state, &dark);
            })
            .unwrap();
        let rows: Vec<Vec<&str>> = terminal
            .backend()
            .buffer()
            .content()
            .chunks(usize::from(width))
            .map(|row| row.iter().map(|c| c.symbol()).collect())
            .collect();
        let size = format!("{width}x{height}");
        let menu = rows.iter().position(|r| r[0] == "┌").unwrap();
        let nav = rows[menu].iter().position(|s| *s == "┐").unwrap() + 1;
        let nav_bottom = rows.iter().position(|r| r[0] == "└").unwrap();
        let body_bottom = rows.iter().rposition(|r| r[r.len() - 1] == "┘").unwrap();
        let swirl: Vec<usize> = (0..rows.len())
            .filter(|&y| rows[y][..nav].iter().any(|s| braille(s)))
            .collect();
        assert_eq!(swirl.len(), usize::from(swirl::ROWS), "{size}");
        let above = swirl[0] - nav_bottom - 1;
        let below = body_bottom - swirl[swirl.len() - 1];
        assert!(
            above.abs_diff(below) <= 1,
            "{size}: {above} filas encima, {below} debajo"
        );
        let first = &rows[swirl[0]][..nav];
        let left = first.iter().position(|s| braille(s)).unwrap();
        let right = nav - 1 - first.iter().rposition(|s| braille(s)).unwrap();
        assert!(
            left.abs_diff(right) <= 1,
            "{size}: {left} columnas a la izquierda, {right} a la derecha"
        );
    }
}

/// RGB de un color emitido por un tema propio (RGB o índice xterm-256).
fn rgb(color: Color) -> u32 {
    match color {
        Color::Rgb(r, g, b) => (u32::from(r) << 16) | (u32::from(g) << 8) | u32::from(b),
        Color::Indexed(i) => xterm256_rgb(i),
        other => panic!("color sin valor conocido en un tema propio: {other:?}"),
    }
}

fn luminance(rgb: u32) -> f64 {
    let [_, r, g, b] = rgb.to_be_bytes();
    let channel = |c: u8| {
        let c = f64::from(c) / 255.0;
        if c <= 0.04045 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)
}

fn contrast(a: u32, b: u32) -> f64 {
    let (la, lb) = (luminance(a), luminance(b));
    (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
}

#[test]
fn every_emitted_text_cell_reaches_the_contrast_of_01() {
    let depths = [
        ("rgb", truecolor()),
        ("256", env(None, "xterm-256color", "C.UTF-8")),
    ];
    let mut failures = Vec::new();
    let mut swirl_cells = 0usize;
    for name in [ThemeName::Dark, ThemeName::Light] {
        for (depth, env) in &depths {
            let theme = Theme::resolve(name, env);
            assert_eq!(theme.shown, name, "{depth}");
            let (border, debian, canvas) = theme.roles();
            for screen in Screen::ALL {
                // 100x200: todo el contenido de cada pantalla cabe y se mide, también lo que a
                // 80x24 o 100x32 queda por debajo de la primera vista.
                for (width, height) in [(80, 24), (100, 32), (100, 200)] {
                    for data in [Ok(board()), Ok(partial())] {
                        let mut state = opened(screen, data);
                        state.networked(Ok(views()));
                        state.data = match state.data {
                            Data::Fresh(r) if screen == Screen::Diagnostics => Data::Stale {
                                response: r,
                                error: "refresh failed".into(),
                            },
                            other => other,
                        };
                        let buffer = render(&mut state, &theme, width, height);
                        for cell in buffer.content() {
                            if cell.symbol().trim().is_empty() || cell.fg == border {
                                continue;
                            }
                            // La espiral es un logotipo, exento del umbral (DA-14): solo sus
                            // celdas braille y solo sobre `bg.canvas` (01 §2.1). Cualquier otro
                            // carácter con su color se mide como texto.
                            let braille = cell
                                .symbol()
                                .chars()
                                .all(|c| ('\u{2800}'..='\u{28FF}').contains(&c));
                            if cell.fg == debian && braille {
                                swirl_cells += 1;
                                if cell.bg != canvas {
                                    failures.push(format!(
                                        "{name:?} {depth} {screen:?}: espiral sobre {:?}",
                                        cell.bg
                                    ));
                                }
                                continue;
                            }
                            let ratio = contrast(rgb(cell.fg), rgb(cell.bg));
                            if ratio < 4.5 {
                                failures.push(format!(
                                    "{name:?} {depth} {screen:?} {width}x{height} {:?}: {:?} sobre {:?} = {ratio:.2}",
                                    cell.symbol(),
                                    cell.fg,
                                    cell.bg
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
    failures.dedup();
    assert!(failures.is_empty(), "{failures:#?}");
    assert!(
        swirl_cells > 0,
        "la exención de la espiral no se ha ejercido"
    );
}

#[test]
fn the_swirl_uses_the_fill_of_the_official_logo() {
    // DA-14: el color es el del SVG oficial versionado, no uno parecido.
    let svg = include_str!("../../tools/swirl/openlogo-nd.svg");
    let fills: std::collections::BTreeSet<&str> = svg
        .split("fill=\"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .collect();
    assert_eq!(fills.into_iter().collect::<Vec<_>>(), ["#A80030"]);
    for name in [ThemeName::Dark, ThemeName::Light] {
        let (_, debian, _) = Theme::resolve(name, &truecolor()).roles();
        assert_eq!(debian, Color::Rgb(0xA8, 0x00, 0x30), "{name:?}");
    }
}

#[test]
fn the_selection_has_a_marker_and_more_than_a_background() {
    for name in [
        ThemeName::Dark,
        ThemeName::Light,
        ThemeName::Terminal,
        ThemeName::Mono,
    ] {
        let theme = Theme::resolve(name, &truecolor());
        let mut state = State::new(Ok(board()), name);
        let buffer = render(&mut state, &theme, 100, 32);
        let screen = text(&buffer);
        let row = screen
            .lines()
            .position(|l| l.contains("> Overview"))
            .unwrap_or_else(|| panic!("{name:?}: sin `> Overview`\n{screen}"));
        let column = screen.lines().nth(row).unwrap().find('>').unwrap();
        let cell = &buffer.content()[row * 100 + column];
        assert!(cell.modifier.contains(Modifier::BOLD), "{name:?}");
        match name {
            ThemeName::Dark | ThemeName::Light => {
                assert_ne!(cell.fg, Color::Reset, "{name:?}: sin acento");
                assert_ne!(cell.bg, Color::Reset, "{name:?}");
            }
            ThemeName::Terminal | ThemeName::Mono => {
                assert!(cell.modifier.contains(Modifier::REVERSED), "{name:?}");
            }
        }
    }
}

#[test]
fn the_initial_theme_follows_the_precedence_of_da11() {
    let base = |colorterm: Option<&str>, term: &str, no_color: Option<&str>| Env {
        no_color: no_color.map(str::to_owned),
        ..env(colorterm, term, "C.UTF-8")
    };
    let cases = [
        // La opción de esta ejecución manda, también sobre NO_COLOR.
        (
            Some(ThemeName::Light),
            base(None, "xterm", Some("1")),
            ThemeName::Light,
        ),
        (
            None,
            base(Some("truecolor"), "xterm-256color", Some("1")),
            ThemeName::Mono,
        ),
        // NO_COLOR vacía no cuenta (https://no-color.org).
        (
            None,
            base(Some("truecolor"), "xterm", Some("")),
            ThemeName::Dark,
        ),
        (None, base(Some("24bit"), "xterm", None), ThemeName::Dark),
        (
            None,
            base(Some("TrueColor"), "xterm", None),
            ThemeName::Dark,
        ),
        // Sin color directo, colores del terminal (DA-11, criterio provisional).
        (
            None,
            base(None, "xterm-256color", None),
            ThemeName::Terminal,
        ),
        (None, base(Some("yes"), "xterm", None), ThemeName::Terminal),
    ];
    for (option, env, expected) in cases {
        assert_eq!(theme::initial(option, &env), expected, "{option:?} {env:?}");
    }
}

#[test]
fn themes_degrade_without_colors_unicode_or_braille() {
    // Oscuro elegido sin 256 colores: se emiten los del terminal y la línea de estado lo dice.
    let basic = env(None, "xterm", "C.UTF-8");
    let theme = Theme::resolve(ThemeName::Dark, &basic);
    assert_eq!(theme.shown, ThemeName::Terminal);
    let mut state = State::new(Ok(board()), ThemeName::Dark);
    let screen = text(&render(&mut state, &theme, 100, 32));
    assert!(
        screen.contains("The dark theme needs 256 colors; showing terminal colors."),
        "{screen}"
    );
    assert!(!theme.swirl);
    // La espiral necesita color propio, UTF-8 y no estar en la consola Linux (DA-14).
    assert!(Theme::resolve(ThemeName::Dark, &truecolor()).swirl);
    assert!(Theme::resolve(ThemeName::Light, &truecolor()).swirl);
    assert!(!Theme::resolve(ThemeName::Mono, &truecolor()).swirl);
    assert!(!Theme::resolve(ThemeName::Dark, &env(Some("truecolor"), "linux", "C.UTF-8")).swirl);
    assert!(!Theme::resolve(ThemeName::Dark, &env(Some("truecolor"), "xterm", "POSIX")).swirl);
    // LC_ALL manda sobre LANG.
    let latin = Env {
        lc_all: Some("es_ES.ISO-8859-1".into()),
        ..truecolor()
    };
    assert!(!latin.unicode());
}

#[test]
fn keys_move_through_menu_screens_and_scroll() {
    let mut state = State::new(Ok(board()), ThemeName::Dark);
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    render(&mut state, &dark, 80, 24);
    assert!(state.menu_only());
    assert_eq!(state.key(Key::Down), Action::Redraw);
    assert_eq!(state.key(Key::Char('j')), Action::Redraw);
    assert_eq!(state.screen(), Screen::Localization);
    assert_eq!(state.key(Key::Enter), Action::Redraw);
    assert!(state.open);
    // Con la pantalla abierta, las flechas desplazan; Esc vuelve al menú.
    assert_eq!(state.key(Key::Down), Action::Redraw);
    assert_eq!(state.scroll, 1);
    assert_eq!(state.key(Key::Esc), Action::Redraw);
    assert!(state.menu_only());
    assert_eq!(state.scroll, 0);
    assert_eq!(state.key(Key::Up), Action::Redraw);
    assert_eq!(state.key(Key::Up), Action::Redraw);
    assert_eq!(state.key(Key::Up), Action::None, "no pasa del primero");
    assert_eq!(state.key(Key::Char('?')), Action::Redraw);
    assert_eq!((state.screen(), state.open), (Screen::Help, true));
    assert_eq!(state.key(Key::Help), Action::Redraw);
    assert_eq!(state.key(Key::Char('r')), Action::Refresh);
    assert_eq!(state.key(Key::Refresh), Action::Refresh);
    assert_eq!(state.key(Key::Char('t')), Action::Redraw);
    assert_eq!((state.theme, state.theme_changed), (ThemeName::Light, true));
    assert_eq!(state.key(Key::Char('x')), Action::None);
    assert_eq!(state.key(Key::Char('q')), Action::Quit);
    assert_eq!(state.key(Key::Interrupt), Action::Quit);

    // A dos columnas, las flechas mueven el menú y el desplazamiento no pasa del contenido.
    let mut state = State::new(Ok(board()), ThemeName::Dark);
    render(&mut state, &dark, 100, 32);
    assert!(state.wide && !state.menu_only());
    assert_eq!(state.key(Key::Down), Action::Redraw);
    assert_eq!(state.screen(), Screen::Networking);
    assert_eq!(state.key(Key::Enter), Action::None);
    for _ in 0..20 {
        state.key(Key::PageDown);
    }
    render(&mut state, &dark, 100, 32);
    assert_eq!(state.scroll, 0, "Networking cabe entero a 100x32");
}

/// Networking enseña lo que lee `app::networking` (plan de P3, §2.11, P3-5a): el aviso con su
/// etiqueta, lo gestionado, lo que corre si es otra cosa, los campos bloqueados y todas las rutas;
/// sin DHCP, sin sus opciones. Si la lectura falla, lo dice.
#[test]
fn networking_shows_what_app_reads_of_each_interface() {
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    let mut state = networking_read();
    let shown = text(&render(&mut state, &dark, 100, 200));
    for want in [
        "Notice        OWNED · SUPPORTED",
        "Managed       YES (id uplink)",
        "IPv4 address  192.0.2.50/24 · MANAGED",
        "DNS servers   192.0.2.53 · running 192.0.2.53, 1.1.1.1",
        "LOCKED [Network] Domains= has the routing domain ~corp",
        "0.0.0.0/0 via 192.0.2.9 metric 50 ([Route])",
        "              LOCKED a default route a recipe cannot declare",
        "Running       0.0.0.0/0 via 192.0.2.1",
        "Notice        OTHER-MANAGED · UNSUPPORTED",
        "Not writable  network interface wlan0 (wlan0): no manager",
        "Gateway       192.0.2.1 · MANAGED, last applied unknown",
    ] {
        assert!(shown.contains(want), "falta {want:?}:\n{shown}");
    }
    assert!(
        !shown.contains("DHCP route"),
        "estática: sin las opciones de DHCP\n{shown}"
    );

    // Sin leer el estado ni lo configurado: lo dice, sin «NO» ni «not configured». Sin el modo
    // configurado, una opción de DHCP gestionada sale.
    let mut read = views();
    read[0].management = Management::Unknown("the state cannot be read".into());
    read[0].configured_read = false;
    for f in &mut read[0].fields {
        f.configured = None;
        f.managed = (f.key == NetKey::AcceptDefaultRoute).then_some(Some(Value::Bool(false)));
    }
    let mut state = opened(Screen::Networking, Ok(board()));
    state.networked(Ok(read));
    let shown = text(&render(&mut state, &dark, 100, 200));
    assert!(
        shown.contains("Managed       UNKNOWN the state cannot be read"),
        "{shown}"
    );
    assert!(
        shown.contains("IPv4 address  configuration not read"),
        "{shown}"
    );
    assert!(
        shown.contains("DHCP route    configuration not read · MANAGED, last applied false"),
        "{shown}"
    );
    assert!(
        !shown.contains("DHCP DNS"),
        "sin gestionar ni modo DHCP\n{shown}"
    );
    assert!(
        !shown.contains("Routes"),
        "sin lo configurado no hay rutas que decir\n{shown}"
    );

    // Con un `Problem` de `routes`, una lista vacía no dice «none configured».
    //
    let mut read = views();
    read[0].routes.clear();
    read[0].routes_locked =
        Some("the drop-in /etc/x.network.d/r.conf has a [Route] section".into());
    let mut state = opened(Screen::Networking, Ok(board()));
    state.networked(Ok(read));
    let shown = text(&render(&mut state, &dark, 100, 200));
    assert!(shown.contains("Routes        none read"), "{shown}");
    assert!(
        shown.contains("LOCKED the drop-in /etc/x.network.d/r.conf"),
        "{shown}"
    );

    let mut state = opened(Screen::Networking, Ok(board()));
    state.networked(Err(failure("nmcli: timeout")));
    let shown = text(&render(&mut state, &dark, 100, 200));
    assert!(
        shown.contains("The configuration of each interface cannot be read: nmcli: timeout"),
        "{shown}"
    );
}

#[test]
fn the_end_of_wrapped_content_can_be_reached() {
    // Una línea larga ocupa muchas filas al ajustarse al ancho.
    let mut r = board();
    r.system.locale = Some(Locale {
        default: Some("en_US.UTF-8".into()),
        generate: Some((0..120).map(|i| format!("xx_{i:03}.UTF-8")).collect()),
    });
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    for (width, height) in [(80, 24), (100, 32)] {
        let mut state = opened(Screen::Localization, Ok(r.clone()));
        render(&mut state, &dark, width, height);
        for _ in 0..30 {
            state.key(Key::PageDown);
        }
        let screen = text(&render(&mut state, &dark, width, height));
        assert!(state.scroll > 0, "{width}x{height}");
        assert!(
            screen.contains("xx_119.UTF-8"),
            "{width}x{height}:\n{screen}"
        );
        assert!(screen.contains("changes."), "{width}x{height}:\n{screen}");
    }
}

#[test]
fn read_only_stays_visible_below_the_minimum_size() {
    // El indicador de privilegio nunca se oculta (01 §6).
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    for (width, height) in [(60, 18), (20, 6), (69, 30), (120, 19)] {
        let mut state = State::new(Ok(board()), ThemeName::Dark);
        let screen = text(&render(&mut state, &dark, width, height));
        let first = screen.lines().next().unwrap_or_default();
        assert!(
            first.starts_with("READ ONLY"),
            "{width}x{height}:\n{screen}"
        );
    }
}

#[test]
fn a_gauge_never_touches_its_text() {
    // Cifras como las de un disco de 300 GiB (prueba manual en el host, 6-11-2026).
    let mut r = board();
    r.system.rootfs = Some(Space {
        total_bytes: 297 * GIB + GIB / 5,
        available_bytes: 98 * GIB + GIB * 3 / 5,
    });
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    let mut state = opened(Screen::Overview, Ok(r));
    let screen = text(&render(&mut state, &dark, 100, 32));
    let line = screen
        .lines()
        .find(|l| l.contains("Root FS"))
        .unwrap_or_else(|| panic!("{screen}"));
    assert!(line.contains("198.6 GiB / 297.2 GiB used █"), "{line}");
}

#[test]
fn a_failed_refresh_keeps_the_previous_read_marked_stale() {
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    let mut state = opened(Screen::Overview, Ok(board()));
    state.refreshed(Err(failure("nothing could be collected: denied")));
    assert!(matches!(&state.data, Data::Stale { response, .. } if *response == board()));
    let screen = text(&render(&mut state, &dark, 80, 24));
    assert!(screen.lines().next().unwrap().contains("STALE"), "{screen}");
    assert!(
        screen.contains("STALE: refresh failed; showing the previous read (see Diagnostics)"),
        "{screen}"
    );
    // El motivo, en Diagnostics.
    state.selected = Screen::ALL
        .iter()
        .position(|s| *s == Screen::Diagnostics)
        .unwrap();
    let screen = text(&render(&mut state, &dark, 80, 24));
    assert!(
        screen.contains("Last refresh failed: nothing could be collected: denied"),
        "{screen}"
    );
    state.selected = 0;
    // Una lectura correcta sustituye la anterior entera: lo que ya no se observa no se conserva.
    state.refreshed(Ok(partial()));
    assert_eq!(state.data, Data::Fresh(partial()));
    let screen = text(&render(&mut state, &dark, 80, 24));
    assert!(!screen.contains("STALE"), "{screen}");
    assert!(!screen.contains("4.0 GiB"), "{screen}");
    assert!(screen.contains("RAM           Unavailable"), "{screen}");

    // Sin ninguna lectura correcta no hay datos que conservar.
    let mut state = opened(Screen::Overview, Err(failure("first")));
    state.refreshed(Err(failure("second")));
    assert_eq!(state.data, Data::Missing("second".into()));
    state.refreshed(Ok(board()));
    assert_eq!(state.data, Data::Fresh(board()));
}

#[test]
fn the_swirl_asset_has_its_shape_and_its_licence_notice() {
    let rows: Vec<&str> = swirl::lines().collect();
    assert_eq!(rows.len(), usize::from(swirl::ROWS));
    for row in &rows {
        assert_eq!(row.chars().count(), usize::from(swirl::COLS), "{row}");
        assert!(
            row.chars().all(|c| ('\u{2800}'..='\u{28FF}').contains(&c)),
            "{row}"
        );
    }
    assert!(rows.iter().any(|r| r.chars().any(|c| c != '\u{2800}')));
    let asset = include_str!("swirl.txt");
    for notice in [
        "Debian Open Use Logo",
        "Copyright (c) 1999 Software in the Public Interest, Inc.",
        "CC BY-SA 3.0 Unported: https://creativecommons.org/licenses/by-sa/3.0/",
    ] {
        assert!(asset.contains(notice), "{notice}");
    }
}

/// Una pantalla abierta con el foco en su campo `index`.
fn focused(screen: Screen, index: usize) -> State {
    let mut state = opened(screen, Ok(board()));
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    render(&mut state, &dark, 80, 24);
    for _ in 0..=index {
        assert_eq!(state.key(Key::Tab), Action::Redraw);
    }
    state
}

fn typed(state: &mut State, text: &str) {
    for c in text.chars() {
        state.key(Key::Char(c));
    }
}

/// Un campo de sistema que se escribe avisa al llegar al límite, como las filas de red, en vez de
/// descartar lo tecleado en silencio: una lista de locales escrita a mano perdería sus últimos.
#[test]
fn a_system_field_warns_at_its_length_limit() {
    let mut state = focused(Screen::System, 0);
    state.key(Key::Enter);
    let start = match &state.mode {
        Mode::Text { text, .. } => text.chars().count(),
        other => panic!("{other:?}"),
    };
    typed(&mut state, &"a".repeat(super::edit::MAX_TEXT - start));
    assert_eq!(state.notice, None);
    assert_eq!(state.key(Key::Char('b')), Action::Redraw);
    assert!(
        matches!(&state.notice, Some(Notice::Warn(m)) if m.contains("cannot be longer than 255")),
        "{:?}",
        state.notice
    );
    assert!(
        matches!(&state.mode, Mode::Text { text, .. } if text.chars().count() == super::edit::MAX_TEXT)
    );
}

/// Editar el hostname (plan de P2, §2.11; 01 §6): Enter edita, las teclas van al texto, un valor
/// que la receta no admite no se acepta, Esc descarta y el mismo valor que hay no es una edición.
#[test]
fn the_hostname_is_edited_as_text() {
    let mut state = focused(Screen::System, 0);
    assert_eq!(state.focus, Some(0));
    assert_eq!(state.key(Key::Enter), Action::Redraw);
    assert!(matches!(&state.mode, Mode::Text { text, cursor: 10, .. } if text == "bd-gateway"));
    // Los atajos de una tecla no actúan mientras se escribe.
    assert_eq!(state.key(Key::Char('q')), Action::Redraw);
    assert_eq!(state.key(Key::Backspace), Action::Redraw);
    for _ in 0..10 {
        state.key(Key::Backspace);
    }
    typed(&mut state, "BAD");
    assert_eq!(state.key(Key::Enter), Action::Redraw);
    assert!(matches!(&state.notice, Some(Notice::Error(m)) if m.contains("not a hostname")));
    assert!(matches!(state.mode, Mode::Text { .. }), "no se acepta");
    assert!(state.edits.is_empty());
    for _ in 0..3 {
        state.key(Key::Backspace);
    }
    typed(&mut state, "nxw");
    // El cursor se mueve y lo escrito o borrado va donde está.
    state.key(Key::Left);
    state.key(Key::Backspace);
    typed(&mut state, "e");
    state.key(Key::Right);
    typed(&mut state, "-gw");
    assert_eq!(state.key(Key::Enter), Action::Redraw);
    assert_eq!(state.mode, Mode::Navigate);
    assert_eq!(state.edits.hostname.as_deref(), Some("new-gw"));

    // Esc descarta lo escrito; volver al valor que hay quita la edición.
    state.key(Key::Enter);
    typed(&mut state, "xyz");
    assert_eq!(state.key(Key::Esc), Action::Redraw);
    assert_eq!(state.edits.hostname.as_deref(), Some("new-gw"));
    state.key(Key::Enter);
    for _ in 0..6 {
        state.key(Key::Backspace);
    }
    typed(&mut state, "bd-gateway");
    state.key(Key::Enter);
    assert!(state.edits.is_empty(), "{:?}", state.edits);
}

/// `q` con ediciones pregunta antes de descartarlas; `Ctrl+C` sale siempre (01 §6).
#[test]
fn quitting_with_changes_asks_first() {
    let mut state = focused(Screen::System, 0);
    state.key(Key::Enter);
    typed(&mut state, "x");
    state.key(Key::Enter);
    assert!(!state.edits.is_empty());
    assert_eq!(state.key(Key::Char('q')), Action::Redraw);
    assert_eq!(state.mode, Mode::ConfirmQuit);
    assert_eq!(state.key(Key::Char('x')), Action::None);
    assert_eq!(state.key(Key::Char('n')), Action::Redraw);
    assert_eq!(state.mode, Mode::Navigate);
    state.key(Key::Char('q'));
    assert_eq!(state.key(Key::Char('y')), Action::Quit);
    let mut state = focused(Screen::System, 0);
    state.key(Key::Enter);
    typed(&mut state, "x");
    assert_eq!(state.key(Key::Interrupt), Action::Quit);
}

fn catalogs(state: &mut State) {
    let choice = |name: &str, language: Option<&str>, territory: Option<&str>| LocaleChoice {
        name: name.to_owned(),
        language: language.map(str::to_owned),
        territory: territory.map(str::to_owned),
    };
    state.catalogs_loaded(
        Ok(Some(vec![
            choice("de_AT.UTF-8", Some("German"), Some("Austria")),
            choice("de_DE.UTF-8", Some("German"), Some("Germany")),
            choice(
                "en_US.UTF-8",
                Some("American English"),
                Some("United States"),
            ),
            choice("es_ES.UTF-8", Some("European Spanish"), Some("Spain")),
        ])),
        Ok(Some(vec!["Etc/UTC".to_owned(), "Europe/Madrid".to_owned()])),
    );
}

/// Las listas con filtro (D13): el locale se elige filtrando por nombre legible o identificador,
/// los que se generan con selección múltiple, en el orden del catálogo.
#[test]
fn locales_and_zones_are_chosen_from_filtered_lists() {
    let mut state = focused(Screen::Localization, 0);
    assert!(state.wants_catalogs());
    // Sin catálogos, abrir la lista los pide y se abre al llegar.
    assert_eq!(state.key(Key::Enter), Action::LoadCatalogs);
    catalogs(&mut state);
    assert!(!state.wants_catalogs());
    assert!(
        matches!(state.mode, Mode::Pick { cursor: 2, .. }),
        "en el actual"
    );
    typed(&mut state, "germ");
    state.key(Key::Down);
    state.key(Key::Down);
    assert_eq!(state.key(Key::Enter), Action::Redraw);
    assert_eq!(state.edits.locale_default.as_deref(), Some("de_DE.UTF-8"));

    // Generar: Space marca y desmarca; el resultado va en el orden del catálogo.
    state.key(Key::Down);
    state.key(Key::Enter);
    assert!(matches!(&state.mode, Mode::Pick { chosen, .. } if chosen.len() == 2));
    state.key(Key::Char(' ')); // de_AT
    state.key(Key::Down);
    state.key(Key::Down);
    state.key(Key::Char(' ')); // en_US, ya elegido: fuera
    assert_eq!(state.key(Key::Tab), Action::Redraw);
    assert_eq!(state.focus, Some(2), "Tab acepta y pasa al siguiente");
    assert_eq!(
        state.edits.locale_generate,
        Some(vec!["de_AT.UTF-8".to_owned(), "es_ES.UTF-8".to_owned()])
    );

    // Un filtro sin resultados no acepta nada.
    state.key(Key::Enter);
    typed(&mut state, "zzz");
    assert_eq!(state.key(Key::Enter), Action::Redraw);
    assert!(matches!(&state.notice, Some(Notice::Warn(m)) if m.contains("nothing matches")));
    assert_eq!(state.key(Key::Esc), Action::Redraw);
    assert_eq!(state.edits.timezone, None);
}

/// Sin catálogo, o si no se puede leer, el valor se escribe y se dice por qué (D13).
#[test]
fn without_a_catalog_the_value_is_typed() {
    let mut state = focused(Screen::Localization, 2);
    state.catalogs_loaded(
        Ok(None),
        Err(ErrorResponse {
            api_version: 1,
            error: ErrorDetail {
                code: None,
                message: "EACCES".into(),
                path: None,
                line: None,
                column: None,
            },
        }),
    );
    assert_eq!(state.key(Key::Enter), Action::Redraw);
    assert!(
        matches!(&state.notice, Some(Notice::Warn(m)) if m.contains("cannot be read (EACCES)"))
    );
    assert!(matches!(
        &state.mode,
        Mode::Text {
            target: Editable::System(Field::Timezone),
            ..
        }
    ));
    state.key(Key::Esc);
    state.key(Key::BackTab);
    state.key(Key::Enter);
    assert!(matches!(
        &state.mode,
        Mode::Text { target: Editable::System(Field::LocaleGenerate), text, .. }
            if text == "en_US.UTF-8, es_ES.UTF-8"
    ));
    typed(&mut state, " de_DE.UTF-8");
    state.key(Key::Enter);
    assert_eq!(
        state.edits.locale_generate,
        Some(vec![
            "en_US.UTF-8".to_owned(),
            "es_ES.UTF-8".to_owned(),
            "de_DE.UTF-8".to_owned()
        ])
    );
}

/// Un plan con deriva en la zona, un cambio de hostname y un aviso (para Review plan).
fn drifted_plan() -> Plan {
    let text = |t: &str| Some(Value::Text(t.to_owned()));
    Plan {
        api_version: 1,
        plan_id: "sha256:0123456789abcdef0123456789abcdef".to_owned(),
        target: Target {
            kind: TargetKind::Live,
            root: PathBuf::from("/"),
        },
        recipe_fingerprint: "sha256:aa".to_owned(),
        observed_revision: "sha256:bb".to_owned(),
        status: PlanStatus::Blocked,
        blocked: vec![Cause {
            code: Some(ErrorCode::DriftConflict),
            field: Some(Field::Timezone.into()),
            message: "system.timezone was changed outside DebTune since it was last applied"
                .to_owned(),
        }],
        risk: Risk {
            level: RiskLevel::Low,
            reasons: vec![RiskReason::HostnameChangeAffectsServices],
        },
        changes: vec![ChangeEntry {
            id: Field::Hostname.into(),
            kind: ChangeKind::Set,
            before: text("bd-gateway"),
            before_effective: text("bd-gateway"),
            after: text("new-gw"),
            owned_files: Vec::new(),
            reversibility: Reversibility::Reversible,
        }],
        effects: vec![EffectEntry {
            object: "/etc/hostname".to_owned(),
            before: Description::File {
                sha256: "0123456789abcdef0123456789".to_owned(),
                size: 11,
                mode: 0o644,
                uid: 0,
                gid: 0,
            },
            after: None,
        }],
        drift: Some(vec![DriftEntry {
            field: Field::Timezone.into(),
            desired: text("Europe/Madrid"),
            last_applied: text("Europe/Madrid"),
            current: text("Etc/UTC"),
            current_effective: None,
        }]),
        space: Vec::new(),
        preconditions: Precondition::ALL.to_vec(),
        verification: Vec::new(),
        permissions: Permissions {
            requires_root: true,
            requires_explicit_confirmation: true,
        },
        activation: Vec::new(),
        recovery: None,
        warnings: vec!["this system does not run systemd".to_owned()],
    }
}

/// Review plan (01 §4.6): `p` la pide, el foco empieza en Cancel, la deriva se resuelve
/// sobrescribiendo o adoptando lo actual, y cada resolución vuelve a calcular el plan.
#[test]
fn review_plan_resolves_drift_and_closes() {
    let mut state = focused(Screen::System, 0);
    state.key(Key::Esc);
    assert_eq!(state.key(Key::Char('p')), Action::Review);
    assert!(state.resolve_drift().is_empty());
    state.reviewed(Ok(drifted_plan()));
    let review = state.review.as_ref().unwrap();
    assert_eq!(
        review.buttons(),
        [
            Button::Adopt(Field::Timezone),
            Button::Overwrite(Field::Timezone),
            Button::Cancel,
            Button::Diff
        ]
    );
    assert_eq!(review.focused(), Button::Cancel, "01 §4.6");
    // Tab recorre los botones; View technical diff los muestra.
    state.key(Key::Tab);
    assert_eq!(state.key(Key::Enter), Action::Redraw);
    assert!(state.review.as_ref().unwrap().diff);
    // Sobrescribir: el campo se resuelve y se vuelve a calcular el plan.
    state.key(Key::Tab);
    state.key(Key::Tab);
    assert_eq!(
        state.review.as_ref().unwrap().focused(),
        Button::Overwrite(Field::Timezone)
    );
    assert_eq!(state.key(Key::Enter), Action::Review);
    assert_eq!(state.resolve_drift(), ["system.timezone"]);
    state.reviewed(Ok(drifted_plan()));
    assert_eq!(state.resolve_drift(), ["system.timezone"], "se conserva");
    assert!(
        !state
            .review
            .as_ref()
            .unwrap()
            .buttons()
            .contains(&Button::Adopt(Field::Timezone)),
        "ya resuelto"
    );
    // Cancel cierra; otra revisión empieza sin deriva resuelta.
    assert_eq!(state.key(Key::Enter), Action::Redraw);
    assert!(state.review.is_none());
    state.key(Key::Char('p'));
    assert!(state.resolve_drift().is_empty());

    // Adoptar lo actual lo pone como edición del campo.
    state.reviewed(Ok(drifted_plan()));
    state.key(Key::BackTab);
    state.key(Key::BackTab);
    assert_eq!(
        state.review.as_ref().unwrap().focused(),
        Button::Adopt(Field::Timezone)
    );
    assert_eq!(state.key(Key::Enter), Action::Review);
    assert_eq!(state.edits.timezone.as_deref(), Some("Etc/UTC"));
    assert_eq!(state.resolve_drift(), ["system.timezone"]);
    assert_eq!(state.key(Key::Esc), Action::Redraw);
    assert!(state.review.is_none());
}

/// Las pantallas nuevas contra sus golden files: un campo con el foco y editado, el texto con su
/// cursor, una lista, la pregunta de salir, Review plan con deriva y diff, su error y `ADMIN`.
#[test]
fn editing_screens_match_their_golden_files() {
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    let mut diffs = Vec::new();
    let mut shot = |name: &str, state: &mut State, w: u16, h: u16| {
        golden(name, &text(&render(state, &dark, w, h)), &mut diffs);
    };

    let mut state = focused(Screen::Localization, 0);
    catalogs(&mut state);
    state.edits.locale_default = Some("de_DE.UTF-8".to_owned());
    state.admin = true;
    shot("localization-edited-80x24", &mut state, 80, 24);
    state.key(Key::Enter);
    typed(&mut state, "de");
    shot("localization-pick-80x24", &mut state, 80, 24);
    state.key(Key::Esc);
    state.key(Key::Char('q'));
    shot("localization-confirm-quit-80x24", &mut state, 80, 24);

    let mut state = focused(Screen::System, 0);
    state.key(Key::Enter);
    state.key(Key::Left);
    state.key(Key::Left);
    shot("system-text-80x24", &mut state, 80, 24);

    let mut state = focused(Screen::System, 0);
    state.reviewed(Ok(drifted_plan()));
    shot("review-drift-100x32", &mut state, 100, 32);
    state.key(Key::Tab);
    state.key(Key::Enter);
    state.key(Key::PageDown);
    state.key(Key::PageDown);
    shot("review-diff-80x24", &mut state, 80, 24);
    let mut state = focused(Screen::System, 0);
    state.reviewed(Err(failure("cannot read the file: x")));
    shot("review-error-80x24", &mut state, 80, 24);
    assert!(diffs.is_empty(), "{}", diffs.join("\n"));
}

/// Adoptar lo actual lo declara aunque coincida con el inventario (si no, `keep_managed`
/// repondría el deseado y sería sobrescribir), y no adopta un valor que la receta no admite.
#[test]
fn adopting_declares_the_current_value_and_only_a_valid_one() {
    let mut plan = drifted_plan();
    // La zona actual es la del inventario (Europe/Madrid); la gestionada, otra.
    plan.drift = Some(vec![DriftEntry {
        field: Field::Timezone.into(),
        desired: Some(Value::Text("Etc/UTC".to_owned())),
        last_applied: Some(Value::Text("Etc/UTC".to_owned())),
        current: Some(Value::Text("Europe/Madrid".to_owned())),
        current_effective: None,
    }]);
    let mut state = focused(Screen::System, 0);
    state.reviewed(Ok(plan));
    state.key(Key::BackTab);
    state.key(Key::BackTab);
    assert_eq!(state.key(Key::Enter), Action::Review);
    assert_eq!(state.edits.timezone.as_deref(), Some("Europe/Madrid"));

    let mut plan = drifted_plan();
    plan.drift = Some(vec![DriftEntry {
        field: Field::Hostname.into(),
        desired: Some(Value::Text("gw".to_owned())),
        last_applied: Some(Value::Text("gw".to_owned())),
        current: Some(Value::Text("BAD".to_owned())),
        current_effective: None,
    }]);
    let mut state = focused(Screen::System, 0);
    state.reviewed(Ok(plan));
    state.key(Key::BackTab);
    state.key(Key::BackTab);
    assert_eq!(state.key(Key::Enter), Action::Redraw);
    assert!(matches!(&state.notice, Some(Notice::Warn(m)) if m.contains("cannot be adopted")));
    assert!(state.edits.is_empty());
    assert!(state.resolve_drift().is_empty());
}

/// Aceptar los locales generados sin cambiar cuáles son no es una edición, aunque el
/// catálogo los ordene distinto.
#[test]
fn the_same_generated_locales_in_another_order_are_not_an_edit() {
    let mut r = board();
    r.system.locale = Some(Locale {
        default: Some("en_US.UTF-8".into()),
        generate: Some(vec!["es_ES.UTF-8".into(), "en_US.UTF-8".into()]),
    });
    let mut state = opened(Screen::Localization, Ok(r));
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    render(&mut state, &dark, 80, 24);
    state.key(Key::Tab);
    state.key(Key::Tab);
    catalogs(&mut state);
    state.key(Key::Enter);
    assert_eq!(state.key(Key::Enter), Action::Redraw);
    assert!(state.edits.is_empty(), "{:?}", state.edits);
}

/// En una lista, el elemento elegido se ve aunque la cabecera ocupe dos filas al
/// ajustarse a 70 columnas.
#[test]
fn the_chosen_element_stays_visible_when_the_header_wraps() {
    let mut state = focused(Screen::Localization, 1);
    let many: Vec<LocaleChoice> = (0..30)
        .map(|i| LocaleChoice {
            name: format!("xx_{i:02}.UTF-8"),
            language: None,
            territory: None,
        })
        .collect();
    state.catalogs_loaded(Ok(Some(many)), Ok(None));
    state.key(Key::Enter);
    for _ in 0..11 {
        state.key(Key::Down);
    }
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    let screen = text(&render(&mut state, &dark, 70, 20));
    assert!(screen.contains("> [ ] xx_11.UTF-8"), "{screen}");
}

/// Si la disposición pasa a una columna mientras se edita, la pantalla sigue abierta:
/// las teclas no van a un campo que no se ve.
#[test]
fn narrowing_while_editing_keeps_the_field_visible() {
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    let mut state = State::new(Ok(board()), ThemeName::Dark);
    render(&mut state, &dark, 100, 32);
    for _ in 0..3 {
        state.key(Key::Down);
    }
    assert_eq!(state.screen(), Screen::System);
    state.key(Key::Tab);
    state.key(Key::Enter);
    assert!(matches!(state.mode, Mode::Text { .. }));
    let screen = text(&render(&mut state, &dark, 80, 24));
    assert!(state.open && screen.contains(" SYSTEM "), "{screen}");
}

/// Un plan `planned` del hostname, con o sin motivos de riesgo y avisos.
fn planned_plan(advisory: bool) -> Plan {
    let mut plan = drifted_plan();
    plan.status = PlanStatus::Planned;
    plan.blocked = Vec::new();
    plan.drift = Some(Vec::new());
    if !advisory {
        plan.risk.reasons = Vec::new();
        plan.warnings = Vec::new();
    }
    plan
}

fn session() -> Session {
    Session {
        transaction_id: "20261111T120000Z-0001".to_owned(),
        // 12:15:00 UTC.
        expires_at: 1_794_312_900,
    }
}

/// Review plan con sesión (root, D11).
fn admin_review(plan: Plan, warnings: Vec<String>) -> State {
    let mut state = focused(Screen::System, 0);
    state.admin = true;
    state.edits.hostname = Some("new-gw".to_owned());
    state.reviewed_with(Ok(plan), warnings, Some(session()));
    state
}

fn result(state: TransactionState) -> ApplyResult {
    ApplyResult {
        api_version: 1,
        operation: "config.apply".to_owned(),
        transaction_id: "20261111T120000Z-0001".to_owned(),
        state,
        changed: 2,
        verified: state == TransactionState::Committed,
        rollback: RollbackInfo {
            needed: state == TransactionState::RolledBack,
            available: false,
        },
        warnings: Vec::new(),
        reboot_required: false,
        fields: vec![FieldOutcome {
            field: "system.hostname".to_owned(),
            change: crate::state::Change::Set,
            result: Some(if state == TransactionState::Committed {
                crate::state::FieldResult::Verified
            } else {
                crate::state::FieldResult::Restored
            }),
        }],
        conflicts: Vec::new(),
        deadline: None,
    }
}

/// `Apply & verify...` (01 §4.6, glosario §13): solo con sesión; sin motivos ni avisos aplica sin
/// modal; con ellos abre el `advisory`, cuyo foco empieza en Back, así que el Enter que lo abrió no
/// acepta. Un plan `high` sin la reversión automática o uno `irreversible` no se aplica desde aquí.
#[test]
fn apply_needs_a_session_and_an_explicit_acceptance_of_the_advisory() {
    let mut state = admin_review(planned_plan(false), Vec::new());
    let review = state.review.as_ref().unwrap();
    assert_eq!(
        review.buttons(),
        [Button::Cancel, Button::Diff, Button::Apply]
    );
    assert_eq!(review.focused(), Button::Cancel);
    state.key(Key::BackTab);
    assert_eq!(
        state.key(Key::Enter),
        Action::Execute,
        "sin motivos ni avisos"
    );

    // Sin sesión (sin root, o un plan bloqueado), no hay Apply.
    let mut state = focused(Screen::System, 0);
    state.reviewed(Ok(planned_plan(false)));
    assert!(
        !state
            .review
            .as_ref()
            .unwrap()
            .buttons()
            .contains(&Button::Apply)
    );

    // Solo con los avisos de abrir `apply` (sin systemd), también el modal.
    let mut state = admin_review(planned_plan(false), vec!["NO_SYSTEMD text".to_owned()]);
    state.key(Key::BackTab);
    assert_eq!(state.key(Key::Enter), Action::Redraw);
    assert!(matches!(
        state.review.as_ref().unwrap().run,
        Some(Run::Advisory { apply: false })
    ));

    // Con motivos o avisos, el modal.
    let mut state = admin_review(planned_plan(true), vec!["NO_SYSTEMD text".to_owned()]);
    state.key(Key::BackTab);
    assert_eq!(state.key(Key::Enter), Action::Redraw);
    let run = |s: &State| s.review.as_ref().unwrap().run.clone();
    assert_eq!(run(&state), Some(Run::Advisory { apply: false }));
    assert_eq!(
        state.key(Key::Enter),
        Action::Redraw,
        "Back cierra el modal"
    );
    assert_eq!(run(&state), None);
    state.key(Key::Enter);
    assert_eq!(state.key(Key::Tab), Action::Redraw);
    assert_eq!(run(&state), Some(Run::Advisory { apply: true }));
    assert_eq!(
        state.key(Key::Char('q')),
        Action::None,
        "en el modal no actúan atajos"
    );
    assert_eq!(state.key(Key::Enter), Action::Execute);
    state.key(Key::Esc);

    // Fail-closed: `high` o un cambio no `reversible`.
    for broken in [
        |p: &mut Plan| p.risk.level = RiskLevel::High,
        |p: &mut Plan| p.changes[0].reversibility = Reversibility::Irreversible,
    ] {
        let mut plan = planned_plan(false);
        broken(&mut plan);
        let state = admin_review(plan, Vec::new());
        let review = state.review.as_ref().unwrap();
        assert!(!review.buttons().contains(&Button::Apply));
        assert!(review.blocked_by_risk().is_some());
    }
}

/// La ejecución (TaskProgress y resultado): mientras se aplica no actúan las teclas; con
/// `committed` el borrador queda vacío y cerrar vuelve a leer el sistema; un rechazo de `execute`
/// no cambia nada, conserva el borrador y exige revisar de nuevo.
#[test]
fn applying_shows_progress_and_the_saved_result() {
    let mut state = admin_review(planned_plan(false), Vec::new());
    state.applying();
    let review = state.review.as_ref().unwrap();
    assert!(review.session.is_none(), "la consume execute");
    assert!(!review.buttons().contains(&Button::Apply));
    state.progressed(Progress::Effect {
        index: 0,
        total: 2,
        object: "/etc/hostname",
    });
    state.progressed(Progress::Verifying);
    assert_eq!(
        state.review.as_ref().unwrap().run,
        Some(Run::Applying {
            transaction: "20261111T120000Z-0001".to_owned(),
            steps: vec![
                "APPLYING 1/2 /etc/hostname".to_owned(),
                "VERIFYING what was written".to_owned()
            ],
        })
    );
    for key in [Key::Char('q'), Key::Enter, Key::Esc] {
        assert_eq!(state.key(key), Action::None);
    }
    state.executed(Ok(result(TransactionState::Committed)));
    assert!(state.edits.is_empty());
    assert_eq!(state.key(Key::Enter), Action::Refresh);
    assert!(state.review.is_none());

    // Revertido: el borrador sigue.
    let mut state = admin_review(planned_plan(false), Vec::new());
    state.applying();
    state.executed(Ok(result(TransactionState::RolledBack)));
    assert_eq!(state.edits.hostname.as_deref(), Some("new-gw"));

    // Rechazado antes de cambiar nada.
    let mut state = admin_review(planned_plan(false), Vec::new());
    state.applying();
    state.executed(Err(ErrorResponse {
        api_version: 1,
        error: ErrorDetail {
            code: Some(ErrorCode::PlanStale),
            message: "expired: more than 15 minutes since the plan was shown".into(),
            path: None,
            line: None,
            column: None,
        },
    }));
    assert!(matches!(
        &state.review.as_ref().unwrap().run,
        Some(Run::Refused(m)) if m.starts_with("PLAN_STALE: expired")
    ));
    assert_eq!(state.edits.hostname.as_deref(), Some("new-gw"));
    assert_eq!(state.key(Key::Char('p')), Action::Review);
    assert_eq!(state.key(Key::Enter), Action::Redraw);
    assert!(
        !state
            .review
            .as_ref()
            .unwrap()
            .buttons()
            .contains(&Button::Apply)
    );
}

/// Las pantallas de aplicar contra sus golden files: el plan con sesión, el modal, el progreso,
/// el resultado y el rechazo.
#[test]
fn applying_screens_match_their_golden_files() {
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    let mut diffs = Vec::new();
    let mut shot = |name: &str, state: &mut State, w: u16, h: u16| {
        golden(name, &text(&render(state, &dark, w, h)), &mut diffs);
    };
    let mut state = admin_review(planned_plan(true), vec!["NO_SYSTEMD text".to_owned()]);
    shot("review-session-100x32", &mut state, 100, 32);
    state.key(Key::BackTab);
    state.key(Key::Enter);
    shot("review-advisory-80x24", &mut state, 80, 24);
    state.key(Key::Tab);
    state.key(Key::Enter);
    state.applying();
    state.progressed(Progress::Effect {
        index: 0,
        total: 2,
        object: "/etc/hostname",
    });
    shot("review-applying-80x24", &mut state, 80, 24);
    state.executed(Ok(result(TransactionState::Committed)));
    shot("review-committed-80x24", &mut state, 80, 24);
    let mut state = admin_review(planned_plan(false), Vec::new());
    state.applying();
    state.executed(Err(failure(
        "the system or its sources changed since the plan was shown",
    )));
    shot("review-refused-80x24", &mut state, 80, 24);
    assert!(diffs.is_empty(), "{}", diffs.join("\n"));
}

/// Con el aviso real de `NO_SYSTEMD`, que ocupa varias filas a 80×24, Back y Apply se
/// ven; y un resultado largo se recorre con las flechas hasta su última línea.
#[test]
fn the_advisory_buttons_and_a_long_result_stay_reachable() {
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    let warning = "this system does not run systemd: apply is only proven with systemd running, \
                   and the capabilities stay read_only here"
        .to_owned();
    let mut state = admin_review(planned_plan(true), vec![warning.clone(), warning]);
    state.key(Key::BackTab);
    state.key(Key::Enter);
    let screen = text(&render(&mut state, &dark, 80, 24));
    assert!(
        screen.contains("> [ Back ]") && screen.contains("[ Apply ]"),
        "{screen}"
    );

    let mut state = admin_review(planned_plan(false), Vec::new());
    state.applying();
    let mut long = result(TransactionState::Unverified);
    long.warnings = (0..30).map(|i| format!("warning number {i}")).collect();
    state.executed(Ok(long));
    let screen = text(&render(&mut state, &dark, 80, 24));
    assert!(!screen.contains("Enter closes this screen"), "{screen}");
    for _ in 0..5 {
        assert_eq!(state.key(Key::PageDown), Action::Redraw);
    }
    let screen = text(&render(&mut state, &dark, 80, 24));
    assert!(screen.contains("Enter closes this screen"), "{screen}");
    assert!(
        state.review.is_some(),
        "las flechas no cierran el resultado"
    );
}
