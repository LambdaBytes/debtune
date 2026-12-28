use std::fs;

use super::{SshConfig, SshUnit, ssh};
use crate::fsops::tests::TempRoot;
use crate::inventory::{BusProperty, LiveKernel, Sources, Tools, Warnings};

/// Las respuestas de `dpkg-query`, `systemctl show` y `sshd -G`; el resto no se pregunta.
struct Server {
    package: Result<Option<&'static str>, &'static str>,
    units: Result<&'static str, &'static str>,
    config: Result<&'static str, &'static str>,
}

impl Tools for Server {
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
    fn package_status(&self, package: &str) -> Result<Option<String>, String> {
        assert_eq!(package, "openssh-server");
        self.package
            .map(|p| p.map(str::to_owned))
            .map_err(str::to_owned)
    }
    fn unit_properties(&self, units: &[&str]) -> Result<String, String> {
        assert_eq!(units, ["ssh.service", "ssh.socket"]);
        self.units.map(str::to_owned).map_err(str::to_owned)
    }
    fn sshd_config(&self) -> Result<String, String> {
        self.config.map(str::to_owned).map_err(str::to_owned)
    }
}

/// Como la da `systemctl show` en Debian 13 (VM `nd`, 9-12-2026).
const UNITS: &str = "Id=ssh.service\nLoadState=loaded\nActiveState=active\nUnitFileState=enabled\n\n\
                     Id=ssh.socket\nLoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n";

/// Un extracto de `sshd -G` de OpenSSH 10.0p1 como root (VM `nm`), con otras claves en medio.
const CONFIG: &str = "port 22\naddressfamily any\nlistenaddress [::]:22\nlistenaddress 0.0.0.0:22\n\
                      usepam yes\npermitrootlogin without-password\npubkeyauthentication yes\n\
                      passwordauthentication no\nkbdinteractiveauthentication no\n\
                      permitemptypasswords no\n\
                      authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2\n\
                      hostkey /etc/ssh/ssh_host_rsa_key\nhostkey /etc/ssh/ssh_host_ed25519_key\n\
                      authenticationmethods any\n";

fn read(server: &Server, systemd: bool) -> (Option<super::Ssh>, Vec<String>) {
    let root = TempRoot::new("ssh");
    if systemd {
        fs::create_dir_all(root.abs("run/systemd/system")).unwrap();
    }
    let sources = Sources::new(root.path(), &LiveKernel).with_tools(server);
    let mut w = Warnings::default();
    let got = ssh(&sources, &mut w);
    (got, w.0)
}

#[test]
fn an_installed_server_shows_its_units_and_configuration_on_disk() {
    let server = Server {
        package: Ok(Some("installed\t1:10.0p1-7+deb13u4\n")),
        units: Ok(UNITS),
        config: Ok(CONFIG),
    };
    let (got, warnings) = read(&server, true);
    let got = got.unwrap();
    assert_eq!(warnings, Vec::<String>::new());
    assert!(got.installed);
    assert_eq!(got.version.as_deref(), Some("1:10.0p1-7+deb13u4"));
    assert_eq!(
        got.units.unwrap(),
        [
            SshUnit {
                id: "ssh.service".to_owned(),
                load_state: "loaded".to_owned(),
                active_state: "active".to_owned(),
                unit_file_state: "enabled".to_owned(),
            },
            SshUnit {
                id: "ssh.socket".to_owned(),
                load_state: "loaded".to_owned(),
                active_state: "inactive".to_owned(),
                unit_file_state: "disabled".to_owned(),
            },
        ]
    );
    let owned = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    assert_eq!(
        got.config.unwrap(),
        SshConfig {
            port: owned(&["22"]),
            listen_address: owned(&["[::]:22", "0.0.0.0:22"]),
            permit_root_login: Some("without-password".to_owned()),
            password_authentication: Some("no".to_owned()),
            kbd_interactive_authentication: Some("no".to_owned()),
            pubkey_authentication: Some("yes".to_owned()),
            authentication_methods: Some("any".to_owned()),
            permit_empty_passwords: Some("no".to_owned()),
            authorized_keys_file: Some(".ssh/authorized_keys .ssh/authorized_keys2".to_owned()),
            host_key: owned(&["/etc/ssh/ssh_host_rsa_key", "/etc/ssh/ssh_host_ed25519_key"]),
        }
    );
}

#[test]
fn a_package_that_dpkg_does_not_have_installed_is_not_a_server() {
    for package in [Ok(None), Ok(Some("config-files\t1:10.0p1-7\n"))] {
        let server = Server {
            package,
            units: Err("not asked"),
            config: Err("not asked"),
        };
        let (got, warnings) = read(&server, true);
        let got = got.unwrap();
        assert!(!got.installed, "{:?}", server.package);
        assert_eq!((got.version, got.units, got.config), (None, None, None));
        assert_eq!(warnings, Vec::<String>::new());
    }
}

#[test]
fn a_package_that_dpkg_left_half_done_is_not_read() {
    let server = Server {
        package: Ok(Some("half-configured\t1:10.0p1-7+deb13u4\n")),
        units: Err("not asked"),
        config: Err("not asked"),
    };
    assert_eq!(
        read(&server, true),
        (
            None,
            vec![
                "dpkg reports openssh-server as half-configured, so the SSH server is not read"
                    .to_owned()
            ]
        )
    );
}

#[test]
fn one_installed_instance_of_several_is_the_server() {
    let server = Server {
        package: Ok(Some(
            "config-files\t1:9.2p1-2\ninstalled\t1:10.0p1-7+deb13u4\n",
        )),
        units: Ok(UNITS),
        config: Ok(CONFIG),
    };
    let (got, warnings) = read(&server, true);
    assert_eq!(got.unwrap().version.as_deref(), Some("1:10.0p1-7+deb13u4"));
    assert_eq!(warnings, Vec::<String>::new());
}

#[test]
fn no_unit_from_systemctl_is_no_list() {
    let server = Server {
        package: Ok(Some("installed\t1:10.0p1-7+deb13u4\n")),
        units: Ok(""),
        config: Ok(CONFIG),
    };
    let (got, warnings) = read(&server, true);
    assert_eq!(got.unwrap().units, None);
    assert_eq!(
        warnings,
        [
            "systemctl show did not print the unit ssh.service",
            "systemctl show did not print the unit ssh.socket"
        ]
    );
}

#[test]
fn a_unit_that_systemctl_does_not_print_is_a_warning() {
    let server = Server {
        package: Ok(Some("installed\t1:10.0p1-7+deb13u4\n")),
        units: Ok("Id=ssh.service\nLoadState=loaded\nActiveState=active\nUnitFileState=enabled\n"),
        config: Ok(CONFIG),
    };
    let (got, warnings) = read(&server, true);
    assert_eq!(got.unwrap().units.unwrap().len(), 1);
    assert_eq!(
        warnings,
        ["systemctl show did not print the unit ssh.socket"]
    );
}

#[test]
fn what_cannot_be_read_is_left_out_with_its_reason() {
    let unreadable = Server {
        package: Err("dpkg-query failed"),
        units: Err("not asked"),
        config: Err("not asked"),
    };
    assert_eq!(
        read(&unreadable, true),
        (None, vec!["dpkg-query failed".to_owned()])
    );

    let denied = "the SSH server configuration is read only as root";
    let partial = Server {
        package: Ok(Some("installed\t1:10.0p1-7+deb13u4\n")),
        units: Ok(UNITS),
        config: Err(denied),
    };
    let (got, warnings) = read(&partial, false);
    let got = got.unwrap();
    assert!(got.installed);
    assert_eq!((got.units, got.config), (None, None));
    assert_eq!(
        warnings,
        [
            "systemd is not running, so the SSH server units are not read".to_owned(),
            denied.to_owned()
        ]
    );
}

#[test]
fn a_key_that_sshd_does_not_print_is_left_out_with_its_reason() {
    let server = Server {
        package: Ok(Some("installed\t1:9.2p1-2\n")),
        units: Ok(UNITS),
        config: Ok("port 22\nlistenaddress 0.0.0.0:22\npermitrootlogin no\n\
                    passwordauthentication yes\npubkeyauthentication yes\n\
                    authenticationmethods any\npermitemptypasswords no\n\
                    authorizedkeysfile .ssh/authorized_keys\nhostkey /etc/ssh/k\n"),
    };
    let (got, warnings) = read(&server, true);
    let config = got.unwrap().config.unwrap();
    assert_eq!(config.kbd_interactive_authentication, None);
    assert_eq!(
        warnings,
        ["sshd -G did not print kbdinteractiveauthentication"]
    );
    let shown = config.settings();
    assert_eq!(shown[4], ("KbdInteractiveAuthentication", None));
    assert_eq!(shown[0], ("Port", Some("22".to_owned())));
}

#[test]
fn an_empty_configuration_or_a_unit_without_its_state_is_a_warning() {
    let server = Server {
        package: Ok(Some("installed\t1:10.0p1-7+deb13u4\n")),
        units: Ok("Id=ssh.service\nLoadState=loaded\n"),
        config: Ok(""),
    };
    let (got, warnings) = read(&server, true);
    let got = got.unwrap();
    assert_eq!((got.units, got.config), (None, None));
    assert_eq!(
        warnings,
        [
            "systemctl show did not print ActiveState for the SSH server",
            "sshd -G printed no configuration"
        ]
    );
}
