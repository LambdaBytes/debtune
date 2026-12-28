//! La TUI por una sesión SSH real a 80×24 (puerta de P1, 02 §8): `sshd` sin
//! root en 127.0.0.1, con claves efímeras bajo el temporal de cargo que se borran al acabar, y
//! `ssh -tt` desde un PTY de 80×24. Dentro de la sesión, `stty -g` del PTY remoto antes y después
//! de DebTune debe coincidir: comprobar el PTY local después de `ssh` validaría la restauración
//! que hace el cliente, no la de DebTune.
//!
//! Necesita `sshd`, `ssh` y `ssh-keygen` (la imagen de build de amd64 los trae): va marcado
//! `ignore` y la verificación lo ejecuta con `--ignored`, en vez de saltarlo en silencio donde no
//! están.

mod common;

use std::fs;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Directorio propio de la prueba; se borra al soltarse, con el `sshd` parado.
struct Sshd {
    dir: PathBuf,
    child: Child,
    port: u16,
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn run(program: &str, args: &[&str]) -> String {
    let out = Command::new(program)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("{program}: {e}"));
    assert!(
        out.status.success(),
        "{program} {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn keygen(path: &Path) {
    let path = path.to_str().unwrap_or_else(|| panic!("ruta no UTF-8"));
    run("ssh-keygen", &["-q", "-t", "ed25519", "-N", "", "-f", path]);
}

fn start_sshd() -> Sshd {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("ssh-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    keygen(&dir.join("host_key"));
    keygen(&dir.join("user_key"));
    fs::copy(dir.join("user_key.pub"), dir.join("authorized_keys"))
        .unwrap_or_else(|e| panic!("authorized_keys: {e}"));
    // Un puerto libre del loopback (la red del contenedor es `none`: solo `lo`).
    let port = TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .unwrap_or_else(|e| panic!("puerto libre: {e}"));
    let d = dir.display();
    let config = format!(
        "Port {port}\nListenAddress 127.0.0.1\nHostKey {d}/host_key\nPidFile {d}/sshd.pid\n\
         AuthorizedKeysFile {d}/authorized_keys\nStrictModes no\nUsePAM no\n\
         PasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\n"
    );
    fs::write(dir.join("sshd_config"), config).unwrap_or_else(|e| panic!("sshd_config: {e}"));
    let child = Command::new("/usr/sbin/sshd")
        .args(["-D", "-e", "-f"])
        .arg(dir.join("sshd_config"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(fs::File::create(dir.join("sshd.log")).unwrap_or_else(|e| panic!("log: {e}")))
        .spawn()
        .unwrap_or_else(|e| panic!("sshd: {e}"));
    let sshd = Sshd { dir, child, port };
    let deadline = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(
            Instant::now() < deadline,
            "sshd no escucha:\n{}",
            fs::read_to_string(sshd.dir.join("sshd.log")).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    sshd
}

/// Valor tras `<tag>` en la línea que imprime la shell remota. La etiqueta puede ir precedida de
/// las secuencias con que DebTune deja la pantalla alternativa, en la misma línea.
fn tagged<'a>(text: &'a str, tag: &str) -> &'a str {
    text.lines()
        .find_map(|l| l.find(tag).map(|i| &l[i + tag.len()..]))
        .map(str::trim)
        .unwrap_or_else(|| panic!("sin {tag:?} en la salida:\n{text:?}"))
}

#[test]
#[ignore = "necesita sshd, ssh y ssh-keygen: se ejecuta con --ignored en la imagen amd64"]
fn the_tui_works_over_a_real_ssh_session_at_80x24() {
    let sshd = start_sshd();
    let user = run("id", &["-un"]);
    let key = sshd.dir.join("user_key");
    let key = key.to_str().unwrap_or_else(|| panic!("ruta no UTF-8"));
    let port = sshd.port.to_string();
    let destination = format!("{user}@127.0.0.1");
    let remote = format!(
        "printf 'STTY1 %s\\n' \"$(stty -g)\"; \
         env TERM=xterm-256color COLORTERM=truecolor LANG=C.UTF-8 {}; \
         printf 'EXIT %s\\n' \"$?\"; printf 'STTY2 %s\\n' \"$(stty -g)\"",
        env!("CARGO_BIN_EXE_debtune")
    );
    let mut tui = common::spawn(
        "ssh",
        &[
            "-tt",
            "-F",
            "/dev/null",
            "-i",
            key,
            "-p",
            &port,
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "BatchMode=yes",
            "-o",
            "LogLevel=ERROR",
            &destination,
            &remote,
        ],
        (80, 24),
        true,
        &[],
    );
    // 80×24 llega al PTY remoto: disposición de una columna, con el menú.
    tui.wait_for("READ ONLY");
    tui.wait_for(" MENU ");
    assert!(!tui.screen().contains(" OVERVIEW "), "{}", tui.screen());
    tui.send("\x1b[B");
    tui.send("\r");
    tui.wait_for(" NETWORKING ");
    tui.send("q");
    let status = tui.exit();
    let text = tui.text();
    assert_eq!(status.code(), Some(0), "ssh:\n{text:?}");
    assert_eq!(tagged(&text, "EXIT "), "0");
    let before = tagged(&text, "STTY1 ");
    let after = tagged(&text, "STTY2 ");
    assert!(!before.is_empty());
    assert_eq!(before, after, "DebTune no restauró el terminal remoto");
}
