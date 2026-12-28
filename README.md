# DebTune

Configure a Debian system from a terminal interface or a command line, without editing its files by
hand and without breaking it.

**Status: beta.** This version shows what the machine is, checks recipes and, as root,
changes the hostname, the timezone, the locales and the IPv4 network of Ethernet interfaces managed
by systemd-networkd or NetworkManager, with verification and rollback, upgrades packages and acts
on systemd services, tested on Debian 13 amd64
virtual machines with systemd running and on a Raspberry Pi 3B+ with Debian 13 and with Raspberry Pi
OS.

## What it does

- **`debtune`** opens the terminal interface on the Overview screen: failed services, the reboot
  marker and the last read of system updates in its first lines, then system, resources, network
  and the state of the last read, plus screens for networking, localization, system details, the
  SSH server (read only), services, system updates, diagnostics and help. It
  works over SSH in an 80×24 terminal. In Networking, Localization and System you edit the IPv4 settings of the Ethernet
  interfaces (method, address, gateway, DNS and new routes), the time zone, the locales and the
  hostname, choosing locales and zones from lists, and `p` reviews the plan of those changes.
  Without root the plan is informative; as root (`sudo debtune`) Review plan holds the system like
  `debtune apply` does, shows the transaction, asks for a confirmation when the plan has warnings,
  or for the name of each interface when it is high risk, and applies and verifies it. As root,
  System Updates also refreshes the package lists and reviews the upgrade or full-upgrade plan like
  `debtune updates apply`: it applies it after you type the mode, and tick the removals if there
  are any, and follows the worker to its result, which goes on if the terminal goes away. As root,
  Enter on a unit in Services lists the actions that apply to it; each one opens its plan like
  `debtune services` and applies with Space on Apply in a confirmation that says DebTune does not
  undo it. DebTune then waits for the action and saves its result before it leaves, also if the
  terminal goes away. A plan that stops, disables or restarts a unit the machine is reached through
  is shown but not applied: from the local console, the CLI does it.
- **`debtune inventory [--json]`** describes the running system: OS, kernel, architecture, hardware
  model, memory, root filesystem, timezone, locales and network interfaces, with the manager of each
  interface (systemd-networkd, NetworkManager, ifupdown or Netplan), whether that is `confirmed` or
  `inferred`, and the evidence for it. Two managers on one interface show as `unknown` with the
  evidence of both. It also shows the SSH server: whether `openssh-server` is installed, its
  `ssh.service` and `ssh.socket` units, and its global configuration on disk as `sshd -G` prints it
  (port, listen addresses, root and password logins, public keys, host key paths), outside `Match`
  blocks and not checked against the running server; the configuration is read only as root. No key
  is read. It lists the services systemd has loaded, not every installed one, with their load,
  active and unit file states as systemd gives them (the text output counts them and names the
  failed ones), and whether a package left the reboot marker `/run/reboot-required`. What cannot be
  read is left out and the output says why; nothing is guessed.
- **`debtune status [--json]`** shows what identifies the system, what this build can do with it
  and what DebTune manages there: the values it last applied, how the system drifted from them and
  any transaction left unfinished. It also warns about a preparation that was not published, which
  applied nothing: the next `apply` removes it, or says why it cannot. Reading that state needs
  root; without it the output says so.
- **`debtune updates check [--json]`** shows what APT would do with the package lists it already
  has, without refreshing them: each source with the date its lists were published and when they
  expire, what `apt-get upgrade` and `apt-get dist-upgrade` would upgrade, install and remove (each
  read on its own, with the origins APT prints and no claim about which are security updates), the
  held packages, whether a package left the reboot marker `/run/reboot-required`, and what `dpkg
  --audit` says. It needs no root, takes no lock and writes nothing: APT runs without locking and
  without its caches. The terminal interface shows the same in System Updates, read in the
  background. With `--refresh`, as root, it first runs `apt-get update --error-on=any` with the
  system's APT configuration and hooks, under DebTune's lock, which `apt-get` holds while it
  lives: it stops with `APT_LOCKED` and the process that holds the lock instead of waiting for
  another APT, runs in a session of its own with a 10-minute limit and keeps none of APT's output,
  only its exit and how many errors and warnings it printed. A failed refresh still reads and the
  output says so.
- **`debtune updates plan --mode upgrade|full-upgrade [--json]`** shows what that mode would do as
  a plan: each package with its architecture, its versions and the SHA-256 of its `.deb` in the
  index, the removals apart, held packages, the download and installed space when every package
  gives it, the risk (`high` with removals or with a package of remote access or boot) and what
  blocks it. Its `plan_id` binds those actions to the state of dpkg. It blocks on:
  - a line of `apt-get -s` it does not understand, or an error or warning from APT;
  - two actions on one package, or a purge;
  - a removal it cannot tie to one installed package, or the removal of an essential or protected
    package;
  - a pending configuration, or anything `dpkg --audit` reports;
  - a package without exactly one SHA-256 in the index;
  - a state of dpkg it cannot read.

  It needs no root and writes nothing.
- **`sudo debtune updates apply --mode upgrade|full-upgrade [--json]`** plans that mode under
  DebTune's lock, asks to type `apply` and, if packages are removed, `remove`, plans again and
  stops with `PLAN_STALE` if anything changed. A worker in a systemd scope of its own then
  downloads and installs with `apt-get`, keeping the user's configuration files (the package's
  copy is left as `.dpkg-dist`); it keeps going and closes the transaction if the terminal goes
  away. The first and last `DPkg::Pre-Install-Pkgs` hooks are DebTune's: they refuse anything APT
  would do that was not authorized, a `.deb` whose SHA-256 differs, or unfinished dpkg work. The result is
  `committed`, `failed` (dpkg did not run), `partial` (`PARTIAL_APPLY`, with how to recover) or
  `unverified`, with each package as dpkg sees it and whether a reboot is required. Packages
  cannot be rolled back and DebTune never reboots. If the worker dies, the next change made with
  sudo debtune closes the transaction once its scope is empty.
- **`debtune services plan start|stop|restart|reload|enable|disable UNIT [--json]`** shows what
  that action would do to a `.service` unit: its state, what systemd would also stop, start or
  reload with it, the links `enable` or `disable` would make or remove under
  `/etc/systemd/system`, the risk and what blocks it. It needs no root and changes nothing.
- **`sudo debtune services start|stop|restart|reload|enable|disable UNIT [--json]`** does it,
  once authorized by typing `apply` on a terminal and only if a new plan under DebTune's lock
  still has the same `plan_id`, and checks the result: `start` and `restart` that the unit keeps
  running after 3 s, `stop` that it stopped, `reload` that its reload command ended well, and
  `enable` and `disable` the links of its `[Install]` section, made by DebTune without replacing
  anything, then `systemctl daemon-reload`. Over SSH it refuses whatever would stop, disable or
  restart, also through systemd's dependencies, a unit the session may depend on (the SSH server,
  the network managers, `wpa_supplicant`, `iwd`, D-Bus, `systemd-logind`); from the local console
  it asks for the unit's name too. With a tunnel interface up, or a session it cannot place, it
  refuses stopping, disabling or restarting anything. DebTune does not undo an action: the result
  is `committed`, `failed` (systemd refused it and nothing changed), `partial` or `unverified`,
  with what was seen. A job systemd still runs keeps the transaction open until it ends.
- **`debtune validate -f FILE`** checks a recipe, the YAML file that describes the desired state of
  the system, including the form of the hostname (one lowercase label), the time zone and the
  locale names, and reports the line and column of any error. It also checks the `network` part:
  IPv4 by DHCP or static, gateway, DNS servers and search domains, and static routes for each
  Ethernet interface, with unique ids and interface names and at most one default route. With
  static addresses it also checks that the gateway and each route go through a neighbour. It does
  not look at this system: `plan` checks that the time zone and the interfaces exist and that the
  locales are supported.
- **`debtune plan -f FILE [--json] [--resolve-drift FIELD] [--confirm-within SECONDS]`** shows
  what DebTune would change to reach a recipe (the hostname with its `127.0.1.1` line in
  `/etc/hosts`, the time zone, the default locale and the locales to generate, with an estimate of
  the room their copies need), why it would be blocked, and any drift from what it last applied,
  without changing anything. Run it as root to read that state; without root the plan is
  informative. For the `network` part it shows each `.network` as it would be written and the time
  to confirm a network change (`--confirm-within`, from 60 to 600 seconds, 120 by default).
- **`debtune apply -f FILE [--json] [--resolve-drift FIELD] [--confirm-within SECONDS]`** changes
  the hostname, the time zone and the locales to reach a recipe: it shows the plan, asks you to
  type `apply`, prepares a copy of each file it will change, applies, verifies the result, and
  rolls back if a check fails. Missing locales are compiled aside, into a copy of the locale
  archive that replaces it at once. It needs root and a terminal. With `--json`, here as in
  `updates apply` and the `services` actions, stdout carries only the JSON result: the plan, the
  question and the progress go to stderr, which must then be the terminal. `status` shows
  whether each of them can be changed on this system:
  `supported` with systemd running and tzdata and locales installed; `read_only` where systemd is
  not the init (a container, or a chroot without the host's `/run`), where `apply` warns that it
  is only proven with systemd,
  and for a field when a file that `apply` replaces is a mount point, as in a container;
  `ambiguous` for the hostname while cloud-init is active; `unavailable` without the
  package a field needs.

  A network change goes further, because it can cut the session that makes it. Before writing
  anything, `apply` arms a timer that rolls the change back at a deadline; it writes the interfaces
  that lose their default route first, reactivates them with `networkctl` or NetworkManager, then
  the others, so there are never two default routes, and checks the addresses, routes and DNS that
  result. Then it waits for confirmation (exit 5) and prints the deadline: confirm it with
  `debtune confirm` from a new SSH connection (through a changed interface if the change affects
  remote access) or from the local console. Unconfirmed, or if the process dies, the timer rolls it
  back; after a reboot, two units roll it back before the network starts and verify it afterwards.
  Network changes need DebTune installed as `/usr/bin/debtune` with those two units,
  `debtune-recover.service` and `debtune-recover-verify.service` from `systemd/`,
  installed in `/usr/lib/systemd/system` and enabled, as the Debian package does; `status` shows
  the network of each interface as `supported` then, and `read_only` without them, when `plan`
  blocks a network change with `ROLLBACK_UNAVAILABLE`.
- **`debtune confirm ID`** keeps a network change that awaits confirmation, before its deadline and
  from a new session; `apply` and `status` say how. Needs root.
- **`debtune rollback ID`** rolls back a transaction that was interrupted (for example, by a power
  cut) and still reserves the system; `status` shows its id.

The JSON output is versioned (`api_version: 1`) and the exit codes are stable.

## Install

DebTune runs on Debian 13 and Raspberry Pi OS trixie, on amd64 and arm64.

### From a release

Each release on GitHub carries the Debian package for amd64 and arm64, its debug symbols,
`SHA256SUMS` and `SHA256SUMS.asc`, signed with the maintainer's OpenPGP key
`83F6 3EC7 9529 6DB6 03B3  619F 7A14 8AC1 CB04 216A`, which `SIGNING-KEY.asc` carries. With
`gnupg`, in an empty directory with `SIGNING-KEY.asc`, both sums files and the package for the
machine's architecture, this installs the package only if the key file holds that key alone, the
signature is that key's and the package is the one `SHA256SUMS` lists under its exact name:

```sh
fpr=83F63EC795296DB603B3619F7A148AC1CB04216A
deb=debtune_0.1.0-beta.1-1_$(dpkg --print-architecture).deb
test "$(gpg --show-keys --with-colons SIGNING-KEY.asc |
  awk -F: '$1 == "pub" { p = 1; next } $1 == "fpr" && p { print $10; p = 0 }')" = "$fpr" &&
  gpg --dearmor < SIGNING-KEY.asc > debtune.gpg &&
  gpgv --status-fd 1 --keyring ./debtune.gpg SHA256SUMS.asc SHA256SUMS \
    > debtune.status 2> /dev/null &&
  grep -q "^\[GNUPG:\] VALIDSIG .* $fpr\$" debtune.status &&
  awk -v f="$deb" '{ n = $0; sub(/^[0-9a-f]+  /, "", n) } n == f' SHA256SUMS > debtune.sum &&
  test "$(wc -l < debtune.sum)" = 1 && sha256sum -c debtune.sum &&
  sudo apt install "./$deb"
```

The package installs `/usr/bin/debtune`, the man pages, the bash, zsh and fish completions and the
two recovery units, enabled and not started.

### From source on Debian 13, offline

The build only needs crates that Debian 13 already packages. Install the toolchain and the Rust
crates from Debian, point cargo at them, and build:

```sh
sudo apt install rustc cargo \
  librust-clap-dev librust-clap-derive-dev librust-clap-complete-dev \
  librust-clap-mangen-dev librust-crossterm-dev librust-libc-dev librust-nix-dev \
  librust-ratatui-dev librust-serde-dev librust-serde-derive-dev \
  librust-serde-json-dev librust-serde-path-to-error-dev \
  librust-signal-hook-dev librust-yaml-rust2-dev
git clone https://github.com/LambdaBytes/debtune.git
cd debtune
mkdir -p .cargo
cat > .cargo/config.toml <<'EOF'
[source.crates-io]
replace-with = "debian-packages"

[source.debian-packages]
directory = "/usr/share/cargo/registry"

[net]
offline = true
EOF
cargo build --release --locked
```

The binary is `target/release/debtune`. The build also writes the man pages, debtune(1) and one
per subcommand, and bash, zsh and fish completions under
`target/release/build/debtune-*/out/assets/`.

### Other systems

Only the Debian 13 package and build above are supported for now. `Cargo.lock` is resolved against
Debian's crates, so a build from crates.io needs its own lock file and is not tested yet; it will
come with 0.1.0.

## Usage

```sh
debtune                       # terminal interface (Overview)
debtune --theme light         # the same, with the light theme for this run
debtune inventory             # the system, as text
debtune inventory --json      # the same, as JSON
debtune status                # the system, what DebTune manages there and its drift
debtune updates check         # what APT would upgrade, without refreshing or writing
debtune updates plan --mode full-upgrade  # the same mode as a plan, with its plan_id
sudo debtune updates check --refresh  # the same, after apt-get update
sudo debtune updates apply --mode upgrade  # the plan, type apply, then apt-get
debtune services plan stop cups  # what stopping cups would do
sudo debtune services restart cups  # the plan, type apply, restart and check
debtune validate -f FILE      # check a recipe
debtune plan -f FILE          # what would change, without changing anything
sudo debtune apply -f FILE    # show the plan, type apply, then apply, verify or roll back
sudo debtune confirm ID       # keep the network change ID, from a new session
sudo debtune rollback ID      # roll back the interrupted transaction ID (see status)
```

### Terminal interface

| Key | Action |
|---|---|
| `↑` `↓` or `j` `k` | Move in the menu, or scroll an open screen |
| `Enter` / `Esc` | Open a screen / go back to the menu (one-column layout) |
| `Tab` / `Shift+Tab` | Move between the fields of System, Localization and Networking |
| `Enter` on a field | Edit it; in a list, type to filter and `Space` selects several |
| `Space` | Toggle a yes or no field; in a high-risk confirmation, apply from `Apply` |
| `p` | Review the plan of the changes; as root, `Apply & verify...` applies it |
| `PgUp` `PgDn` | Scroll |
| `r` or `F5` | Read the system again |
| `t` | Change the theme for this session |
| `?` or `F1` | Help |
| `q` | Quit; with changes not applied, it asks first |
| `Ctrl+C` | Quit at once |

From 100×32 the menu and the screen sit side by side; from 70×20 the menu is a screen of its own;
below that DebTune says the terminal is too small. Themes: dark (the default with direct colour,
`COLORTERM=truecolor`), light, the terminal's own colours, and monochrome when `NO_COLOR` is set.
Colour is never the only way something is shown, and `READ ONLY` (or `ADMIN` as root) is always
visible. Review plan starts on `Cancel`, and a confirmation starts on `Back`: accepting needs the
focus moved to `Apply`. A high-risk plan, such as a change of the network, asks for the name of
each interface it changes and applies only with `Space` on `Apply`; `Enter` never applies it.
It then waits for `sudo debtune confirm ID` from a new session, as the command line does, and
rolls back by itself if that does not come in time. While a plan is applied, keys are ignored and
signals wait for the result; only `COMMITTED` means success. The terminal is restored when DebTune
quits, fails, is interrupted or loses its SSH session.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Done (an inventory with gaps is still a result) |
| 2 | Wrong usage |
| 3 | The recipe is not valid |
| 4 | Stopped before changing anything: for example, a file that cannot be read, or no terminal for the interface |

Codes 5, 6 and 7 are reserved for applying changes: waiting for confirmation, failure, and
intervention required.

## Platforms

Linux only. Tested on Debian 13 (trixie) on amd64, on arm64 under emulation, and on a Raspberry Pi
3B+ with Debian 13 and with Raspberry Pi OS. The interface
adapts to terminals with 16 colours, 256 colours or direct colour, with or without UTF-8.

## Known limitations

- Changes are made only on Debian 13 (`ID=debian` and `VERSION_ID=13` in os-release, as on
  Raspberry Pi OS trixie). Elsewhere, or without a readable os-release, `apply`, `updates apply`,
  the `services` actions and `updates check --refresh` stop with `UNSUPPORTED` before changing
  anything; what would be `supported` shows as `read_only` (`unknown` without a readable
  os-release), and Networking does not edit the interfaces. Reading, plans, `confirm` and
  `rollback` work as usual.
- Networking is written only for Ethernet interfaces managed by systemd-networkd or by
  NetworkManager with a profile in `/etc/NetworkManager/system-connections` or, on Raspberry Pi
  OS, in `/etc/netplan`, IPv4 only, and only where the recovery units are enabled. The terminal
  interface edits values and adds or changes routes; removing a route or a field, renaming an
  interface or choosing the time to confirm needs a recipe. `debtune plan` shows why the
  rest cannot be written (no such interface, two managers, another manager than the
  recipe expects, Netplan or ifupdown, a configuration that cannot be kept as it is, DNS without
  systemd-resolved, a second default route). A NetworkManager profile can only be read as root.
  Without root, the Netplan files that only root can read (as cloud-init writes them) are left
  out, so a Netplan interface shows as `inferred`.
- Network changes are tested on Debian 13 amd64 virtual machines and on a Raspberry Pi 3B+ (Debian
  13 with systemd-networkd, Raspberry Pi OS with NetworkManager). A power cut during a change
  applied from the terminal interface is not tested on hardware yet.
- The inventory reports IPv4 addresses only, and the hardware model only (no CPU or SoC details).
- Offline images (a root filesystem prepared for another machine) are not supported yet.
- In a chroot with the host's `/run` mounted, DebTune sees the host's systemd, as `sd_booted(3)`
  does, although systemd is not the init of that root: the capabilities are not `read_only` for
  that reason (they can show `supported`), and `apply` does not warn that systemd is not running.

## Roadmap

1. Read-only foundation: inventory, status, recipe validation and the terminal interface.
2. Hostname, timezone and locales: validate, plan, apply and verify, with rollback, from the
   command line and the terminal interface.
3. Networking, with a rollback that does not depend on the SSH session: systemd-networkd and
   NetworkManager from the command line and the terminal interface.
4. System updates (APT) and services (this version).
5. Offline images and first boot.
6. An MCP server for local read and planning tools.
7. Installers for common software.
8. A Debian package.

## Debian

DebTune is not in Debian. It is built only from crates that Debian 13 packages, so that it can go
through Debian's Rust team like other Rust programs; the request will follow a first stable release.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: [SECURITY.md](SECURITY.md). Changes:
[CHANGELOG.md](CHANGELOG.md).

## License

MIT: see [LICENSE](LICENSE).

The Debian swirl in `src/ui/swirl.txt`, also reproduced in the test fixtures
`tests/fixtures/tui/help-80x24.txt`, `tests/fixtures/tui/help-100x32.txt` and
`tests/fixtures/tui/overview-100x32.txt`, is a braille rendering of the Debian Open Use Logo,
Copyright (c) 1999 Software in the Public Interest, Inc., and is licensed under CC BY-SA 3.0
Unported. The original logo, `tools/swirl/openlogo-nd.svg`, is available under the LGPL 3 or later
or CC BY-SA 3.0 Unported; see [tools/swirl/README.md](tools/swirl/README.md). Debian is a
registered trademark of Software in the Public Interest, Inc.; DebTune is not affiliated with or
endorsed by the Debian project.
