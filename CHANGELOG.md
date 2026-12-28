# Changelog

## v0.1.0-beta.1

### Added
- DebTune changes the system only on Debian 13 (os-release `ID=debian` and `VERSION_ID=13`, also
  Raspberry Pi OS trixie). Elsewhere, or without a readable os-release, `apply`, `updates apply`,
  the `services` actions and `updates check --refresh` stop with `UNSUPPORTED` before taking the
  lock; `inventory`, `status` and Networking show `read_only` where they would show `supported`
  (`unknown` without a readable os-release), and Networking does not edit the interfaces.
  Reading, plans, `confirm`, `rollback` and the boot recovery are not affected.
- With `--json`, `debtune apply`, `debtune updates apply` and the `debtune services` actions
  write only the JSON result to stdout; the plan, the questions and the progress go to stderr,
  which must then be the terminal.
- `debtune services plan ACTION UNIT [--json]` and, as root on a terminal, `debtune services
  start|stop|restart|reload|enable|disable UNIT [--json]` act on one `.service` unit per
  transaction, after typing `apply` and only if a new plan under DebTune's lock still has the same
  `plan_id`. The plan lists what systemd would also stop, start or reload; over SSH, whatever would
  stop, disable or restart the SSH server, a network manager, `wpa_supplicant`, `iwd`, D-Bus or
  `systemd-logind` is refused, and from the local console it also asks for the unit's name. A
  tunnel interface or a session that cannot be placed refuses stopping, disabling or restarting
  anything. `systemctl` runs only after DebTune records it, in a process group of its own that a
  lost terminal or Ctrl+C does not reach, and dies with DebTune; `enable` and
  `disable` make or remove the links of the unit's `[Install]` section themselves and reload
  systemd. Nothing is undone: the result is `committed`, `failed`, `partial` or `unverified`, and a
  job systemd still runs keeps the transaction open until the next change finds it ended. The state
  moves to version 6: an older DebTune refuses it after the first write.
- As root, the Services screen acts on a unit: Enter on it lists the actions that apply, each one
  opens its plan with its transaction, and Space on Apply, in a confirmation that says DebTune does
  not undo it, applies it like `debtune services`. Once authorized, DebTune waits for the action and
  saves its result before leaving, also if the terminal goes away. A plan that stops, disables or
  restarts a unit the machine is reached through is shown but not applied: from the local console,
  the CLI does it.
- As root, the System Updates screen refreshes the package lists (`Refresh APT`) and reviews the
  `upgrade` or `full-upgrade` plan with its transaction and the removals apart. It applies the plan
  like `debtune updates apply`, after typing the mode and, with removals, ticking their box in an
  `irreversible` confirmation that starts on Back, ignores Enter and needs Space on Apply with the
  whole dialog in view. It then shows the worker's steps and dpkg's progress until the result;
  leaving the interface, or losing the session, does not stop the worker.
- `debtune updates apply --mode upgrade|full-upgrade [--json]` applies that mode as a transaction:
  as root on a terminal, after typing `apply` and, with removals, `remove`, and only if a new plan
  under DebTune's lock still has the same `plan_id`. `apt-get` downloads and installs in a systemd
  scope of its own with `--force-confdef --force-confold`, keeps DebTune's lock and closes the
  transaction itself if the terminal goes away. A gate first and last in `DPkg::Pre-Install-Pkgs`
  refuses anything that was not authorized, a `.deb` with another SHA-256 or unfinished dpkg work;
  purges are never done. The
  result is `committed`, `failed`, `partial` (`PARTIAL_APPLY`) or `unverified`, with each package
  as dpkg sees it, the configuration files kept and the reboot marker. `rollback` refuses package
  transactions; the next change closes one whose worker died. The state moves to version 5: an
  older DebTune refuses it after the first write.
- `debtune updates plan --mode upgrade|full-upgrade [--json]` shows what that mode of APT would do
  as a plan, read strictly from `apt-get -s`: each package with its architecture, versions and the
  SHA-256 of its `.deb` from `apt-cache show`, removals apart, held packages, the space when known,
  the risk and the causes that block it, with a `plan_id` over the actions, the held packages and
  the state of dpkg. It needs no root and changes nothing.
- `debtune updates check --refresh` refreshes the package lists with `apt-get update
  --error-on=any` before reading, as root, with the system's APT configuration and `APT::Update`
  hooks. It never waits: another APT process holding the lock of the lists, or dpkg's frontend lock
  when it starts, stops it with `APT_LOCKED`, naming the process, and an unfinished DebTune
  transaction with `TARGET_LOCKED`. `apt-get update` holds DebTune's lock while it lives, runs in a
  session of its own whose processes are killed after 10 minutes, on SIGINT, SIGTERM or SIGHUP, and
  when it ends, and none of its output is kept. A failed refresh still reads, marked partial.
- `debtune inventory` and a new Services screen show the services systemd has loaded, read only:
  their load, active and sub states and their unit file state, also for instances enabled through
  a `.wants/` link, with the failed ones first. `inventory` also carries the reboot marker. The
  Overview screen shows, in its first lines, how many services failed, whether a package asked for
  a reboot, and the counts of the last System Updates read of the session, without running APT.
- `debtune updates check [--json]` and a System Updates screen show, read only, what APT would do
  with the package lists it already has: each source with the publication and expiry dates of its
  Release file and whether its package lists are present, the upgrades, new packages and removals
  of `apt-get upgrade` and of `dist-upgrade`, each read on its own and with the origins as APT
  prints them, held packages, the reboot marker and `dpkg --audit`. The lists are not refreshed,
  APT runs without its lock and its caches, and nothing is written. The screen reads in the
  background and does not hold the terminal.
- `debtune inventory` and a new SSH & Access screen show the SSH server read only: whether
  `openssh-server` is installed, the state of `ssh.service` and `ssh.socket`, and the global
  configuration on disk from `sshd -G` (ports, listen addresses, root, password and public key
  logins, authorized keys files and host key paths), outside `Match` blocks. `sshd -G` does not
  load the host keys and DebTune reads no key; the configuration is read only as root, and left
  out with the reason otherwise.
- The Networking screen shows, for each interface, whether DebTune can write it (`OWNED`,
  `OTHER-MANAGED` or `AMBIGUOUS`, with its capability and the reason when it cannot), the id it
  manages it with, and for each IPv4 field what is configured, what runs when that differs and
  whether DebTune manages it. A field that could not be written shows why, and every configured
  and running route is listed, also forms of the default route a recipe cannot declare.
- On Raspberry Pi OS, whose NetworkManager keeps each profile in `/etc/netplan/90-NM-<uuid>.yaml`,
  an Ethernet interface is NetworkManager's and its IPv4 network can be written. `plan` predicts
  the YAML NetworkManager will write and blocks with the cause when it cannot be kept (another
  YAML, a file that would be written back, an immutable YAML, an unbound profile on a system with
  more Ethernet interfaces). `apply` loads each profile in turn and checks the YAML it left; the
  rollback restores that YAML, also one NetworkManager left half-written, moves aside the files it
  leaves when it aborts, and waits for the operator when the YAML cannot be written.
- Terminal interface (`debtune`): Overview, Networking, Localization, System, Diagnostics and
  Help/About screens. Two columns from 100×32, one column from 70×20, and a clear message below
  that. Dark, light, terminal-colour and monochrome themes (`--theme`, `NO_COLOR`), and the Debian
  swirl in braille where the terminal can show it.
- The terminal interface edits the hostname (System) and the time zone, default locale and
  generated locales (Localization), with lists of the installed zones and the supported locales
  by their names. Review plan shows the plan of the changes, its drift (adopt the current value or
  overwrite it) and a technical diff; as root it applies the plan through the same session as
  `debtune apply`, with a confirmation for plans with warnings, the progress of the transaction
  and its verified result. An edit never stops DebTune managing another field.
- The terminal interface edits the IPv4 network of the interfaces DebTune can write (Networking):
  the address mode, the addresses and gateway or the DHCP options, the DNS, and routes it adds or
  changes. Review plan resolves the drift of each network field, and of routes destination by
  destination; adopting the current value is offered only when a recipe could declare it. As
  root, a high-risk plan asks for the name of each interface it changes and applies only with
  `Space` on `Apply`, with the whole confirmation in view; it then waits for `debtune confirm`
  from a new session, as the command line does, and is rolled back by itself otherwise.
- `debtune inventory [--json]`: what the running system is (OS, hardware, memory, root
  filesystem, timezone, locales and network interfaces), without root and without changing
  anything. What cannot be read is left out and explained, never guessed.
- `debtune inventory` and the Networking screen show the manager of each network interface
  (systemd-networkd, NetworkManager, ifupdown or Netplan), how sure that is (`confirmed` when its
  persisted configuration and its running state agree, `inferred` with only one) and the evidence
  behind it. Two managers claiming the same interface show as `unknown` with the evidence of both.
  It asks `networkctl` and `nmcli` only when their service runs, and reads ifupdown's and Netplan's
  files.
- `debtune status [--json]`: what identifies the system, what this build can do with it, and what
  DebTune manages there: the last applied values, their drift and any unfinished transaction. It
  includes the managed network fields, with their drift against what is configured. A preparation
  that was not published is a warning: it applied nothing, and the next `apply` removes it or says
  why it cannot.
- Recipes take a `network` part (03 C1 and C2): for each Ethernet interface, by `id` and its
  kernel name, IPv4 by DHCP or static with addresses and gateway, whether to take the DHCP default
  route and DNS, DNS servers and search domains, and static routes, with an expected manager per
  interface or for all. `debtune validate` checks their form, unique ids and interface names, at
  most one default route and, with static addresses, that the gateway and each route go through a
  neighbour.
- `debtune plan` checks each interface of the `network` part against the system: it exists, it
  is Ethernet, one manager owns it, it is the expected one, DebTune can write it (systemd-networkd
  or NetworkManager, confirmed) and no manager failed to answer.
- `debtune plan` plans the network: it reads the interface's `.network` (with its drop-ins) or
  its NetworkManager profile, and what runs (`ip`, systemd-resolved), and shows each change with
  its configured, running and desired values, the file it would write, how the interface would be
  reactivated (`activation`) and a `high` risk with its reasons (`active_management_interface_will_change`,
  `default_route_will_change`, `system_dns_will_change`). It adopts what is already configured,
  keeps each `id` on its interface, manages routes by destination, blocks what it cannot keep as
  it is (a broad `[Match]`, a managed key in a drop-in, DHCP and static addresses at once, other
  forms of default route, a profile not bound to its interface), DNS without systemd-resolved,
  and a second default route (the loopback counts only by a default route running through it, not
  by the ifupdown configuration a Debian system with NetworkManager gives it), and reports drift
  from what was last applied.
- `debtune plan` shows each systemd-networkd `.network` as it would be written: only the lines of
  the fields that change, with comments, other keys and sections, IPv6 and line continuations kept
  byte for byte, checked by reading the result back; one from `/usr/lib` becomes an edited copy in
  `/etc/systemd/network`. The plan lists only the checks of what changes (`configured_address`,
  `configured_routes`, `configured_dns`, `management_connection`) and the time to confirm a network
  change (`recovery`, `--confirm-within SECONDS` in `plan` and `apply`, from 60 to 600, 120 by
  default).
- `debtune plan` shows the NetworkManager profile (its keyfile) as it would be written the same
  way: only the `[ipv4]` keys of the fields that change, the rest byte for byte. Going to DHCP
  also drops the profile's gateway, which NetworkManager refuses to load without addresses. Its
  reactivation loads the file through `LoadConnections`, which says when NetworkManager rejects
  it (`nmcli connection load` does not).
- `debtune status` and `debtune inventory` show, for each network interface, whether its network
  can be written: `ambiguous` with two managers, `unsupported` with Netplan, ifupdown or no
  manager, `unknown` when its manager is not confirmed, `supported` with systemd-networkd or
  NetworkManager and the recovery units enabled, and `read_only` otherwise.
- `debtune apply` changes the IPv4 network of Ethernet interfaces managed by systemd-networkd or
  NetworkManager. With NetworkManager it edits the keyfile of the active profile in place, loads
  it (and stops if NetworkManager rejects it) and brings the profile up on its interface; after a
  restart, the rollback brings the restored profile up even if NetworkManager preferred another one
  or does not start it by itself. NetworkManager may give the interface another automatic route
  metric when it brings the profile up again, so with a default route on two interfaces the
  preferred one may change after a rollback. It
  arms a timer that rolls the change back at a deadline before writing anything, writes and
  reactivates the interfaces that lose their default route before the others, so there are never
  two, verifies the addresses, routes and DNS that result, and then waits for confirmation
  (exit 5) with the deadline. If the change is not confirmed in time, the process dies or the
  system restarts, it is rolled back in the reverse order and verified; after a restart, two units
  restore the files before the network starts and finish the rollback once it runs. A network
  change needs those units enabled and DebTune installed as `/usr/bin/debtune`; otherwise it is
  blocked with `ROLLBACK_UNAVAILABLE`.
- `debtune confirm ID`: keeps a network change that awaits confirmation, before its deadline, from
  a new SSH connection (through a changed interface when the change affects remote access) or from
  the local console. `apply`, `status` and a blocked plan say how and until when.
- `debtune rollback ID` also rolls back a network transaction, in the same order as the timer.
- A network rollback that cannot be verified while the system shuts down is not closed as
  failed: it stays `rolling_back` (exit 7) and the boot units finish it at the next boot. One that
  is verified then is closed without stopping its timer, which the shutdown stops.
- `debtune validate -f FILE`: checks a recipe against `schema_version: 1` (YAML subset, known
  fields, value types, and the form of the hostname, time zone and locale names) and reports the
  exact line and column of an error. It does not look at the system, and says so: `plan` checks
  that the time zone and the interfaces exist and that the locales are supported.
- `debtune plan -f FILE [--json] [--resolve-drift FIELD]`: what would change to reach a recipe
  (hostname, time zone, default locale and generated locales), what blocks it and the drift from
  what was last applied, with stable fingerprints and a plan id. It changes nothing.
- `debtune apply -f FILE [--json] [--resolve-drift FIELD]`: changes the hostname (with its
  `127.0.1.1` line), the time zone and the locales (`/etc/locale.gen`, the locale archive and the
  default `LANG`) after you type `apply`, with a copy of every file prepared beforehand,
  verification of the result and an automatic rollback when a check fails. Missing locales are
  compiled into a copy of the archive that replaces it at once. Needs root and a terminal.
- `debtune rollback ID`: rolls back the interrupted transaction that reserves the system.
- `debtune status` and `debtune inventory` work out each capability from the system: `supported`
  with systemd running and the packages a field needs, `read_only` where systemd is not the init
  or a file that `apply` replaces is a mount point, `ambiguous` for the hostname while cloud-init
  is active, `unavailable` without the package and `unknown` when a check cannot be read. `apply`
  warns only where systemd is not the init.
- `debtune status` shows the last finished transaction.
- Stable exit codes and a versioned JSON output (`api_version: 1`).
- Man pages, debtune(1) and one per subcommand with its options (`debtune-updates-apply(1)`),
  and bash, zsh and fish completions, generated at build time.
