# Security Policy

## Reporting a vulnerability

Please report security issues privately, through **Report a vulnerability** in the Security
tab of the GitHub repository or by email to **acf981@protonmail.com**, rather than opening a
public issue. Include steps to reproduce and the affected version (`debtune --version`). You can
expect an acknowledgement within a reasonable time; please allow a fix to ship before public
disclosure.

## Privileges

DebTune does not ask for passwords or keep credentials of its own. It runs system programs from
their absolute paths, without a shell. Their environment holds only a fixed `PATH` and the few
variables DebTune sets itself. These programs include `systemctl`, `networkctl`, `nmcli`, `ip`,
`busctl`, `localedef`, `locale`, `date`, `systemd-run`, `setpriv` and `netplan`. On Raspberry Pi
OS they also include `python3`, with the system's Netplan library, and `lsattr`.

Reading needs no root:

- `debtune validate` reads only the recipe file it is given and runs no other program.
- `debtune inventory`, `debtune status`, `debtune plan` and the terminal interface run without root
  do not change the system's configuration.
- Without root they cannot read DebTune's state or the files only root can read, such as
  NetworkManager profiles, so what they show can be incomplete. When DebTune's state exists but
  cannot be read, `status` says so, and the plan is informative.
- On Raspberry Pi OS, when `plan` run as root evaluates a NetworkManager profile kept by Netplan,
  it can copy the Netplan configuration and that profile into private temporary directories, even
  if it proposes no change, to predict and check what NetworkManager will write.

Changing the system needs root, through `sudo` or a root session:

- `apply`, `confirm` and `rollback` refuse without it (`PRIVILEGE_REQUIRED`).
- systemd runs `debtune recover` as root.
- `apply` asks for the word `apply` after showing the plan. The terminal interface run as root
  shows the plan before applying it.
- Before that approval, both already take DebTune's lock and may update DebTune's own state in
  `/var/lib/debtune`: they create it if it is missing, update its index, and clean up what earlier
  transactions left.

What a change touches:

- `debtune plan --json` lists in `effects` the files a change plans to write. A blocked plan can
  also list there files it will not write.
- The text output of `debtune plan` shows the files of each change. The exception is a
  NetworkManager profile kept by Netplan, on Raspberry Pi OS: there it shows the profile in `/run`,
  not the Netplan YAML that NetworkManager writes from it.
- To roll a change back, DebTune keeps copies of what it changes in two places:
  - next to each existing file it changes, while the transaction is open;
  - in its state in `/var/lib/debtune` (mode 700), which can also hold what those files will
    contain.
- These copies hold whatever the files hold, such as the secrets of a NetworkManager profile. Some
  can remain after the transaction ends, for example a copy that DebTune cannot prove is its own.

A network change works like this:

- It is applied only after a timer is armed to roll it back.
- It waits for `debtune confirm ID` before the deadline. The confirmation can come from the local
  console, or from an SSH connection opened after the change; if the change affects remote access,
  that connection has to be made to an IPv4 address of a changed interface.
- Without that confirmation, `debtune recover` tries to roll the change back:
  - at the deadline, run by the timer;
  - after a reboot, run by `debtune-recover.service` and `debtune-recover-verify.service`.
- That rollback is not guaranteed. It can wait for a `debtune apply` or `debtune confirm` that still
  holds the target, be retried by systemd, end `failed` or need intervention, for example when
  another program changed the same files.
- `debtune status` shows the transaction that is still open, and the journal of those units says
  why.

## Input handling

- A recipe is read only from a regular file, up to 1 MiB, and parsed as a restricted subset of YAML
  (no anchors, aliases, tags or merge keys), with a bound on nesting.
- The terminal interface reads keys itself and treats the end of its input as a lost session, so a
  dropped SSH connection ends it instead of leaving it running.
- DebTune contains no `unsafe` code outside its tests.
