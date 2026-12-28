# Contributing to DebTune

Thanks for your interest in contributing to DebTune!

We welcome bug reports, feedback, documentation improvements, and feature ideas. Our goal is to keep
DebTune focused, safe and maintainable: a tool that configures Debian without breaking it.

## How changes reach DebTune

GitHub hosts DebTune's public releases; development happens in a separate repository. Pull requests
are reviewed here, but they are not merged as they are: an accepted change is applied upstream and
ships with the next release, and the CHANGELOG credits its author.

## Before contributing

**Bug fixes and small documentation changes** are welcome as focused pull requests.

**New features, significant changes to existing behavior, or changes to how DebTune reads or will
change the system** should be discussed in an issue before implementation.

Please describe the problem you're trying to solve, your proposed approach, and any alternatives
you've considered.

An open issue or a positive response to an idea does not imply that the feature has been approved
or scheduled. Please wait for maintainer agreement on scope before investing substantial
implementation effort.

## Reporting a bug

Please include:

- the output of `debtune --version`;
- your Debian release and architecture and, for display problems, your terminal and its size;
- the command you ran, what you expected, and what happened;
- for the inventory, the output of `debtune inventory --json`, after removing anything private.

Please report security issues privately, as [SECURITY.md](SECURITY.md) explains, not in a public
issue.

## Pull requests

- Keep each PR focused on one well-defined change.
- Avoid unrelated refactoring or introducing additional features.
- Preserve existing CLI behavior, exit codes and the versioned JSON output unless a change has been
  explicitly agreed upon.
- Never show a value that was not read from the system: what cannot be read is left out and
  explained.
- Include appropriate tests for new behavior and bug fixes. Update golden files to the intended
  complete output rather than truncating or masking differences.
- Use only crates that Debian packages, so that DebTune stays buildable from Debian alone.
- Document user-visible changes where appropriate.

## Development checks

DebTune needs Rust **1.85** or newer and builds against the Rust crates of Debian 13, set up as
the README explains (`Cargo.lock` is resolved against them). Before submitting a PR, run:

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```

The terminal tests open pseudo-terminals, so they need `/dev/ptmx`. The test over a real SSH
session is ignored by default; it needs `sshd`, `ssh` and `ssh-keygen` and runs with
`cargo test --locked --test tui_ssh -- --ignored`.

Say in the PR what you tested, and on which systems and terminals.

## AI-assisted contributions

AI-assisted development is welcome, but contributors are responsible for understanding, reviewing,
testing, and maintaining the code they submit.

AI-generated code is subject to the same quality, correctness, and review requirements as any other
contribution.

## License

By contributing, you agree that your contribution is licensed under the MIT license of this
repository ([LICENSE](LICENSE)).

## Review and acceptance

All contributions are reviewed for correctness, safety, maintainability, compatibility, test
coverage, and alignment with the project's goals.

Maintainers may request changes, defer proposals, or decline contributions that do not fit the
project's direction.

A pull request is not a guarantee of acceptance.

Thank you for helping make DebTune better!
