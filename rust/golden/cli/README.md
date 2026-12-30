# Recorded command lines

`cases.json` holds one command line per line with the exact output and exit code of the
command line program that came before this one (recorded 2026-12-09, Windows 11, standard user). This one must answer
the same; `cargo test -p apfs-cli --test recorded` checks it.

| Member | Meaning |
|---|---|
| `id`, `args`, `exit`, `stdout`, `stderr` | the command line and its answer; `{FIXTURES}` in `args` is the `fixtures` folder |
| `live` | needs the running app and a drive, so the test skips it |
| `varies` | `operation-id` or `timestamp`: values that are new on every run and are not compared |

- `APFS_CLI_CASES=text` runs only the cases whose id contains the text.
- `APFS_CLI_RECORD=1` stores the current answers of the cases that differ. Look at `git diff` before keeping them.

## Changed on purpose

Features the app could not switch on, or that only developers used, have no Rust counterpart: `backup-image`, `fusion`,
`system-data`, `repair`, `supervise-fshost`, `quarantine-fshost`, `snapshots create|delete|recover`, `--private-instance`,
the `fusion-clean-cache` profile and `verify --expected-manifest|--verification-report`. Their 64 recordings are gone.
The help, usage, `version` and `capabilities` recordings that listed them were stored again from the Rust client; each
difference was one of these names or its help text.

The two-step commands `management-plan`, `management-apply`, `container-manage plan|apply`, `volume-*-plan` and
`volume-management-*` were replaced by `drives`. They still refuse with exit code 2 and name the new command; their usage texts
are gone from the help and usage recordings. The three recordings that needed a drive for them are gone.

`verify` became the same check as `drives check` for an image file: `verify --image FILE [--files]`. The commands for single
parts of an image (`verify-profile`, `verify-profile-history`, `verify-profile-snapshots`, `marked-reference-space`,
`marked-owner-space`, `snapshots space`) and the old options of `verify` refuse with exit code 2 and name it. Their other
recordings are gone.

`snapshots browse` opens snapshots of real drives too (`--drive NUMBER`); 27 help and usage recordings show it.

Version 2.0.1 gave the command line the rest of what the window can do (`eject-all`, `mount-all`, `images`, `settings`,
`update`, `report`, `window`) and `--force` for commands that refuse while files are open; 58 help, usage and list recordings show
it, and the version in the others is the new one.

## Worth knowing

- `-h` is not `--help`: alone it is an unknown command.
- `--help` is answered before `--require-admin` is checked; the `help` command after it.
