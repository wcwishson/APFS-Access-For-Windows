# How APFS Access is built

Two languages, two jobs: **C++** reads and writes APFS (`src-native/`), **Rust** is everything a person or a script touches (`rust/`).

## The programs

| Program | What it does |
|---|---|
| `APFS Access.exe` | The one file people download. Unpacks the rest to `Program Files\APFS Access` (only administrators can write there), checks every file on each start, starts the app, and hands `--cli ...` to the command line program. |
| `ApfsAccess.Tray.exe` | Window, tray icon and background service in one program. It finds drives, decides what is mounted and how, starts and watches the mount programs, and answers the named pipe `ApfsAccess.Tray.v1`. Also replaces the launcher during an update. |
| `ApfsAccess.Cli.exe` | Commands for scripts; talks to the running app through the pipe. |
| `ApfsAccess.FsHost.exe` | Shows the APFS volumes of one drive as Windows drives through WinFsp. One process per APFS container, so that its volumes share one owner of the raw drive. |
| Small tools (`DriveErase`, `DriveVolumes`, `DriveCheck`, `ApfsObserver`, ...) | One job each: read or change a drive that is not mounted, print JSON, end. |

The app runs as administrator because raw drives can only be opened that way. What it opens for the person (folders, web pages) goes through File Explorer and does not inherit those rights.

## Rust (`rust/crates`)

- `apfs-model`: plain data and rules (drives, volumes, letters, what may be written). No Windows calls.
- `apfs-json`, `apfs-ipc`: the JSON format and the pipe messages. Their form is fixed; recorded examples are in the tests.
- `apfs-win`: the Windows calls, in one place.
- `apfs-backend`: starts the C++ programs and understands their answers.
- `apfs-service`: the background service. `apfs-ui`: window and tray, with its texts in six languages in `assets/words` (each file says the same on the same line). `apfs-cli`: command line. `apfs-launcher`: launcher and updater.

## C++ (`src-native`)

- `ApfsAccess.ApfsRwEngine`: APFS itself. `ApfsFormat` and `MetadataStore` read a volume, `AppleVolumeTransaction` plans a change exactly as Apple's format wants it, `ContainerMountCoordinator` owns the drive while several volumes are in use.
- `ApfsAccess.FsHost`: the WinFsp side.

## What happens when a file is saved

1. The data goes to a **spool** file and the change to a **journal**, both on the Windows drive. From here on a crash cannot lose it.
2. Shortly after (or at once when a program asks for it, on eject and on quit) all waiting changes become one new **checkpoint** on the APFS drive. Blocks that are in use are never overwritten; the drive moves from one complete state to the next in a single step.
3. Only then are the journal entries removed.

After a crash or a power cut the journal is replayed when the drive is opened again. The journal notes how far it was flushed: a gap after that point costs only the last second, a gap before it counts as damage.

When something does not add up, the volume becomes read-only and says why. Nothing is guessed.

## Drive tools

Erase, resize, adding and deleting volumes and snapshots, rename and quota size follow the same steps: look at the drive, return a preview with a token, and change something only if the token still fits the drive. Every one of them ends in a single step, like saving: when it is interrupted, the drive is as it was before, and the same command can be given again. The disk Windows or APFS Access runs from is always refused.

## Building

Needs Rust, CMake, the Visual Studio C++ build tools and [WinFsp](https://winfsp.dev/rel/).

```powershell
pwsh -NoProfile -File .\build\publish.ps1
```

The result is `artifacts\publish\portable\APFS Access.exe`. To build only the C++ part: `scripts\build_native_host.ps1`. Tests: `cargo test --manifest-path rust/Cargo.toml --workspace`, and `ctest -C Release` in the native build folder.
