# APFS Access for Windows

Plug a Mac-formatted APFS drive into a Windows PC and open it under **This PC** in File Explorer. On supported data volumes, you can copy files in both directions, rename folders and save changes directly to the drive.

**[Download APFS Access for Windows](https://github.com/wcwishson/APFS-Access-For-Windows/releases/latest)** · Windows 10 or 11 (64-bit) · Free

Choose **`APFS.Access.exe`** for the single-file launcher. Back up important files before writing to a drive. Check the dashboard first. Green means you can read and write, and yellow means you can only read or copy files off the drive.

Using a Windows drive on a Mac instead? See [NTFS Access for macOS](https://github.com/wcwishson/NTFS-Access-for-macOS).

## Quick Start

1. Download **`APFS.Access.exe`** from the release above.
2. Double-click the downloaded file.
3. Approve the Windows administrator prompt so APFS Access can access connected drives.
4. If prompted, let APFS Access install WinFsp and the Microsoft Visual C++ runtime.
5. Plug in your APFS drive.
6. Open **This PC** and use your APFS drive letter like any normal Windows disk.

Each time you start the launcher, it verifies its bundled files, repairs anything incomplete automatically, and starts the dashboard and tray app cleanly.

## What You Should See

APFS Access gives you a clean dashboard window and a quick-access icon in the Windows system tray (near the clock).

- **Clear hierarchy:** Drives are grouped by physical disk, partition, container, and individual volume, along with storage usage bars and mount paths.
- **Status colors at a glance:**
  - **Green:** Ready for normal reading and writing.
  - **Yellow:** Read-only. You can browse and copy files off the drive.
  - **Orange:** Mounted, with a status notice you may want to review.
  - **Blue:** Busy copying or finishing pending file changes.
  - **Red:** Needs attention or could not mount yet. Click **`Fix`** or **`Rescan devices`**.
  - **Gray:** Starting up, idle, or waiting for an APFS drive.
- **Volume vs. container controls:**
  - Select a single volume to **`Open`**, **`Eject`**, **`Mount`**, **`Fix`**, or change its **drive letter** without interrupting sibling volumes on the same drive.
  - Select a container or physical disk to mount/eject all of its volumes together (`Eject Physical Device`, `Unmount Container`, `Rescan device`), or right-click any node in the tree for quick actions.
  - Only controls that apply to the selected drive are shown, keeping physical-drive views free of dead grayed-out buttons.
- **Startup & appearance options:**
  - **`Start with Windows`** opens APFS Access automatically when you sign in.
  - **`Start minimized`** keeps only the tray icon active at launch until you need the window.
  - **`Theme`** switches between Follow Windows, Light, and Dark modes.
  - **`Check for updates`** checks GitHub for a newer release and safely ejects drives before updating if you confirm.
- **Tray shortcuts:** Closing the dashboard keeps APFS Access running in the tray. Left-click the tray icon to bring back the dashboard, or right-click to open drives, run **`Fix`**, eject all drives, switch themes, or **`Quit`**.

## Everyday Use

### Common File Explorer Actions
- **Browse & Open:** Open APFS folders, photos, videos, and documents directly in File Explorer or any Windows program.
- **Copy, Cut, Paste & Organize:** Copy files into or out of supported APFS data drives, move items between folders, rename files, create folders, and handle downloads cleanly in Explorer.
- **Custom Drive Letters:** Click **`Drive letter…`** on a volume to choose a preferred letter (such as `R:` or `S:`). If the drive is currently busy in another window, APFS Access lets you **Queue Remount** or **Cancel** cleanly.
- **Safe Eject & Recover (`Fix`):**
  - Always click **`Eject`** (or right-click the tray icon → Eject) before unplugging a USB drive so pending writes finish saving cleanly.
  - If you safely ejected a volume while leaving the cable plugged in, click **`Mount`** (or **`Fix`**) to bring just that volume back.
  - If a newly plugged drive wasn't recognized right away, hit an error, or opened in read-only fallback mode, click **`Fix`** to refresh discovery and restore healthy read-write access when safe.
- **One-Click Issue Reporting:** Click **`Copy GitHub Report`** (or **`Copy info`**) to copy a structured troubleshooting summary ready to paste into a GitHub issue.

### Additional APFS Features
- **Encrypted APFS Support:** Register encrypted APFS volumes/images and use **Unlock…** / **Lock** with your passphrase or recovery key.
- **APFS Snapshots:** Browse historical snapshots read-only from Explorer via **Volume snapshots** without modifying original data, or create and manage supported snapshots.
- **Apple Fusion Drives & macOS System/Data Layouts:** Supports pairing Fusion SSD+HDD tiers and browsing Catalina+ split System and Data volumes together via **System Data Browse**.
- **Volume & Container Tools:** Rename supported volumes, adjust quotas/reserve space, create/delete image volumes, and resize or format containers with confirmation prompts.

## Requirements

- Windows 10 or Windows 11 (64-bit).
- Administrator permission when launching the app.
- [WinFsp](https://winfsp.dev/rel/) and [Microsoft Visual C++ Redistributable x64](https://aka.ms/vs/17/release/vc_redist.x64.exe) (APFS Access prompts to install both automatically if missing).

## Download Choices

- **Recommended for most users:** `APFS.Access.exe`. Single-file click-and-run launcher with built-in self-healing startup and in-app updates.
- **For advanced/manual setups:** `APFSAccess-1.0.7-win-x64-click-run.zip`. Extracted folder with helper scripts and `README_RUN.txt`.

## Safety Notes

- Read-write access on APFS volumes uses built-in safety checks. If a drive fails verification or appears unsafe to modify, APFS Access protects your data by keeping it read-only or blocked until fixed.
- Always **Eject** before disconnecting a physical APFS drive.
- Keep regular backups of important data before working across operating systems.

## Troubleshooting

- **Drive not appearing:** Confirm administrator approval was granted, wait a few seconds, click **`Rescan devices`** or **`Fix`**, or unplug and reconnect the drive.
- **Eject says the drive is in use:** Close open File Explorer windows, terminals, media players, or documents pointing at the drive and try **`Eject`** again.
- **Drive opened read-only:** Click **`Fix`** on that volume or container if it is a supported writable data volume; if safety checks keep it read-only, you can still copy files safely off the drive.
- **Windows SmartScreen prompt:** For unsigned open-source releases, click **More info** → **Run anyway** if you downloaded from this repository's Releases page.
- **Need help?** Select the drive/container, click **`Copy GitHub Report`**, and share it on [GitHub Issues](https://github.com/wcwishson/APFS-Access-For-Windows/issues).

---

## Command Line & Developer Notes

If you downloaded the single-file launcher, open PowerShell in its folder and run `.\APFS.Access.exe --cli --help` (or `ApfsAccess.Cli.exe` in the zip bundle) for structured commands (`list`, `status`, `mount`, `fix`, `eject`, `quit`, `snapshots`, `verify`).

For building from source, prepare the pinned SMBLibrary source per [third_party/SMBLibrary/BUILD.md](third_party/SMBLibrary/BUILD.md), then build the portable package with:

```powershell
pwsh -NoProfile -File .\build\publish.ps1 -Configuration Release -Runtime win-x64 -SMBLibrarySourceRoot "<path-to-pinned-SMBLibrary-source>"
```

Main source layout:
- `src/ApfsAccess.Tray` - Desktop dashboard, tray UI, and auto-updater
- `src/ApfsAccess.Bootstrap` - Self-verifying click-and-run launcher
- `src/ApfsAccess.Service` - Drive monitoring, safety policy, and mount orchestration
- `src/ApfsAccess.Cli` - Command-line automation interface
- `src/ApfsAccess.Backend.Native` / `src-native/` - APFS filesystem engine and WinFsp mount host
