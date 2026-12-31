# APFS Access for Windows

Plug a Mac-formatted APFS drive into a Windows PC and open it under **This PC** in File Explorer. On supported data volumes, you can copy files in both directions, rename folders and save changes directly to the drive. You can also erase, resize and check drives, add volumes and take snapshots, much like with Disk Utility on a Mac.

**[Download APFS Access for Windows](https://github.com/wcwishson/APFS-Access-For-Windows/releases/latest)** · Windows 10 or 11 (64-bit) · Free

English · [العربية](docs/lang/README.ar.md) · [中文](docs/lang/README.zh.md) · [Français](docs/lang/README.fr.md) · [Русский](docs/lang/README.ru.md) · [Español](docs/lang/README.es.md)

![The APFS Access window: the connected drives on the left, the selected drive with its volumes on the right](docs/images/window.png)

Choose **`APFS.Access.exe`** for the single-file launcher. Back up important files before writing to a drive. Check the status color first. Green means you can read and write, and yellow means you can only read or copy files off the drive.

Using a Windows drive on a Mac instead? See [NTFS Access for macOS](https://github.com/wcwishson/NTFS-Access-for-macOS).

## Quick Start

1. Download **`APFS.Access.exe`** from the release above.
2. Double-click the downloaded file.
3. Approve the Windows administrator prompt so APFS Access can access connected drives.
4. If prompted, let APFS Access install WinFsp, the free driver that shows drives in Windows. Restart Windows once after that.
5. Plug in your APFS drive.
6. Open **This PC** and use your APFS drive letter like any normal Windows disk.

Each time you start the launcher, it verifies its bundled files, repairs anything incomplete automatically, and starts the dashboard and tray app cleanly.

## What You Should See

APFS Access gives you a clean dashboard window and a quick-access icon in the Windows system tray (near the clock).

- **Drives on the left:** Every connected drive with its volumes, and the disk images you opened. Click the eject symbol next to a name to eject it.
- **Actions at the top:** **`Check`**, **`Add Volume`**, **`Resize`**, **`Erase`**, **`Rename`**, **`Quota Size`**, **`Snapshots`**, **`Delete Volume`**, **`Mount`** and **`Info`** for the drive or volume you selected. Actions that do not fit your selection are grayed out; point at one to see what to select instead. Actions that delete something are red, and they always ask first.
- **Details on the right:** A storage usage bar, and a card for each volume with its status, drive letter, free space and the button you need next: **`Open`**, **`Mount`** or **`Restore Full Access`**.
- **Status colors at a glance:**
  - **Green:** Ready for normal reading and writing.
  - **Yellow:** Read-only. You can browse and copy files off the drive.
  - **Orange:** Mounted, with a status notice you may want to review.
  - **Blue:** Busy copying or finishing pending file changes.
  - **Red:** Needs attention or could not mount yet. Click **`Restore Full Access`** or **`Rescan`**.
  - **Gray:** Starting up, idle, or waiting for an APFS drive.
- **Disk images:** Click **`Open encrypted image…`** to open an APFS disk image that is protected with a password.
- **Startup & appearance options** (the gear button):
  - **`Start with Windows`** opens APFS Access automatically when you sign in.
  - **`Start minimized to the tray`** shows only the tray icon when APFS Access starts together with Windows. When you start it yourself, the window always opens.
  - **`Show tips`** turns the short explanations on buttons and below input boxes on or off.
  - **`Theme`** switches between Follow Windows, Light, and Dark modes.
  - **`Language`** switches between English, Arabic, Chinese, French, Russian and Spanish. At first it follows the language of Windows.
  - **`Check for updates`** looks for a newer release right away. APFS Access also does this by itself once a week.
- **Updates:** When a new version is ready, **`Relaunch to update`** appears at the bottom left of the window and in the tray menu. Nothing pops up. One click ejects your drives safely, installs the new version, starts it, and brings your drives back.
- **Tray shortcuts:** Closing the dashboard keeps APFS Access running in the tray. Left-click the tray icon to bring back the dashboard, or right-click to eject volumes, switch themes, install an update, or **`Quit`**.

### In Your Language

APFS Access speaks the six official languages of the United Nations. It uses the language of Windows if it is one of them, and you can choose another one at any time: click the gear button, then **`Language`**. The window, the tray menu and the messages change right away. Names of your drives, volumes and files always stay as they are.

![The same window in Arabic, Chinese, French and Russian, in light and dark](docs/images/languages.png)

## Everyday Use

### Common File Explorer Actions
- **Browse & Open:** Open APFS folders, photos, videos, and documents directly in File Explorer or any Windows program.
- **Copy, Cut, Paste & Organize:** Copy files into or out of supported APFS data drives, move items between folders, rename files, create folders, and handle downloads cleanly in Explorer.
- **Custom Drive Letters:** Click the drive letter on a volume to choose a preferred letter (such as `R:` or `S:`). If the volume is mounted, APFS Access asks whether to change the letter now or the next time.
- **Safe Eject & Recover:**
  - Always click **`Eject`** (or right-click the tray icon → Eject) before unplugging a USB drive so pending writes finish saving cleanly. APFS Access then tells you whether the drive can be unplugged, or what is still mounted on it.
  - If you safely ejected a volume while leaving the cable plugged in, click **`Mount`** to bring just that volume back.
  - If a volume got stuck or became read-only by itself, **`Restore Full Access`** appears on its card. It checks the drive first and only turns writing back on when that is safe. If it is not, the volume stays read-only and the card says why.
  - You can also choose **`Mount again read-only`** in the menu of a volume, and **`Mount again with write access`** to go back.
- **Problem Reports Without Private Data:** Click **`Copy problem report…`** in the settings menu. It shows you the whole text before anything is copied. Names of drives, volumes and files, their ids and their places are left out.

### Drive & Volume Management

Select a drive or volume on the left, then choose at the top:

- **`Resize`:** Make the APFS part of a drive larger, up to the whole drive, or smaller. Your files stay. Making it larger takes seconds; making it smaller can take longer when files have to be moved out of the way.
- **`Erase`:** Set up a whole drive as APFS, with one or more volumes. This deletes everything on it, so APFS Access shows you what will be lost and asks you to type the drive's name.
- **`Add Volume`** and **`Delete Volume`:** All volumes of a drive share its space, so adding one needs no planning.
- **`Rename`** a volume, or give it a **`Quota Size`** so that it cannot fill the whole drive.
- **`Snapshots`:** Freeze a volume as it is now. Later, open the snapshot and copy files back out of it. Snapshots made by Time Machine or macOS are listed too.
- **`Check`:** Looks for damage without changing anything, and names the files that are affected.

![Making an APFS container larger by dragging the handle of a pie chart](docs/images/resize.png)

APFS Access always shows what will happen before it changes a drive. If a change is interrupted, for example by an unplugged cable, the drive is either as before or completely changed, never in between. The exception is **`Erase`**: if that is interrupted, erase the drive again. The disk Windows runs from is shown but locked.

### Supported Drives & Current Limits
- **Ordinary APFS drives (case-sensitive or not):** Full reading and writing in File Explorer.
- **Encrypted APFS drives:** They open with their password for **reading only**: you can open and copy files, but not change them. This was tested with an encrypted test volume on a USB drive, not yet with a drive that was encrypted on a Mac. A volume without a password that shares its drive with an encrypted one cannot be opened yet. Encrypted **disk image files** open with their password or recovery key.
- **Snapshots:** A whole volume cannot be set back to a snapshot yet; copy the files you need out of it. Encrypted volumes cannot be opened as they were in a snapshot.
- **Apple Fusion drives and macOS system disks:** Not supported.
- **Repairing damage** found by **`Check`** is not possible yet.

## Requirements

- Windows 10 or Windows 11 (64-bit).
- Administrator permission when launching the app.
- [WinFsp](https://winfsp.dev/rel/) (APFS Access offers to install it if it is missing).

## Download Choices

- **Recommended for most users:** `APFS.Access.exe`. Single-file click-and-run launcher with built-in self-healing startup and in-app updates. You can also start a newly downloaded one while an older version is running: it takes the old one's place by itself.
- **For advanced/manual setups:** `APFSAccess-2.0.1-win-x64-click-run.zip`. Extracted folder with a start script and `README_RUN.txt`.

## Your Privacy

APFS Access never sends anything about you or your drives. It only goes online to look for updates and download what it needs. A problem report only leaves your PC if you copy and paste it on purpose.

## Safety Notes

- Read-write access on APFS volumes uses built-in safety checks. If a drive fails verification or appears unsafe to modify, APFS Access protects your data by keeping it read-only or blocked until the problem is solved.
- Always **Eject** before disconnecting a physical APFS drive.
- Keep regular backups of important data before working across operating systems.
- Managing drives (erase, resize and so on) was tested on a USB flash drive. Internal drives and USB SSDs have not been tried yet, so back up first.

## Troubleshooting

- **Drive not appearing:** Confirm administrator approval was granted, wait a few seconds, click **`Rescan`**, or unplug and reconnect the drive.
- **Eject says the drive is in use:** The message names the program that still has files open. Close it, or choose to eject anyway if nothing in it needs saving.
- **Drive opened read-only:** Click **`Restore Full Access`** on that volume. If the safety checks keep it read-only, the card says why, and you can still copy files safely off the drive.
- **Windows SmartScreen prompt:** For unsigned open-source releases, click **More info** → **Run anyway** if you downloaded from this repository's Releases page.
- **Need help?** Click **`Copy problem report…`** in the settings menu and paste it on [GitHub Issues](https://github.com/wcwishson/APFS-Access-For-Windows/issues). Everybody can read what is posted there, so please add no private information yourself.

If you like APFS Access, a star helps other people find it. **`Like the app? Consider giving it a star`** in the settings menu takes you to the right page.

---

## Command Line & Developer Notes

Scripts can run `.\APFS.Access.exe --cli --help` (or `ApfsAccess.Cli.exe` in the ZIP) for all commands (`list`, `status`, `mount`, `fix`, `eject`, `quit`, `snapshots`, `verify` and the drive tools). Everything the window can do has a command, and commands never bring the window to the front. Answers are JSON and always in English.

To build it yourself you need Rust, CMake, the Visual Studio C++ build tools and WinFsp:

```powershell
pwsh -NoProfile -File .\build\publish.ps1
```

How the app is put together: [docs/architecture.md](docs/architecture.md).
