APFS Access click-run package

How to run
1) Unzip the whole folder to a place where it can stay, for example C:\APFS Access.
2) If WinFsp is not installed yet, install it from https://winfsp.dev/rel/ and restart Windows once.
3) Double-click Run_APFS_Access.bat.
4) Approve the administrator prompt if Windows asks.
5) Plug in an APFS drive and use the dashboard or This PC.
6) Eject the APFS volume before unplugging the drive.
7) Right-click the tray icon and choose Quit to stop APFS Access.

Updates
- This package does not update itself. Quit APFS Access, download the new ZIP and unzip it over the old folder.
- Keep the folder .apfsaccess-portable: it holds your drive letters and changes that still wait to be saved.
- The single file APFS.Access.exe installs WinFsp and updates for you.

Command-line control
- Run ApfsAccess.Cli.exe --help from this folder for all commands. APFS Access must be running.
- JSON is the default output. Add --human for plain text.
