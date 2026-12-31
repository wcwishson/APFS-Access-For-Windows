## APFS Access 2.0.1

[English](../../RELEASE_NOTES.md) · [العربية](RELEASE_NOTES.ar.md) · 中文 · [Français](RELEASE_NOTES.fr.md) · [Русский](RELEASE_NOTES.ru.md) · [Español](RELEASE_NOTES.es.md)

APFS Access 2.0.1 支持六种语言，使用起来更轻松，并在整个应用中修复了问题、做了改进。

### 下载

大多数用户请下载：

- `APFS.Access.exe`（单文件便携版，点按即可运行）

高级用户还可以下载：

- `APFSAccess-2.0.1-win-x64-click-run.zip`（解压即用的完整文件夹，内含启动脚本和 `README_RUN.txt`）
- `APFSAccess-2.0.1-sha256.txt`（SHA-256 校验和）

**从 2.0 升级？** 左下角出现 **`重新启动以更新`**（`Relaunch to update`）时点按它，或通过设置菜单中的 **`检查更新`**（`Check for updates`）立即查找。**从 1.0.7 或更早版本升级？** 下载 `APFS.Access.exe` 并启动，它会接替旧版本。

---

### 2.0.1 的新内容

- **六种语言：** 窗口、托盘菜单和消息现在提供英语、阿拉伯语、中文、法语、俄语和西班牙语版本。APFS Access 会跟随 Windows 的语言。要选择另一种语言，请点按齿轮按钮，然后点按 **`语言 (Language)`**。使用阿拉伯语时，整个窗口从右到左显示。

  ![同一窗口的阿拉伯语、中文、法语和俄语版本，浅色与深色外观](https://raw.githubusercontent.com/wcwishson/APFS-Access-For-Windows/v2.0.1/docs/images/languages.png)

- **更易使用：** 简短的提示说明各个按钮的作用，菜单按您预期的方式打开；原来的 `Fix` 现在叫 **`恢复完全访问`**，并且只在宗卷需要时才出现。
- **修复问题与小改进**遍及整个应用，尤其是在包含多个宗卷的磁盘上。
- **脚本用户请注意：** 如果宗卷上仍有打开的文件，断开该宗卷的命令现在会停止。加上 `--force` 可仍然继续。
