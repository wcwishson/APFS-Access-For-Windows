using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;

namespace ApfsAccess.Shell.Tests;

/// <summary>
/// STA COM harness exercising real Windows Shell operations via IFileOperation,
/// SHQueryRecycleBinW, SHEmptyRecycleBinW, Recycle Bin Shell folder restoration,
/// binary $I metadata inspection, and unexpected modal-dialog detection.
/// </summary>
public static class ShellFileOperationHarness
{
    public const uint FOF_SILENT = 0x0004;
    public const uint FOF_NOCONFIRMATION = 0x0010;
    public const uint FOF_ALLOWUNDO = 0x0040;
    public const uint FOF_NOERRORUI = 0x0400;
    public const uint FOF_NOCONFIRMMKDIR = 0x0200;
    public const uint FOF_WANTNUKEWARNING = 0x4000;
    public const uint FOFX_RECYCLEONDELETE = 0x00080000;

    public const uint FOF_NO_UI = FOF_SILENT | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_NOCONFIRMMKDIR;

    private const uint SHERB_NOCONFIRMATION = 0x00000001;
    private const uint SHERB_NOPROGRESSUI = 0x00000002;
    private const uint SHERB_NOSOUND = 0x00000004;

    private static readonly Guid ClsidFileOperation = new("3ad05575-8857-4850-9277-11b85bdb8e09");
    private static readonly Guid FolderIdRecycleBin = new("B7534046-3ECB-4C18-BE4E-64CD4CB7D6AC");
    private static readonly Guid BhidEnumItems = new("94f60519-2850-4924-aa5a-d15e84868039");
    private static readonly Guid BhidSfUiObject = new("3981e225-f559-11d3-8e3a-00c04f6837d5");

    public sealed record ItemCallbackOutcome(
        string Action,
        string? ItemPath,
        string? DestinationFolder,
        string? NewName,
        int HResult,
        string? CreatedItemPath);

    public sealed record ObservedDialog(
        string ProcessName,
        int ProcessId,
        string ClassName,
        string Title,
        string BodyText);

    public sealed record ShellOpResult(
        bool Succeeded,
        int PerformHResult,
        int FinishHResult,
        bool AnyOperationsAborted,
        double ElapsedMs,
        bool TimedOut,
        IReadOnlyList<ItemCallbackOutcome> ItemOutcomes,
        IReadOnlyList<ObservedDialog> UnexpectedDialogs,
        string? ErrorMessage);

    public sealed record RecycleBinQueryResult(
        int HResult,
        long ItemCount,
        long TotalSizeBytes);

    public sealed record ParsedRecycleMetadata(
        string MetadataFilePath,
        string PayloadFilePath,
        long HeaderVersion,
        long OriginalSizeBytes,
        DateTime DeletionTimeUtc,
        string OriginalPath,
        bool PayloadExists,
        long? PayloadActualSizeBytes);

    public static string GetCurrentUserSidString()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return identity.User?.Value ?? throw new InvalidOperationException("Unable to resolve current Windows user SID.");
    }

    public static ShellOpResult NewDirectory(string parentFolderPath, string folderName, int timeoutMs = 60_000)
        => RunStaOperation(timeoutMs, sink =>
        {
            using var op = CreateFileOperation(FOF_NO_UI, sink);
            using var parent = CreateShellItem(parentFolderPath);
            op.Instance.NewItem(parent.Instance, (uint)FileAttributes.Directory, folderName, null, null);
            return ExecuteAndCollect(op.Instance, sink);
        });

    public static ShellOpResult NewFile(string parentFolderPath, string fileName, int timeoutMs = 60_000)
        => RunStaOperation(timeoutMs, sink =>
        {
            using var op = CreateFileOperation(FOF_NO_UI, sink);
            using var parent = CreateShellItem(parentFolderPath);
            op.Instance.NewItem(parent.Instance, (uint)FileAttributes.Normal, fileName, null, null);
            return ExecuteAndCollect(op.Instance, sink);
        });

    public static ShellOpResult CopyItems(
        IReadOnlyList<string> sourcePaths,
        string destinationFolderPath,
        bool overwrite = true,
        int timeoutMs = 120_000)
        => RunStaOperation(timeoutMs, sink =>
        {
            var flags = FOF_SILENT | FOF_NOERRORUI | FOF_NOCONFIRMMKDIR | (overwrite ? FOF_NOCONFIRMATION : 0u);
            using var op = CreateFileOperation(flags, sink);
            using var dest = CreateShellItem(destinationFolderPath);
            if (sourcePaths.Count == 1)
            {
                using var src = CreateShellItem(sourcePaths[0]);
                op.Instance.CopyItem(src.Instance, dest.Instance, null, null);
            }
            else
            {
                using var array = CreateShellItemArray(sourcePaths);
                op.Instance.CopyItems(array.Instance, dest.Instance);
            }
            return ExecuteAndCollect(op.Instance, sink);
        });

    public static ShellOpResult MoveItems(
        IReadOnlyList<string> sourcePaths,
        string destinationFolderPath,
        string? singleNewName = null,
        bool overwrite = true,
        int timeoutMs = 120_000)
        => RunStaOperation(timeoutMs, sink =>
        {
            var flags = FOF_SILENT | FOF_NOERRORUI | FOF_NOCONFIRMMKDIR | (overwrite ? FOF_NOCONFIRMATION : 0u);
            using var op = CreateFileOperation(flags, sink);
            using var dest = CreateShellItem(destinationFolderPath);
            if (sourcePaths.Count == 1)
            {
                using var src = CreateShellItem(sourcePaths[0]);
                op.Instance.MoveItem(src.Instance, dest.Instance, singleNewName, null);
            }
            else
            {
                if (!string.IsNullOrEmpty(singleNewName))
                {
                    throw new ArgumentException("singleNewName is only valid for a single source item.", nameof(singleNewName));
                }
                using var array = CreateShellItemArray(sourcePaths);
                op.Instance.MoveItems(array.Instance, dest.Instance);
            }
            return ExecuteAndCollect(op.Instance, sink);
        });

    public static ShellOpResult RenameItem(string itemPath, string newName, int timeoutMs = 60_000)
        => RunStaOperation(timeoutMs, sink =>
        {
            using var op = CreateFileOperation(FOF_NO_UI, sink);
            using var item = CreateShellItem(itemPath);
            op.Instance.RenameItem(item.Instance, newName, null);
            return ExecuteAndCollect(op.Instance, sink);
        });

    /// <summary>
    /// Soft-deletes via IFileOperation using FOF_ALLOWUNDO | FOFX_RECYCLEONDELETE.
    /// Does not set FOF_NOERRORUI when <paramref name="suppressDialogs"/> is false,
    /// allowing the dialog detector to catch any "Recycle Bin is corrupted" prompt deterministically.
    /// </summary>
    public static ShellOpResult SoftDeleteToRecycleBin(
        string itemPath,
        bool suppressDialogs = true,
        int timeoutMs = 60_000)
        => RunStaOperation(timeoutMs, sink =>
        {
            var flags = FOF_SILENT | FOF_ALLOWUNDO | FOFX_RECYCLEONDELETE |
                        (suppressDialogs ? (FOF_NOCONFIRMATION | FOF_NOERRORUI) : FOF_NOCONFIRMATION);
            using var op = CreateFileOperation(flags, sink);
            using var item = CreateShellItem(itemPath);
            op.Instance.DeleteItem(item.Instance, null);
            return ExecuteAndCollect(op.Instance, sink);
        });

    /// <summary>
    /// Permanently deletes (Shift+Delete equivalent) via IFileOperation without FOF_ALLOWUNDO/FOFX_RECYCLEONDELETE.
    /// </summary>
    public static ShellOpResult PermanentDelete(string itemPath, int timeoutMs = 60_000)
        => RunStaOperation(timeoutMs, sink =>
        {
            var flags = FOF_SILENT | FOF_NOCONFIRMATION | FOF_NOERRORUI;
            using var op = CreateFileOperation(flags, sink);
            using var item = CreateShellItem(itemPath);
            op.Instance.DeleteItem(item.Instance, null);
            return ExecuteAndCollect(op.Instance, sink);
        });

    public static RecycleBinQueryResult QueryRecycleBin(string driveRoot)
    {
        var normalized = NormalizeDriveRoot(driveRoot);
        var info = new SHQUERYRBINFO { cbSize = Marshal.SizeOf<SHQUERYRBINFO>() };
        var hr = SHQueryRecycleBinW(normalized, ref info);
        return new RecycleBinQueryResult(hr, info.i64NumItems, info.i64Size);
    }

    public static int EmptyRecycleBin(string driveRoot)
    {
        var normalized = NormalizeDriveRoot(driveRoot);
        return SHEmptyRecycleBinW(IntPtr.Zero, normalized, SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND);
    }

    /// <summary>
    /// Inspects real Windows binary $I and $R files under drive:\$RECYCLE.BIN\&lt;UserSid&gt;\.
    /// Rejects non-binary placeholders and verifies the Windows 10/11 v2 $I structure.
    /// </summary>
    public static IReadOnlyList<ParsedRecycleMetadata> InspectVolumeRecycleBinEntries(
        string driveRoot,
        string? userSid = null)
    {
        userSid ??= GetCurrentUserSidString();
        var binDir = Path.Combine(NormalizeDriveRoot(driveRoot), "$RECYCLE.BIN", userSid);
        if (!Directory.Exists(binDir))
        {
            return [];
        }

        var list = new List<ParsedRecycleMetadata>();
        foreach (var metaPath in Directory.EnumerateFiles(binDir, "$I*", SearchOption.TopDirectoryOnly))
        {
            var fileName = Path.GetFileName(metaPath);
            var payloadName = "$R" + fileName[2..];
            var payloadPath = Path.Combine(binDir, payloadName);
            var parsed = ParseBinaryDollarIFile(metaPath, payloadPath);
            list.Add(parsed);
        }

        return list;
    }

    public static ParsedRecycleMetadata ParseBinaryDollarIFile(string metadataFilePath, string payloadFilePath)
    {
        var bytes = File.ReadAllBytes(metadataFilePath);
        if (bytes.Length < 28)
        {
            throw new InvalidDataException($"$I file '{metadataFilePath}' is truncated ({bytes.Length} bytes).");
        }

        var version = BinaryPrimitives.ReadInt64LittleEndian(bytes.AsSpan(0, 8));
        if (version != 2)
        {
            throw new InvalidDataException($"Expected Windows 10/11 $I header version 2 in '{metadataFilePath}', got {version}.");
        }

        var originalSize = BinaryPrimitives.ReadInt64LittleEndian(bytes.AsSpan(8, 8));
        var fileTimeUtc = BinaryPrimitives.ReadInt64LittleEndian(bytes.AsSpan(16, 8));
        var pathCharCount = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(24, 4));
        if (pathCharCount <= 0 || 28 + pathCharCount * 2 > bytes.Length)
        {
            throw new InvalidDataException($"Invalid UTF-16 path length {pathCharCount} in '{metadataFilePath}'.");
        }

        var rawPath = Encoding.Unicode.GetString(bytes, 28, pathCharCount * 2).TrimEnd('\0');
        var payloadExists = File.Exists(payloadFilePath);
        long? payloadActualSize = payloadExists ? new FileInfo(payloadFilePath).Length : null;
        return new ParsedRecycleMetadata(
            metadataFilePath,
            payloadFilePath,
            version,
            originalSize,
            DateTime.FromFileTimeUtc(fileTimeUtc),
            rawPath,
            payloadExists,
            payloadActualSize);
    }

    /// <summary>
    /// Restores an item from the Windows Shell Recycle Bin folder (FOLDERID_RecycleBinFolder)
    /// using IContextMenu("undelete") on a matching recycled item from <paramref name="driveRoot"/>.
    /// </summary>
    public static ShellOpResult RestoreFromRecycleBin(
        string driveRoot,
        string expectedOriginalFullPath,
        int timeoutMs = 60_000)
    {
        var normalizedDrive = NormalizeDriveRoot(driveRoot);
        return RunStaOperation(timeoutMs, _ =>
        {
            var watch = Stopwatch.StartNew();
            var folderGuid = FolderIdRecycleBin;
            var shellItemIid = typeof(IShellItem).GUID;
            var hr = SHGetKnownFolderItem(ref folderGuid, 0, IntPtr.Zero, ref shellItemIid, out var recycleFolder);
            if (hr != 0 || recycleFolder is null)
            {
                return (hr, hr, false, [], $"SHGetKnownFolderItem(RecycleBin) failed: 0x{hr:X8}");
            }

            try
            {
                var enumIid = typeof(IEnumShellItems).GUID;
                var bhidEnum = BhidEnumItems;
                hr = recycleFolder.BindToHandler(IntPtr.Zero, ref bhidEnum, ref enumIid, out var enumPtr);
                if (hr != 0 || enumPtr == IntPtr.Zero)
                {
                    return (hr, hr, false, [], $"RecycleBin BindToHandler(BHID_EnumItems) failed: 0x{hr:X8}");
                }

                var enumItems = (IEnumShellItems)Marshal.GetObjectForIUnknown(enumPtr);
                Marshal.Release(enumPtr);
                try
                {
                    var expectedFileName = Path.GetFileName(expectedOriginalFullPath);
                    IShellItem? matched = null;
                    string? matchedParsingPath = null;

                    while (true)
                    {
                        var nextHr = enumItems.Next(1, out var candidate, out var fetched);
                        if (nextHr != 0 || fetched == 0 || candidate is null) break;

                        try
                        {
                            var parsing = GetDisplayNameSafe(candidate, SIGDN.SIGDN_DESKTOPABSOLUTEPARSING);
                            var normal = GetDisplayNameSafe(candidate, SIGDN.SIGDN_NORMALDISPLAY);
                            if (parsing is not null &&
                                parsing.StartsWith(normalizedDrive, StringComparison.OrdinalIgnoreCase) &&
                                (string.Equals(normal, expectedFileName, StringComparison.OrdinalIgnoreCase) ||
                                 string.Equals(Path.GetFileName(parsing), expectedFileName, StringComparison.OrdinalIgnoreCase) ||
                                 MatchesDollarRMetadata(parsing, expectedOriginalFullPath)))
                            {
                                matched = candidate;
                                matchedParsingPath = parsing;
                                candidate = null!;
                                break;
                            }
                        }
                        finally
                        {
                            if (candidate is not null) Marshal.FinalReleaseComObject(candidate);
                        }
                    }

                    if (matched is null)
                    {
                        return (unchecked((int)0x80070002), unchecked((int)0x80070002), false, [],
                            $"Item '{expectedOriginalFullPath}' was not found in Windows Shell Recycle Bin.");
                    }

                    try
                    {
                        var ctxIid = typeof(IContextMenu).GUID;
                        var bhidUi = BhidSfUiObject;
                        hr = matched.BindToHandler(IntPtr.Zero, ref bhidUi, ref ctxIid, out var menuPtr);
                        if (hr != 0 || menuPtr == IntPtr.Zero)
                        {
                            return (hr, hr, false, [], $"BindToHandler(BHID_SFUIObject -> IContextMenu) failed: 0x{hr:X8}");
                        }

                        var menu = (IContextMenu)Marshal.GetObjectForIUnknown(menuPtr);
                        Marshal.Release(menuPtr);
                        var hMenu = CreatePopupMenu();
                        try
                        {
                            const uint CMF_NORMAL = 0x00000000;
                            var qhr = menu.QueryContextMenu(hMenu, 0, 1, 0x7FFF, CMF_NORMAL);
                            if (qhr < 0)
                            {
                                return (qhr, qhr, false, [], $"QueryContextMenu failed: 0x{qhr:X8}");
                            }

                            var verbAnsi = Marshal.StringToHGlobalAnsi("undelete");
                            var verbUnicode = Marshal.StringToHGlobalUni("undelete");
                            try
                            {
                                var ici = new CMINVOKECOMMANDINFOEX
                                {
                                    cbSize = Marshal.SizeOf<CMINVOKECOMMANDINFOEX>(),
                                    fMask = 0x00004000 | 0x00000400, // CMIC_MASK_UNICODE | CMIC_MASK_FLAG_NO_UI
                                    hwnd = IntPtr.Zero,
                                    lpVerb = verbAnsi,
                                    lpVerbW = verbUnicode,
                                    nShow = 0, // SW_HIDE
                                };
                                var invokeHr = menu.InvokeCommand(ref ici);
                                watch.Stop();
                                var outcomes = new[]
                                {
                                    new ItemCallbackOutcome("Restore", matchedParsingPath, Path.GetDirectoryName(expectedOriginalFullPath),
                                        Path.GetFileName(expectedOriginalFullPath), invokeHr,
                                        invokeHr >= 0 ? expectedOriginalFullPath : null),
                                };
                                return (invokeHr, invokeHr, false, outcomes,
                                    invokeHr >= 0 ? null : $"IContextMenu.InvokeCommand('undelete') failed: 0x{invokeHr:X8}");
                            }
                            finally
                            {
                                Marshal.FreeHGlobal(verbAnsi);
                                Marshal.FreeHGlobal(verbUnicode);
                            }
                        }
                        finally
                        {
                            if (hMenu != IntPtr.Zero) DestroyMenu(hMenu);
                            Marshal.FinalReleaseComObject(menu);
                        }
                    }
                    finally
                    {
                        Marshal.FinalReleaseComObject(matched);
                    }
                }
                finally
                {
                    Marshal.FinalReleaseComObject(enumItems);
                }
            }
            finally
            {
                Marshal.FinalReleaseComObject(recycleFolder);
            }
        });
    }

    private static bool MatchesDollarRMetadata(string dollarRPath, string expectedOriginalFullPath)
    {
        try
        {
            var dir = Path.GetDirectoryName(dollarRPath);
            var name = Path.GetFileName(dollarRPath);
            if (string.IsNullOrEmpty(dir) || !name.StartsWith("$R", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
            var dollarI = Path.Combine(dir, "$I" + name[2..]);
            if (!File.Exists(dollarI)) return false;
            var parsed = ParseBinaryDollarIFile(dollarI, dollarRPath);
            return string.Equals(parsed.OriginalPath, expectedOriginalFullPath, StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    private static ShellOpResult RunStaOperation(
        int timeoutMs,
        Func<ProgressSink, (int PerformHr, int FinishHr, bool Aborted, IReadOnlyList<ItemCallbackOutcome> Outcomes, string? Error)> work)
    {
        ShellOpResult? result = null;
        Exception? unhandled = null;
        var observedDialogs = new List<ObservedDialog>();
        var dialogLock = new object();
        using var doneEvent = new ManualResetEventSlim(false);
        using var cancelMonitor = new CancellationTokenSource();

        var staThread = new Thread(() =>
        {
            var watch = Stopwatch.StartNew();
            try
            {
                var sink = new ProgressSink();
                var (performHr, finishHr, aborted, outcomes, error) = work(sink);
                watch.Stop();
                var succeeded = performHr >= 0 && finishHr >= 0 && !aborted &&
                                outcomes.All(o => o.HResult >= 0) &&
                                string.IsNullOrEmpty(error);
                lock (dialogLock)
                {
                    if (observedDialogs.Count > 0)
                    {
                        succeeded = false;
                        error ??= $"Unexpected UI dialog observed: {observedDialogs[0].Title} - {observedDialogs[0].BodyText}";
                    }
                    result = new ShellOpResult(
                        succeeded,
                        performHr,
                        finishHr,
                        aborted,
                        Math.Round(watch.Elapsed.TotalMilliseconds, 3),
                        false,
                        outcomes,
                        observedDialogs.ToArray(),
                        error);
                }
            }
            catch (COMException comEx)
            {
                watch.Stop();
                lock (dialogLock)
                {
                    result = new ShellOpResult(
                        false,
                        comEx.HResult,
                        comEx.HResult,
                        true,
                        Math.Round(watch.Elapsed.TotalMilliseconds, 3),
                        false,
                        [],
                        observedDialogs.ToArray(),
                        comEx.Message);
                }
            }
            catch (Exception ex)
            {
                unhandled = ex;
            }
            finally
            {
                doneEvent.Set();
            }
        });
        staThread.SetApartmentState(ApartmentState.STA);
        staThread.IsBackground = true;
        staThread.Start();

        var watchTotal = Stopwatch.StartNew();
        var currentPid = Environment.ProcessId;
        var monitorTask = Task.Run(async () =>
        {
            while (!cancelMonitor.IsCancellationRequested)
            {
                try
                {
                    foreach (var dlg in ScanForUnexpectedDialogs(currentPid))
                    {
                        lock (dialogLock)
                        {
                            if (!observedDialogs.Any(existing =>
                                    existing.ProcessId == dlg.ProcessId &&
                                    existing.Title == dlg.Title &&
                                    existing.BodyText == dlg.BodyText))
                            {
                                observedDialogs.Add(dlg);
                            }
                        }
                    }
                    await Task.Delay(100, cancelMonitor.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch
                {
                }
            }
        });

        var finished = doneEvent.Wait(Math.Max(1000, timeoutMs));
        cancelMonitor.Cancel();
        try { monitorTask.Wait(1000); } catch { }

        if (!finished)
        {
            lock (dialogLock)
            {
                return new ShellOpResult(
                    false,
                    unchecked((int)0x800705B4),
                    unchecked((int)0x800705B4),
                    true,
                    Math.Round(watchTotal.Elapsed.TotalMilliseconds, 3),
                    true,
                    [],
                    observedDialogs.ToArray(),
                    $"Shell IFileOperation timed out after {timeoutMs} ms" +
                    (observedDialogs.Count > 0 ? $" (dialog: {observedDialogs[0].Title}: {observedDialogs[0].BodyText})" : "."));
            }
        }

        if (unhandled is not null)
        {
            throw new InvalidOperationException("Unhandled exception on Shell STA thread.", unhandled);
        }

        return result!;
    }

    private static (int PerformHr, int FinishHr, bool Aborted, IReadOnlyList<ItemCallbackOutcome> Outcomes, string? Error)
        ExecuteAndCollect(IFileOperation op, ProgressSink sink)
    {
        var performHr = op.PerformOperations();
        op.GetAnyOperationsAborted(out var aborted);
        var finishHr = sink.FinishHResult ?? performHr;
        string? error = null;
        if (performHr < 0)
        {
            error = $"PerformOperations failed: 0x{performHr:X8} ({new Win32Exception(performHr).Message})";
        }
        else if (finishHr < 0)
        {
            error = $"FinishOperations failed: 0x{finishHr:X8} ({new Win32Exception(finishHr).Message})";
        }
        else if (aborted)
        {
            error = "Shell operation was aborted (GetAnyOperationsAborted=true).";
        }
        else if (sink.Outcomes.FirstOrDefault(o => o.HResult < 0) is { } failedItem)
        {
            error = $"Shell item {failedItem.Action} failed on '{failedItem.ItemPath}': 0x{failedItem.HResult:X8}";
        }

        return (performHr, finishHr, aborted, sink.Outcomes.ToArray(), error);
    }

    private static List<ObservedDialog> ScanForUnexpectedDialogs(int currentPid)
    {
        var found = new List<ObservedDialog>();
        EnumWindows((hwnd, _) =>
        {
            if (!IsWindowVisible(hwnd)) return true;
            GetWindowThreadProcessId(hwnd, out var pid);
            var cls = GetWindowClass(hwnd);
            var title = GetWindowTextString(hwnd);
            var body = CollectChildText(hwnd);

            var isOwnDialog = pid == currentPid && cls == "#32770";
            var isSuspiciousExternal =
                (cls == "#32770" || cls.Contains("Credential", StringComparison.OrdinalIgnoreCase)) &&
                (body.Contains("Recycle Bin", StringComparison.OrdinalIgnoreCase) ||
                 body.Contains("corrupted", StringComparison.OrdinalIgnoreCase) ||
                 body.Contains("administrator permission", StringComparison.OrdinalIgnoreCase) ||
                 title.Contains("User Account Control", StringComparison.OrdinalIgnoreCase) ||
                 title.Contains("Recycle Bin", StringComparison.OrdinalIgnoreCase));

            if (!isOwnDialog && !isSuspiciousExternal)
            {
                return true;
            }

            var procName = string.Empty;
            try
            {
                using var p = Process.GetProcessById((int)pid);
                procName = p.ProcessName;
            }
            catch
            {
            }

            if (isSuspiciousExternal &&
                !procName.Equals("explorer", StringComparison.OrdinalIgnoreCase) &&
                !procName.Equals("consent", StringComparison.OrdinalIgnoreCase) &&
                !procName.Equals("CredentialUIBroker", StringComparison.OrdinalIgnoreCase) &&
                pid != currentPid)
            {
                return true;
            }

            found.Add(new ObservedDialog(procName, (int)pid, cls, title, body));
            if (isOwnDialog)
            {
                // Deterministically cancel our own modal dialog so tests never stall.
                const uint WM_CLOSE = 0x0010;
                PostMessageW(hwnd, WM_CLOSE, IntPtr.Zero, IntPtr.Zero);
            }
            return true;
        }, IntPtr.Zero);
        return found;
    }

    private static string CollectChildText(IntPtr parentHwnd)
    {
        var sb = new StringBuilder();
        EnumChildWindows(parentHwnd, (child, _) =>
        {
            var text = GetWindowTextString(child);
            if (!string.IsNullOrWhiteSpace(text))
            {
                if (sb.Length > 0) sb.Append(" | ");
                sb.Append(text.Trim());
            }
            return true;
        }, IntPtr.Zero);
        return sb.ToString();
    }

    private static string GetWindowClass(IntPtr hwnd)
    {
        var sb = new StringBuilder(128);
        var len = GetClassNameW(hwnd, sb, sb.Capacity);
        return len > 0 ? sb.ToString(0, len) : string.Empty;
    }

    private static string GetWindowTextString(IntPtr hwnd)
    {
        var sb = new StringBuilder(512);
        var len = GetWindowTextW(hwnd, sb, sb.Capacity);
        return len > 0 ? sb.ToString(0, len) : string.Empty;
    }

    private static ComScope<IFileOperation> CreateFileOperation(uint operationFlags, ProgressSink sink)
    {
        var type = Type.GetTypeFromCLSID(ClsidFileOperation)
                   ?? throw new InvalidOperationException("Unable to resolve CLSID_FileOperation.");
        var op = (IFileOperation)(Activator.CreateInstance(type)
                                  ?? throw new InvalidOperationException("Unable to instantiate IFileOperation."));
        var scope = new ComScope<IFileOperation>(op, () => { });
        try
        {
            op.SetOperationFlags(operationFlags);
            var hr = op.Advise(sink, out var cookie);
            if (hr < 0) Marshal.ThrowExceptionForHR(hr);
            return new ComScope<IFileOperation>(op, () =>
            {
                try { op.Unadvise(cookie); } catch { }
            });
        }
        catch
        {
            scope.Dispose();
            throw;
        }
    }

    private static ComScope<IShellItem> CreateShellItem(string path)
    {
        var iid = typeof(IShellItem).GUID;
        var hr = SHCreateItemFromParsingName(path, IntPtr.Zero, ref iid, out var item);
        if (hr < 0 || item is null)
        {
            throw new COMException($"SHCreateItemFromParsingName failed for '{path}': 0x{hr:X8}", hr);
        }
        return new ComScope<IShellItem>(item);
    }

    private static ComScope<IShellItemArray> CreateShellItemArray(IReadOnlyList<string> paths)
    {
        var pidls = new IntPtr[paths.Count];
        try
        {
            for (var i = 0; i < paths.Count; i++)
            {
                using var item = CreateShellItem(paths[i]);
                var hrIdl = SHGetIDListFromObject(item.Instance, out pidls[i]);
                if (hrIdl < 0 || pidls[i] == IntPtr.Zero)
                {
                    throw new COMException($"SHGetIDListFromObject failed for '{paths[i]}': 0x{hrIdl:X8}", hrIdl);
                }
            }

            var hr = SHCreateShellItemArrayFromIDLists((uint)pidls.Length, pidls, out var array);
            if (hr < 0 || array is null)
            {
                throw new COMException($"SHCreateShellItemArrayFromIDLists failed: 0x{hr:X8}", hr);
            }
            return new ComScope<IShellItemArray>(array);
        }
        finally
        {
            foreach (var pidl in pidls)
            {
                if (pidl != IntPtr.Zero) CoTaskMemFree(pidl);
            }
        }
    }

    private static string? GetDisplayNameSafe(IShellItem? item, SIGDN sigdn = SIGDN.SIGDN_FILESYSPATH)
    {
        if (item is null) return null;
        try
        {
            var hr = item.GetDisplayName(sigdn, out var ptr);
            if (hr < 0 || ptr == IntPtr.Zero) return null;
            try
            {
                return Marshal.PtrToStringUni(ptr);
            }
            finally
            {
                CoTaskMemFree(ptr);
            }
        }
        catch
        {
            return null;
        }
    }

    private static string NormalizeDriveRoot(string driveRoot)
    {
        var trimmed = driveRoot.Trim();
        if (trimmed.Length >= 2 && trimmed[1] == ':')
        {
            return $"{char.ToUpperInvariant(trimmed[0])}:\\";
        }
        return trimmed;
    }

    private sealed class ComScope<T>(T instance, Action? onDispose = null) : IDisposable where T : class
    {
        public T Instance { get; } = instance;
        public void Dispose()
        {
            try { onDispose?.Invoke(); } catch { }
            try { if (Marshal.IsComObject(Instance)) Marshal.FinalReleaseComObject(Instance); } catch { }
        }
    }

    [ComVisible(true)]
    private sealed class ProgressSink : IFileOperationProgressSink
    {
        public List<ItemCallbackOutcome> Outcomes { get; } = [];
        public int? FinishHResult { get; private set; }

        public int StartOperations() => 0;
        public int FinishOperations(int hrResult) { FinishHResult = hrResult; return 0; }
        public int PreRenameItem(uint dwFlags, IShellItem psiItem, string? pszNewName) => 0;

        public int PostRenameItem(uint dwFlags, IShellItem psiItem, string pszNewName, int hrRename, IShellItem? psiNewlyCreated)
        {
            Outcomes.Add(new("Rename", GetDisplayNameSafe(psiItem), null, pszNewName, hrRename, GetDisplayNameSafe(psiNewlyCreated)));
            return 0;
        }

        public int PreMoveItem(uint dwFlags, IShellItem psiItem, IShellItem psiDestinationFolder, string? pszNewName) => 0;

        public int PostMoveItem(uint dwFlags, IShellItem psiItem, IShellItem psiDestinationFolder, string? pszNewName, int hrMove, IShellItem? psiNewlyCreated)
        {
            Outcomes.Add(new("Move", GetDisplayNameSafe(psiItem), GetDisplayNameSafe(psiDestinationFolder), pszNewName, hrMove, GetDisplayNameSafe(psiNewlyCreated)));
            return 0;
        }

        public int PreCopyItem(uint dwFlags, IShellItem psiItem, IShellItem psiDestinationFolder, string? pszNewName) => 0;

        public int PostCopyItem(uint dwFlags, IShellItem psiItem, IShellItem psiDestinationFolder, string? pszNewName, int hrCopy, IShellItem? psiNewlyCreated)
        {
            Outcomes.Add(new("Copy", GetDisplayNameSafe(psiItem), GetDisplayNameSafe(psiDestinationFolder), pszNewName, hrCopy, GetDisplayNameSafe(psiNewlyCreated)));
            return 0;
        }

        public int PreDeleteItem(uint dwFlags, IShellItem psiItem) => 0;

        public int PostDeleteItem(uint dwFlags, IShellItem psiItem, int hrDelete, IShellItem? psiNewlyCreated)
        {
            Outcomes.Add(new("Delete", GetDisplayNameSafe(psiItem), null, null, hrDelete, GetDisplayNameSafe(psiNewlyCreated, SIGDN.SIGDN_DESKTOPABSOLUTEPARSING)));
            return 0;
        }

        public int PreNewItem(uint dwFlags, IShellItem psiDestinationFolder, string? pszNewName) => 0;

        public int PostNewItem(uint dwFlags, IShellItem psiDestinationFolder, string? pszNewName, string? pszTemplateName, uint dwFileAttributes, int hrNew, IShellItem? psiNewItem)
        {
            Outcomes.Add(new("New", GetDisplayNameSafe(psiDestinationFolder), GetDisplayNameSafe(psiDestinationFolder), pszNewName, hrNew, GetDisplayNameSafe(psiNewItem)));
            return 0;
        }

        public int UpdateProgress(uint iWorkTotal, uint iWorkSoFar) => 0;
        public int ResetTimer() => 0;
        public int PauseTimer() => 0;
        public int ResumeTimer() => 0;
    }

    private enum SIGDN : uint
    {
        SIGDN_NORMALDISPLAY = 0x00000000,
        SIGDN_FILESYSPATH = 0x80058000,
        SIGDN_DESKTOPABSOLUTEPARSING = 0x80028000,
    }

    [ComImport, Guid("43826d1e-e718-42ee-bc55-a1e261c37bfe"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IShellItem
    {
        [PreserveSig] int BindToHandler(IntPtr pbc, ref Guid bhid, ref Guid riid, out IntPtr ppv);
        [PreserveSig] int GetParent(out IShellItem ppsi);
        [PreserveSig] int GetDisplayName(SIGDN sigdnName, out IntPtr ppszName);
        [PreserveSig] int GetAttributes(uint sfgaoMask, out uint psfgaoAttribs);
        [PreserveSig] int Compare(IShellItem psi, uint hint, out int piOrder);
    }

    [ComImport, Guid("b63ea76d-1f85-456f-a19c-48159efa858b"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IShellItemArray
    {
        [PreserveSig] int BindToHandler(IntPtr pbc, ref Guid bhid, ref Guid riid, out IntPtr ppvOut);
        [PreserveSig] int GetPropertyStore(int flags, ref Guid riid, out IntPtr ppv);
        [PreserveSig] int GetPropertyDescriptionList(IntPtr keyType, ref Guid riid, out IntPtr ppv);
        [PreserveSig] int GetAttributes(int attribFlags, uint sfgaoMask, out uint psfgaoAttribs);
        [PreserveSig] int GetCount(out uint pdwNumItems);
        [PreserveSig] int GetItemAt(uint dwIndex, out IShellItem ppsi);
        [PreserveSig] int EnumItems(out IntPtr ppenumShellItems);
    }

    [ComImport, Guid("70629033-e363-4a28-a567-0db78006e6d7"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IEnumShellItems
    {
        [PreserveSig] int Next(uint celt, [MarshalAs(UnmanagedType.Interface)] out IShellItem rgelt, out uint pceltFetched);
        [PreserveSig] int Skip(uint celt);
        [PreserveSig] int Reset();
        [PreserveSig] int Clone(out IEnumShellItems ppenum);
    }

    [ComImport, Guid("000214e4-0000-0000-c000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IContextMenu
    {
        [PreserveSig] int QueryContextMenu(IntPtr hmenu, uint indexMenu, uint idCmdFirst, uint idCmdLast, uint uFlags);
        [PreserveSig] int InvokeCommand(ref CMINVOKECOMMANDINFOEX pici);
        [PreserveSig] int GetCommandString(UIntPtr idCmd, uint uType, IntPtr pReserved, IntPtr pszName, uint cchMax);
    }

    [ComImport, Guid("04b0f1a7-9490-44bc-96e1-4296a31252e2"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IFileOperationProgressSink
    {
        [PreserveSig] int StartOperations();
        [PreserveSig] int FinishOperations(int hrResult);
        [PreserveSig] int PreRenameItem(uint dwFlags, IShellItem psiItem, [MarshalAs(UnmanagedType.LPWStr)] string? pszNewName);
        [PreserveSig] int PostRenameItem(uint dwFlags, IShellItem psiItem, [MarshalAs(UnmanagedType.LPWStr)] string pszNewName, int hrRename, IShellItem? psiNewlyCreated);
        [PreserveSig] int PreMoveItem(uint dwFlags, IShellItem psiItem, IShellItem psiDestinationFolder, [MarshalAs(UnmanagedType.LPWStr)] string? pszNewName);
        [PreserveSig] int PostMoveItem(uint dwFlags, IShellItem psiItem, IShellItem psiDestinationFolder, [MarshalAs(UnmanagedType.LPWStr)] string? pszNewName, int hrMove, IShellItem? psiNewlyCreated);
        [PreserveSig] int PreCopyItem(uint dwFlags, IShellItem psiItem, IShellItem psiDestinationFolder, [MarshalAs(UnmanagedType.LPWStr)] string? pszNewName);
        [PreserveSig] int PostCopyItem(uint dwFlags, IShellItem psiItem, IShellItem psiDestinationFolder, [MarshalAs(UnmanagedType.LPWStr)] string? pszNewName, int hrCopy, IShellItem? psiNewlyCreated);
        [PreserveSig] int PreDeleteItem(uint dwFlags, IShellItem psiItem);
        [PreserveSig] int PostDeleteItem(uint dwFlags, IShellItem psiItem, int hrDelete, IShellItem? psiNewlyCreated);
        [PreserveSig] int PreNewItem(uint dwFlags, IShellItem psiDestinationFolder, [MarshalAs(UnmanagedType.LPWStr)] string? pszNewName);
        [PreserveSig] int PostNewItem(uint dwFlags, IShellItem psiDestinationFolder, [MarshalAs(UnmanagedType.LPWStr)] string? pszNewName, [MarshalAs(UnmanagedType.LPWStr)] string? pszTemplateName, uint dwFileAttributes, int hrNew, IShellItem? psiNewItem);
        [PreserveSig] int UpdateProgress(uint iWorkTotal, uint iWorkSoFar);
        [PreserveSig] int ResetTimer();
        [PreserveSig] int PauseTimer();
        [PreserveSig] int ResumeTimer();
    }

    [ComImport, Guid("947aab5f-0a5c-4c13-b4d6-4bf7836fc9f8"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IFileOperation
    {
        [PreserveSig] int Advise(IFileOperationProgressSink pfops, out uint pdwCookie);
        [PreserveSig] int Unadvise(uint dwCookie);
        [PreserveSig] int SetOperationFlags(uint dwOperationFlags);
        [PreserveSig] int SetProgressMessage([MarshalAs(UnmanagedType.LPWStr)] string pszMessage);
        [PreserveSig] int SetProgressDialog(IntPtr popd);
        [PreserveSig] int SetProperties(IntPtr pproparray);
        [PreserveSig] int SetOwnerWindow(IntPtr hwndOwner);
        [PreserveSig] int ApplyPropertiesToItem(IShellItem psiItem);
        [PreserveSig] int ApplyPropertiesToItems([MarshalAs(UnmanagedType.IUnknown)] object punkItems);
        [PreserveSig] int RenameItem(IShellItem psiItem, [MarshalAs(UnmanagedType.LPWStr)] string pszNewName, IFileOperationProgressSink? pfopsItem);
        [PreserveSig] int RenameItems([MarshalAs(UnmanagedType.IUnknown)] object punkItems, [MarshalAs(UnmanagedType.LPWStr)] string pszNewName);
        [PreserveSig] int MoveItem(IShellItem psiItem, IShellItem psiDestinationFolder, [MarshalAs(UnmanagedType.LPWStr)] string? pszNewName, IFileOperationProgressSink? pfopsItem);
        [PreserveSig] int MoveItems([MarshalAs(UnmanagedType.IUnknown)] object punkItems, IShellItem psiDestinationFolder);
        [PreserveSig] int CopyItem(IShellItem psiItem, IShellItem psiDestinationFolder, [MarshalAs(UnmanagedType.LPWStr)] string? pszCopyName, IFileOperationProgressSink? pfopsItem);
        [PreserveSig] int CopyItems([MarshalAs(UnmanagedType.IUnknown)] object punkItems, IShellItem psiDestinationFolder);
        [PreserveSig] int DeleteItem(IShellItem psiItem, IFileOperationProgressSink? pfopsItem);
        [PreserveSig] int DeleteItems([MarshalAs(UnmanagedType.IUnknown)] object punkItems);
        [PreserveSig] int NewItem(IShellItem psiDestinationFolder, uint dwFileAttributes, [MarshalAs(UnmanagedType.LPWStr)] string pszName, [MarshalAs(UnmanagedType.LPWStr)] string? pszTemplateName, IFileOperationProgressSink? pfopsItem);
        [PreserveSig] int PerformOperations();
        [PreserveSig] int GetAnyOperationsAborted([MarshalAs(UnmanagedType.Bool)] out bool pfAnyOperationsAborted);
    }

    [StructLayout(LayoutKind.Sequential, Pack = 8)]
    private struct SHQUERYRBINFO
    {
        public int cbSize;
        public long i64Size;
        public long i64NumItems;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CMINVOKECOMMANDINFOEX
    {
        public int cbSize;
        public uint fMask;
        public IntPtr hwnd;
        public IntPtr lpVerb;
        public IntPtr lpParameters;
        public IntPtr lpDirectory;
        public int nShow;
        public uint dwHotKey;
        public IntPtr hIcon;
        public IntPtr lpTitle;
        public IntPtr lpVerbW;
        public IntPtr lpParametersW;
        public IntPtr lpDirectoryW;
        public IntPtr lpTitleW;
        public int ptInvokeX;
        public int ptInvokeY;
    }

    private delegate bool EnumWindowsProc(IntPtr hwnd, IntPtr lParam);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, PreserveSig = true)]
    private static extern int SHCreateItemFromParsingName(
        [MarshalAs(UnmanagedType.LPWStr)] string pszPath,
        IntPtr pbc,
        ref Guid riid,
        [MarshalAs(UnmanagedType.Interface)] out IShellItem ppv);

    [DllImport("shell32.dll", PreserveSig = true)]
    private static extern int SHGetIDListFromObject([MarshalAs(UnmanagedType.IUnknown)] object punk, out IntPtr ppidl);

    [DllImport("shell32.dll", PreserveSig = true)]
    private static extern int SHCreateShellItemArrayFromIDLists(
        uint cidl,
        [MarshalAs(UnmanagedType.LPArray, SizeParamIndex = 0)] IntPtr[] rgpidl,
        [MarshalAs(UnmanagedType.Interface)] out IShellItemArray ppsiItemArray);

    [DllImport("shell32.dll", PreserveSig = true)]
    private static extern int SHGetKnownFolderItem(
        ref Guid rfid,
        uint flags,
        IntPtr hToken,
        ref Guid riid,
        [MarshalAs(UnmanagedType.Interface)] out IShellItem ppv);

    [DllImport("shell32.dll", EntryPoint = "SHQueryRecycleBinW", CharSet = CharSet.Unicode, PreserveSig = true)]
    private static extern int SHQueryRecycleBinW(
        [MarshalAs(UnmanagedType.LPWStr)] string pszRootPath,
        ref SHQUERYRBINFO pSHQueryRBInfo);

    [DllImport("shell32.dll", EntryPoint = "SHEmptyRecycleBinW", CharSet = CharSet.Unicode, PreserveSig = true)]
    private static extern int SHEmptyRecycleBinW(
        IntPtr hwnd,
        [MarshalAs(UnmanagedType.LPWStr)] string pszRootPath,
        uint dwFlags);

    [DllImport("ole32.dll")]
    private static extern void CoTaskMemFree(IntPtr pv);

    [DllImport("user32.dll")]
    private static extern IntPtr CreatePopupMenu();

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyMenu(IntPtr hMenu);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EnumChildWindows(IntPtr hwndParent, EnumWindowsProc lpEnumFunc, IntPtr lParam);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsWindowVisible(IntPtr hwnd);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint lpdwProcessId);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetClassNameW(IntPtr hwnd, StringBuilder lpClassName, int nMaxCount);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetWindowTextW(IntPtr hwnd, StringBuilder lpString, int nMaxCount);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool PostMessageW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);
}
