using System;
using System.Text.RegularExpressions;

namespace ApfsAccess.Tray;

/// <summary>
/// Formats raw internal exceptions and protocol diagnostics into clear,
/// actionable, consumer-friendly English messages for dialogs and UI footers.
/// </summary>
public static class UserFacingMessageFormatter
{
    public static string Format(Exception ex)
    {
        ArgumentNullException.ThrowIfNull(ex);
        return Format(ex.Message);
    }

    public static string Format(string? rawMessage)
    {
        if (string.IsNullOrWhiteSpace(rawMessage))
        {
            return "An unexpected issue occurred. Please reconnect the drive or restart APFS Access.";
        }

        var trimmed = rawMessage.Trim();

        // 1. Quarantined container or startup exit
        if (trimmed.Contains("quarantined", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("ContainerStartupExit", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("FsHostStartupExit", StringComparison.OrdinalIgnoreCase))
        {
            return "The drive is currently held in safe Read-Only mode to protect your files because the background disk driver encountered an error during startup.\n\n" +
                   "Recommended action:\n" +
                   "• Safely disconnect and reconnect the USB drive, or\n" +
                   "• Restart APFS Access.\n\n" +
                   "Diagnostic details:\n" + ExtractDiagnosticSummary(trimmed);
        }

        // 2. Lingering mount points / in-use files
        if (trimmed.Contains("still present after unmount", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("Not every attempted member detached", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("ContainerMountNamespaceStillPresent", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("LastVolumeMountNamespaceStillPresent", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("MountPointStillVisible", StringComparison.OrdinalIgnoreCase))
        {
            return "The drive could not be unmounted because files or folders on the drive are currently open.\n\n" +
                   "Recommended action:\n" +
                   "• Close any File Explorer windows displaying this drive.\n" +
                   "• Close any running applications or files located on the drive, then try again.\n\n" +
                   "Diagnostic details:\n" + ExtractDiagnosticSummary(trimmed);
        }

        // 3. Unsafe ownership
        if (trimmed.Contains("unsafe-ownership", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("OwnerExitedWithMountNamespace", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("OwnerTerminalProofUnproven", StringComparison.OrdinalIgnoreCase))
        {
            return "The drive is temporarily locked by a background disk process that has not finished yet.\n\n" +
                   "Recommended action:\n" +
                   "• Close any File Explorer windows displaying this drive.\n" +
                   "• Safely disconnect and reconnect your USB drive, or\n" +
                   "• Restart APFS Access.\n\n" +
                   "Diagnostic details:\n" + ExtractDiagnosticSummary(trimmed);
        }

        // 4. Container member detach timeout / drain confirmation lag
        if (trimmed.Contains("ContainerMemberDetachUnproven", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("did not prove the original owner", StringComparison.OrdinalIgnoreCase))
        {
            return "Windows finished removing the drive letter, but the background driver did not confirm clean write-drain status in time, so it paused safely to protect your files.\n\n" +
                   "Recommended action:\n" +
                   "• Wait a few seconds and click Rescan or Mount to reopen the drive.\n" +
                   "• If the drive stays unavailable, safely unplug and reconnect it.\n\n" +
                   "Diagnostic details:\n" + ExtractDiagnosticSummary(trimmed);
        }

        // 5. Device open / busy / USB settle errors
        if (trimmed.Contains("CatalogDeviceOpenFailed", StringComparison.OrdinalIgnoreCase))
        {
            var reasonHint = trimmed.Contains("SharingViolation", StringComparison.OrdinalIgnoreCase)
                ? "Another program (such as antivirus, disk utility, or Windows) temporarily had exclusive access to the drive."
                : trimmed.Contains("AccessDenied", StringComparison.OrdinalIgnoreCase)
                    ? "Windows denied permission to read the raw disk. Make sure APFS Access is running with administrator privileges."
                    : trimmed.Contains("NotReady", StringComparison.OrdinalIgnoreCase) || trimmed.Contains("Busy", StringComparison.OrdinalIgnoreCase)
                        ? "The USB or external drive was still powering on or busy."
                        : "Windows could not open the drive cleanly yet.";
            return $"The APFS drive could not be opened right now. {reasonHint}\n\n" +
                   "Recommended action:\n" +
                   "• Wait a few seconds and click Rescan devices.\n" +
                   "• Close any disk management or backup tools that may be inspecting the drive, or reconnect the USB cable.\n\n" +
                   "Diagnostic details:\n" + ExtractDiagnosticSummary(trimmed);
        }

        // 6. Geometry / unreadable size
        if (trimmed.Contains("CatalogDeviceGeometryFailed", StringComparison.OrdinalIgnoreCase))
        {
            return "Windows could not read the size or layout of this disk yet.\n\n" +
                   "Recommended action:\n" +
                   "• Wait a few seconds for the drive to finish connecting, then click Rescan devices.\n" +
                   "• If the drive still does not appear, reconnect the USB cable or try another USB port.\n\n" +
                   "Diagnostic details:\n" + ExtractDiagnosticSummary(trimmed);
        }

        // 7. Empty or non-APFS media
        if (trimmed.Contains("CatalogNoApfsStores", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("CatalogDeviceEmpty", StringComparison.OrdinalIgnoreCase))
        {
            return "No readable APFS partitions or volumes were found on this drive.\n\n" +
                   "Recommended action:\n" +
                   "• If this USB drive was just plugged in, wait a moment and click Rescan devices.\n" +
                   "• Confirm that the drive is formatted as APFS on a Mac.\n\n" +
                   "Diagnostic details:\n" + ExtractDiagnosticSummary(trimmed);
        }

        // 8. Write gate / Read-only fallback / validation blocks
        if (trimmed.Contains("PhysicalWritePermissionRefused", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("NativeWriteValidation", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("EvidenceInsufficient", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("ReadOnlyFallback", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("WriteGateBlocked", StringComparison.OrdinalIgnoreCase))
        {
            return "APFS Access opened this drive in safe Read-Only mode because full write safety checks could not be confirmed for the current format or state.\n\n" +
                   "Recommended action:\n" +
                   "• You can safely browse and copy files out of the drive in Read-Only mode.\n" +
                   "• If the volume was recently ejected unsafely on macOS or Windows, click Fix or remount after checking it on macOS.\n\n" +
                   "Diagnostic details:\n" + ExtractDiagnosticSummary(trimmed);
        }

        // 9. Raw volume protocol batch failure: vol:apfs-vol:...
        if (trimmed.StartsWith("vol:apfs-vol:", StringComparison.OrdinalIgnoreCase))
        {
            var extracted = ExtractDiagnosticSummary(trimmed);
            return "The requested operation could not be completed for one or more APFS volumes.\n\n" +
                   "Recommended action:\n" +
                   "• Ensure the USB drive is securely connected.\n" +
                   "• Try remounting the drive or restarting APFS Access.\n\n" +
                   "Diagnostic details:\n" + extracted;
        }

        return trimmed;
    }

    public static string FormatShortSummary(string? rawMessage)
    {
        if (string.IsNullOrWhiteSpace(rawMessage))
        {
            return "Operation failed.";
        }

        var trimmed = rawMessage.Trim();

        if (trimmed.Contains("quarantined", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("ContainerStartupExit", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("FsHostStartupExit", StringComparison.OrdinalIgnoreCase))
        {
            return "Drive safely held in Read-Only mode (startup error). Reconnect drive or restart app.";
        }

        if (trimmed.Contains("still present after unmount", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("Not every attempted member detached", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("ContainerMountNamespaceStillPresent", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("LastVolumeMountNamespaceStillPresent", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("MountPointStillVisible", StringComparison.OrdinalIgnoreCase))
        {
            return "Could not unmount: files or folders are currently open in Windows Explorer.";
        }

        if (trimmed.Contains("unsafe-ownership", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("OwnerExitedWithMountNamespace", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("OwnerTerminalProofUnproven", StringComparison.OrdinalIgnoreCase))
        {
            return "Drive is temporarily locked by a background disk process. Reconnect drive or restart app.";
        }

        if (trimmed.Contains("ContainerMemberDetachUnproven", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("did not prove the original owner", StringComparison.OrdinalIgnoreCase))
        {
            return "Drive paused while confirming disconnect. Wait a moment and click Mount or Rescan.";
        }

        if (trimmed.Contains("CatalogDeviceOpenFailed", StringComparison.OrdinalIgnoreCase))
        {
            if (trimmed.Contains("SharingViolation", StringComparison.OrdinalIgnoreCase))
                return "Drive is temporarily in use by another Windows app. Wait a moment and Rescan.";
            if (trimmed.Contains("AccessDenied", StringComparison.OrdinalIgnoreCase))
                return "Administrator permission is needed to open this drive.";
            return "Drive is still initializing or busy. Wait a moment and click Rescan.";
        }

        if (trimmed.Contains("CatalogDeviceGeometryFailed", StringComparison.OrdinalIgnoreCase))
            return "Could not read disk size yet. Wait a moment and click Rescan devices.";

        if (trimmed.Contains("CatalogNoApfsStores", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("CatalogDeviceEmpty", StringComparison.OrdinalIgnoreCase))
            return "No readable APFS volumes found on the drive. Wait a moment or Rescan.";

        if (trimmed.Contains("PhysicalWritePermissionRefused", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("NativeWriteValidation", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("EvidenceInsufficient", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("ReadOnlyFallback", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("WriteGateBlocked", StringComparison.OrdinalIgnoreCase))
            return "Write safeguard active — drive is available in safe Read-Only mode.";

        if (trimmed.StartsWith("vol:apfs-vol:", StringComparison.OrdinalIgnoreCase))
        {
            var match = Regex.Match(trimmed, @"diagnostic:\s*([^)]+)");
            if (match.Success)
            {
                var diag = match.Groups[1].Value.Trim();
                return diag.Length > 80 ? diag.Substring(0, 77) + "..." : diag;
            }
            return "Volume operation failed.";
        }

        return trimmed.Length > 80 ? trimmed.Substring(0, 77) + "..." : trimmed;
    }

    private static string ExtractDiagnosticSummary(string raw)
    {
        var match = Regex.Match(raw, @"diagnostic:\s*([^)]+)");
        if (match.Success)
        {
            var diag = match.Groups[1].Value.Trim();
            return diag.Length > 200 ? diag.Substring(0, 197) + "..." : diag;
        }

        return raw.Length > 200 ? raw.Substring(0, 197) + "..." : raw;
    }
}
