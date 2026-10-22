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
            trimmed.Contains("ContainerMountNamespaceStillPresent", StringComparison.OrdinalIgnoreCase))
        {
            return "The drive could not be unmounted because files or folders on the drive are currently open.\n\n" +
                   "Recommended action:\n" +
                   "• Close any File Explorer windows displaying this drive.\n" +
                   "• Close any running applications or files located on the drive, then try again.\n\n" +
                   "Diagnostic details:\n" + ExtractDiagnosticSummary(trimmed);
        }

        // 3. Unsafe ownership
        if (trimmed.Contains("unsafe-ownership", StringComparison.OrdinalIgnoreCase))
        {
            return "The drive is temporarily locked by a background disk process that has not finished yet.\n\n" +
                   "Recommended action:\n" +
                   "• Safely disconnect and reconnect your USB drive, or\n" +
                   "• Restart APFS Access.\n\n" +
                   "Diagnostic details:\n" + ExtractDiagnosticSummary(trimmed);
        }

        // 4. Raw volume protocol batch failure: vol:apfs-vol:...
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
            trimmed.Contains("ContainerStartupExit", StringComparison.OrdinalIgnoreCase))
        {
            return "Drive safely held in Read-Only mode (startup error). Reconnect drive or restart app.";
        }

        if (trimmed.Contains("still present after unmount", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("Not every attempted member detached", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("ContainerMountNamespaceStillPresent", StringComparison.OrdinalIgnoreCase))
        {
            return "Could not unmount: files or folders are currently open in Windows Explorer.";
        }

        if (trimmed.Contains("unsafe-ownership", StringComparison.OrdinalIgnoreCase))
        {
            return "Drive is temporarily locked by a background disk process. Reconnect drive or restart app.";
        }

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
