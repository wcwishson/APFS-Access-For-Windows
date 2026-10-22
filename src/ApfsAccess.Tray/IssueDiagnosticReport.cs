using System.Security.Principal;
using System.Text;
using System.Text.Json;
using ApfsAccess.Core;
using ApfsAccess.Ipc;

namespace ApfsAccess.Tray;

/// <summary>
/// Generates clean, structured, and comprehensive diagnostic reports formatted in GitHub Markdown,
/// allowing non-technical users to provide actionable issue details with a single click.
/// </summary>
public static class IssueDiagnosticReport
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true
    };

    public static string Generate(StatusChangedPayload? status, ApfsTopologySnapshot? topology = null, string? selectedVolumeId = null)
    {
        var sb = new StringBuilder();

        sb.AppendLine("### Environment");
        sb.AppendLine($"- **APFS Access Version**: 1.0.7");
        sb.AppendLine($"- **OS**: {Environment.OSVersion} ({(Environment.Is64BitOperatingSystem ? "64-bit" : "32-bit")})");
        sb.AppendLine($"- **Process**: PID {Environment.ProcessId} (Elevated: {IsProcessElevated()})");
        sb.AppendLine($"- **Service State**: {status?.State.ToString() ?? "Disconnected / Unknown"}");
        sb.AppendLine($"- **Report Generated (UTC)**: {DateTime.UtcNow:u}");
        sb.AppendLine();

        sb.AppendLine("### Connected Devices & APFS Volumes");
        if (status?.ConnectedInventory is { Count: > 0 } devices)
        {
            foreach (var dev in devices)
            {
                var devSize = dev.Topology?.Snapshot.Disks.FirstOrDefault() is { } disk ? DriveDashboardPresenter.FormatByteSize(disk.SizeBytes) : "Unknown size";
                sb.AppendLine($"- **Device `{dev.Device.DeviceId}`** ({dev.Device.DisplayName}, {devSize}):");

                if (dev.Volumes is { Count: > 0 } vols)
                {
                    foreach (var v in vols)
                    {
                        var isSelected = !string.IsNullOrEmpty(selectedVolumeId) &&
                            (string.Equals(v.VolumeId, selectedVolumeId, StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(v.VolumeName, selectedVolumeId, StringComparison.OrdinalIgnoreCase));
                        var marker = isSelected ? " [Selected]" : string.Empty;
                        var activeMount = status?.MountedVolumes?.FirstOrDefault(m => string.Equals(m.VolumeId, v.VolumeId, StringComparison.OrdinalIgnoreCase));
                        var mountPoint = activeMount is not null ? $"`{activeMount.MountPoint}`" : "Not mounted";
                        var rwCapability = v.SupportsReadWrite ? "Read-Write capable" : "Read-Only";
                        var enc = v.IsEncrypted ? "Encrypted" : "Unencrypted";

                        sb.AppendLine($"  - Volume **{v.VolumeName}** ({mountPoint}){marker}:");
                        sb.AppendLine($"    - Mode: {rwCapability} | Encryption: {enc}");
                        sb.AppendLine($"    - ID: `{v.VolumeId}`");

                        if (!string.IsNullOrWhiteSpace(v.NativeWriteAdmissionBlockReason))
                        {
                            sb.AppendLine($"    - Admission Block: `{v.NativeWriteAdmissionBlockReason}`");
                        }
                        if (v.WriteUnsupportedFeatures is { Count: > 0 } unsupp)
                        {
                            sb.AppendLine($"    - Unsupported Features: {string.Join(", ", unsupp)}");
                        }
                        if (v.WriteIncompatibilities is { Count: > 0 } incomp)
                        {
                            sb.AppendLine($"    - Incompatibilities: {string.Join(", ", incomp)}");
                        }
                    }
                }
                else
                {
                    sb.AppendLine("  - (No recognized APFS volumes on this device)");
                }
            }
        }
        else
        {
            sb.AppendLine("- No physical devices currently recognized in inventory.");
        }
        sb.AppendLine();

        sb.AppendLine("### Active Mounts");
        if (status?.MountedVolumes is { Count: > 0 } mounts)
        {
            foreach (var m in mounts)
            {
                sb.AppendLine($"- **Mount `{m.MountPoint}`** ({m.VolumeName}):");
                sb.AppendLine($"  - Access Mode: `{m.AccessMode}` (State: `{m.State}`, WriteEnabled: {m.WriteEnabled})");
                sb.AppendLine($"  - Engine / Backend: `{m.WriteBackend}` | Commit Model: `{m.CommitModel}`");
                sb.AppendLine($"  - Readiness: `{m.NativeWriteReadiness}` | Safety: `{m.NativeWriteSafetyState}`");
                sb.AppendLine($"  - Validation State: `{m.NativeWriteValidationState}`");
                sb.AppendLine($"  - Recovery Active: {m.RecoveryActive} (Reason: `{m.RecoveryReason ?? "none"}`)");
                sb.AppendLine($"  - Host PID: {m.HostProcessId} | Dirty Transactions: {m.DirtyTransactionCount}");

                if (m.NativeWriteDiagnostics is { Count: > 0 } diags)
                {
                    sb.AppendLine($"  - Diagnostics: {string.Join("; ", diags.Select(d => $"{d.Code}: {d.Message}"))}");
                }
            }
        }
        else
        {
            sb.AppendLine("- No active APFS mounts.");
        }
        sb.AppendLine();

        if (topology is not null)
        {
            sb.AppendLine("### APFS Container Topology");
            foreach (var c in topology.Containers)
            {
                var sharedTotal = c.SharedSpace is { } s ? DriveDashboardPresenter.FormatSpaceBytes(s.Total.Bytes) : "unknown";
                var sharedFree = c.SharedSpace is { } sf ? DriveDashboardPresenter.FormatSpaceBytes(sf.Free.Bytes) : "unknown";
                sb.AppendLine($"- Container `{c.Uuid}` (Checkpoint XID: {c.CheckpointXid}): Total {sharedTotal}, Free {sharedFree}");
                foreach (var v in topology.Volumes.Where(vol => vol.ContainerId == c.Id))
                {
                    sb.AppendLine($"  - Volume `{v.Name}` (UUID: `{v.Uuid}`, OID: {v.ObjectId}, Roles: [{string.Join(", ", v.Roles)}], Case: {v.CaseMode})");
                }
            }
            sb.AppendLine();
        }

        if (status?.Warnings is { Count: > 0 } warnings)
        {
            sb.AppendLine("### Warnings");
            foreach (var w in warnings)
            {
                sb.AppendLine($"- {w}");
            }
            sb.AppendLine();
        }

        if (!string.IsNullOrWhiteSpace(status?.LastError))
        {
            sb.AppendLine("### Last Error");
            sb.AppendLine($"- `{status.LastError}`");
            sb.AppendLine();
        }

        // Tail of tray diagnostics log
        try
        {
            var logPath = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "ApfsAccess",
                "tray-diagnostics.log");
            if (File.Exists(logPath))
            {
                var lines = File.ReadAllLines(logPath);
                var tail = lines.TakeLast(30).ToArray();
                if (tail.Length > 0)
                {
                    sb.AppendLine("<details>");
                    sb.AppendLine("<summary>Recent Tray Diagnostics Log (Last 30 lines)</summary>");
                    sb.AppendLine();
                    sb.AppendLine("```log");
                    foreach (var line in tail)
                    {
                        sb.AppendLine(line);
                    }
                    sb.AppendLine("```");
                    sb.AppendLine("</details>");
                    sb.AppendLine();
                }
            }
        }
        catch
        {
            // Diagnostics collection must never throw
        }

        if (status is not null)
        {
            sb.AppendLine("<details>");
            sb.AppendLine("<summary>Full Raw Status JSON</summary>");
            sb.AppendLine();
            sb.AppendLine("```json");
            sb.AppendLine(JsonSerializer.Serialize(status, JsonOptions));
            sb.AppendLine("```");
            sb.AppendLine("</details>");
        }

        return sb.ToString();
    }

    private static bool IsProcessElevated()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }
}
