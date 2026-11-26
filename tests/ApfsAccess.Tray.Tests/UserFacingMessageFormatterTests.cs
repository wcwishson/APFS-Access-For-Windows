using System;
using Xunit;

namespace ApfsAccess.Tray.Tests;

public sealed class UserFacingMessageFormatterTests
{
    [Fact]
    public void Format_QuarantinedMessage_ProducesClearLegibleEnglish()
    {
        var raw = "vol:apfs-vol:e7111d79c84a4107a1eefd9143c0c220:1024=failed (code: unsafe-ownership, diagnostic: Container owner is quarantined (ContainerStartupExit); reservations remain until its process and every mount namespace are gone... 2 member(s) are still present after unmount. Not every attempted member detached quiesced.)";

        var formatted = UserFacingMessageFormatter.Format(raw);

        Assert.Contains("held in safe Read-Only mode to protect your files", formatted);
        Assert.Contains("Recommended action:", formatted);
        Assert.Contains("Safely disconnect and reconnect the USB drive", formatted);
        Assert.Contains("Restart APFS Access", formatted);
        Assert.Contains("Diagnostic details:", formatted);
    }

    [Fact]
    public void Format_LingeringMountMessage_ExplainsExplorerFilesOpen()
    {
        var raw = "2 member(s) are still present after unmount. Not every attempted member detached quiesced.";

        var formatted = UserFacingMessageFormatter.Format(raw);

        Assert.Contains("could not be unmounted because files or folders on the drive are currently open", formatted);
        Assert.Contains("Close any File Explorer windows", formatted);
    }

    [Fact]
    public void Format_UnsafeOwnership_ExplainsLockedState()
    {
        var raw = "vol:test=failed (code: unsafe-ownership)";

        var formatted = UserFacingMessageFormatter.Format(raw);

        Assert.Contains("temporarily locked by a background disk process", formatted);
    }

    [Fact]
    public void Format_DiscoveryAndDetachErrors_ReturnEverydayPlainEnglish()
    {
        Assert.Contains("exclusive access",
            UserFacingMessageFormatter.Format("ApfsObserver.exe failed with exit code 2 for '\\\\.\\PhysicalDrive2': error: device catalog failed: CatalogDeviceOpenFailed:Win32=32:SharingViolation"));
        Assert.Contains("background driver did not confirm clean write-drain status",
            UserFacingMessageFormatter.Format("FsHost detach status did not prove the original owner, exact target, and cleared durability for 'F:\\'; Detach:ContainerMemberDetachUnproven"));
        Assert.Contains("size or layout",
            UserFacingMessageFormatter.Format("error: device catalog failed: CatalogDeviceGeometryFailed:Win32=21:NotReady"));
        Assert.Contains("Read-Only mode",
            UserFacingMessageFormatter.Format("ValidationHardwarePilotEvidenceInsufficient: Hardware pilot checks incomplete"));

        Assert.Contains("in use by another Windows app",
            UserFacingMessageFormatter.FormatShortSummary("CatalogDeviceOpenFailed:Win32=32:SharingViolation"));
        Assert.Contains("Mount or Rescan",
            UserFacingMessageFormatter.FormatShortSummary("Detach:ContainerMemberDetachUnproven"));
        Assert.Contains("Read-Only mode",
            UserFacingMessageFormatter.FormatShortSummary("ValidationEvidenceInsufficient"));
    }

    [Fact]
    public void FormatShortSummary_ExtractsCleanFooterText()
    {
        var raw = "vol:apfs-vol:e7111d79c84a4107a1eefd9143c0c220:1024=failed (code: unsafe-ownership, diagnostic: Container owner is quarantined (ContainerStartupExit))";

        var summary = UserFacingMessageFormatter.FormatShortSummary(raw);

        Assert.Contains("Drive safely held in Read-Only mode", summary);
    }
}
