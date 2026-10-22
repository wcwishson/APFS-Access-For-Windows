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
    public void FormatShortSummary_ExtractsCleanFooterText()
    {
        var raw = "vol:apfs-vol:e7111d79c84a4107a1eefd9143c0c220:1024=failed (code: unsafe-ownership, diagnostic: Container owner is quarantined (ContainerStartupExit))";

        var summary = UserFacingMessageFormatter.FormatShortSummary(raw);

        Assert.Contains("Drive safely held in Read-Only mode", summary);
    }
}
