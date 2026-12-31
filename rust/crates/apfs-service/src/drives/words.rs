//! What the refusals of the engine's programs mean for the person at the PC, and what to do next.

const MEANINGS: &[(&[&str], &str)] = &[
    (
        &["DriveInUse", "VolumeInUse", "SharingViolation"],
        "Another program is using this drive. Close files and programs that use it, then try again.",
    ),
    (&["SnapshotIsOpen"], "A snapshot of this drive is open. Close it first, then try again."),
    (&["AccessDenied"], "Windows did not allow access to this drive. Another program may be using it. Close it, then try again."),
    (
        &["ConfirmationExpired", "ConfirmationMismatch", "StaleSource", "DriveChanged", "UnacceptedSourceChanged"],
        "The drive changed in the meantime, so nothing was done. Look at it again, then retry.",
    ),
    (&["DriveMissing", "DriveGone", "SourceMissing"], "The drive is no longer connected. Plug it in again, then retry."),
    (&["OpenFailed"], "The drive could not be opened. Unplug it, plug it in again, then retry."),
    (&["DriveTooSmall"], "The drive is too small. APFS needs at least 512 MB."),
    (&["NameInvalid"], "This name cannot be used. Leave out / \\ : and quotation marks, and shorten it if it is very long."),
    (&["TooManyVolumes"], "That is too many volumes for a drive of this size. Choose fewer."),
    (&["SectorSizeUnsupported"], "This drive divides its space in a way that APFS Access does not support."),
    (&["SpannedVolume"], "A Windows volume on this drive also uses another drive. Remove that volume in Windows first."),
    (&["VolumesUnknown"], "Windows did not say what is stored on this drive. Unplug it, plug it in again, then retry."),
    (
        &["WriteFailed", "FlushFailed", "ReadbackMismatch"],
        "The drive did not keep what was written to it. Check the cable and the connection. If it happens again, the drive is probably failing.",
    ),
    (
        &["ReadFailed", "DriveUnreadable"],
        "A part of the drive could not be read. Check the cable and the connection, and copy important files elsewhere soon.",
    ),
    (&["PhysicalWindowsDisk"], "Windows runs from this disk, so it cannot be changed here."),
    (&["PhysicalPageFileDisk"], "Windows keeps a page file on this disk, so it cannot be changed here."),
    (&["PhysicalProgramDisk"], "APFS Access itself runs from this disk, so it cannot be changed here."),
    (&["PhysicalHostDisksUnknown"], "APFS Access could not find out which disk Windows runs from, so it changes none."),
    (&["PhysicalDiskReadOnly"], "The drive is write protected. Look for a small switch on it, then try again."),
    (&["SerialNumberMissing"], "This drive has no serial number, so APFS Access cannot be sure that it stays the same drive."),
    (&["ConnectionUnsupported"], "Only drives connected directly to this PC can be changed, not network, virtual or pooled disks."),
    (
        &["UnfinishedChanges", "WalDebtOrPins", "WalCompaction", "WalSharing"],
        "Some files saved earlier have not reached the drive yet. Mount its volumes, eject them, then try again.",
    ),
    (&["VolumesTooLarge"], "The volumes cannot get that large. Choose a smaller size."),
    (&["VolumesUnavailable"], "Another program is using this drive. Close files and programs that use it, then try again."),
    (&["VolumesContainerChanged", "VolumesVolumeMissing"], "The drive changed in the meantime, so nothing was done. Look at it again, then retry."),
    (&["SnapshotList", "VolumesUnreadable"], "The snapshots could not be read. Run Check on the drive."),
    (&["SnapshotVolumeMissing", "NotPredeclared"], "This volume is no longer there. Look at the drive again."),
    (&["VolumesPlanFailed"], "APFS Access could not prepare this change safely, so nothing was done. Run Check on the drive."),
    (&["PartitionTable", "VolumeGpt"], "The drive is divided in a way that APFS Access cannot change safely. Nothing was done."),
    (&["FusionNotSupported"], "This drive is half of a Fusion Drive. Only a Mac with both halves can work with it."),
    (&["NotApfs"], "No readable APFS was found on this drive."),
    (&["OutOfMemory", "TooLarge"], "This PC does not have enough free memory for a drive with this many files."),
    (&["QuotaUnsupported"], "The quota size of an encrypted volume cannot be changed here."),
    (&["QuotaChangedMeanwhile"], "The quota size was changed in the meantime. Look at it again, then retry."),
    (&["QuotaUnchanged"], "The volume already has this limit."),
    (&["QuotaBelowUsedSpace"], "The volume already uses more than that. Choose a higher limit, or delete files first."),
    (&["QuotaContainerFull"], "The drive is full. Delete some files, then try again."),
    (&["QuotaNotWritable"], "The volume can only be read at the moment. Mount it with write access first."),
    (
        &["QuotaVolumeClosing", "QuotaNotReady", "QuotaBusy", "OwnerRefused", "ControlEndpoint", "ControlResponse", "ControlChannel"],
        "The volume is busy. Wait a moment, then try again.",
    ),
];

/// `error` is "Code" or "Code: sentence"; without a better text the program's own sentence is used.
pub fn explain(error: &str) -> String {
    let error = error.trim();
    if let Some((_, meaning)) = MEANINGS.iter().find(|(codes, _)| codes.iter().any(|code| error.contains(code))) {
        return meaning.to_string();
    }
    match error.split_once(": ") {
        Some((code, sentence)) if !code.contains(' ') && sentence.contains(' ') => {
            let mut letters = sentence.chars();
            letters.next().into_iter().flat_map(char::to_uppercase).chain(letters).collect()
        }
        _ if error.is_empty() => "Something went wrong. Unplug the drive, plug it in again, then retry.".into(),
        _ => format!("The drive could not be handled ({error}). Unplug it, plug it in again, then retry."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_refusal_becomes_a_sentence() {
        assert!(explain("DriveEraseVolumeInUse: a program is using a volume on this drive.").starts_with("Another program"));
        assert!(explain("VolumePhysicalSerialNumberMissing: x").contains("serial number"));
        assert!(explain("VolumeQuotaBelowUsedSpace").contains("already uses more"));
        assert!(explain("VolumeImageWalDebtOrPins").contains("eject them"));
        assert!(explain("VolumeGptProtectiveMbrRequired").contains("Nothing was done"));
        assert_eq!(explain("DriveEraseNew: this is a new reason."), "This is a new reason.");
        assert!(explain("SomethingNew").contains("(SomethingNew)") && explain(" ").starts_with("Something went wrong"));
    }
}
