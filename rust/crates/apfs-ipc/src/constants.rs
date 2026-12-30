//! The fixed names and codes of the control pipe.

/// `ApfsPipeConstants.PipeName`: the production control pipe.
pub const PIPE_NAME: &str = "ApfsAccess.Tray.v1";

/// `PipeSchemaVersions`.
pub mod schema {
    pub const SCHEMA1: i32 = 1;
    pub const SCHEMA2: i32 = 2;
}

/// `ApfsMessageTypes`.
pub mod message_types {
    pub const STATUS_CHANGED: &str = "StatusChanged";
    pub const QUIT_REQUESTED: &str = "QuitRequested";
    pub const SERVICE_STOPPING: &str = "ServiceStopping";
    pub const EJECT_REQUESTED: &str = "EjectRequested";
    pub const REFRESH_REQUESTED: &str = "RefreshRequested";
    pub const INVENTORY_REQUESTED: &str = "InventoryRequested";
    pub const MOUNT_REQUESTED: &str = "MountRequested";
    pub const FIX_REQUESTED: &str = "FixRequested";
    pub const INVENTORY: &str = "Inventory";
    pub const CONTROL_OPERATION_REQUEST: &str = "ControlOperationRequest";
    pub const OPERATION_RESULT_QUERY: &str = "OperationResultQuery";
    pub const CANCELLATION_REQUEST: &str = "CancellationRequest";
    pub const OPERATION_RESULT: &str = "OperationResult";
    pub const ACK: &str = "Ack";
    pub const DRIVE_LETTER_PREFERENCE_REQUESTED: &str = "DriveLetterPreferenceRequested";
    /// A `DrivesRequest`, answered by one `DrivesAnswer`.
    pub const DRIVES_REQUESTED: &str = "DrivesRequested";
    pub const DRIVES: &str = "Drives";
    /// An `AppRequest`, answered by one `AppAnswer`.
    pub const APP_REQUESTED: &str = "AppRequested";
    pub const APP: &str = "App";
    pub const PING: &str = "Ping";
    pub const PONG: &str = "Pong";
}

/// `ApfsControlCommands`. `register-fusion` stays a known spelling (so old senders get the same
/// typed refusal), but the Fusion product surface is cut: no Fusion target is ever accepted.
pub mod commands {
    pub const UNKNOWN: &str = "unknown";
    pub const MOUNT: &str = "mount";
    pub const CONTAINER_MOUNT: &str = "container-mount";
    pub const CONTAINER_UNMOUNT: &str = "container-unmount";
    pub const DEVICE_EJECT: &str = "device-eject";
    pub const REGISTER_IMAGE: &str = "register-image";
    pub const UNLOCK: &str = "unlock";
    pub const LOCK: &str = "lock";
    pub const CHANGE_PASSWORD: &str = "change-password";
    pub const FIX: &str = "fix";
    pub const EJECT: &str = "eject";
    pub const QUIT: &str = "quit";
}

/// `ApfsOperationStates`.
pub mod states {
    pub const ACCEPTED: &str = "accepted";
    pub const IN_PROGRESS: &str = "in-progress";
    pub const SUCCEEDED: &str = "succeeded";
    pub const FAILED: &str = "failed";
    pub const CANCELLED: &str = "cancelled";
}

/// `ApfsControlModes`.
pub mod modes {
    pub const READ_ONLY: &str = "read-only";
    pub const READ_WRITE: &str = "read-write";
}

/// `ApfsOperationCodes`.
pub mod codes {
    pub const OPERATION_SUCCEEDED: &str = "ok";
    pub const ALREADY_ACHIEVED: &str = "already-achieved";
    pub const INVALID_ARGUMENTS: &str = "invalid-arguments";
    pub const MISSING_VOLUME: &str = "missing-volume";
    pub const TIMEOUT: &str = "timeout";
    pub const BLOCKED_RECOVERY: &str = "blocked-recovery";
    pub const UNSAFE_OWNERSHIP: &str = "unsafe-ownership";
    pub const OPERATION_FAILED: &str = "operation-failed";
    pub const MALFORMED_MESSAGE: &str = "malformed-message";
    pub const UNSUPPORTED_SCHEMA: &str = "unsupported-schema";
    pub const UNSUPPORTED_MESSAGE_TYPE: &str = "unsupported-message-type";
    pub const INVALID_OPERATION_ID: &str = "invalid-operation-id";
    pub const UNKNOWN_COMMAND: &str = "unknown-command";
    pub const AMBIGUOUS_TARGET: &str = "ambiguous-target";
    pub const ELEVATION_FAILED: &str = "elevation-failed";
    pub const OPERATION_CONFLICT: &str = "operation-conflict";
    pub const OPERATION_IN_PROGRESS: &str = "operation-in-progress";
    pub const OPERATION_CANCELLED: &str = "operation-cancelled";
    pub const NOT_CANCELLABLE: &str = "not-cancellable";
    pub const SERVICE_UNAVAILABLE: &str = "service-unavailable";
}
