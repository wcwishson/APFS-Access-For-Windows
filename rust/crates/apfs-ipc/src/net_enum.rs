//! An enum member as System.Text.Json reads it without a string converter: any Int32 is
//! accepted, including values the enum does not define (1.0.7 enums are open). The pipe records
//! declared in ApfsAccess.Ipc use this so an undefined value reaches validation exactly as it
//! does in 1.0.7; [`NetEnum::get`] returns the defined member, if any. The type lives in apfs-model
//! (Core records such as the key-management request need it too); every `net_enum!` Core enum
//! implements [`NetEnumType`].

pub use apfs_model::open_enum::{NetEnum, NetEnumType};
