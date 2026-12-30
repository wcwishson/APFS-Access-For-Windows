//! Public selectors only. Read-only registration holds a read lease;
//! native admission remains the authority for the encrypted format and key profile.

use crate::error::Result;
use crate::models::MountAccessMode;
use crate::net::{is_control, Guid};
use crate::topology;
use crate::wire::{is_false, selected_contract, to_json};
use serde::{Deserialize, Serialize};

net_enum! {
    pub enum EncryptedVolumeState {
        Locked = 0,
        Unlocking = 1,
        Unlocked = 2,
        Locking = 3,
        Failed = 4,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct EncryptedImageProfile {
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub image_path: String,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub source_id: String,
    #[serde(default)]
    pub store_offset: u64,
    #[serde(default)]
    pub store_size: u64,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub container_uuid: String,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub volume_uuid: String,
    #[serde(default)]
    pub volume_object_id: u64,
    #[serde(default)]
    pub checkpoint_xid: u64,
    #[serde(default)]
    pub container_bag_oid: u64,
    #[serde(default)]
    pub container_bag_xid: u64,
    #[serde(default)]
    pub volume_bag_oid: u64,
    #[serde(default)]
    pub volume_bag_xid: u64,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub user_uuid: String,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub bag_length: String,
    /// `[JsonIgnore(Condition = WhenWritingDefault)]`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub writable: bool,
}

/// `Guid.TryParseExact(s, "D")`, nonzero, and lowercase "D" spelling.
pub(crate) fn canonical_d_uuid(s: &str) -> bool {
    matches!(Guid::try_parse_exact_d(s), Some(id) if !id.is_empty() && id.to_d() == s)
}

impl EncryptedImageProfile {
    /// A volume of a whole drive, `\\.\PhysicalDrive2`, and not of an image file.
    pub fn is_drive(&self) -> bool {
        crate::physical_permissions::normalize_device(Some(&self.image_path)).as_ref() == Some(&self.image_path)
    }

    pub fn access_mode(&self) -> MountAccessMode {
        if self.writable {
            MountAccessMode::ReadWrite
        } else {
            MountAccessMode::ReadOnly
        }
    }

    pub fn is_valid(&self) -> bool {
        // What a drive holds is only ever read.
        if self.is_drive() {
            return !self.writable && self.has_valid_selectors("windows-drive:");
        }
        self.is_file() && self.has_valid_selectors("windows-file:")
    }

    fn is_file(&self) -> bool {
        let p = &self.image_path;
        let units: Vec<u16> = p.encode_utf16().collect();
        if !(units.len() > 3 && units.len() < 1024) {
            return false;
        }
        if !(units[0] < 128 && (units[0] as u8).is_ascii_alphabetic())
            || units[1] != b':' as u16
            || !(units[2] == b'\\' as u16 || units[2] == b'/' as u16)
            || units[2..].contains(&(b':' as u16))
            || p.chars().any(is_control)
        {
            return false;
        }
        crate::net::get_full_path(p).as_deref() == Ok(p.as_str())
    }

    fn has_valid_selectors(&self, reader: &str) -> bool {
        let source = &self.source_id;
        let source_len = crate::net::utf16_len(source);
        let (prefix, suffix) = if self.writable {
            ("image-writer-v1:", format!(":{}:{}", self.store_offset, self.store_size))
        } else {
            (reader, format!(":scope:{}:{}", self.store_offset, self.store_size))
        };
        source_len > 0
            && source_len < 256
            && source.chars().all(|c| (' '..='~').contains(&c))
            && source.starts_with(prefix)
            && source.ends_with(&suffix)
            && canonical_d_uuid(&self.container_uuid)
            && canonical_d_uuid(&self.volume_uuid)
            && canonical_d_uuid(&self.user_uuid)
            && self.volume_object_id > 0
            && self.store_size > 0
            && self.store_offset <= i64::MAX as u64
            && self.store_size <= i64::MAX as u64 - self.store_offset
            && self.checkpoint_xid > 0
            && self.container_bag_xid > 0
            && self.volume_bag_xid > 0
            && matches!(self.bag_length.as_str(), "includes-header" | "entries-only")
    }

    /// `VolumeId` (throws FormatException in 1.0.7 for a malformed ContainerUuid).
    pub fn volume_id(&self) -> Result<String> {
        let guid = Guid::parse(&self.container_uuid)?;
        topology::build_volume_id(&guid.to_n(), self.volume_object_id)
    }

    /// `Contract`: `selected-v1:` + SHA-256 of the default JSON (read-only members ignored).
    pub fn contract(&self) -> String {
        selected_contract(&to_json(self))
    }

    pub fn host_arguments(&self) -> Result<Vec<String>> {
        let n = |s: &str| Guid::parse(s).map(|g| g.to_n());
        Ok(vec![
            "--encrypted-image".into(),
            "--encrypted-source-id".into(),
            self.source_id.clone(),
            "--container-id".into(),
            n(&self.container_uuid)?,
            "--volume-oid".into(),
            self.volume_object_id.to_string(),
            "--encrypted-store-size".into(),
            self.store_size.to_string(),
            "--encrypted-volume-uuid".into(),
            n(&self.volume_uuid)?,
            "--encrypted-user-uuid".into(),
            n(&self.user_uuid)?,
            "--encrypted-checkpoint-xid".into(),
            self.checkpoint_xid.to_string(),
            "--encrypted-container-bag-oid".into(),
            self.container_bag_oid.to_string(),
            "--encrypted-container-bag-xid".into(),
            self.container_bag_xid.to_string(),
            "--encrypted-volume-bag-oid".into(),
            self.volume_bag_oid.to_string(),
            "--encrypted-volume-bag-xid".into(),
            self.volume_bag_xid.to_string(),
            "--encrypted-bag-length".into(),
            self.bag_length.clone(),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_volume_of_a_drive_can_only_be_read() {
        let uuid = |n: u8| format!("{n}1111111-1111-4111-8111-111111111111");
        let drive = EncryptedImageProfile {
            image_path: r"\\.\PhysicalDrive12".into(),
            source_id: "windows-drive:12:scope:1049088:1048576".into(),
            store_offset: 1_049_088,
            store_size: 1 << 20,
            container_uuid: uuid(1),
            volume_uuid: uuid(2),
            user_uuid: uuid(3),
            volume_object_id: 1026,
            checkpoint_xid: 7,
            bag_length: "entries-only".into(),
            writable: false,
            container_bag_oid: 5,
            container_bag_xid: 6,
            volume_bag_oid: 8,
            volume_bag_xid: 6,
        };
        assert!(drive.is_drive() && drive.is_valid());
        let source_id = "image-writer-v1:1:2:3:1049088:1048576".to_string();
        assert!(!EncryptedImageProfile { writable: true, source_id, ..drive.clone() }.is_valid());
        for path in [r"\\.\PhysicalDrive", r"\\.\PhysicalDrive1x", r"\\.\C:", r"D:\drive.img"] {
            assert!(!EncryptedImageProfile { image_path: path.into(), ..drive.clone() }.is_valid(), "{path}");
        }
        let file = EncryptedImageProfile { image_path: r"D:\drive.img".into(), source_id: "windows-file:1:scope:1049088:1048576".into(), ..drive.clone() };
        assert!(file.is_valid() && !file.is_drive());
        assert!(!EncryptedImageProfile { image_path: drive.image_path, ..file }.is_valid());
    }
}
