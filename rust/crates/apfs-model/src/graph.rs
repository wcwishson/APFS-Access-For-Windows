//! Structural validation of one topology snapshot.

use crate::net::{is_null_or_white_space, utf16_len, Guid};
use crate::topology::{ApfsStoreRecord, ApfsTopologySnapshot};
use std::collections::{HashMap, HashSet};

pub const LIMIT: usize = 4096;

#[derive(Clone, Debug, Default)]
pub struct TopologyGraphIndex {
    pub stores: HashMap<String, ApfsStoreRecord>,
    pub complete: bool,
}

/// `TopologyGraphIndex.Text`: nonblank and at most 4096 UTF-16 units.
pub fn text(value: Option<&str>) -> bool {
    !is_null_or_white_space(value) && utf16_len(value.unwrap_or_default()) <= 4096
}

const PREFIXES: [&str; 6] = ["apfs-disk:", "apfs-part:", "apfs-store:", "apfs-container:", "apfs-vol:", "apfs-group:"];

struct Builder {
    ids: HashMap<String, usize>,
    complete: bool,
    edges: usize,
}

impl Builder {
    fn add(&mut self, id: &str, kind: usize) -> bool {
        if !text(Some(id)) || !id.starts_with(PREFIXES[kind]) || self.ids.contains_key(id) {
            return false;
        }
        self.ids.insert(id.to_string(), kind);
        true
    }

    fn edge(&mut self, id: Option<&str>, kind: usize) -> bool {
        if !text(id) {
            return false;
        }
        match self.ids.get(id.unwrap_or_default()) {
            Some(actual) => *actual == kind,
            None => {
                self.complete = false;
                true
            }
        }
    }

    fn list(&mut self, list: &[String]) -> bool {
        if list.len() > LIMIT {
            return false;
        }
        self.edges += list.len();
        if self.edges > LIMIT * 8 {
            return false;
        }
        if !list.iter().all(|s| text(Some(s))) {
            return false;
        }
        let distinct: HashSet<&str> = list.iter().map(String::as_str).collect();
        distinct.len() == list.len()
    }
}

impl TopologyGraphIndex {
    /// `TopologyGraphIndex.Create`: `None` for a structurally invalid snapshot.
    pub fn create(t: Option<&ApfsTopologySnapshot>) -> Option<TopologyGraphIndex> {
        let t = t?;
        let total = t.disks.len() + t.partitions.len() + t.stores.len() + t.containers.len() + t.volumes.len() + t.groups.len();
        if total > LIMIT {
            return None;
        }
        let mut index = TopologyGraphIndex { stores: HashMap::new(), complete: true };
        let mut b = Builder { ids: HashMap::new(), complete: true, edges: 0 };
        let empty: Vec<String> = Vec::new();

        for d in &t.disks {
            if !b.add(&d.id, 0) || !text(Some(&d.device_identifier)) {
                return None;
            }
        }
        for p in &t.partitions {
            if !b.add(&p.id, 1) {
                return None;
            }
        }
        for s in &t.stores {
            if !b.add(&s.id, 2) {
                return None;
            }
            index.stores.insert(s.id.clone(), s.clone());
        }
        for c in &t.containers {
            if !b.add(&c.id, 3)
                || !b.list(&c.store_ids)
                || !b.list(&c.volume_ids)
                || !b.list(&c.compatible_feature_bits)
                || !b.list(&c.unknown_feature_bits)
                || !b.list(&c.incompatible_feature_bits)
                || !b.list(c.readonly_feature_bits.as_ref().unwrap_or(&empty))
            {
                return None;
            }
        }
        for v in &t.volumes {
            if !b.add(&v.id, 4)
                || !text(Some(&v.name))
                || !b.list(&v.roles)
                || !b.list(&v.compatible_feature_bits)
                || !b.list(&v.unknown_feature_bits)
                || !b.list(&v.incompatible_feature_bits)
                || !b.list(v.readonly_feature_bits.as_ref().unwrap_or(&empty))
            {
                return None;
            }
        }
        for g in &t.groups {
            if !b.add(&g.id, 5) || !b.list(&g.volume_ids) {
                return None;
            }
        }
        let containers: HashMap<&str, _> = t.containers.iter().map(|c| (c.id.as_str(), c)).collect();
        let volumes: HashMap<&str, _> = t.volumes.iter().map(|v| (v.id.as_str(), v)).collect();
        for p in &t.partitions {
            if !b.edge(Some(&p.disk_id), 0) {
                return None;
            }
        }
        for s in &t.stores {
            if s.partition_id.is_empty() && s.disk_id.is_none() {
                b.complete = false;
            }
            if (!s.partition_id.is_empty() && !b.edge(Some(&s.partition_id), 1))
                || (s.disk_id.is_some() && (!s.partition_id.is_empty() || !b.edge(s.disk_id.as_deref(), 0)))
                || !b.edge(Some(&s.container_id), 3)
            {
                return None;
            }
            match containers.get(s.container_id.as_str()) {
                Some(c) if c.store_ids.contains(&s.id) => {}
                _ => b.complete = false,
            }
        }
        for c in &t.containers {
            if c.store_ids.is_empty() {
                b.complete = false;
            }
            for id in &c.store_ids {
                if !b.edge(Some(id), 2) {
                    return None;
                }
                if let Some(s) = index.stores.get(id) {
                    if s.container_id != c.id {
                        return None;
                    }
                }
            }
            for id in &c.volume_ids {
                if !b.edge(Some(id), 4) {
                    return None;
                }
                if let Some(v) = volumes.get(id.as_str()) {
                    if v.container_id != c.id {
                        return None;
                    }
                }
            }
        }
        for v in &t.volumes {
            if !b.edge(Some(&v.container_id), 3) {
                return None;
            }
            match containers.get(v.container_id.as_str()) {
                Some(c) if c.volume_ids.contains(&v.id) => {}
                _ => b.complete = false,
            }
        }
        let groups: HashMap<&str, _> = t.groups.iter().map(|g| (g.id.as_str(), g)).collect();
        for g in &t.groups {
            if !b.edge(g.container_id.as_deref(), 3) || g.volume_ids.is_empty() {
                return None;
            }
            let group_uuid = match Guid::try_parse(&g.uuid) {
                Some(u) if !u.is_empty() => u,
                _ => return None,
            };
            let status = g.association_status.as_deref();
            if matches!(status, Some("ambiguous") | Some("malformed")) {
                return None;
            }
            if status == Some("incomplete") {
                b.complete = false;
            }
            if !matches!(status, None | Some("incomplete") | Some("valid-system-data")) {
                return None;
            }
            if status == Some("valid-system-data")
                && (g.system_volume_id.is_none()
                    || g.data_volume_id.is_none()
                    || g.system_volume_id == g.data_volume_id
                    || g.volume_ids.len() != 2)
            {
                return None;
            }
            for id in &g.volume_ids {
                if !b.edge(Some(id), 4) {
                    return None;
                }
                let member = volumes.get(id.as_str())?;
                let member_uuid = member.group_uuid.as_deref().and_then(Guid::try_parse);
                if member.group_id.as_deref() != Some(g.id.as_str())
                    || Some(member.container_id.as_str()) != g.container_id.as_deref()
                    || member.group_metadata_valid == Some(false)
                    || member.group_association_status != g.association_status
                    || (g.association_status.is_some() && member.group_metadata_valid != Some(true))
                    || member_uuid != Some(group_uuid)
                {
                    return None;
                }
            }
            for id in [&g.system_volume_id, &g.data_volume_id].into_iter().flatten() {
                if !g.volume_ids.contains(id) {
                    return None;
                }
            }
            if let Some(system) = &g.system_volume_id {
                if !volumes[system.as_str()].roles.iter().any(|r| r == "system") {
                    return None;
                }
            }
            if let Some(data) = &g.data_volume_id {
                if !volumes[data.as_str()].roles.iter().any(|r| r == "data") {
                    return None;
                }
            }
        }
        for v in &t.volumes {
            match &v.group_id {
                Some(id) => match groups.get(id.as_str()) {
                    Some(group)
                        if group.container_id.as_deref() == Some(v.container_id.as_str())
                            && group.volume_ids.contains(&v.id) => {}
                    _ => return None,
                },
                None => {
                    if v.group_uuid.is_some() {
                        return None;
                    }
                }
            }
        }
        index.complete = b.complete;
        Some(index)
    }
}
