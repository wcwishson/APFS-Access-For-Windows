//! Drive letter preferences, keyed only by APFS volume UUIDs, persisted in a pinned, leased settings file.

use crate::capabilities;
use crate::element::{DocumentOptions, JsonElement, JsonValueKind};
use crate::error::{throw_if_cancelled, Error, Result};
use crate::models::{DriveLetterPreference, DriveLetterPreferenceResult, VolumeInfo};
use apfs_win::ordinal::upper;
use crate::net::{is_null_or_white_space, to_upper_invariant, Guid};
use crate::topology::{self};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// A one-permit gate whose wait observes a cancellation token (`SemaphoreSlim(1, 1)`).
#[derive(Default)]
struct Gate {
    busy: Mutex<bool>,
    released: Condvar,
}

impl Gate {
    fn wait(&self, token: &CancellationToken) -> Result<()> {
        throw_if_cancelled(token)?;
        let mut busy = self.busy.lock().unwrap_or_else(|p| p.into_inner());
        while *busy {
            throw_if_cancelled(token)?;
            busy = self.released.wait_timeout(busy, Duration::from_millis(20)).unwrap_or_else(|p| p.into_inner()).0;
        }
        *busy = true;
        Ok(())
    }

    fn release(&self) {
        *self.busy.lock().unwrap_or_else(|p| p.into_inner()) = false;
        self.released.notify_one();
    }
}

fn settings_gate(path: &str) -> Arc<Gate> {
    static GATES: OnceLock<Mutex<HashMap<String, Arc<Gate>>>> = OnceLock::new();
    let gates = GATES.get_or_init(Default::default);
    let mut map = gates.lock().unwrap_or_else(|p| p.into_inner());
    map.entry(to_upper_invariant(path)).or_default().clone()
}

/// Insertion-ordered `Dictionary<Guid, char>` (the store is serialized in dictionary order).
type State = Vec<(Guid, char)>;

fn state_get(state: &State, uuid: Guid) -> Option<char> {
    state.iter().find(|(k, _)| *k == uuid).map(|(_, v)| *v)
}

fn state_set(state: &mut State, uuid: Guid, letter: char) {
    match state.iter_mut().find(|(k, _)| *k == uuid) {
        Some(slot) => slot.1 = letter,
        None => state.push((uuid, letter)),
    }
}

fn try_uuid(text: Option<&str>) -> Option<Guid> {
    let text = text?;
    Guid::try_parse_exact_d(text).or_else(|| Guid::try_parse_exact_n(text)).filter(|g| !g.is_empty())
}

#[derive(Default)]
struct Catalog {
    ids: HashMap<String, Guid>,
    require_volume_uuid: bool,
}

/// Preferences keyed only by APFS volume UUIDs from an authoritative catalog snapshot.
pub struct VolumeDriveLetterAssignments {
    path: String,
    gate: Arc<Gate>,
    committed_state: Mutex<Option<State>>,
    catalog: Mutex<Catalog>,
}

impl VolumeDriveLetterAssignments {
    pub fn new(path: &str) -> Result<Self> {
        if is_null_or_white_space(Some(path)) {
            return Err(Error::argument(if path.is_empty() {
                "The value cannot be an empty string. (Parameter 'path')"
            } else {
                "The value cannot be an empty string or composed entirely of whitespace. (Parameter 'path')"
            }));
        }
        let full = crate::net::get_full_path(path)?;
        let gate = settings_gate(&full);
        Ok(Self { path: full, gate, committed_state: Mutex::new(None), catalog: Mutex::new(Catalog::default()) })
    }

    /// Replace all runtime associations, including clearing disconnected volumes.
    pub fn update_discovery(&self, volumes: &[VolumeInfo]) {
        let records: Vec<(Option<&str>, Option<&str>)> = volumes
            .iter()
            .map(|v| (v.catalog_volume_id.as_deref(), v.catalog_volume_uuid.as_deref()))
            .collect();
        self.replace_catalog(&records, true);
    }

    fn replace_catalog(&self, records: &[(Option<&str>, Option<&str>)], require_volume_uuid: bool) {
        let mut id_counts: HashMap<Option<&str>, usize> = HashMap::new();
        for (id, _) in records {
            *id_counts.entry(*id).or_default() += 1;
        }
        let uuids: Vec<Guid> = records.iter().map(|(_, u)| try_uuid(*u).unwrap_or_default()).collect();
        let mut uuid_counts: HashMap<Guid, usize> = HashMap::new();
        for uuid in &uuids {
            *uuid_counts.entry(*uuid).or_default() += 1;
        }
        let mut ids = HashMap::new();
        for (i, (id, _)) in records.iter().enumerate() {
            let Some(id) = id else { continue };
            if !uuids[i].is_empty()
                && uuid_counts[&uuids[i]] == 1
                && id_counts[&Some(*id)] == 1
                && topology::try_parse_volume_id(Some(id)).is_some_and(|(_, oid)| oid != 0)
            {
                ids.insert(id.to_string(), uuids[i]);
            }
        }
        let mut catalog = self.catalog.lock().unwrap_or_else(|p| p.into_inner());
        catalog.ids = ids;
        catalog.require_volume_uuid = require_volume_uuid;
    }

    pub fn try_resolve_uuid(&self, volume: &VolumeInfo) -> Option<Guid> {
        let catalog = self.catalog.lock().unwrap_or_else(|p| p.into_inner());
        let uuid = *catalog.ids.get(volume.catalog_volume_id.as_deref()?)?;
        (!catalog.require_volume_uuid || try_uuid(volume.catalog_volume_uuid.as_deref()) == Some(uuid)).then_some(uuid)
    }

    /// `TryGetPreference`: (storage readable, saved letter).
    pub fn try_get_preference(&self, uuid: Guid, token: &CancellationToken) -> Result<(bool, Option<char>)> {
        let mut value = None;
        let success = self.with_state(
            |state| {
                value = state_get(state, uuid);
                false
            },
            token,
        )?;
        Ok((success, value))
    }

    pub(crate) fn select(
        &self,
        uuid: Guid,
        pool: &[char],
        occupied: &HashSet<char>,
        fallback: char,
        token: &CancellationToken,
    ) -> Result<char> {
        let mut selected = fallback;
        self.with_state(
            |state| match state_get(state, uuid) {
                Some(preferred) => {
                    if pool.contains(&preferred) && !occupied.contains(&preferred) {
                        selected = preferred;
                    }
                    // A temporary collision or pool change never replaces the preference.
                    false
                }
                None => {
                    state.push((uuid, fallback));
                    true
                }
            },
            token,
        )?;
        Ok(selected)
    }

    /// Publication under the mount lock may only inspect the last completed read/commit.
    pub(crate) fn try_get_cached_preference(&self, uuid: Guid) -> (bool, Option<char>) {
        let state = self.committed_state.lock().unwrap_or_else(|p| p.into_inner());
        match state.as_ref() {
            Some(state) => (true, state_get(state, uuid)),
            None => (false, None),
        }
    }

    /// Persist an explicit user choice for an actual APFS volume UUID.
    pub fn set_preference(&self, volume_uuid: Guid, letter: char, token: &CancellationToken) -> Result<bool> {
        throw_if_cancelled(token)?;
        let letter = upper(letter);
        if volume_uuid.is_empty() || !letter.is_ascii_uppercase() {
            return Ok(false);
        }
        self.with_state(
            |state| {
                state_set(state, volume_uuid, letter);
                true
            },
            token,
        )
    }

    fn set_committed(&self, state: Option<State>) {
        *self.committed_state.lock().unwrap_or_else(|p| p.into_inner()) = state;
    }

    fn with_state(&self, update: impl FnOnce(&mut State) -> bool, token: &CancellationToken) -> Result<bool> {
        // Coordinate our own readers/writers before attempting the exclusive filesystem lease.
        self.gate.wait(token)?;
        let result = self.with_leased_state(update, token);
        if let Ok(false) = result {
            self.set_committed(None);
        }
        self.gate.release();
        result
    }

    fn with_leased_state(&self, update: impl FnOnce(&mut State) -> bool, token: &CancellationToken) -> Result<bool> {
        let mut temporary: Option<String> = None;
        let result = self.leased_state_core(update, token, &mut temporary);
        if let Some(temp) = temporary {
            crate::win::delete_quietly(&temp);
        }
        match result {
            Ok(value) => Ok(value),
            Err(error) if is_store_failure(&error) => {
                self.set_committed(None);
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    fn leased_state_core(
        &self,
        update: impl FnOnce(&mut State) -> bool,
        token: &CancellationToken,
        temporary: &mut Option<String>,
    ) -> Result<bool> {
        // Do not create directories through a potentially redirected path; pin every ancestor.
        let directory = crate::net::get_directory_name(&self.path).unwrap_or_default();
        let mut pinned = Vec::new();
        for ancestor in crate::net::directory_chain(&directory)?.into_iter().rev() {
            throw_if_cancelled(token)?;
            pinned.push(open_checked(&ancestor, true)?);
        }
        // Exclusive creation avoids opening a redirected lock file.
        let _lease = crate::win::create_lease(&format!("{}.lock", self.path))?;
        let mut state: State = Vec::new();
        match open_checked(&self.path, false) {
            Ok(handle) => {
                let mut file = std::fs::File::from(handle);
                if file.metadata()?.len() > 1024 * 1024 {
                    return Ok(false);
                }
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes)?;
                let json = JsonElement::parse_bytes(&bytes, DocumentOptions::default(), true)?;
                if json.kind() != JsonValueKind::Object {
                    return Ok(false);
                }
                for (name, value) in json.properties()? {
                    let Some(uuid) = try_uuid(Some(name)) else { return Ok(false) };
                    if value.kind() != JsonValueKind::String {
                        return Ok(false);
                    }
                    let Some(text) = value.get_string()? else { return Ok(false) };
                    let units: Vec<u16> = text.encode_utf16().collect();
                    if units.len() != 1 {
                        return Ok(false);
                    }
                    let letter = char::from_u32(units[0] as u32).map(upper).unwrap_or('\0');
                    if !letter.is_ascii_uppercase() || state_get(&state, uuid).is_some() {
                        return Ok(false);
                    }
                    state.push((uuid, letter));
                }
            }
            Err(Error::FileNotFound(_)) => {}
            Err(error) => return Err(error),
        }
        throw_if_cancelled(token)?;
        if !update(&mut state) {
            self.set_committed(Some(state));
            return Ok(true);
        }
        let temp = crate::net::path_combine(&[&directory, &format!(".drive-letters-{}.tmp", Guid::new_v4().to_n())]);
        *temporary = Some(temp.clone());
        {
            let mut stream = crate::win::create_new_exclusive(&temp)?;
            let entries: Vec<(String, String)> = state.iter().map(|(k, v)| (k.to_d(), v.to_string())).collect();
            let json = crate::wire::to_json(&OrderedMap(&entries));
            crate::win::write_durable(&mut stream, json.as_bytes())?;
        }
        // Last cancellable point. Once rename starts, return its result even if the token
        // expires: cancellation is not a rollback of an atomic commit.
        throw_if_cancelled(token)?;
        crate::win::move_file_replace(&temp, &self.path)?;
        *temporary = None;
        drop(pinned);
        self.set_committed(Some(state));
        Ok(true)
    }
}

/// IOException, UnauthorizedAccessException, SecurityException or JsonException.
fn is_store_failure(error: &Error) -> bool {
    matches!(
        error,
        Error::Io(_) | Error::InvalidData(_) | Error::FileNotFound(_) | Error::UnauthorizedAccess(_) | Error::Json(_)
    )
}

/// A `Dictionary<string, string>` written in insertion order.
struct OrderedMap<'a>(&'a [(String, String)]);

impl serde::Serialize for OrderedMap<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (k, v) in self.0 {
            map.serialize_entry(k, v)?;
        }
        map.end()
    }
}

/// `VolumeDriveLetterAssignments.OpenChecked`: opens without following a final reparse point and
/// requires an ordinary file or directory.
pub(crate) fn open_checked(path: &str, directory: bool) -> Result<std::os::windows::io::OwnedHandle> {
    use crate::win::*;
    let handle = create_file(
        path,
        if directory { 0 } else { GENERIC_READ },
        if directory { 3 } else { 1 },
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | if directory { FILE_FLAG_BACKUP_SEMANTICS } else { 0 },
    )
    .map_err(|code| {
        if code == 2 {
            Error::FileNotFound("Unable to find the specified file.".into())
        } else {
            Error::io(format!("Cannot open preference path (Windows error {code})."))
        }
    })?;
    match basic_attributes(&handle) {
        Some(attributes)
            if attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
                && (attributes & FILE_ATTRIBUTE_DIRECTORY != 0) == directory =>
        {
            Ok(handle)
        }
        _ => Err(Error::io("Preference path is not an ordinary file or directory.")),
    }
}

// ---- IMountPolicy ----

pub type PreparedSelection = Box<dyn FnOnce(&CancellationToken) -> Result<char> + Send>;
pub type PreparedPreference = Box<dyn FnOnce(&CancellationToken) -> Result<DriveLetterPreferenceResult> + Send>;

/// `IMountPolicy`, with the 1.0.7 default interface members as default methods.
pub trait MountPolicy: Send + Sync + 'static {
    /// Called with the complete, unfiltered discovery snapshot before selecting letters.
    fn update_discovery(&self, _volumes: &[VolumeInfo]) {}

    fn select_drive_letter(&self, volume: &VolumeInfo, used_letters: &HashSet<char>) -> Result<char>;

    /// Must not perform storage I/O or wait for settings access.
    fn get_cached_drive_letter_preference(&self, _volume: &VolumeInfo, _actual: Option<char>) -> Option<DriveLetterPreference> {
        None
    }

    fn set_drive_letter_preference(&self, _volume: &VolumeInfo, _expected_uuid: Guid, _letter: char) -> Result<DriveLetterPreferenceResult> {
        Ok(DriveLetterPreferenceResult {
            success: false,
            code: "preference-unavailable".into(),
            message: "Drive-letter preferences are unavailable.".into(),
        })
    }

    fn should_auto_mount(&self, volume: &VolumeInfo) -> bool;
}

// ---- FirstFreeMountPolicy ----

fn default_candidate_letters() -> Vec<char> {
    ('D'..='Z').collect()
}

fn normalize_candidates(candidate_letters: Option<&[String]>) -> Vec<char> {
    let Some(values) = candidate_letters else { return default_candidate_letters() };
    let mut normalized: Vec<char> = Vec::new();
    for value in values {
        if is_null_or_white_space(Some(value)) {
            continue;
        }
        let first = value.encode_utf16().next().and_then(|u| char::from_u32(u as u32));
        let Some(letter) = first.map(upper) else { continue };
        if letter.is_ascii_uppercase() && !normalized.contains(&letter) {
            normalized.push(letter);
        }
    }
    if normalized.is_empty() {
        default_candidate_letters()
    } else {
        normalized
    }
}

#[derive(Clone, Debug)]
struct Selection {
    actual: char,
    preferred: Option<char>,
    reason: &'static str,
}

struct FirstFreeInner {
    candidate_letters: Vec<char>,
    assignments: Option<Arc<VolumeDriveLetterAssignments>>,
    selections: Mutex<HashMap<Guid, Selection>>,
    edited_preferences: Mutex<HashSet<Guid>>,
}

pub struct FirstFreeMountPolicy {
    inner: Arc<FirstFreeInner>,
}

impl Default for FirstFreeMountPolicy {
    fn default() -> Self {
        Self::new(None, None)
    }
}

impl FirstFreeMountPolicy {
    pub fn new(candidate_letters: Option<&[String]>, assignments: Option<Arc<VolumeDriveLetterAssignments>>) -> Self {
        Self {
            inner: Arc::new(FirstFreeInner {
                candidate_letters: normalize_candidates(candidate_letters),
                assignments,
                selections: Mutex::new(HashMap::new()),
                edited_preferences: Mutex::new(HashSet::new()),
            }),
        }
    }

    fn preference(&self, volume: &VolumeInfo, actual_letter: Option<char>, cached: bool) -> Result<DriveLetterPreference> {
        let inner = &self.inner;
        let actual = actual_letter.map(|c| c.to_string());
        let allowed: String = inner.candidate_letters.iter().collect();
        let resolved = inner.assignments.as_ref().and_then(|a| a.try_resolve_uuid(volume).map(|u| (a, u)));
        let Some((assignments, uuid)) = resolved else {
            return Ok(DriveLetterPreference {
                volume_uuid: None,
                preferred_letter: None,
                actual_letter: actual,
                state: "identity-unavailable".into(),
                text: "Volume identity is stale or ambiguous.".into(),
                allowed_letters: allowed,
                can_edit: false,
            });
        };
        let (ok, saved) = if cached {
            assignments.try_get_cached_preference(uuid)
        } else {
            assignments.try_get_preference(uuid, &CancellationToken::new())?
        };
        if !ok {
            return Ok(DriveLetterPreference {
                volume_uuid: Some(uuid.to_d()),
                preferred_letter: None,
                actual_letter: actual,
                state: "storage-unavailable".into(),
                text: "Saved letter unavailable. Try again.".into(),
                allowed_letters: allowed,
                can_edit: true,
            });
        }
        let mut state = "preferred".to_string();
        let mut text = match saved {
            Some(s) => format!("Preferred {s}:"),
            None => "No saved letter".to_string(),
        };
        if let (Some(saved), Some(actual_letter)) = (saved, actual_letter) {
            if saved != actual_letter {
                state = "temporary-assignment".into();
                text = format!("Preferred {saved}:; using {actual_letter}: temporarily");
                let edited = inner.edited_preferences.lock().unwrap_or_else(|p| p.into_inner()).contains(&uuid);
                let selection = inner.selections.lock().unwrap_or_else(|p| p.into_inner()).get(&uuid).cloned();
                if edited {
                    state = "next-mount".into();
                    text = format!("Preferred {saved}:; applies on next mount");
                } else if let Some(selection) = selection.filter(|s| s.actual == actual_letter) {
                    state = if selection.preferred != Some(saved) { "next-mount".into() } else { selection.reason.into() };
                    text = match state.as_str() {
                        "next-mount" => format!("Preferred {saved}:; applies on next mount"),
                        "preference-occupied" => format!("Preferred {saved}: occupied; using {actual_letter}: temporarily"),
                        "outside-pool" => {
                            format!("Preferred {saved}: outside letter pool; using {actual_letter}: temporarily")
                        }
                        _ => text,
                    };
                }
            }
        }
        Ok(DriveLetterPreference {
            volume_uuid: Some(uuid.to_d()),
            preferred_letter: saved.map(|c| c.to_string()),
            actual_letter: actual,
            state,
            text,
            allowed_letters: allowed,
            can_edit: true,
        })
    }

    fn prepare_selection(&self, volume: &VolumeInfo, used_letters: &HashSet<char>) -> Result<PreparedSelection> {
        let inner = self.inner.clone();
        let occupied: HashSet<char> = used_letters.iter().map(|c| upper(*c)).collect();
        let uuid = inner.assignments.as_ref().and_then(|a| a.try_resolve_uuid(volume));
        let Some(candidate) = inner.candidate_letters.iter().copied().find(|c| !occupied.contains(c)) else {
            let pool: String = inner.candidate_letters.iter().collect();
            return Err(Error::invalid_operation(format!(
                "No available drive letters remain in configured pool '{pool}'."
            )));
        };
        Ok(Box::new(move |token| {
            throw_if_cancelled(token)?;
            let selected = match (uuid, inner.assignments.as_ref()) {
                (Some(uuid), Some(a)) => a.select(uuid, &inner.candidate_letters, &occupied, candidate, token)?,
                _ => candidate,
            };
            if let (Some(uuid), Some(a)) = (uuid, inner.assignments.as_ref()) {
                let (ok, preferred) = a.try_get_cached_preference(uuid);
                if ok {
                    let reason = match preferred {
                        Some(p) if !inner.candidate_letters.contains(&p) => "outside-pool",
                        Some(p) if occupied.contains(&p) => "preference-occupied",
                        _ => "preferred",
                    };
                    inner
                        .selections
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .insert(uuid, Selection { actual: selected, preferred, reason });
                }
                inner.edited_preferences.lock().unwrap_or_else(|p| p.into_inner()).remove(&uuid);
            }
            Ok(selected)
        }))
    }

    fn prepare_preference(&self, volume: &VolumeInfo, expected_uuid: Guid, letter: char) -> PreparedPreference {
        let letter = upper(letter);
        let result = |success: bool, code: &str, message: String| DriveLetterPreferenceResult {
            success,
            code: code.into(),
            message,
        };
        if !self.inner.candidate_letters.contains(&letter) {
            let r = result(false, "invalid-arguments", "Choose a letter from the configured letter pool.".into());
            return Box::new(move |_| Ok(r));
        }
        let resolved = self.inner.assignments.as_ref().and_then(|a| a.try_resolve_uuid(volume).map(|u| (a.clone(), u)));
        let Some((assignments, uuid)) = resolved.filter(|(_, u)| *u == expected_uuid) else {
            let r = result(false, "ambiguous-target", "Volume identity is stale or ambiguous. Refresh and try again.".into());
            return Box::new(move |_| Ok(r));
        };
        // This admission captures the actual UUID, never a routing ID to resolve later.
        let inner = self.inner.clone();
        Box::new(move |token| {
            throw_if_cancelled(token)?;
            let (_, previous) = assignments.try_get_preference(uuid, token)?;
            if !assignments.set_preference(uuid, letter, token)? {
                return Ok(result(false, "preference-storage-failed", "Could not save the preferred letter. Try again.".into()));
            }
            // A cancellation after the atomic rename cannot undo a saved preference.
            if previous != Some(letter) {
                inner.edited_preferences.lock().unwrap_or_else(|p| p.into_inner()).insert(uuid);
            }
            Ok(result(true, "ok", format!("Preferred {letter}: saved. Applies on the next clean mount.")))
        })
    }
}

impl MountPolicy for FirstFreeMountPolicy {
    fn update_discovery(&self, volumes: &[VolumeInfo]) {
        if let Some(a) = &self.inner.assignments {
            a.update_discovery(volumes);
        }
    }

    fn select_drive_letter(&self, volume: &VolumeInfo, used_letters: &HashSet<char>) -> Result<char> {
        self.prepare_selection(volume, used_letters)?(&CancellationToken::new())
    }

    fn get_cached_drive_letter_preference(&self, volume: &VolumeInfo, actual: Option<char>) -> Option<DriveLetterPreference> {
        self.preference(volume, actual, true).ok()
    }

    fn set_drive_letter_preference(&self, volume: &VolumeInfo, expected_uuid: Guid, letter: char) -> Result<DriveLetterPreferenceResult> {
        self.prepare_preference(volume, expected_uuid, letter)(&CancellationToken::new())
    }

    /// Role-aware gate: only ordinary eligible Data volumes auto-mount; volumes without catalog
    /// verdicts keep the previous allow behavior.
    fn should_auto_mount(&self, volume: &VolumeInfo) -> bool {
        capabilities::allows_ordinary_mount(volume)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DriveLetterCommitBoundaryTests.CancellationAfterStateUpdateButBeforeAtomicRenamePreservesFileAndCleansLeaseAndTemporary.
    #[test]
    fn cancellation_before_atomic_rename_preserves_file_and_cleans_lease_and_temporary() {
        let root = std::env::temp_dir().join(format!("commit-boundary-{}", Guid::new_v4().to_n()));
        std::fs::create_dir_all(&root).unwrap();
        let state = root.join("letters.json").to_string_lossy().into_owned();
        let uuid = Guid::new_v4();
        let store = VolumeDriveLetterAssignments::new(&state).unwrap();
        assert!(store.set_preference(uuid, 'R', &CancellationToken::new()).unwrap());
        let before = std::fs::read(&state).unwrap();
        let cancel = CancellationToken::new();
        // Cancelling inside the update forces the final pre-rename check after the temporary file
        // has been serialized and flushed.
        let error = store
            .with_state(
                |s| {
                    state_set(s, uuid, 'T');
                    cancel.cancel();
                    true
                },
                &cancel,
            )
            .unwrap_err();
        assert!(matches!(error, Error::OperationCanceled));
        assert_eq!(before, std::fs::read(&state).unwrap());
        assert!(!std::path::Path::new(&format!("{state}.lock")).exists());
        let temporaries = std::fs::read_dir(&root)
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with(".drive-letters-"))
            .count();
        assert_eq!(0, temporaries);
        assert!(store.set_preference(uuid, 'S', &CancellationToken::new()).unwrap());
        let _ = std::fs::remove_dir_all(&root);
    }
}
