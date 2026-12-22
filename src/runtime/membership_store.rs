#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::{
    fs::{self, File},
    io::{self, Read as _},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::hostname::{
    HostnameRecordError, MAX_HOSTNAME_RECORD_ENCODED_LEN, MAX_HOSTNAME_RECORDS,
    SignedHostnameRecord, validate_hostname_record_history,
};
use crate::membership::{
    MAX_MEMBERSHIP_RECORD_ENCODED_LEN, MAX_MEMBERSHIP_RECORDS, MembershipRecordError,
    SignedMembershipRecord, validate_membership_record_history,
};

pub(crate) mod checkpoint;
pub(crate) mod migration;

const MEMBERSHIP_STATE_VERSION: u8 = 2;
const LEGACY_MEMBERSHIP_STATE_VERSION: u8 = 1;
const MEMBERSHIP_STATE_ENVELOPE_BYTES: usize = 64 * 1024;
const MAX_LEGACY_MEMBERSHIP_STATE_BYTES: usize = MAX_MEMBERSHIP_RECORDS
    * (MAX_MEMBERSHIP_RECORD_ENCODED_LEN + 1)
    + MAX_HOSTNAME_RECORDS * (MAX_HOSTNAME_RECORD_ENCODED_LEN + 1)
    + MEMBERSHIP_STATE_ENVELOPE_BYTES;
pub const MAX_MEMBERSHIP_STATE_BYTES: usize =
    if MAX_LEGACY_MEMBERSHIP_STATE_BYTES > checkpoint::MAX_CHECKPOINT_STATE_BYTES {
        MAX_LEGACY_MEMBERSHIP_STATE_BYTES
    } else {
        checkpoint::MAX_CHECKPOINT_STATE_BYTES
    };

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct PersistedMembershipStateData {
    pub(crate) records: Vec<SignedMembershipRecord>,
    pub(crate) hostname_records: Vec<SignedHostnameRecord>,
}

#[derive(Debug)]
pub(crate) struct MembershipStateStore {
    path: PathBuf,
}

impl MembershipStateStore {
    #[must_use]
    pub(crate) fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub(crate) fn load(
        &self,
        expected_network_name: &str,
        expected_local_peer: &str,
    ) -> Result<Option<PersistedMembershipStateData>, MembershipStateStoreError> {
        self.read_bytes()?
            .map(|bytes| decode_legacy(&bytes, expected_network_name, expected_local_peer))
            .transpose()
    }

    fn read_bytes(&self) -> Result<Option<Vec<u8>>, MembershipStateStoreError> {
        let _write_owner = super::state_write_cleanup::lock_and_retire(&self.path)?;
        let metadata = match fs::symlink_metadata(&self.path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(MembershipStateStoreError::Io(error)),
        };
        validate_state_file(&self.path, &metadata)?;
        let length = usize::try_from(metadata.len())
            .map_err(|_| MembershipStateStoreError::TooLarge { actual: usize::MAX })?;
        validate_length(length)?;

        let file = File::open(&self.path)?;
        let opened_metadata = file.metadata()?;
        validate_state_file(&self.path, &opened_metadata)?;
        #[cfg(unix)]
        if metadata.dev() != opened_metadata.dev() || metadata.ino() != opened_metadata.ino() {
            return Err(MembershipStateStoreError::FileChanged(self.path.clone()));
        }
        #[cfg(windows)]
        if same_file::Handle::from_file(file.try_clone()?)?
            != same_file::Handle::from_path(&self.path)?
        {
            return Err(MembershipStateStoreError::FileChanged(self.path.clone()));
        }
        let opened_length = usize::try_from(opened_metadata.len())
            .map_err(|_| MembershipStateStoreError::TooLarge { actual: usize::MAX })?;
        validate_length(opened_length)?;
        let mut bytes = Vec::with_capacity(opened_length);
        file.take((MAX_MEMBERSHIP_STATE_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        validate_length(bytes.len())?;
        Ok(Some(bytes))
    }

    pub(crate) fn save(
        &self,
        network_name: &str,
        local_peer: &str,
        records: &[SignedMembershipRecord],
        hostname_records: &[SignedHostnameRecord],
    ) -> Result<(), MembershipStateStoreError> {
        validate_membership_record_history(records, network_name)?;
        validate_hostname_record_history(hostname_records, network_name)?;
        let bytes = serde_json::to_vec(&PersistedMembershipState {
            version: MEMBERSHIP_STATE_VERSION,
            network_name,
            local_peer,
            records,
            hostname_records,
        })?;
        validate_length(bytes.len())?;
        // A legacy writer must never erase a checkpoint or an unknown authority.
        self.load(network_name, local_peer)?;
        self.save_with_parent_sync(&bytes, sync_parent_directory)
    }

    fn save_with_parent_sync(
        &self,
        bytes: &[u8],
        sync_parent: impl FnOnce(&Path) -> io::Result<()>,
    ) -> Result<(), MembershipStateStoreError> {
        let parent = self
            .path
            .parent()
            .ok_or(MembershipStateStoreError::MissingParent)?;
        let parent_metadata = fs::symlink_metadata(parent)?;
        if !parent_metadata.is_dir() || parent_metadata.file_type().is_symlink() {
            return Err(MembershipStateStoreError::UnsafeParent(
                parent.to_path_buf(),
            ));
        }
        if let Ok(metadata) = fs::symlink_metadata(&self.path) {
            validate_state_file(&self.path, &metadata)?;
        }
        let _write_owner = super::state_write_cleanup::lock_and_retire(&self.path)?;

        self.path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(MembershipStateStoreError::InvalidFileName)?;
        crate::private_fs::write_private(
            &self.path,
            bytes,
            crate::private_fs::PrivateWrite::Replace,
        )?;
        sync_parent(parent)?;
        Ok(())
    }
}

#[derive(Deserialize)]
struct StateVersion {
    version: u8,
}

fn state_version(bytes: &[u8]) -> Result<u8, MembershipStateStoreError> {
    Ok(serde_json::from_slice::<StateVersion>(bytes)?.version)
}

fn validate_scope(
    network_name: &str,
    local_peer: &str,
    expected_network_name: &str,
    expected_local_peer: &str,
) -> Result<(), MembershipStateStoreError> {
    if network_name != expected_network_name {
        return Err(MembershipStateStoreError::NetworkMismatch {
            expected: expected_network_name.to_owned(),
            actual: network_name.to_owned(),
        });
    }
    if local_peer != expected_local_peer {
        return Err(MembershipStateStoreError::LocalPeerMismatch {
            expected: expected_local_peer.to_owned(),
            actual: local_peer.to_owned(),
        });
    }
    Ok(())
}

fn decode_legacy(
    bytes: &[u8],
    expected_network_name: &str,
    expected_local_peer: &str,
) -> Result<PersistedMembershipStateData, MembershipStateStoreError> {
    let version = state_version(bytes)?;
    if !matches!(
        version,
        MEMBERSHIP_STATE_VERSION | LEGACY_MEMBERSHIP_STATE_VERSION
    ) {
        return Err(MembershipStateStoreError::UnsupportedVersion(version));
    }
    let state: OwnedPersistedMembershipState = serde_json::from_slice(bytes)?;
    debug_assert_eq!(state.version, version);
    validate_scope(
        &state.network_name,
        &state.local_peer,
        expected_network_name,
        expected_local_peer,
    )?;
    validate_membership_record_history(&state.records, expected_network_name)?;
    validate_hostname_record_history(&state.hostname_records, expected_network_name)?;
    Ok(PersistedMembershipStateData {
        records: state.records,
        hostname_records: state.hostname_records,
    })
}

#[derive(Serialize)]
struct PersistedMembershipState<'a> {
    version: u8,
    network_name: &'a str,
    local_peer: &'a str,
    records: &'a [SignedMembershipRecord],
    hostname_records: &'a [SignedHostnameRecord],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnedPersistedMembershipState {
    version: u8,
    network_name: String,
    local_peer: String,
    records: Vec<SignedMembershipRecord>,
    #[serde(default)]
    hostname_records: Vec<SignedHostnameRecord>,
}

fn validate_state_file(
    path: &Path,
    metadata: &fs::Metadata,
) -> Result<(), MembershipStateStoreError> {
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(MembershipStateStoreError::UnsafeFile(path.to_path_buf()));
    }
    #[cfg(windows)]
    crate::private_fs::validate_private(path)?;
    #[cfg(unix)]
    {
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(MembershipStateStoreError::PermissiveMode { mode });
        }
    }
    Ok(())
}

fn validate_length(length: usize) -> Result<(), MembershipStateStoreError> {
    if length > MAX_MEMBERSHIP_STATE_BYTES {
        Err(MembershipStateStoreError::TooLarge { actual: length })
    } else {
        Ok(())
    }
}

#[cfg(unix)]
fn sync_parent_directory(parent: &Path) -> io::Result<()> {
    let directory = match File::open(parent) {
        Ok(directory) => directory,
        Err(error) => return handle_directory_sync_error(error),
    };
    match directory.sync_all() {
        Ok(()) => Ok(()),
        Err(error) => handle_directory_sync_error(error),
    }
}

#[cfg(unix)]
fn handle_directory_sync_error(error: io::Error) -> io::Result<()> {
    if matches!(
        error.kind(),
        io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
    ) {
        Ok(())
    } else {
        Err(error)
    }
}

#[derive(Debug)]
pub enum MembershipStateStoreError {
    Io(io::Error),
    Json(serde_json::Error),
    Membership(MembershipRecordError),
    Hostname(HostnameRecordError),
    Checkpoint(crate::membership::checkpoint::CheckpointError),
    InvalidCapability,
    CapabilityMismatch,
    CheckpointRollback,
    CheckpointEnrollmentIncomplete,
    HostnameRollback,
    CheckpointDurabilityUncertain(io::Error),
    MigrationDurabilityUncertain(io::Error),
    MissingParent,
    UnsafeParent(PathBuf),
    UnsafeFile(PathBuf),
    FileChanged(PathBuf),
    PermissiveMode { mode: u32 },
    InvalidFileName,
    TooLarge { actual: usize },
    UnsupportedVersion(u8),
    NetworkMismatch { expected: String, actual: String },
    LocalPeerMismatch { expected: String, actual: String },
}

impl std::fmt::Display for MembershipStateStoreError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "membership state I/O failed: {error}"),
            Self::Json(error) => write!(formatter, "membership state JSON is invalid: {error}"),
            Self::Membership(error) => {
                write!(
                    formatter,
                    "membership state contains an invalid record: {error:?}"
                )
            }
            Self::Hostname(error) => {
                write!(
                    formatter,
                    "membership state contains an invalid hostname record: {error:?}"
                )
            }
            Self::Checkpoint(error) => write!(formatter, "invalid membership checkpoint: {error}"),
            Self::InvalidCapability => {
                formatter.write_str("invalid checkpoint capability encoding")
            }
            Self::CapabilityMismatch => formatter
                .write_str("checkpoint capability does not match pinned or configured authority"),
            Self::CheckpointRollback => {
                formatter.write_str("checkpoint replacement would lower committed authority")
            }
            Self::CheckpointEnrollmentIncomplete => formatter.write_str(
                "checkpoint enrollment requires an authenticated snapshot at or above its pinned rank",
            ),
            Self::HostnameRollback => formatter.write_str(
                "checkpoint replacement would discard a surviving member's current hostname",
            ),
            Self::CheckpointDurabilityUncertain(error) => write!(
                formatter,
                "checkpoint replacement is visible but directory durability is unconfirmed; preserve the selected authority and retry: {error}",
            ),
            Self::MigrationDurabilityUncertain(error) => write!(
                formatter,
                "migration artifact is visible but directory durability is unconfirmed; retry the same artifact without installing authority: {error}",
            ),
            Self::MissingParent => formatter.write_str("membership state path has no parent"),
            Self::UnsafeParent(path) => write!(
                formatter,
                "membership state parent must be a real directory with safe write permissions: {}",
                path.display()
            ),
            Self::UnsafeFile(path) => write!(
                formatter,
                "membership state must be a regular file: {}",
                path.display()
            ),
            Self::FileChanged(path) => write!(
                formatter,
                "membership state changed while it was being opened: {}",
                path.display()
            ),
            Self::PermissiveMode { mode } => write!(
                formatter,
                "membership state has mode {mode:04o}; expected owner-only permissions"
            ),
            Self::InvalidFileName => {
                formatter.write_str("membership state path has no UTF-8 file name")
            }
            Self::TooLarge { actual } => write!(
                formatter,
                "membership state size {actual} exceeds limit {MAX_MEMBERSHIP_STATE_BYTES}"
            ),
            Self::UnsupportedVersion(version) => {
                write!(formatter, "unsupported membership state version {version}")
            }
            Self::NetworkMismatch { expected, actual } => write!(
                formatter,
                "membership state belongs to network {actual:?}, expected {expected:?}"
            ),
            Self::LocalPeerMismatch { expected, actual } => write!(
                formatter,
                "membership state belongs to local peer {actual}, expected {expected}"
            ),
        }
    }
}

impl std::error::Error for MembershipStateStoreError {}

impl From<io::Error> for MembershipStateStoreError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<serde_json::Error> for MembershipStateStoreError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

impl From<MembershipRecordError> for MembershipStateStoreError {
    fn from(error: MembershipRecordError) -> Self {
        Self::Membership(error)
    }
}

impl From<HostnameRecordError> for MembershipStateStoreError {
    fn from(error: HostnameRecordError) -> Self {
        Self::Hostname(error)
    }
}

impl From<crate::membership::checkpoint::CheckpointError> for MembershipStateStoreError {
    fn from(error: crate::membership::checkpoint::CheckpointError) -> Self {
        Self::Checkpoint(error)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use crate::{
        hostname::issue_hostname_record_at,
        identity::NodeIdentity,
        membership::{MembershipRecordOptions, MembershipRole, issue_membership_record_at},
    };

    use super::*;

    fn test_directory(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "p2p-vpn-membership-state-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).expect("test directory");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("directory mode");
        path
    }

    fn membership_record() -> SignedMembershipRecord {
        let issuer = NodeIdentity::generate_ed25519().expect("issuer");
        let member = NodeIdentity::generate_ed25519().expect("member");
        issue_membership_record_at(
            &issuer,
            MembershipRecordOptions {
                network_name: "lab".to_owned(),
                member,
                membership_epoch: 1,
                sequence: 1,
                roles: vec![MembershipRole::OverlayMember],
                route_grants: Vec::new(),
                expires_at_unix_seconds: None,
            },
            1_000,
        )
        .expect("membership record")
    }

    #[test]
    fn membership_state_reports_directory_sync_failure_after_atomic_replacement() {
        let directory = test_directory("directory-sync-failure");
        let path = directory.join("membership-state.json");
        let store = MembershipStateStore::new(&path);
        store
            .save("lab", "local-peer", &[], &[])
            .expect("initial state");
        let records = vec![membership_record()];
        let bytes = serde_json::to_vec(&PersistedMembershipState {
            version: MEMBERSHIP_STATE_VERSION,
            network_name: "lab",
            local_peer: "local-peer",
            records: &records,
            hostname_records: &[],
        })
        .expect("replacement state");

        let result = store.save_with_parent_sync(&bytes, |parent| {
            assert_eq!(parent, directory);
            assert_eq!(fs::read(&path).expect("renamed state"), bytes);
            Err(io::Error::other("injected directory sync failure"))
        });
        assert!(matches!(result, Err(MembershipStateStoreError::Io(error))
            if error.kind() == io::ErrorKind::Other));
        // Rename has committed visibility, not crash durability, before directory sync.
        assert_eq!(
            store
                .load("lab", "local-peer")
                .expect("visible replacement"),
            Some(PersistedMembershipStateData {
                records: records.clone(),
                hostname_records: Vec::new(),
            })
        );
        assert_eq!(fs::read_dir(&directory).expect("directory").count(), 1);
        store
            .save("lab", "local-peer", &records, &[])
            .expect("retry save");
        fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    fn membership_state_rejects_invalid_replacement_without_changing_saved_state() {
        let directory = test_directory("invalid-replacement");
        let path = directory.join("membership-state.json");
        let store = MembershipStateStore::new(&path);
        let records = vec![membership_record()];
        store
            .save("lab", "local-peer", &records, &[])
            .expect("initial state");
        let before = fs::read(&path).expect("saved bytes");

        assert!(matches!(
            store.save("other-network", "local-peer", &records, &[]),
            Err(MembershipStateStoreError::Membership(_))
        ));
        assert_eq!(fs::read(&path).expect("unchanged bytes"), before);
        assert_eq!(fs::read_dir(&directory).expect("directory").count(), 1);
        assert_eq!(
            store.load("lab", "local-peer").expect("original state"),
            Some(PersistedMembershipStateData {
                records,
                hostname_records: Vec::new(),
            })
        );
        fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    fn directory_sync_only_tolerates_unsupported_operations() {
        for kind in [io::ErrorKind::InvalidInput, io::ErrorKind::Unsupported] {
            assert!(handle_directory_sync_error(io::Error::from(kind)).is_ok());
        }
        for kind in [io::ErrorKind::PermissionDenied, io::ErrorKind::Other] {
            assert_eq!(
                handle_directory_sync_error(io::Error::from(kind))
                    .expect_err("real durability failure")
                    .kind(),
                kind
            );
        }
    }

    #[test]
    fn membership_state_round_trips_with_owner_only_permissions() {
        let directory = test_directory("round-trip");
        let path = directory.join("membership-state.json");
        let store = MembershipStateStore::new(&path);
        let records = vec![membership_record()];

        store
            .save("lab", "local-peer", &records, &[])
            .expect("save state");
        assert_eq!(
            store.load("lab", "local-peer").expect("load state"),
            Some(PersistedMembershipStateData {
                records,
                hostname_records: Vec::new(),
            })
        );
        assert_eq!(
            fs::metadata(&path)
                .expect("state metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    fn membership_state_round_trips_hostname_records_and_loads_legacy_state() {
        let directory = test_directory("hostname-round-trip");
        let path = directory.join("membership-state.json");
        let store = MembershipStateStore::new(&path);
        let identity = NodeIdentity::generate_ed25519().expect("identity");
        let hostname_record = issue_hostname_record_at(&identity, "lab", "renamed", 2, 2_000)
            .expect("hostname record");

        store
            .save(
                "lab",
                &identity.peer_id,
                &[],
                std::slice::from_ref(&hostname_record),
            )
            .expect("save state");
        assert_eq!(
            store.load("lab", &identity.peer_id).expect("load state"),
            Some(PersistedMembershipStateData {
                records: Vec::new(),
                hostname_records: vec![hostname_record],
            })
        );

        fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "network_name": "lab",
                "local_peer": identity.peer_id,
                "records": []
            }))
            .expect("legacy state"),
        )
        .expect("write legacy state");
        assert_eq!(
            store.load("lab", &identity.peer_id).expect("legacy load"),
            Some(PersistedMembershipStateData::default())
        );

        fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    fn membership_state_is_bound_to_network_and_local_peer() {
        let directory = test_directory("scope");
        let store = MembershipStateStore::new(directory.join("membership-state.json"));
        store
            .save("lab", "local-peer", &[membership_record()], &[])
            .expect("save state");

        assert!(matches!(
            store.load("other", "local-peer"),
            Err(MembershipStateStoreError::NetworkMismatch { .. })
        ));
        assert!(matches!(
            store.load("lab", "other-peer"),
            Err(MembershipStateStoreError::LocalPeerMismatch { .. })
        ));

        fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    fn membership_state_rejects_unknown_authority_fields_without_rewriting() {
        let directory = test_directory("unknown-authority");
        let path = directory.join("membership-state.json");
        let store = MembershipStateStore::new(&path);
        let records = vec![membership_record()];
        for version in [LEGACY_MEMBERSHIP_STATE_VERSION, MEMBERSHIP_STATE_VERSION] {
            for field in ["checkpoint", "network_anchor", "sync_state"] {
                let mut state = serde_json::to_value(PersistedMembershipState {
                    version,
                    network_name: "lab",
                    local_peer: "local-peer",
                    records: &records,
                    hostname_records: &[],
                })
                .expect("state envelope");
                state[field] = serde_json::json!({"unsupported": true});
                let before = serde_json::to_vec(&state).expect("encoded state");
                fs::write(&path, &before).expect("write unsupported envelope");
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("state mode");

                assert!(
                    matches!(
                        store.load("lab", "local-peer"),
                        Err(MembershipStateStoreError::Json(_))
                    ),
                    "version {version} must reject unknown authority field {field}",
                );
                assert_eq!(fs::read(&path).expect("unchanged state"), before);
            }
        }
        fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    fn membership_state_rejects_unsupported_versions_without_rewriting() {
        let directory = test_directory("unsupported-version");
        let path = directory.join("membership-state.json");
        let store = MembershipStateStore::new(&path);
        for version in [0, MEMBERSHIP_STATE_VERSION + 1, u8::MAX] {
            let before = serde_json::to_vec(&PersistedMembershipState {
                version,
                network_name: "lab",
                local_peer: "local-peer",
                records: &[],
                hostname_records: &[],
            })
            .expect("encoded state");
            fs::write(&path, &before).expect("write unsupported version");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("state mode");

            assert!(matches!(
                store.load("lab", "local-peer"),
                Err(MembershipStateStoreError::UnsupportedVersion(actual)) if actual == version
            ));
            assert_eq!(fs::read(&path).expect("unchanged state"), before);
        }
        fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    fn membership_state_rejects_tampered_records() {
        let directory = test_directory("tampered");
        let path = directory.join("membership-state.json");
        let store = MembershipStateStore::new(&path);
        store
            .save("lab", "local-peer", &[membership_record()], &[])
            .expect("save state");
        let mut state: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).expect("read state")).expect("decode state");
        state["records"][0]["payload"]["sequence"] = serde_json::json!(2);
        fs::write(&path, serde_json::to_vec(&state).expect("encode state")).expect("tamper state");

        assert!(matches!(
            store.load("lab", "local-peer"),
            Err(MembershipStateStoreError::Membership(_))
        ));

        fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    fn membership_state_rejects_permissive_files_and_symlinks() {
        let directory = test_directory("unsafe-files");
        let path = directory.join("membership-state.json");
        fs::write(&path, b"{}").expect("state file");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("permissive mode");
        let store = MembershipStateStore::new(&path);
        assert!(matches!(
            store.load("lab", "local-peer"),
            Err(MembershipStateStoreError::PermissiveMode { mode: 0o644 })
        ));

        fs::remove_file(&path).expect("remove state file");
        let target = directory.join("target.json");
        fs::write(&target, b"{}").expect("target file");
        symlink(&target, &path).expect("state symlink");
        assert!(matches!(
            store.load("lab", "local-peer"),
            Err(MembershipStateStoreError::UnsafeFile(_))
        ));

        fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    fn membership_state_rejects_oversized_files_before_decoding() {
        let directory = test_directory("oversized");
        let path = directory.join("membership-state.json");
        fs::write(&path, vec![b' '; MAX_MEMBERSHIP_STATE_BYTES + 1]).expect("oversized state");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("state mode");
        let store = MembershipStateStore::new(&path);

        assert!(matches!(
            store.load("lab", "local-peer"),
            Err(MembershipStateStoreError::TooLarge { .. })
        ));

        fs::remove_dir_all(directory).expect("remove test directory");
    }
}

#[cfg(windows)]
fn sync_parent_directory(_parent: &Path) -> io::Result<()> {
    Ok(())
}
