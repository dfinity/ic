//! A crate containing various basic types that are especially useful when
//! writing Rust canisters.

use candid::CandidType;
use ic_protobuf::proxy::ProxyDecodeError;
use ic_protobuf::proxy::try_from_option_field;
use ic_protobuf::types::v1 as pb;
use phantom_newtype::{AmountOf, DisplayerOf, Id};
use serde::Deserialize;
use serde::Serialize;
use serde_bytes::ByteBuf;
use std::{convert::TryFrom, fmt};

mod canister_id;
mod environment_variables;
mod pb_internal;
mod principal_id;

pub use canister_id::{CanisterId, CanisterIdError, CanisterIdError as CanisterIdBlobParseError};
pub use environment_variables::EnvironmentVariables;
use ic_protobuf::state::canister_state_bits::v1::SnapshotId as pbSnapshot;
pub use principal_id::{
    PrincipalId, PrincipalIdClass, PrincipalIdError, PrincipalIdError as PrincipalIdBlobParseError,
    PrincipalIdError as PrincipalIdParseError,
};
/// Rust in French, so that code is easier to read. Crates that depend on this
/// one write `ic_base_types::rouille! { ... }` without adding a dependency.
pub use rouille::rouille;

use ic_crypto_sha2::Sha256;
use std::collections::BTreeMap;

/// The length of a hash result in bytes.
pub const HASH_LENGTH: usize = 32;

pub struct RegistryVersionTag {}
/// A type representing the registry's version.
pub type RegistryVersion = AmountOf<RegistryVersionTag, u64>;

pub struct NodeTag {}
/// A type representing a node's [`PrincipalId`].
pub type NodeId = Id<NodeTag, PrincipalId>;

pub struct SubnetTag {}
/// A type representing a subnet's [`PrincipalId`].
pub type SubnetId = Id<SubnetTag, PrincipalId>;

pub struct NumSecondsTag;

/// Models a non-negative number of seconds.
pub type NumSeconds = AmountOf<NumSecondsTag, u64>;

pub struct NumBytesTag;
/// This type models a non-negative number of bytes.
///
/// This type is primarily useful in the context of tracking the memory usage
/// and allocation of a Canister.
pub type NumBytes = AmountOf<NumBytesTag, u64>;

/// A type representing an internal address.
///
/// This type is used to track pointer arithmetics in the context of
/// the canister's memory management.
#[derive(Copy, Clone)]
pub struct InternalAddress(usize);

impl InternalAddress {
    pub fn new(value: usize) -> Self {
        Self(value)
    }
    pub fn get(&self) -> usize {
        self.0
    }
    pub fn checked_add(self, rhs: Self) -> Result<InternalAddress, String> {
        self.get()
            .checked_add(rhs.get())
            .map(InternalAddress::new)
            .ok_or_else(|| "Invalid InternalAddress.".to_string())
    }
    pub fn checked_sub(self, rhs: Self) -> Result<InternalAddress, String> {
        self.get()
            .checked_sub(rhs.get())
            .map(InternalAddress::new)
            .ok_or_else(|| "Invalid InternalAddress.".to_string())
    }
}

pub enum NumOsPagesTag {}
/// A number of OS-sized pages.
pub type NumOsPages = AmountOf<NumOsPagesTag, u64>;

impl DisplayerOf<NumBytes> for NumBytesTag {
    /// Formats the number of bytes using the most appropriate binary power unit
    /// (kiB, MiB, GiB, etc), with up 2 decimals (e.g., 123.45 MiB).
    ///
    /// There will be no decimals iff the chosen unit is 'bytes'.
    fn display(num_bytes: &NumBytes, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        format_num_bytes(num_bytes.get(), f)
    }
}

/// Binary byte units, in ascending order, together with their size in bytes.
const BINARY_BYTE_UNITS: [(&str, u64); 7] = [
    ("B", 1),
    ("KiB", 1 << 10),
    ("MiB", 1 << 20),
    ("GiB", 1 << 30),
    ("TiB", 1 << 40),
    ("PiB", 1 << 50),
    ("EiB", 1 << 60),
];

/// Formats `bytes` using the largest binary unit that is strictly smaller than
/// `bytes` (so `1024` is rendered as `1024 B` and `1025` as `1.00 KiB`), with
/// two decimals unless the unit is plain bytes.
///
/// This replicates the output of `byte_unit::Byte::from_bytes(bytes)
/// .get_appropriate_unit(true).format(2)` (byte-unit 4.x) byte for byte,
/// which used to be used here and whose format is relied upon by logs and
/// metrics.
fn format_num_bytes(bytes: u64, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let (unit, unit_bytes) = BINARY_BYTE_UNITS
        .iter()
        .rev()
        .find(|(_, unit_bytes)| bytes > *unit_bytes)
        .copied()
        .unwrap_or(BINARY_BYTE_UNITS[0]);

    if unit_bytes == 1 {
        write!(f, "{bytes} B")
    } else {
        // The conversion to f64 is lossy above 2^53 bytes, in the same way as
        // in the original byte-unit implementation.
        let value = bytes as f64 / unit_bytes as f64;
        write!(f, "{value:.2} {unit}")
    }
}

/// Converts a SubnetId into its protobuf definition.  Normally, we would use
/// `impl From<SubnetId> for pb::SubnetId` here however we cannot as both
/// `Id` and `pb::SubnetId` are defined in other crates.
pub fn subnet_id_into_protobuf(id: SubnetId) -> pb::SubnetId {
    pb::SubnetId {
        principal_id: Some(pb::PrincipalId::from(id.get())),
    }
}

/// From its protobuf definition convert to a SubnetId.  Normally, we would
/// use `impl TryFrom<pb::SubnetId> for SubnetId` here however we cannot as
/// both `Id` and `pb::SubnetId` are defined in other crates.
pub fn subnet_id_try_from_protobuf(value: pb::SubnetId) -> Result<SubnetId, ProxyDecodeError> {
    let principal_id = PrincipalId::try_from(
        value
            .principal_id
            .ok_or(ProxyDecodeError::MissingField("SubnetId::principal_id"))?,
    )?;
    Ok(SubnetId::from(principal_id))
}

/// A generic function that computes the hash of a `BTreeMap` using a provided key-value hashing function.
///
/// This implementation follows the `hash_of_map` specification described in the Internet Computer public spec:
/// https://internetcomputer.org/docs/current/references/ic-interface-spec#hash-of-map.
///
/// The `hash_key_val` function must hash both the key and the value, and return their concatenated result.
pub fn hash_of_map<K, V, F>(map: &BTreeMap<K, V>, hash_key_val: F) -> [u8; HASH_LENGTH]
where
    F: Fn(&K, &V) -> Vec<u8>,
{
    let mut pair_hashes: Vec<Vec<u8>> = Vec::with_capacity(map.len());

    for (key, value) in map {
        pair_hashes.push(hash_key_val(key, value));
    }

    pair_hashes.sort();

    let mut hasher = Sha256::new();
    for hash in pair_hashes {
        hasher.write(&hash);
    }

    hasher.finish()
}

/// From its protobuf definition convert to a SubnetId.  Normally, we would
/// use `impl TryFrom<Option<pb::SubnetId>> for SubnetId` here however we cannot
/// as both `Id` and `pb::SubnetId` are defined in other crates.
pub fn subnet_id_try_from_option(
    value: Option<pb::SubnetId>,
    field_name: &'static str,
) -> Result<SubnetId, ProxyDecodeError> {
    let value: pb::SubnetId = value.ok_or(ProxyDecodeError::MissingField(field_name))?;
    let principal_id: PrincipalId =
        try_from_option_field(value.principal_id, "SubnetId::PrincipalId")?;
    Ok(SubnetId::from(principal_id))
}

impl From<PrincipalIdError> for ProxyDecodeError {
    fn from(err: PrincipalIdError) -> Self {
        Self::InvalidPrincipalId(Box::new(err))
    }
}

impl From<CanisterIdError> for ProxyDecodeError {
    fn from(err: CanisterIdError) -> Self {
        Self::InvalidCanisterId(Box::new(err))
    }
}

/// Represents an error that can occur when constructing a [`SnapshotId`].
#[derive(Clone, Eq, PartialEq, Debug)]
pub enum SnapshotIdError {
    /// A [`SnapshotID`] with invalid length was given.
    InvalidLength(String),
    /// A [`SnapshotID`] with invalid format was given.
    InvalidFormat(String),
}

impl fmt::Display for SnapshotIdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength(err) => write!(f, "Invalid length of SnapshotId: {err}"),
            Self::InvalidFormat(err) => write!(f, "Invalid format of SnapshotId: {err}",),
        }
    }
}

/// A type representing a canister's snapshot ID.
/// The ID is unique across all subnets.
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct SnapshotId {
    /// The length of the canister ID.
    len: usize,
    // The field is computed based on the:
    //      - canister local snapshot ID,
    //      - canister ID.
    bytes: [u8; Self::MAX_LENGTH_IN_BYTES],
}

impl SnapshotId {
    pub const MAX_LENGTH_IN_BYTES: usize =
        PrincipalId::MAX_LENGTH_IN_BYTES + Self::LOCAL_ID_LENGTH_IN_BYTES;
    pub const LOCAL_ID_LENGTH_IN_BYTES: usize = 8;

    pub fn get_canister_id(&self) -> CanisterId {
        // Safe to unwrap, validated during `SnapshotId` creation.
        CanisterId::try_from(
            &self.bytes[Self::LOCAL_ID_LENGTH_IN_BYTES..Self::LOCAL_ID_LENGTH_IN_BYTES + self.len],
        )
        .unwrap()
    }

    pub fn get_local_snapshot_id(&self) -> u64 {
        let mut slice = [0_u8; 8];
        slice.copy_from_slice(&self.bytes[..Self::LOCAL_ID_LENGTH_IN_BYTES]);
        u64::from_be_bytes(slice)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..Self::LOCAL_ID_LENGTH_IN_BYTES + self.len]
    }

    pub fn to_vec(&self) -> Vec<u8> {
        self.as_slice().to_vec()
    }

    pub fn try_from(bytes: impl AsRef<[u8]>) -> Result<Self, SnapshotIdError> {
        if bytes.as_ref().len() < Self::LOCAL_ID_LENGTH_IN_BYTES {
            return Err(SnapshotIdError::InvalidLength(format!(
                "Invalid snapshot ID length: provided {}, minumum length expected {}.",
                bytes.as_ref().len(),
                Self::MAX_LENGTH_IN_BYTES
            )));
        }
        if bytes.as_ref().len() > Self::MAX_LENGTH_IN_BYTES {
            return Err(SnapshotIdError::InvalidLength(format!(
                "Invalid snapshot ID length: provided {}, maximum length expected {}.",
                bytes.as_ref().len(),
                Self::MAX_LENGTH_IN_BYTES
            )));
        }

        let canister_id = CanisterId::try_from(&bytes.as_ref()[Self::LOCAL_ID_LENGTH_IN_BYTES..])
            .map_err(|_| {
            SnapshotIdError::InvalidFormat(
                "Failed to create a Snapshot ID. Input could not be parsed into a Snapshot ID."
                    .to_string(),
            )
        })?;

        let mut slice = [0_u8; 8];
        slice.copy_from_slice(&bytes.as_ref()[..Self::LOCAL_ID_LENGTH_IN_BYTES]);
        let local_id = u64::from_be_bytes(slice);

        Ok(SnapshotId::from((canister_id, local_id)))
    }
}

impl From<(CanisterId, u64)> for SnapshotId {
    fn from(item: (CanisterId, u64)) -> Self {
        let (canister_id, local_id) = item;
        // Specify explicitly the length, so as to assert at compile time that a u64
        // takes exactly 8 bytes
        let val: [u8; 8] = local_id.to_be_bytes();

        let mut bytes = [0_u8; Self::MAX_LENGTH_IN_BYTES];
        bytes[..Self::LOCAL_ID_LENGTH_IN_BYTES].copy_from_slice(&val);

        let len = canister_id.get().as_slice().len();
        bytes[Self::LOCAL_ID_LENGTH_IN_BYTES..Self::LOCAL_ID_LENGTH_IN_BYTES + len]
            .copy_from_slice(canister_id.get().as_slice());

        Self { bytes, len }
    }
}

impl Serialize for SnapshotId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let bytes = self.to_vec();
        ByteBuf::serialize(&ByteBuf::from(bytes), serializer)
    }
}

impl<'de> Deserialize<'de> for SnapshotId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
        D::Error: serde::de::Error,
    {
        let bytes = ByteBuf::deserialize(deserializer)?.to_vec();
        SnapshotId::try_from(bytes).map_err(serde::de::Error::custom)
    }
}

impl CandidType for SnapshotId {
    fn _ty() -> candid::types::Type {
        ByteBuf::_ty()
    }

    fn idl_serialize<S>(&self, serializer: S) -> Result<(), S::Error>
    where
        S: candid::types::Serializer,
    {
        ByteBuf::from(self.to_vec()).idl_serialize(serializer)
    }
}

impl std::fmt::Display for SnapshotId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let local_id = self.get_local_snapshot_id();
        let canister_id = self.get_canister_id();
        write!(f, "{canister_id}-{local_id}")
    }
}

impl From<SnapshotId> for pbSnapshot {
    fn from(id: SnapshotId) -> Self {
        Self {
            content: id.to_vec(),
        }
    }
}

impl TryFrom<pbSnapshot> for SnapshotId {
    type Error = ProxyDecodeError;

    fn try_from(pb_snapshot_id: pbSnapshot) -> Result<Self, Self::Error> {
        SnapshotId::try_from(pb_snapshot_id.content)
            .map_err(|_| ProxyDecodeError::Other("Invalid snapshot ID".to_string()))
    }
}

#[cfg(test)]
mod tests {
    use candid::{Decode, Encode};

    pub use crate::{CanisterId, NumBytes, SnapshotId};

    #[test]
    fn invalid_snapshot_id_fails() {
        SnapshotId::try_from(vec![4, 5, 6, 6]).unwrap_err();
    }

    #[test]
    fn num_bytes_display() {
        for (bytes, expected) in [
            (0, "0 B"),
            (1, "1 B"),
            (999, "999 B"),
            (1023, "1023 B"),
            // The unit only changes when the value is strictly greater than
            // the unit itself.
            (1024, "1024 B"),
            (1025, "1.00 KiB"),
            (1536, "1.50 KiB"),
            (1_048_576, "1024.00 KiB"),
            (1_048_577, "1.00 MiB"),
            (1_572_864, "1.50 MiB"),
            (123_456_789, "117.74 MiB"),
            (1 << 30, "1024.00 MiB"),
            ((1 << 30) + 1, "1.00 GiB"),
            (3 << 30, "3.00 GiB"),
            (1 << 40, "1024.00 GiB"),
            ((1 << 40) + 1, "1.00 TiB"),
            (1 << 50, "1024.00 TiB"),
            ((1 << 50) + 1, "1.00 PiB"),
            (1 << 60, "1024.00 PiB"),
            ((1 << 60) + 1, "1.00 EiB"),
            (u64::MAX, "16.00 EiB"),
        ] {
            assert_eq!(
                NumBytes::new(bytes).display().to_string(),
                expected,
                "{bytes}"
            );
        }
    }

    #[test]
    fn invalid_blob_fails() {
        Decode!(&[4, 5, 6, 6], SnapshotId).unwrap_err();
    }

    #[test]
    fn snapshot_id_roundtrip() {
        let canister_id = CanisterId::from_u64(243425);
        let local_id: u64 = 4;
        let snapshot_id = SnapshotId::from((canister_id, local_id));
        let bytes = Encode!(&snapshot_id).unwrap();
        let snapshot_id_decoded = Decode!(&bytes, SnapshotId).unwrap();
        assert_eq!(snapshot_id, snapshot_id_decoded);
    }

    #[test]
    fn test_snapshot_id_creation() {
        let canister_id = CanisterId::from_u64(243425);
        let local_id: u64 = 4;

        let mut expect_snapshot_id = [0_u8; SnapshotId::MAX_LENGTH_IN_BYTES];
        let len = canister_id.get().as_slice().len();
        expect_snapshot_id[..8].copy_from_slice(&local_id.to_be_bytes());
        expect_snapshot_id[8..8 + len].copy_from_slice(canister_id.get().as_slice());

        let snapshot_id = SnapshotId::from((canister_id, local_id));
        assert_eq!(snapshot_id.get_canister_id(), canister_id);
        assert_eq!(
            snapshot_id.get_canister_id().get().as_slice(),
            canister_id.get().as_slice()
        );
        assert_eq!(snapshot_id.get_local_snapshot_id(), local_id);
    }
}
