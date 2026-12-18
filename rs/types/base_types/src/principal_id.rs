use crate::pb_internal::v1::PrincipalId as PrincipalIdProto;
#[cfg(feature = "fuzzing_code")]
use arbitrary::{Arbitrary, Result as ArbitraryResult, Unstructured};
use candid::types::principal::{Principal, PrincipalError};
use candid::types::{Type, TypeId, TypeInner};
use ic_crypto_sha2::Sha224;
use ic_heap_bytes::DeterministicHeapBytes;
use ic_protobuf::types::v1 as pb;
use serde::{Deserialize, Serialize};
use std::{
    convert::TryFrom,
    error::Error,
    fmt,
    hash::{Hash, Hasher},
};
use strum_macros::EnumIter;

/// The type representing principals as described in the [interface
/// spec](https://internetcomputer.org/docs/current/references/ic-interface-spec#principal).
///
/// A principal is just a blob that is displayed in a particular way.
/// (see <https://internetcomputer.org/docs/current/references/ic-interface-spec#textual-ids>)
///
/// Principals have variable length, bounded by 29 bytes. Since we
/// want [`PrincipalId`] to implement the Copy trait, we encode them as
/// a fixed-size array and a length.
#[derive(
    Copy,
    Clone,
    Eq,
    DeterministicHeapBytes,
    PartialEq,
    Ord,
    PartialOrd,
    Deserialize,
    Serialize,
    comparable::Comparable,
)]
#[describe_type(String)]
#[describe_body(self.to_string())]
#[repr(transparent)]
#[serde(transparent)]
pub struct PrincipalId(#[comparable_ignore] pub Principal);

impl Hash for PrincipalId {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let slice = self.0.as_slice();
        slice.len().hash(state);
        let mut array = [0; Self::MAX_LENGTH_IN_BYTES];
        array[..slice.len()].copy_from_slice(slice);
        array.hash(state);
    }
}

#[derive(Clone, DeterministicHeapBytes, Eq, PartialEq, Debug, Deserialize, Serialize)]
#[repr(transparent)]
#[serde(transparent)]
pub struct PrincipalIdError(pub PrincipalError);

impl PrincipalIdError {
    #[allow(non_snake_case)]
    pub fn TooLong(_: usize) -> Self {
        PrincipalIdError(PrincipalError::BytesTooLong())
    }
}

impl Error for PrincipalIdError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.0.source()
    }
}

impl fmt::Display for PrincipalIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl Default for PrincipalId {
    fn default() -> Self {
        PrincipalId(Principal::management_canister())
    }
}

impl From<Principal> for PrincipalId {
    fn from(p: Principal) -> PrincipalId {
        PrincipalId(p)
    }
}
impl From<PrincipalId> for Principal {
    fn from(p: PrincipalId) -> Principal {
        p.0
    }
}

impl PrincipalId {
    pub const MAX_LENGTH_IN_BYTES: usize = 29;
    const HASH_LEN_IN_BYTES: usize = 28;

    pub const fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }

    #[allow(clippy::len_without_is_empty)]
    pub const fn len(&self) -> u8 {
        self.0.len()
    }

    pub const fn as_fixed_bytes(&self) -> &[u8; Self::MAX_LENGTH_IN_BYTES] {
        self.0.as_fixed_bytes()
    }

    pub fn to_vec(&self) -> Vec<u8> {
        self.as_slice().to_vec()
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.to_vec()
    }
}

impl fmt::Display for PrincipalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl fmt::Debug for PrincipalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<PrincipalId> for Vec<u8> {
    fn from(val: PrincipalId) -> Self {
        val.to_vec()
    }
}

/// The [`TryFrom`] trait should only be used when parsing data; fresh ids
/// should always be created with the functions below (PrincipalId::new_*)
impl TryFrom<&[u8]> for PrincipalId {
    type Error = PrincipalIdError;

    fn try_from(blob: &[u8]) -> Result<Self, Self::Error> {
        Principal::try_from(blob)
            .map(Self)
            .map_err(PrincipalIdError)
    }
}

impl TryFrom<Vec<u8>> for PrincipalId {
    type Error = PrincipalIdError;

    fn try_from(blob: Vec<u8>) -> Result<Self, Self::Error> {
        Principal::try_from(blob)
            .map(Self)
            .map_err(PrincipalIdError)
    }
}
impl TryFrom<&Vec<u8>> for PrincipalId {
    type Error = PrincipalIdError;

    fn try_from(blob: &Vec<u8>) -> Result<Self, Self::Error> {
        Principal::try_from(blob)
            .map(Self)
            .map_err(PrincipalIdError)
    }
}

impl AsRef<[u8]> for PrincipalId {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl std::str::FromStr for PrincipalId {
    type Err = PrincipalIdError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Principal::from_str(input)
            .map(Self)
            .map_err(PrincipalIdError)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, EnumIter)]
pub enum PrincipalIdClass {
    Opaque = 1,
    SelfAuthenticating = 2,
    Derived = 3,
    Anonymous = 4,
}

impl TryFrom<u8> for PrincipalIdClass {
    type Error = String;

    fn try_from(src: u8) -> Result<PrincipalIdClass, String> {
        match src {
            1 => Ok(PrincipalIdClass::Opaque),
            2 => Ok(PrincipalIdClass::SelfAuthenticating),
            3 => Ok(PrincipalIdClass::Derived),
            4 => Ok(PrincipalIdClass::Anonymous),
            garbage => Err(format!("{garbage} is not a valid principal ID class.")),
        }
    }
}

impl PrincipalId {
    /// Some principal ids have special classes (system-generated,
    /// self-authenticating, derived), see <https://internetcomputer.org/docs/current/references/ic-interface-spec#id-classes>
    pub fn class(&self) -> Result<PrincipalIdClass, String> {
        let last = self
            .as_slice()
            .last()
            .ok_or_else(|| "Empty PrincipalId.".to_string())?;
        PrincipalIdClass::try_from(*last)
    }

    /// Opaque ids are usually used for system-internal ids (maybe system
    /// canisters, maybe test ids). Instead of using this directly, consider
    /// adding a separate constructor here for every such use case, so that
    /// one can easily check here that all such ids are disjoint.
    pub(crate) fn new_opaque(blob: &[u8]) -> Self {
        let mut bytes = blob.to_vec();
        bytes.push(PrincipalIdClass::Opaque as u8);
        PrincipalId(Principal::try_from_slice(&bytes[..]).expect("Input blob too long."))
    }

    /// Creates an opaque id from the first `len` bytes of `blob`.
    ///
    /// `len` must be _strictly_ less than `MAX_LENGTH_IN_BYTES` so that there
    /// is enough room for the suffix.
    pub(crate) const fn new_opaque_from_array(
        mut blob: [u8; Self::MAX_LENGTH_IN_BYTES],
        len: usize,
    ) -> Self {
        blob[len] = PrincipalIdClass::Opaque as u8;
        PrincipalId::new(len + 1, blob)
    }

    pub const fn new_user_test_id(n: u64) -> Self {
        let mut bytes = [0_u8; Self::MAX_LENGTH_IN_BYTES];
        let n_bytes = n.to_le_bytes();

        // Copy the u64 bytes into the array
        // Need a while loop since one can't use a for loop in const functions, see:
        // https://github.com/rust-lang/rust/issues/87575
        let mut i = 0;
        while i < n_bytes.len() {
            bytes[i] = n_bytes[i];
            i += 1;
        }

        // Append the internal marker
        bytes[n_bytes.len()] = 0xfe;

        Self::new_opaque_from_array(bytes, n_bytes.len() + 1)
    }

    pub fn new_node_test_id(n: u64) -> Self {
        let mut bytes = n.to_le_bytes().to_vec();
        bytes.push(0xfd); // internal marker for node test ids
        Self::new_opaque(&bytes[..])
    }
    pub fn new_subnet_test_id(n: u64) -> Self {
        let mut bytes = n.to_le_bytes().to_vec();
        bytes.push(0xfc); // internal marker for subnet test ids
        Self::new_opaque(&bytes[..])
    }

    rouille::rouille! {
        public constant fonction nouveau(len: usize, data: [u8; Soi::MAX_LENGTH_IN_BYTES]) -> Soi {
            // Calls in constant functions are limited to constant functions,
            // tuple structs and tuple variants (E0015)
            utilisons std::ops::Range;
            constant fonction lire(mutable data: &[u8], r: Range<usize>) -> PeutÊtre<&[u8]> {
                si r.start > r.end || data.len() < r.end {
                    renvoie Rien;
                }

                tant que data.len() > r.end {
                    si soit [x @ .., _] = data {
                        data = x
                    }
                }

                tant que data.len() > r.end - r.start {
                    si soit [_, x @ ..] = data {
                        data = x
                    }
                }

                Quelque(data)
            }
            public constant fonction range(data: &[u8], r: Range<usize>) -> &[u8] {
                selon lire(data, r) {
                    Quelque(v) => v,
                    Rien => {
                        merde!("Out of bounds range access.",);
                    }
                }
            }

            //PrincipalId(Principal::from_slice(&data[0..len]))
            // PrincipalId(Principal::from_slice(range(&data, 0..len)));
            selon Principal::try_from_slice(range(&data, 0..len)) {
                Bien(v) => PrincipalId(v),
                _ => merde!("slice length exceeds capacity"),
            }
        }
    }

    pub fn new_self_authenticating(pubkey: &[u8]) -> Self {
        let mut id: [u8; 29] = [0; 29];
        id[..28].copy_from_slice(&Sha224::hash(pubkey));
        id[28] = PrincipalIdClass::SelfAuthenticating as u8;
        // id has fixed length of 29, safe to unwrap here
        PrincipalId(Principal::try_from_slice(&id).unwrap())
    }

    pub fn new_derived(registerer: &PrincipalId, seed: &[u8]) -> Self {
        let mut blob: Vec<u8> = registerer.into_vec();
        blob.insert(0, blob.len() as u8);
        blob.extend(seed);
        let mut bytes = Sha224::hash(&blob[..]).to_vec();
        bytes.push(PrincipalIdClass::Derived as u8);
        PrincipalId::try_from(&bytes[..]).unwrap()
    }

    pub const fn new_anonymous() -> Self {
        PrincipalId(Principal::anonymous())
    }

    pub fn authenticates_for_pubkey(&self, pubkey: &[u8]) -> bool {
        let blob = self.as_slice();
        if blob.len() != Self::HASH_LEN_IN_BYTES + 1 {
            return false;
        }
        if self.class() != Ok(PrincipalIdClass::SelfAuthenticating) {
            return false;
        }
        if Sha224::hash(pubkey) != blob[0..Self::HASH_LEN_IN_BYTES] {
            return false;
        }
        true
    }

    pub fn is_self_authenticating(&self) -> bool {
        let blob = self.as_slice();
        if blob.len() != Self::HASH_LEN_IN_BYTES + 1 {
            return false;
        }
        if self.class() != Ok(PrincipalIdClass::SelfAuthenticating) {
            return false;
        }
        true
    }

    pub fn is_derived(&self, registerer: &PrincipalId, seed: &[u8]) -> bool {
        PrincipalId::new_derived(registerer, seed) == *self
    }

    pub fn is_anonymous(&self) -> bool {
        self.as_slice() == [PrincipalIdClass::Anonymous as u8]
    }
}

#[cfg(feature = "fuzzing_code")]
impl<'a> Arbitrary<'a> for PrincipalId {
    fn arbitrary(u: &mut Unstructured<'a>) -> ArbitraryResult<Self> {
        let principal = match u8::arbitrary(u)? {
            u8::MAX => PrincipalId(Principal::management_canister()),
            254_u8 => PrincipalId::new_anonymous(),
            _ => {
                let length: usize = u.int_in_range(1..=PrincipalId::MAX_LENGTH_IN_BYTES)?;
                let mut result: Vec<u8> = Vec::with_capacity(length);
                for _ in 0..length {
                    result.push(u8::arbitrary(u)?);
                }
                // non-anonymous principal cannot have type ANONYMOUS
                // adapt by changing the last byte.
                let last = result.last_mut().unwrap();
                if PrincipalIdClass::try_from(*last) == Ok(PrincipalIdClass::Anonymous) {
                    *last = u8::MAX
                }
                PrincipalId::try_from(&result[..]).unwrap()
            }
        };
        Ok(principal)
    }
}

impl candid::CandidType for PrincipalId {
    fn id() -> TypeId {
        TypeId::of::<PrincipalId>()
    }
    fn _ty() -> Type {
        TypeInner::Principal.into()
    }
    fn idl_serialize<S>(&self, serializer: S) -> Result<(), S::Error>
    where
        S: candid::types::Serializer,
    {
        serializer.serialize_principal(self.as_slice())
    }
}

impl From<&PrincipalId> for PrincipalIdProto {
    fn from(id: &PrincipalId) -> Self {
        PrincipalIdProto {
            serialized_id: id.as_slice().to_vec(),
        }
    }
}

impl From<&mut PrincipalId> for PrincipalIdProto {
    fn from(id: &mut PrincipalId) -> Self {
        PrincipalIdProto {
            serialized_id: id.as_slice().to_vec(),
        }
    }
}

impl From<PrincipalId> for PrincipalIdProto {
    fn from(id: PrincipalId) -> Self {
        PrincipalIdProto {
            serialized_id: id.as_slice().to_vec(),
        }
    }
}

impl From<PrincipalIdProto> for PrincipalId {
    fn from(pb: PrincipalIdProto) -> Self {
        PrincipalId::try_from(pb.serialized_id).unwrap()
    }
}

/// Encode/Decode a [`PrincipalId`] from/to protobuf.
///
/// This acts as a wrapper around the actual (prost generated)
/// protobuf type, which defines the pb on-wire format for
/// [`PrincipalId`]. Prost generated types can map this type instead
/// of the generated type and use it seamlessly, which is particularly
/// useful when those types are also candid types.
impl prost::Message for PrincipalId {
    fn encode_raw(&self, buf: &mut impl bytes::buf::BufMut) {
        let pid_proto = PrincipalIdProto::from(self);
        pid_proto.encode_raw(buf)
    }

    fn merge_field(
        &mut self,
        tag: u32,
        wire_type: prost::encoding::WireType,
        buf: &mut impl bytes::buf::Buf,
        ctx: prost::encoding::DecodeContext,
    ) -> std::result::Result<(), prost::DecodeError> {
        let mut pid_proto = PrincipalIdProto::from(*self);
        pid_proto.merge_field(tag, wire_type, buf, ctx)?;
        *self = Self::from(pid_proto);
        Ok(())
    }
    fn encoded_len(&self) -> usize {
        PrincipalIdProto::from(self).encoded_len()
    }

    fn clear(&mut self) {
        let mut pid_proto = PrincipalIdProto::from(*self);
        pid_proto.clear();
        *self = Self::from(pid_proto);
    }
}

impl From<PrincipalId> for pb::PrincipalId {
    fn from(id: PrincipalId) -> Self {
        Self { raw: id.into_vec() }
    }
}

impl TryFrom<pb::PrincipalId> for PrincipalId {
    type Error = PrincipalIdError;

    fn try_from(value: pb::PrincipalId) -> Result<Self, Self::Error> {
        Self::try_from(&value.raw[..])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::collection::vec as pvec;
    use proptest::prelude::*;
    use std::str::FromStr;
    use strum::IntoEnumIterator;

    fn arb_principal_id() -> BoxedStrategy<PrincipalId> {
        prop_oneof![
            Just(PrincipalId(Principal::management_canister())), // `[]`
            Just(PrincipalId::new_anonymous()),                  // `[ANONYMOUS]`
            pvec(0..u8::MAX - 1, 1..PrincipalId::MAX_LENGTH_IN_BYTES).prop_map(|mut b| {
                // it's illegal for non-anonymous principals to end in `ANONYMOUS`
                // so remap trailing `ANONYMOUS` bytes
                const ANONYMOUS: u8 = 4;
                let last = b.last_mut().unwrap();
                if *last == ANONYMOUS {
                    *last = u8::MAX
                }
                PrincipalId::try_from(&b[..]).unwrap()
            }),
        ]
        .boxed()
    }

    proptest! {
        #[test]
        fn roundtrip_blob(id in arb_principal_id()) {
            let blob: Vec<u8> = id.to_vec();
            assert_eq!(PrincipalId::try_from(&blob[..]).unwrap(), id);
        }

        #[test]
        fn roundtrip_text(id in arb_principal_id()) {
            let text : String = id.to_string();
            assert_eq!(PrincipalId::from_str(&text[..]), Ok(id));
        }

        #[test]
        fn parse_from_str_does_not_crash(s in "\\PC*") {
            let _ignore = PrincipalId::from_str(&s[..]);
        }
    }

    #[test]
    fn parse_bad_checksum() {
        assert_eq!(
            PrincipalId::from_str("5h74t-uga73-7nadi"),
            Err(PrincipalIdError(PrincipalError::CheckSequenceNotMatch()))
        );
    }

    #[test]
    fn parse_too_short() {
        assert_eq!(
            PrincipalId::from_str(""),
            Err(PrincipalIdError(PrincipalError::TextTooShort()))
        );
        assert_eq!(
            PrincipalId::from_str("vpgq"),
            Err(PrincipalIdError(PrincipalError::TextTooShort()))
        );
    }

    #[test]
    fn parse_too_long() {
        assert_eq!(
            PrincipalId::from_str(
                "fmakz-kp753-o4zo5-ktgeh-ozsvi-qzsee-ia77x-n3tf3-vkmyq-53gkv-cdgiq"
            ),
            Err(PrincipalIdError(PrincipalError::TextTooLong()))
        )
    }

    #[test]
    fn parse_not_normalized() {
        let good =
            PrincipalId::from_str("bfozs-kwa73-7nadi").expect("PrincipalId::from_str failed");
        // In the SPEC:
        // The textual representation is conventionally printed with lower case letters, but parsed case-insensitively.
        assert_eq!(PrincipalId::from_str("BFOZS-KWA73-7NADI"), Ok(good));
        assert_eq!(
            PrincipalId::from_str("bfozskwa737nadi"),
            Err(PrincipalIdError(PrincipalError::AbnormalGrouped(
                good.into()
            )))
        );
        assert_eq!(
            PrincipalId::from_str("bf-oz-sk-wa737-nadi"),
            Err(PrincipalIdError(PrincipalError::AbnormalGrouped(
                good.into()
            )))
        );
    }

    /// Now the tests related to the special classes

    #[test]
    fn parse_opaque_id_ok() {
        assert_eq!(
            PrincipalId::from_str("2chl6-4hpzw-vqaaa-aaaaa-c"),
            Ok(PrincipalId::new_opaque(
                &[0xef, 0xcd, 0xab, 0x00, 0x00, 0x00, 0x00, 0x00][..]
            ))
        );
    }

    #[test]
    fn parse_self_authenticating_id_ok() {
        let key = [
            0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
            0x11, 0x00, 0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44,
            0x33, 0x22, 0x11, 0x00,
        ];
        let id = PrincipalId::new_self_authenticating(&key);
        assert_eq!(
            PrincipalId::from_str(
                "bngem-gzprz-dtr6o-xnali-fgmfi-fjgpb-rya7j-x2idk-3eh6u-4v7tx-hqe"
            ),
            Ok(id)
        );
        assert!(id.authenticates_for_pubkey(&key));
    }

    #[test]
    fn parse_derived_id_ok() {
        let registerer = PrincipalId::try_from(
            &[
                0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
                0x11, 0x00, 0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44,
                0x33,
            ][..],
        )
        .unwrap();
        let seed = [0xdd, 0xcc, 0xbb, 0xaa, 0xdd, 0xcc, 0xbb, 0xaa];
        let id = PrincipalId::new_derived(&registerer, &seed);
        assert_eq!(
            PrincipalId::from_str(
                "c2u3y-w273i-ols77-om7wu-jzrdm-gxxz3-b75cc-3ajdg-mauzk-hm5vh-jag"
            ),
            Ok(id)
        );

        assert!(id.is_derived(&registerer, &seed));
    }

    #[test]
    fn parse_anonymous_id_ok() {
        assert!(PrincipalId::new_anonymous().is_anonymous());
        assert_eq!(
            PrincipalId::from_str("2vxsx-fae"),
            Ok(PrincipalId::new_anonymous())
        );
    }

    #[test]
    fn can_be_deserialized_from_blob() {
        let principal = PrincipalId::new_opaque(&[1, 2, 3, 4][..]);
        let cbor_bytes =
            serde_cbor_2::to_vec(&principal).expect("failed to serialize principal id");
        let parsed: PrincipalId =
            serde_cbor_2::from_slice(&cbor_bytes[..]).expect("failed to deserialize principal id");
        assert_eq!(principal, parsed);
    }

    #[test]
    fn sorts_correctly() {
        let mut v = vec![
            PrincipalId::from_str("2chl6-4hpzw-vqaaa-aaaaa-c").unwrap(),
            PrincipalId::from_str(
                "c2u3y-w273i-ols77-om7wu-jzrdm-gxxz3-b75cc-3ajdg-mauzk-hm5vh-jag",
            )
            .unwrap(),
            PrincipalId::try_from(&[3, 0, 0, 0, 0, 0, 0, 0, 253, 1][..]).unwrap(),
            PrincipalId::from_str("bfozs-kwa73-7nadi").unwrap(),
            PrincipalId::from_str("aaaaa-aa").unwrap(),
            PrincipalId::from_str("2vxsx-fae").unwrap(),
            PrincipalId::try_from(&[4, 0, 0, 0, 0, 0, 0, 0, 253, 1][..]).unwrap(),
            PrincipalId::try_from(&[0, 0, 0, 0, 0, 0, 0, 0, 253, 1][..]).unwrap(),
            PrincipalId::try_from(&[1, 0, 0, 0, 0, 0, 0, 0, 253, 1][..]).unwrap(),
        ];
        v.sort_unstable();
        assert_eq!(
            v,
            vec![
                PrincipalId::from_str("aaaaa-aa").unwrap(),
                PrincipalId::from_str("2vxsx-fae").unwrap(),
                PrincipalId::from_str("bfozs-kwa73-7nadi").unwrap(),
                PrincipalId::from_str("2chl6-4hpzw-vqaaa-aaaaa-c").unwrap(),
                PrincipalId::try_from(&[0, 0, 0, 0, 0, 0, 0, 0, 253, 1][..]).unwrap(),
                PrincipalId::try_from(&[1, 0, 0, 0, 0, 0, 0, 0, 253, 1][..]).unwrap(),
                PrincipalId::try_from(&[3, 0, 0, 0, 0, 0, 0, 0, 253, 1][..]).unwrap(),
                PrincipalId::try_from(&[4, 0, 0, 0, 0, 0, 0, 0, 253, 1][..]).unwrap(),
                PrincipalId::from_str(
                    "c2u3y-w273i-ols77-om7wu-jzrdm-gxxz3-b75cc-3ajdg-mauzk-hm5vh-jag"
                )
                .unwrap(),
            ]
        );
    }

    #[test]
    fn hashes_correctly() {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};

        fn calculate_hash<T: Hash>(t: &T) -> u64 {
            let mut s = DefaultHasher::new();
            t.hash(&mut s);
            s.finish()
        }
        fn hash_id_string(s: &str) -> u64 {
            calculate_hash(&PrincipalId::from_str(s).unwrap())
        }
        fn hash_id_slice(v: &[u8]) -> u64 {
            calculate_hash(&PrincipalId::try_from(v).unwrap())
        }

        assert_eq!(hash_id_string("aaaaa-aa"), 7819764810086413800);
        assert_eq!(hash_id_string("2vxsx-fae"), 265120109611795366);
        assert_eq!(hash_id_string("bfozs-kwa73-7nadi"), 5239847422961869918);
        assert_eq!(
            hash_id_string("2chl6-4hpzw-vqaaa-aaaaa-c"),
            4991410779248500671
        );
        assert_eq!(
            hash_id_string("c2u3y-w273i-ols77-om7wu-jzrdm-gxxz3-b75cc-3ajdg-mauzk-hm5vh-jag"),
            15210277524485168571
        );

        assert_eq!(
            hash_id_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 253, 1]),
            727338461816966860
        );
        assert_eq!(
            hash_id_slice(&[1, 0, 0, 0, 0, 0, 0, 0, 253, 1]),
            297900807593556648
        );
        assert_eq!(
            hash_id_slice(&[3, 0, 0, 0, 0, 0, 0, 0, 253, 1]),
            11403466979739875017
        );
        assert_eq!(
            hash_id_slice(&[4, 0, 0, 0, 0, 0, 0, 0, 253, 1]),
            7553483959829495483
        );
    }

    #[test]
    fn test_class_round_trip() {
        let mut count = 0;
        for class in PrincipalIdClass::iter() {
            assert_eq!(PrincipalIdClass::try_from(class as u8), Ok(class));
            count += 1;
        }
        // This is to make sure the above loop actually does something
        // interesting. (If more classes are added later, this will need to be
        // updated to reflect.)
        assert_eq!(count, 4);

        assert!(PrincipalIdClass::try_from(42).is_err());
    }

    #[test]
    fn test_class() {
        assert_eq!(
            PrincipalId::new_opaque(&[42][..]).class(),
            Ok(PrincipalIdClass::Opaque)
        );
        assert_eq!(
            PrincipalId::new_self_authenticating(&[42][..]).class(),
            Ok(PrincipalIdClass::SelfAuthenticating)
        );
        assert_eq!(
            PrincipalId::new_derived(&PrincipalId::new_user_test_id(42), &[42][..]).class(),
            Ok(PrincipalIdClass::Derived)
        );
        assert_eq!(
            PrincipalId::new_anonymous().class(),
            Ok(PrincipalIdClass::Anonymous)
        );
    }
}
