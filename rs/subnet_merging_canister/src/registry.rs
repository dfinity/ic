//! Looking up records in the registry canister at given registry versions.

use crate::validation::{BlsPublicKey, parse_subnet_public_key};
use async_trait::async_trait;
use candid::{CandidType, Deserialize, Principal};
use ic_base_types::{PrincipalId, SubnetId};
use ic_cdk::call::Call;
use ic_nns_constants::REGISTRY_CANISTER_ID;
use ic_protobuf::registry::subnet::v1::{CatchUpPackageContents, SubnetRecord};
use ic_registry_keys::{
    make_catch_up_package_contents_key, make_crypto_threshold_signing_pubkey_key,
    make_subnet_record_key,
};
use ic_registry_transport::{
    GetChunk, dechunkify_get_value_response_content,
    pb::v1::{HighCapacityRegistryGetValueResponse, RegistryGetValueRequest, registry_error::Code},
};
use prost::Message;
use serde_bytes::ByteBuf;

/// The value of a registry key at a registry version.
pub(crate) struct VersionedValue<T> {
    /// The registry version at which the key was last changed, at or before the
    /// registry version the value was looked up at.
    pub(crate) version: u64,
    pub(crate) value: T,
}

/// The threshold signing public key of `subnet_id` that the registry canister
/// holds at registry version `version`.
///
/// The registry holds the public key a subnet signs with at every version, and
/// keeps it at the versions before the subnet was deleted or got a new key.
pub(crate) async fn subnet_public_key(
    subnet_id: Principal,
    version: u64,
) -> Result<BlsPublicKey, String> {
    let key = make_crypto_threshold_signing_pubkey_key(subnet_id_of(subnet_id));
    let value = get_value(key, version)
        .await
        .map_err(|err| format!("failed to look up the public key: {err}"))?
        .ok_or_else(|| {
            format!("the registry holds no public key of the subnet at version {version}")
        })?;
    parse_subnet_public_key(&value.value)
}

/// The subnet record of `subnet_id` at registry version `version`.
pub(crate) async fn subnet_record(
    subnet_id: Principal,
    version: u64,
) -> Result<SubnetRecord, String> {
    let key = make_subnet_record_key(subnet_id_of(subnet_id));
    let value = get_decoded(key, version)
        .await
        .map_err(|err| format!("failed to look up the subnet record: {err}"))?
        .ok_or_else(|| {
            format!("the registry holds no subnet record of the subnet at version {version}")
        })?;
    Ok(value.value)
}

/// The CUP contents of `subnet_id` at registry version `version`, i.e. the
/// contents of the CUP the subnet is created or last recovered from, unless
/// the subnet does not exist at `version`.
pub(crate) async fn cup_contents(
    subnet_id: Principal,
    version: u64,
) -> Result<Option<VersionedValue<CatchUpPackageContents>>, String> {
    let key = make_catch_up_package_contents_key(subnet_id_of(subnet_id));
    get_decoded(key, version)
        .await
        .map_err(|err| format!("failed to look up the CUP contents: {err}"))
}

fn subnet_id_of(subnet_id: Principal) -> SubnetId {
    SubnetId::from(PrincipalId(subnet_id))
}

/// Like `get_value`, decoding the value as a protobuf encoded `T`.
async fn get_decoded<T: Message + Default>(
    key: String,
    version: u64,
) -> Result<Option<VersionedValue<T>>, String> {
    let Some(VersionedValue { version, value }) = get_value(key, version).await? else {
        return Ok(None);
    };
    let value = T::decode(value.as_slice())
        .map_err(|err| format!("failed to decode the value at version {version}: {err}"))?;
    Ok(Some(VersionedValue { version, value }))
}

/// The value of `key` in the registry at registry version `version`, or `None`
/// if the registry does not hold `key` at `version`, i.e. if `key` was never
/// inserted or was last changed by being deleted.
async fn get_value(key: String, version: u64) -> Result<Option<VersionedValue<Vec<u8>>>, String> {
    let request = RegistryGetValueRequest {
        version: Some(version),
        key: key.into_bytes(),
    };
    let response = Call::bounded_wait(REGISTRY_CANISTER_ID.get().0, "get_value")
        .with_raw_args(&request.encode_to_vec())
        .await
        .map_err(|err| format!("failed to call get_value of the registry canister: {err}"))?;
    let response = HighCapacityRegistryGetValueResponse::decode(response.into_bytes().as_slice())
        .map_err(|err| format!("failed to decode the response of get_value: {err}"))?;
    if let Some(error) = response.error {
        if error.code == Code::KeyNotPresent as i32 {
            return Ok(None);
        }
        return Err(format!(
            "get_value of the registry canister returned an error: {}",
            error.reason
        ));
    }
    let content = response
        .content
        .ok_or("get_value of the registry canister returned no value")?;
    let value = dechunkify_get_value_response_content(content, &RegistryCanister)
        .await
        .map_err(|err| format!("failed to fetch the chunks of a large value: {err}"))?;
    Ok(Some(VersionedValue {
        version: response.version,
        value,
    }))
}

/// Fetches the chunks of large values from the registry canister.
struct RegistryCanister;

/// The argument of `get_chunk` of the registry canister.
#[derive(CandidType, Deserialize)]
struct GetChunkRequest {
    content_sha256: Option<ByteBuf>,
}

/// The response of `get_chunk` of the registry canister, if successful.
#[derive(CandidType, Deserialize)]
struct Chunk {
    content: Option<ByteBuf>,
}

#[async_trait]
impl GetChunk for RegistryCanister {
    async fn get_chunk_without_validation(&self, content_sha256: &[u8]) -> Result<Vec<u8>, String> {
        let request = GetChunkRequest {
            content_sha256: Some(ByteBuf::from(content_sha256)),
        };
        let response = Call::bounded_wait(REGISTRY_CANISTER_ID.get().0, "get_chunk")
            .with_arg(request)
            .await
            .map_err(|err| format!("failed to call get_chunk of the registry canister: {err}"))?;
        let Chunk { content } = response
            .candid::<Result<Chunk, String>>()
            .map_err(|err| format!("failed to decode the response of get_chunk: {err}"))?
            .map_err(|err| {
                format!("get_chunk of the registry canister returned an error: {err}")
            })?;
        content
            .map(ByteBuf::into_vec)
            .ok_or_else(|| "get_chunk of the registry canister returned no chunk".to_string())
    }
}
