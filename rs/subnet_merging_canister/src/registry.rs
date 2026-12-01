//! Looking up the public keys of subnets in the registry canister.

use crate::validation::{BlsPublicKey, parse_subnet_public_key};
use candid::Principal;
use ic_base_types::{PrincipalId, SubnetId};
use ic_cdk::call::Call;
use ic_nns_constants::REGISTRY_CANISTER_ID;
use ic_registry_keys::make_crypto_threshold_signing_pubkey_key;
use ic_registry_transport::pb::v1::{
    HighCapacityRegistryGetValueResponse, RegistryGetValueRequest,
    high_capacity_registry_get_value_response::Content, registry_error::Code,
};
use prost::Message;

/// The threshold signing public key of `subnet_id` that the registry canister
/// holds at registry version `version`.
///
/// The registry holds the public key a subnet signs with at every version, and
/// keeps it at the versions before the subnet was deleted or got a new key.
pub(crate) async fn subnet_public_key(
    subnet_id: Principal,
    version: u64,
) -> Result<BlsPublicKey, String> {
    let lookup_error = |err: String| {
        format!("failed to look up the public key in the registry at version {version}: {err}")
    };
    let key = make_crypto_threshold_signing_pubkey_key(SubnetId::from(PrincipalId(subnet_id)));
    let request = RegistryGetValueRequest {
        version: Some(version),
        key: key.into_bytes(),
    };
    let response = Call::bounded_wait(REGISTRY_CANISTER_ID.get().0, "get_value")
        .with_raw_args(&request.encode_to_vec())
        .await
        .map_err(|err| lookup_error(format!("failed to call the registry canister: {err}")))?;
    let response = HighCapacityRegistryGetValueResponse::decode(response.into_bytes().as_slice())
        .map_err(|err| lookup_error(format!("failed to decode the response: {err}")))?;
    if let Some(error) = response.error {
        return Err(lookup_error(if error.code == Code::KeyNotPresent as i32 {
            "the registry holds no public key of the subnet".to_string()
        } else {
            format!("the registry canister returned an error: {}", error.reason)
        }));
    }
    match response.content {
        Some(Content::Value(value)) => parse_subnet_public_key(&value).map_err(lookup_error),
        Some(Content::LargeValueChunkKeys(_)) | None => Err(lookup_error(
            "the registry canister returned no value".to_string(),
        )),
    }
}
