use super::envelopes::representative_call;
use super::types::{
    CanisterMethodName, ConstructionPayloadsRequestMetadata, SignedTransaction, UnsignedTransaction,
};
use crate::common::constants::{
    CANISTER_METHOD_ARGS_SKIPPING_QUOTA, MAX_CANISTER_METHOD_ARGS_BYTES,
    MAX_ENVELOPES_PER_TRANSACTION, MAX_PUBLIC_KEY_BYTES, MAX_SIGNATURE_BYTES,
};
use crate::common::utils::utils::{
    icrc1_operation_to_rosetta_core_operations, rosetta_core_operations_to_icrc1_operation,
};
use anyhow::{Context, bail};
use candid::{CandidType, DecoderConfig, Encode, Principal, decode_one_with_config};
use ic_agent::agent::{Envelope, EnvelopeContent};
use ic_rosetta_api::models::ConstructionParseResponse;
use icrc_ledger_agent::Icrc1Agent;
use icrc_ledger_types::icrc1::account::Account;
use icrc_ledger_types::icrc1::transfer::{Memo, TransferArg};
use icrc_ledger_types::icrc2::approve::ApproveArgs;
use icrc_ledger_types::icrc2::transfer_from::TransferFromArgs;
use rosetta_core::objects::{Currency, Operation, PublicKey, Signature, SigningPayload};
use rosetta_core::response_types::ConstructionHashResponse;
use rosetta_core::response_types::{ConstructionCombineResponse, ConstructionPayloadsResponse};
use rosetta_core::{
    identifiers::TransactionIdentifier, response_types::ConstructionSubmitResponse,
};
use serde::de::DeserializeOwned;
use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::Arc;

fn build_serialized_bytes<T: serde::Serialize + std::fmt::Debug>(
    object: &T,
) -> anyhow::Result<Vec<u8>> {
    let mut buf = vec![];
    ciborium::ser::into_writer(&object, &mut buf)
        .with_context(|| format!("Failed to serialize object {object:?}"))?;
    Ok(buf)
}

// The Request id is linked to the EnvelopeContent and is the actual content of the request to the IC that needs to be signed to authenticate the caller
fn build_signable_payload(envelope_content: &EnvelopeContent) -> String {
    hex::encode(envelope_content.to_request_id().signable())
}

fn build_envelope_from_signature_and_envelope_content<'a>(
    signature: &Signature,
    envelope_content: EnvelopeContent,
) -> anyhow::Result<Envelope<'a>> {
    let envelope = Envelope {
        content: Cow::Owned(envelope_content),
        sender_pubkey: Some(signature.public_key.get_der_encoding()?),
        sender_sig: Some(hex::decode(&signature.hex_bytes)?),
        sender_delegation: None,
    };
    Ok(envelope)
}

pub async fn handle_construction_submit(
    signed_transaction: SignedTransaction<'_>,
    canister_id: Principal,
    icrc1_agent: Arc<Icrc1Agent>,
) -> anyhow::Result<ConstructionSubmitResponse> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos() as u64;
    let valid_ingress_end: u64 = now.saturating_add(ic_limits::MAX_INGRESS_TTL.as_nanos() as u64);

    // Every envelope carries the same call, addressed to this network's ledger, so the one sent is
    // the one parse and hash describe.
    representative_call(
        signed_transaction
            .envelopes
            .iter()
            .map(|envelope| envelope.content.as_ref()),
        canister_id,
    )?;

    // We start at the highest ingress expiry and work our way down to the first ingress expiry that is currently valid
    if let Some(envelope) = signed_transaction
        .envelopes
        .into_iter()
        .filter(|envelope| {
            // We need to make sure that the envelope we have currently selected is valid
            // The envelope is valid if it expires within the next INGRESS INTERVAL
            envelope.content.ingress_expiry() <= valid_ingress_end
                && envelope.content.ingress_expiry() >= now
        })
        .max_by_key(|envelope| envelope.content.ingress_expiry())
    {
        // Forward the call envelope to the IC
        let call_envelope_serialized = build_serialized_bytes(&envelope)?;
        icrc1_agent
            .agent
            .update_signed(canister_id, call_envelope_serialized)
            .await?;

        let transaction_identifier = TransactionIdentifier {
            hash: build_transaction_hash_from_envelope_content(&envelope.content)?,
        };

        return Ok(ConstructionSubmitResponse {
            transaction_identifier,
            metadata: None,
        });
    }

    bail!("No valid envelopes found in the signed transaction");
}

/// Decodes ledger method arguments taken from a client-supplied envelope under a skipping quota,
/// so that the work spent on skipped values is bounded whatever vector lengths they declare. The
/// decoded values only contain byte vectors, so the size limit already bounds them.
fn decode_canister_method_args<T>(candid_bytes: &[u8]) -> Result<T, candid::Error>
where
    T: CandidType + DeserializeOwned,
{
    let mut config = DecoderConfig::new();
    config.set_skipping_quota(CANISTER_METHOD_ARGS_SKIPPING_QUOTA);
    decode_one_with_config(candid_bytes, &config)
}

// Tries to convert a CanisterMethodArg into an icrc1::Transaction
// Fails if the underlying method is not supported by icrc1 ledgers
pub fn build_icrc1_transaction_from_canister_method_args(
    canister_method_name: &CanisterMethodName,
    caller: &Principal,
    candid_bytes: Vec<u8>,
) -> anyhow::Result<crate::common::storage::types::IcrcTransaction> {
    validate_canister_method_args_size(&candid_bytes)?;
    Ok(match canister_method_name {
        CanisterMethodName::Icrc2Approve => {
            let ApproveArgs {
                spender,
                amount,
                from_subaccount,
                fee,
                expected_allowance,
                expires_at,
                memo,
                created_at_time,
            } = decode_canister_method_args::<ApproveArgs>(&candid_bytes).with_context(|| {
                format!("Could not decode approve args from: {candid_bytes:?} ")
            })?;

            let operation = crate::common::storage::types::IcrcOperation::Approve {
                spender,
                amount,
                from: Account {
                    owner: *caller,
                    subaccount: from_subaccount,
                },
                fee,
                expected_allowance,
                expires_at,
            };
            crate::common::storage::types::IcrcTransaction {
                operation,
                memo,
                created_at_time,
            }
        }
        CanisterMethodName::Icrc2TransferFrom => {
            let TransferFromArgs {
                to,
                amount,
                from,
                spender_subaccount,
                fee,
                memo,
                created_at_time,
            } = decode_canister_method_args::<TransferFromArgs>(&candid_bytes).with_context(
                || format!("Could not decode transfer from args from: {candid_bytes:?} "),
            )?;

            let operation = crate::common::storage::types::IcrcOperation::Transfer {
                to,
                amount,
                from,
                spender: Some(Account {
                    owner: *caller,
                    subaccount: spender_subaccount,
                }),
                fee,
            };
            crate::common::storage::types::IcrcTransaction {
                operation,
                memo,
                created_at_time,
            }
        }
        CanisterMethodName::Icrc1Transfer => {
            let TransferArg {
                to,
                amount,
                from_subaccount,
                fee,
                memo,
                created_at_time,
            } = decode_canister_method_args::<TransferArg>(&candid_bytes).with_context(|| {
                format!("Could not decode transfer args from: {candid_bytes:?} ")
            })?;

            let operation = crate::common::storage::types::IcrcOperation::Transfer {
                to,
                amount,
                from: Account {
                    owner: *caller,
                    subaccount: from_subaccount,
                },
                spender: None,
                fee,
            };
            crate::common::storage::types::IcrcTransaction {
                operation,
                memo,
                created_at_time,
            }
        }
    })
}

pub fn build_transaction_hash_from_envelope_content(
    envelope_content: &EnvelopeContent,
) -> anyhow::Result<String> {
    // First we can derive the canister method args and the caller of the function from the envelope content
    let canister_method_name = CanisterMethodName::new_from_envelope_content(envelope_content)?;

    let candid_encoded_bytes = match envelope_content {
        EnvelopeContent::Call { arg, .. } => arg.clone(),
        _ => bail!(
            "Wrong EnvelopeContent type, expected EnvelopeContent::Call, got {:?}",
            envelope_content
        ),
    };

    // Then we can derive the icrc1 transaction from the canister method args and the caller
    let icrc1_transaction = build_icrc1_transaction_from_canister_method_args(
        &canister_method_name,
        envelope_content.sender(),
        candid_encoded_bytes,
    )?;

    Ok(hex::encode(icrc1_transaction.hash()))
}

pub fn build_icrc1_ledger_canister_method_args(
    operation: crate::common::storage::types::IcrcOperation,
    memo: Option<Memo>,
    created_at_time: u64,
) -> anyhow::Result<Vec<u8>> {
    match operation {
        crate::common::storage::types::IcrcOperation::Burn { .. } => {
            bail!("Burn Operation not supported")
        }
        crate::common::storage::types::IcrcOperation::Mint { .. } => {
            bail!("Mint Operation not supported")
        }
        crate::common::storage::types::IcrcOperation::Approve {
            from,
            spender,
            amount,
            expected_allowance,
            expires_at,
            fee,
        } => Encode!(&ApproveArgs {
            from_subaccount: from.subaccount,
            spender,
            amount,
            expected_allowance,
            expires_at,
            fee,
            memo: memo.clone(),
            created_at_time: Some(created_at_time),
        }),
        crate::common::storage::types::IcrcOperation::Transfer {
            from,
            to,
            amount,
            fee,
            spender,
        } => {
            if let Some(spender) = spender {
                Encode!(&TransferFromArgs {
                    spender_subaccount: spender.subaccount,
                    from,
                    to,
                    fee,
                    created_at_time: Some(created_at_time),
                    memo,
                    amount,
                })
            } else {
                Encode!(&TransferArg {
                    from_subaccount: from.subaccount,
                    to,
                    fee,
                    created_at_time: Some(created_at_time),
                    memo,
                    amount,
                })
            }
        }
        crate::common::storage::types::IcrcOperation::FeeCollector { .. } => {
            bail!("FeeCollector Operation not supported")
        }
        crate::common::storage::types::IcrcOperation::AuthorizedMint { .. } => {
            bail!("AuthorizedMint operation not supported")
        }
        crate::common::storage::types::IcrcOperation::AuthorizedBurn { .. } => {
            bail!("AuthorizedBurn operation not supported")
        }
    }
    .context("Unable to encode canister method args")
}

pub fn extract_caller_principal_from_rosetta_core_operation(
    operations: Vec<rosetta_core::objects::Operation>,
) -> anyhow::Result<Principal> {
    let icrc1_operation = rosetta_core_operations_to_icrc1_operation(operations)?;
    extract_caller_principal_from_icrc1_ledger_operation(&icrc1_operation)
}

/// This function takes in an icrc1 ledger operation and returns the principal that needs to call the icrc1 ledger for the given operation to be successful
fn extract_caller_principal_from_icrc1_ledger_operation(
    operation: &crate::common::storage::types::IcrcOperation,
) -> anyhow::Result<Principal> {
    Ok(match operation {
        crate::common::storage::types::IcrcOperation::Burn { .. } => {
            bail!("Burn Operation not supported")
        }
        crate::common::storage::types::IcrcOperation::Mint { .. } => {
            bail!("Mint Operation not supported")
        }
        crate::common::storage::types::IcrcOperation::Approve { from, .. } => from.owner,
        crate::common::storage::types::IcrcOperation::Transfer { from, spender, .. } => {
            spender.unwrap_or(*from).owner
        }
        crate::common::storage::types::IcrcOperation::FeeCollector { .. } => {
            bail!("FeeCollector Operation not supported")
        }
        crate::common::storage::types::IcrcOperation::AuthorizedMint { .. } => {
            bail!("AuthorizedMint operation not supported")
        }
        crate::common::storage::types::IcrcOperation::AuthorizedBurn { .. } => {
            bail!("AuthorizedBurn operation not supported")
        }
    })
}

pub fn handle_construction_hash(
    signed_transaction: SignedTransaction,
    ledger_id: Principal,
) -> anyhow::Result<ConstructionHashResponse> {
    // Every envelope carries the same call, and therefore the same ledger transaction.
    let envelope_content = representative_call(
        signed_transaction
            .envelopes
            .iter()
            .map(|envelope| envelope.content.as_ref()),
        ledger_id,
    )?;

    Ok(ConstructionHashResponse {
        transaction_identifier: TransactionIdentifier {
            hash: build_transaction_hash_from_envelope_content(envelope_content)?,
        },
        metadata: serde_json::map::Map::new(),
    })
}

pub fn handle_construction_combine(
    unsigned_transaction: UnsignedTransaction,
    signatures: Vec<Signature>,
    ledger_id: Principal,
) -> anyhow::Result<ConstructionCombineResponse> {
    let num_envelopes = unsigned_transaction.envelope_contents.len();
    if num_envelopes > MAX_ENVELOPES_PER_TRANSACTION {
        bail!(
            "The number of envelopes must not exceed {MAX_ENVELOPES_PER_TRANSACTION}: got {num_envelopes}"
        );
    }
    if num_envelopes != signatures.len() {
        bail!("Number of signatures does not match number of envelopes");
    }
    // Refuse to sign envelopes that carry different calls, since the one that gets submitted need
    // not be the one described, or a call to another canister than this network's ledger.
    representative_call(&unsigned_transaction.envelope_contents, ledger_id)?;

    let mut request_id_to_signature = std::collections::HashMap::new();
    for signature in &signatures {
        validate_signature_size(signature)?;
        if request_id_to_signature.contains_key(&signature.signing_payload.hex_bytes) {
            bail!("Duplicate request_id found in signatures: {:?}", signature);
        }

        request_id_to_signature.insert(signature.signing_payload.hex_bytes.clone(), signature);
    }

    // The envelopes have distinct request ids, and there are as many envelopes as signatures, so
    // every signature is used exactly once.
    let mut request_ids = HashSet::with_capacity(num_envelopes);
    let mut envelopes = vec![];
    for envelope_content in &unsigned_transaction.envelope_contents {
        let request_id = build_signable_payload(envelope_content);
        if !request_ids.insert(request_id.clone()) {
            bail!("A transaction must not contain repeated envelopes");
        }
        let signature = request_id_to_signature
            .get(&request_id)
            .context("Failed to find signature for request id")?;

        let envelope = build_envelope_from_signature_and_envelope_content(
            signature,
            envelope_content.clone(),
        )?;

        envelopes.push(envelope);
    }

    Ok(ConstructionCombineResponse {
        signed_transaction: hex::encode(serde_cbor_2::to_vec(&SignedTransaction { envelopes })?),
    })
}

/// Validates the size of a signature and its public key before they are copied into an envelope.
fn validate_signature_size(signature: &Signature) -> anyhow::Result<()> {
    if signature.hex_bytes.len() > 2 * MAX_SIGNATURE_BYTES {
        bail!("A signature must not be larger than {MAX_SIGNATURE_BYTES} bytes");
    }
    if signature.public_key.hex_bytes.len() > 2 * MAX_PUBLIC_KEY_BYTES {
        bail!("A public key must not be larger than {MAX_PUBLIC_KEY_BYTES} bytes");
    }
    Ok(())
}

fn build_payloads_from_call_envelope_content(
    call_envelope_content: &EnvelopeContent,
    sender_public_key: &PublicKey,
) -> anyhow::Result<SigningPayload> {
    if !matches!(call_envelope_content, EnvelopeContent::Call { .. }) {
        bail!(
            "Wrong EnvelopeContent type, expected EnvelopeContent::Call, got {:?}",
            call_envelope_content
        );
    };

    // This is the payload that needs to be signed for the update call to the Canister on the IC
    let signer_account = Account::from(*call_envelope_content.sender());

    let signing_payload = SigningPayload {
        address: None,
        account_identifier: Some(signer_account.into()),
        hex_bytes: build_signable_payload(call_envelope_content),
        signature_type: Some(sender_public_key.curve_type.into()),
    };

    Ok(signing_payload)
}

/// Validates the size of the canister method arguments before they are copied into every envelope.
fn validate_canister_method_args_size(canister_method_args: &[u8]) -> anyhow::Result<()> {
    if canister_method_args.len() > MAX_CANISTER_METHOD_ARGS_BYTES {
        bail!(
            "The canister method arguments must not be longer than {MAX_CANISTER_METHOD_ARGS_BYTES} bytes: Length: {}",
            canister_method_args.len()
        );
    }
    Ok(())
}

pub fn handle_construction_payloads(
    rosetta_core_operations: Vec<Operation>,
    created_at_time: u64,
    memo: Option<Memo>,
    canister_id: Principal,
    sender_public_key: PublicKey,
    ingress_expiries: Vec<u64>,
) -> anyhow::Result<ConstructionPayloadsResponse> {
    // Parse the canister method name from the operation type
    let canister_method_name =
        CanisterMethodName::new_from_rosetta_core_operations(&rosetta_core_operations)?;

    // First we need to convert the generic operations into icrc1 operations
    let icrc1_operation = rosetta_core_operations_to_icrc1_operation(rosetta_core_operations)?;

    let caller = extract_caller_principal_from_icrc1_ledger_operation(&icrc1_operation)?;

    // We can now build the canister method args used to call the icrc1 ledger
    let canister_method_args =
        build_icrc1_ledger_canister_method_args(icrc1_operation, memo, created_at_time)?;
    validate_canister_method_args_size(&canister_method_args)?;

    let mut signing_payloads = Vec::new();
    let mut envelope_contents = Vec::new();
    for (nonce, ingress_expiry) in ingress_expiries.iter().enumerate() {
        // Rosetta will send an envelope containing the update information to a replica
        let envelope_content = EnvelopeContent::Call {
            canister_id,
            method_name: canister_method_name.to_string(),
            arg: canister_method_args.clone(),
            nonce: Some(nonce.to_ne_bytes().to_vec()),
            sender: caller,
            ingress_expiry: *ingress_expiry,
            sender_info: None,
        };

        // For every operation we create a call envelope
        // For every envelope we create a signing payload
        let payload =
            build_payloads_from_call_envelope_content(&envelope_content, &sender_public_key)?;

        signing_payloads.push(payload);
        envelope_contents.push(envelope_content);
    }

    Ok(ConstructionPayloadsResponse {
        unsigned_transaction: UnsignedTransaction { envelope_contents }.to_string(),
        payloads: signing_payloads,
    })
}

pub fn handle_construction_parse(
    envelope_contents: Vec<EnvelopeContent>,
    currency: Currency,
    ledger_id: Principal,
    ingress_expiry_start: Option<u64>,
    ingress_expiry_end: Option<u64>,
    transaction_is_signed: bool,
) -> anyhow::Result<ConstructionParseResponse> {
    // Every envelope carries the same call, addressed to the ledger whose token the operations are
    // displayed in, so the one described stands for the one submitted.
    let envelope_content = representative_call(&envelope_contents, ledger_id)?;
    let EnvelopeContent::Call { arg, .. } = envelope_content else {
        bail!(
            "Wrong EnvelopeContent type, expected EnvelopeContent::Call, got {:?}",
            envelope_content
        );
    };

    // First we can derive the canister method args and the caller of the function from the https update
    let canister_method_name = CanisterMethodName::new_from_envelope_content(envelope_content)?;

    // Then we can derive the icrc1 transaction from the canister method args and the caller
    let icrc1_transaction = build_icrc1_transaction_from_canister_method_args(
        &canister_method_name,
        envelope_content.sender(),
        arg.clone(),
    )?;

    let fee = match &icrc1_transaction.operation {
        crate::common::storage::types::IcrcOperation::Transfer { fee, .. } => fee.clone(),
        crate::common::storage::types::IcrcOperation::Approve { fee, .. } => fee.clone(),
        _ => bail!(
            "Operation type not supported: {:?}",
            icrc1_transaction.operation
        ),
    };

    // For the response object we need to convert the icrc1 transaction to a rosetta core operation
    let operations =
        icrc1_operation_to_rosetta_core_operations(icrc1_transaction.operation, currency, fee)?;

    // Metadata stays the same for all transactions requested in the same batch.
    let metadata = Some(
        ConstructionPayloadsRequestMetadata {
            memo: icrc1_transaction
                .memo
                .map(|memo| memo.0.as_slice().to_vec()),
            created_at_time: icrc1_transaction.created_at_time,
            // The ingress start is the first ingress expiry set minus the ingress interval
            ingress_start: ingress_expiry_start.map(|start| {
                start.saturating_sub(
                    (ic_limits::MAX_INGRESS_TTL - ic_limits::PERMITTED_DRIFT).as_nanos() as u64,
                )
            }),
            ingress_end: ingress_expiry_end,
        }
        .try_into()?,
    );

    let account_identifier_signers =
        transaction_is_signed.then(|| vec![Account::from(*envelope_content.sender()).into()]);

    Ok(ConstructionParseResponse {
        operations,
        account_identifier_signers,
        metadata,
    })
}

#[cfg(test)]
mod tests;
