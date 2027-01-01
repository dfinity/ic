//! This module is responsible for validating the wasm binaries that are
//! installed on the Internet Computer.

use super::{Complexity, WasmImportsDetails, WasmValidationDetails};

use ic_config::embedders::{Config as EmbeddersConfig, MAX_FUNCTIONS};
use ic_management_canister_types_private::MAX_ALLOWED_GLOBALS_COUNT;
use ic_replicated_state::canister_state::execution_state::{
    CustomSection, CustomSectionType, WasmMetadata,
};
use ic_types::{MAX_STABLE_MEMORY_IN_BYTES, NumBytes, NumInstructions};
use ic_wasm_types::{BinaryEncodedWasm, WasmValidationError};
use std::{
    cmp,
    collections::{BTreeMap, HashMap, HashSet},
    num::NonZero,
};

use crate::wasmtime_embedder::{
    MAX_STORE_TABLE_ELEMENTS, STABLE_BYTEMAP_MEMORY_NAME, STABLE_MEMORY_NAME, WASM_HEAP_MEMORY_NAME,
};
use crate::{
    MAX_WASM_STACK_SIZE, MIN_GUARD_REGION_SIZE,
    wasm_utils::instrumentation::{
        ACCESSED_PAGES_COUNTER_GLOBAL_NAME, DIRTY_PAGES_COUNTER_GLOBAL_NAME,
        HEAP_PAGE_BUDGET_GLOBAL_NAME, WasmMemoryType, main_memory_type,
    },
};
use wirm::{
    DataSegment, DataSegmentKind, DataType, InitInstr, Module,
    ir::{
        id::{FunctionID, TypeID},
        module::{
            LocalOrImport, module_functions::FuncKind, module_globals::GlobalKind,
            module_types::Types,
        },
        types::{Body, Value},
    },
    wasmparser::{ExternalKind, Operator, RefType, TypeRef, ValType},
};

use crate::WASM_PAGE_SIZE;

/// Symbols that are reserved and cannot be exported by canisters.
#[doc(hidden)] // pub for usage in tests
pub const RESERVED_SYMBOLS: [&str; 7] = [
    "canister counter_instructions",
    "canister_start",
    DIRTY_PAGES_COUNTER_GLOBAL_NAME,
    ACCESSED_PAGES_COUNTER_GLOBAL_NAME,
    HEAP_PAGE_BUDGET_GLOBAL_NAME,
    STABLE_MEMORY_NAME,
    STABLE_BYTEMAP_MEMORY_NAME,
];

/// System functions that can be exported by a canister
#[doc(hidden)] // pub for usage in tests
pub const WASM_VALID_SYSTEM_FUNCTIONS: [&str; 7] = [
    "canister_init",
    "canister_inspect_message",
    "canister_pre_upgrade",
    "canister_post_upgrade",
    "canister_heartbeat",
    "canister_global_timer",
    "canister_on_low_wasm_memory",
];

const WASM_FUNCTION_COMPLEXITY_LIMIT: Complexity = Complexity(1_000_000);
pub const WASM_FUNCTION_SIZE_LIMIT: usize = 1_000_000;
pub const MAX_CODE_SECTION_SIZE_IN_BYTES: u32 = 12 * 1024 * 1024;
pub const MAX_WASM_FUNCTION_NAME_LENGTH: usize = 1024 * 1024;
pub const MAX_WASM_FUNCTION_NUM_LOCALS: usize = 10_000;
/// Maximum number of custom sections in the raw module, including sections that
/// are not `icp:` metadata. `max_custom_sections` is the interface-spec limit on
/// `icp:public` / `icp:private` metadata.
pub const MAX_RAW_CUSTOM_SECTIONS: usize = 1024;
/// Maximum number of imports (of any kind) allowed in a Wasm module.
///
/// A canister may only import the fixed set of `ic0` system-API functions (<80)
/// plus `env.memory` and `env.table`.
pub const MAX_NUMBER_IMPORTS: usize = 200;
/// Maximum number of entries in the active element segments of a module, unless
/// every one of those segments is static.
pub const MAX_NONSTATIC_ELEMENT_ENTRIES: u64 = 1000;

// Represents the expected function signature for any System APIs the Internet
// Computer provides or any special exported user functions.
struct FunctionSignature {
    pub param_types: Vec<DataType>,
    pub return_type: Vec<DataType>,
}

pub(super) const API_VERSION_IC0: &str = "ic0";

// Constructs a map of function name -> HashMap<String,
// `FunctionSignature`> (to allow the same function to be imported from
// multiple modules) based on the System API.
//
// We use a two-level hashmap to be able to differentiate between the case a
// user tries to import a function that doesn't exist in any of the expected
// modules vs the case where the function exists but is imported from the wrong
// module.
// Returns system api functions available only in wasm32 mode
fn get_valid_system_apis_32_only() -> HashMap<String, HashMap<String, FunctionSignature>> {
    let valid_system_apis = vec![
        (
            "call_cycles_add",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![DataType::I64],
                    return_type: vec![],
                },
            )],
        ),
        (
            "stable_size",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![],
                    return_type: vec![DataType::I32],
                },
            )],
        ),
        (
            "stable_grow",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![DataType::I32],
                    return_type: vec![DataType::I32],
                },
            )],
        ),
        (
            "stable_read",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![DataType::I32, DataType::I32, DataType::I32],
                    return_type: vec![],
                },
            )],
        ),
        (
            "stable_write",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![DataType::I32, DataType::I32, DataType::I32],
                    return_type: vec![],
                },
            )],
        ),
        (
            "canister_cycle_balance",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![],
                    return_type: vec![DataType::I64],
                },
            )],
        ),
        (
            "msg_cycles_available",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![],
                    return_type: vec![DataType::I64],
                },
            )],
        ),
        (
            "msg_cycles_refunded",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![],
                    return_type: vec![DataType::I64],
                },
            )],
        ),
        (
            "msg_cycles_accept",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![DataType::I64],
                    return_type: vec![DataType::I64],
                },
            )],
        ),
    ];

    valid_system_apis
        .into_iter()
        .map(|(func_name, signatures)| {
            (
                func_name.to_string(),
                signatures
                    .into_iter()
                    .map(|(module, signature)| (module.to_string(), signature))
                    .collect(),
            )
        })
        .collect()
}

// Returns system api functions available both in wasm32 and wasm64
#[allow(non_snake_case)]
fn get_valid_system_apis_common(
    I: DataType,
) -> HashMap<String, HashMap<String, FunctionSignature>> {
    let valid_system_apis = vec![
        (
            // Public methods
            "msg_caller_size",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![],
                    return_type: vec![I],
                },
            )],
        ),
        (
            "msg_caller_copy",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I, I, I],
                    return_type: vec![],
                },
            )],
        ),
        (
            "msg_caller_info_data_size",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![],
                    return_type: vec![I],
                },
            )],
        ),
        (
            "msg_caller_info_data_copy",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I, I, I],
                    return_type: vec![],
                },
            )],
        ),
        (
            "msg_caller_info_signer_size",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![],
                    return_type: vec![I],
                },
            )],
        ),
        (
            "msg_caller_info_signer_copy",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I, I, I],
                    return_type: vec![],
                },
            )],
        ),
        (
            "msg_arg_data_size",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![],
                    return_type: vec![I],
                },
            )],
        ),
        (
            "msg_arg_data_copy",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I, I, I],
                    return_type: vec![],
                },
            )],
        ),
        (
            "msg_method_name_size",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![],
                    return_type: vec![I],
                },
            )],
        ),
        (
            "msg_method_name_copy",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I, I, I],
                    return_type: vec![],
                },
            )],
        ),
        (
            "accept_message",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![],
                    return_type: vec![],
                },
            )],
        ),
        (
            "msg_reject_code",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![],
                    return_type: vec![DataType::I32],
                },
            )],
        ),
        (
            "msg_reject_msg_size",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![],
                    return_type: vec![I],
                },
            )],
        ),
        (
            "msg_reject_msg_copy",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I, I, I],
                    return_type: vec![],
                },
            )],
        ),
        (
            "msg_reply_data_append",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I, I],
                    return_type: vec![],
                },
            )],
        ),
        (
            "msg_reply",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![],
                    return_type: vec![],
                },
            )],
        ),
        (
            "msg_reject",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I, I],
                    return_type: vec![],
                },
            )],
        ),
        (
            "canister_self_size",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![],
                    return_type: vec![I],
                },
            )],
        ),
        (
            "canister_self_copy",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I, I, I],
                    return_type: vec![],
                },
            )],
        ),
        // Environment variables
        (
            "env_var_count",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![],
                    return_type: vec![I],
                },
            )],
        ),
        (
            "env_var_name_size",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I],
                    return_type: vec![I],
                },
            )],
        ),
        (
            "env_var_name_copy",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I, I, I, I],
                    return_type: vec![],
                },
            )],
        ),
        (
            "env_var_name_exists",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I, I],
                    return_type: vec![DataType::I32],
                },
            )],
        ),
        (
            "env_var_value_size",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I, I],
                    return_type: vec![I],
                },
            )],
        ),
        (
            "env_var_value_copy",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I, I, I, I, I],
                    return_type: vec![],
                },
            )],
        ),
        // Inter-canister method calls
        (
            "call_new",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I, I, I, I, I, I, I, I],
                    return_type: vec![],
                },
            )],
        ),
        (
            "call_data_append",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I, I],
                    return_type: vec![],
                },
            )],
        ),
        (
            "call_on_cleanup",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I, I],
                    return_type: vec![],
                },
            )],
        ),
        (
            "call_perform",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![],
                    return_type: vec![DataType::I32],
                },
            )],
        ),
        // Debugging aids
        (
            "debug_print",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I, I],
                    return_type: vec![],
                },
            )],
        ),
        (
            "stable64_size",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![],
                    return_type: vec![DataType::I64],
                },
            )],
        ),
        (
            "stable64_grow",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![DataType::I64],
                    return_type: vec![DataType::I64],
                },
            )],
        ),
        (
            "stable64_read",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![DataType::I64, DataType::I64, DataType::I64],
                    return_type: vec![],
                },
            )],
        ),
        (
            "stable64_write",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![DataType::I64, DataType::I64, DataType::I64],
                    return_type: vec![],
                },
            )],
        ),
        (
            "time",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![],
                    return_type: vec![DataType::I64],
                },
            )],
        ),
        (
            "global_timer_set",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![DataType::I64],
                    return_type: vec![DataType::I64],
                },
            )],
        ),
        (
            "performance_counter",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![DataType::I32],
                    return_type: vec![DataType::I64],
                },
            )],
        ),
        (
            "canister_version",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![],
                    return_type: vec![DataType::I64],
                },
            )],
        ),
        (
            "trap",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I, I],
                    return_type: vec![],
                },
            )],
        ),
        (
            "root_key_size",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![],
                    return_type: vec![I],
                },
            )],
        ),
        (
            "root_key_copy",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I, I, I],
                    return_type: vec![],
                },
            )],
        ),
        (
            "certified_data_set",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I, I],
                    return_type: vec![],
                },
            )],
        ),
        (
            "data_certificate_present",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![],
                    return_type: vec![DataType::I32],
                },
            )],
        ),
        (
            "data_certificate_size",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![],
                    return_type: vec![I],
                },
            )],
        ),
        (
            "data_certificate_copy",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I, I, I],
                    return_type: vec![],
                },
            )],
        ),
        (
            "canister_status",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![],
                    return_type: vec![DataType::I32],
                },
            )],
        ),
        (
            "mint_cycles128",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![DataType::I64, DataType::I64, I],
                    return_type: vec![],
                },
            )],
        ),
        (
            "call_cycles_add128",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![DataType::I64, DataType::I64],
                    return_type: vec![],
                },
            )],
        ),
        (
            "canister_cycle_balance128",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I],
                    return_type: vec![],
                },
            )],
        ),
        (
            "canister_liquid_cycle_balance128",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I],
                    return_type: vec![],
                },
            )],
        ),
        (
            "msg_cycles_available128",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I],
                    return_type: vec![],
                },
            )],
        ),
        (
            "msg_cycles_refunded128",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I],
                    return_type: vec![],
                },
            )],
        ),
        (
            "msg_cycles_accept128",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![DataType::I64, DataType::I64, I],
                    return_type: vec![],
                },
            )],
        ),
        (
            "is_controller",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I, I],
                    return_type: vec![DataType::I32],
                },
            )],
        ),
        (
            "in_replicated_execution",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![],
                    return_type: vec![DataType::I32],
                },
            )],
        ),
        (
            "cycles_burn128",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![DataType::I64, DataType::I64, I],
                    return_type: vec![],
                },
            )],
        ),
        (
            "call_with_best_effort_response",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![DataType::I32],
                    return_type: vec![],
                },
            )],
        ),
        (
            "msg_deadline",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![],
                    return_type: vec![DataType::I64],
                },
            )],
        ),
        (
            "subnet_self_size",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![],
                    return_type: vec![I],
                },
            )],
        ),
        (
            "subnet_self_copy",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I, I, I],
                    return_type: vec![],
                },
            )],
        ),
        (
            "subnet_self_node_count",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![],
                    return_type: vec![DataType::I32],
                },
            )],
        ),
        (
            "cost_call",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![DataType::I64, DataType::I64, I],
                    return_type: vec![],
                },
            )],
        ),
        (
            "cost_create_canister",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I],
                    return_type: vec![],
                },
            )],
        ),
        (
            "cost_http_request",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![DataType::I64, DataType::I64, I],
                    return_type: vec![],
                },
            )],
        ),
        (
            "cost_http_request_v2",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I, I, I],
                    return_type: vec![],
                },
            )],
        ),
        (
            "cost_sign_with_ecdsa",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I, I, DataType::I32, I],
                    return_type: vec![DataType::I32],
                },
            )],
        ),
        (
            "cost_sign_with_schnorr",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I, I, DataType::I32, I],
                    return_type: vec![DataType::I32],
                },
            )],
        ),
        (
            "cost_vetkd_derive_key",
            vec![(
                API_VERSION_IC0,
                FunctionSignature {
                    param_types: vec![I, I, DataType::I32, I],
                    return_type: vec![DataType::I32],
                },
            )],
        ),
    ];

    valid_system_apis
        .into_iter()
        .map(|(func_name, signatures)| {
            (
                func_name.to_string(),
                signatures
                    .into_iter()
                    .map(|(module, signature)| (module.to_string(), signature))
                    .collect(),
            )
        })
        .collect()
}

// Constructs a map of function name -> `FunctionSignature` based on the
// special user exported functions allowed in the interface spec.
fn get_valid_exported_functions() -> HashMap<String, FunctionSignature> {
    let valid_exported_functions = vec![
        (
            "canister_init",
            FunctionSignature {
                param_types: vec![],
                return_type: vec![],
            },
        ),
        (
            "canister_update",
            FunctionSignature {
                param_types: vec![],
                return_type: vec![],
            },
        ),
        (
            "canister_query",
            FunctionSignature {
                param_types: vec![],
                return_type: vec![],
            },
        ),
        (
            "canister_composite_query",
            FunctionSignature {
                param_types: vec![],
                return_type: vec![],
            },
        ),
        (
            "canister_pre_upgrade",
            FunctionSignature {
                param_types: vec![],
                return_type: vec![],
            },
        ),
        (
            "canister_post_upgrade",
            FunctionSignature {
                param_types: vec![],
                return_type: vec![],
            },
        ),
        (
            "canister_inspect_message",
            FunctionSignature {
                param_types: vec![],
                return_type: vec![],
            },
        ),
        (
            "canister_heartbeat",
            FunctionSignature {
                param_types: vec![],
                return_type: vec![],
            },
        ),
        (
            "canister_global_timer",
            FunctionSignature {
                param_types: vec![],
                return_type: vec![],
            },
        ),
        (
            "canister_on_low_wasm_memory",
            FunctionSignature {
                param_types: vec![],
                return_type: vec![],
            },
        ),
    ];

    valid_exported_functions
        .into_iter()
        .map(|(func_name, signature)| (func_name.to_string(), signature))
        .collect()
}

// Validates an input function signature by comparing against the provided
// expected function signature.
fn validate_function_signature(
    expected_signature: &FunctionSignature,
    field: &str,
    params: &[DataType],
    results: &[DataType],
) -> Result<(), WasmValidationError> {
    if params != expected_signature.param_types {
        return Err(WasmValidationError::InvalidFunctionSignature(format!(
            "Expected input params {:?} for '{}', got {:?}.",
            expected_signature.param_types, field, params
        )));
    }

    if results != expected_signature.return_type {
        return Err(WasmValidationError::InvalidFunctionSignature(format!(
            "Expected return type {:?} for '{}', got {:?}.",
            expected_signature.return_type, field, results
        )));
    }
    Ok(())
}

fn set_imports_details(import_details: &mut WasmImportsDetails, import_module: &str, field: &str) {
    if import_module != API_VERSION_IC0 {
        return;
    }
    match field {
        "call_cycles_add" => import_details.imports_call_cycles_add = true,
        "canister_cycle_balance" => import_details.imports_canister_cycle_balance = true,
        "msg_cycles_available" => import_details.imports_msg_cycles_available = true,
        "msg_cycles_refunded" => import_details.imports_msg_cycles_refunded = true,
        "msg_cycles_accept" => import_details.imports_msg_cycles_accept = true,
        "mint_cycles128" => import_details.imports_mint_cycles = true,
        _ => {}
    }
}

// Performs the following checks for the import section:
// * If we import memory or table, we can only import from “env”.
// * Any imported functions that appear in `valid_system_apis` have the correct
//   signatures.
//
// Returns information about what IC0 methods are imported via
// `WasmImportsDetails`.
fn validate_import_section(module: &Module) -> Result<WasmImportsDetails, WasmValidationError> {
    let mut imports_details = WasmImportsDetails::default();

    if !module.imports.is_empty() {
        let valid_system_apis = match main_memory_type(module) {
            WasmMemoryType::Wasm32 => {
                let mut all = get_valid_system_apis_common(DataType::I32);
                all.extend(get_valid_system_apis_32_only());
                all
            }
            WasmMemoryType::Wasm64 => get_valid_system_apis_common(DataType::I64),
        };
        for entry in module.imports.iter() {
            // Explicitly convert these `Cow<_, str>`s to &str because it isn't
            // inferred in all the places they're used.
            let import_module: &str = &entry.module;
            let field: &str = &entry.name;
            match &entry.ty {
                TypeRef::Func(index) => {
                    let (params, results) = if let Types::FuncType {
                        params, results, ..
                    } = &module.types.types[&TypeID(*index)]
                    {
                        (params, results)
                    } else {
                        return Err(WasmValidationError::InvalidImportSection(format!(
                            "Function import doesn't have a function type. Type found: {:?}",
                            module.types.types[&TypeID(*index)]
                        )));
                    };
                    set_imports_details(&mut imports_details, import_module, field);
                    match valid_system_apis.get(field) {
                        Some(signatures) => match signatures.get(import_module) {
                            Some(signature) => {
                                validate_function_signature(signature, field, params, results)?;
                            }
                            None => {
                                return Err(WasmValidationError::InvalidImportSection(format!(
                                    "Module imports function {:?} from {:?}, expected to be imported from one of {:?} instead.",
                                    field,
                                    import_module,
                                    signatures.keys(),
                                )));
                            }
                        },
                        None => {
                            return Err(WasmValidationError::InvalidImportSection(format!(
                                "Module imports function '{field}' from '{import_module}' that is not exported by the runtime.",
                            )));
                        }
                    }
                }
                TypeRef::Table(_) => {
                    if field == "table" && import_module != "env" {
                        return Err(WasmValidationError::InvalidImportSection(
                            "Only tables imported from env.table are allowed.".to_string(),
                        ));
                    }
                }
                TypeRef::Memory(_) => {
                    if field == WASM_HEAP_MEMORY_NAME && import_module != "env" {
                        return Err(WasmValidationError::InvalidImportSection(
                            "Only memory imported from env.memory is allowed.".to_string(),
                        ));
                    };
                }
                TypeRef::Global(_) => {
                    return Err(WasmValidationError::InvalidImportSection(
                        "Importing globals is not allowed.".to_string(),
                    ));
                }
                TypeRef::Tag(_) => {
                    return Err(WasmValidationError::InvalidImportSection(
                        "Importing tags is not allowed.".to_string(),
                    ));
                }
                TypeRef::FuncExact(_) => {
                    return Err(WasmValidationError::InvalidImportSection(
                        "Importing exact function references is not allowed.".to_string(),
                    ));
                }
            }
        }
    }
    Ok(imports_details)
}

// Performs the following checks:
// * Validates signatures of exported canister_update and canister_query
//   methods.
// * Validates the signatures of other allowed exported functions (like
//   `canister_init` or `canister_pre_upgrade`) if present.
// * Validates that the canister doesn't export any reserved symbols
// * Validates that all exported functions whose names start
//   with the reserved "canister_" prefix are in the list of allowed exports.
fn validate_export_section(
    module: &Module,
    max_number_exported_functions: usize,
    max_number_exports: usize,
    max_sum_exported_function_name_lengths: usize,
) -> Result<(), WasmValidationError> {
    if !module.exports.is_empty() {
        let mut seen_funcs: HashSet<&str> = HashSet::new();
        let valid_exported_functions = get_valid_exported_functions();
        let mut number_exported_functions = 0;
        let mut number_exports = 0;
        let mut sum_exported_function_name_lengths = 0;
        for export in module.exports.iter() {
            // Count every export, regardless of kind.
            number_exports += 1;
            // Verify that the exported symbol's name isn't reserved.
            if RESERVED_SYMBOLS.contains(&export.name.as_str()) {
                return Err(WasmValidationError::InvalidExportSection(format!(
                    "Exporting reserved symbol {} not allowed.",
                    export.name
                )));
            }
            if ExternalKind::Func == export.kind {
                let mut func_name = export.name.as_str();
                // func_name holds either:
                // - the entire exported non-IC function names, or
                // - canister_query or canister_update part in case of the IC functions.
                if func_name.starts_with("canister_query ")
                    || func_name.starts_with("canister_composite_query ")
                    || func_name.starts_with("canister_update ")
                {
                    let parts: Vec<&str> = func_name.splitn(2, ' ').collect();
                    func_name = parts[0];
                    let unmangled_func_name = parts[1];
                    if seen_funcs.contains(unmangled_func_name) {
                        return Err(WasmValidationError::DuplicateExport {
                            name: unmangled_func_name.to_string(),
                        });
                    }
                    seen_funcs.insert(unmangled_func_name);
                    number_exported_functions += 1;
                    sum_exported_function_name_lengths += unmangled_func_name.len();
                } else if func_name.starts_with("canister_") {
                    // The "canister_" prefix is reserved and only functions allowed by the spec
                    // can be exported.
                    if !WASM_VALID_SYSTEM_FUNCTIONS.contains(&func_name) {
                        return Err(WasmValidationError::InvalidExportSection(format!(
                            "Exporting reserved function '{func_name}' with \"canister_\" prefix"
                        )));
                    }
                }
                if let Some(valid_signature) = valid_exported_functions.get(func_name) {
                    let fn_id = FunctionID(export.index);
                    let type_id = module.functions.get_type_id(fn_id);
                    let ty = module.types.get(type_id).unwrap();
                    let Types::FuncType {
                        params, results, ..
                    } = ty
                    else {
                        return Err(WasmValidationError::InvalidExportSection(format!(
                            "Function export doesn't have a function type. Type found: {ty:?}"
                        )));
                    };

                    validate_function_signature(
                        valid_signature,
                        export.name.as_str(),
                        params,
                        results,
                    )?;
                }
            }
        }

        if number_exported_functions > max_number_exported_functions {
            return Err(WasmValidationError::TooManyExports {
                defined: number_exported_functions,
                allowed: max_number_exported_functions,
            });
        }

        if number_exports > max_number_exports {
            return Err(WasmValidationError::TooManyTotalExports {
                defined: number_exports,
                allowed: max_number_exports,
            });
        }

        if sum_exported_function_name_lengths > max_sum_exported_function_name_lengths {
            return Err(WasmValidationError::ExportedNamesTooLong {
                total_length: sum_exported_function_name_lengths,
                allowed: max_sum_exported_function_name_lengths,
            });
        }
    }
    Ok(())
}

fn validate_table_section(module: &Module) -> Result<(), WasmValidationError> {
    for table in module.tables.iter() {
        if table.ty.element_type != RefType::FUNCREF {
            return Err(WasmValidationError::InvalidTableSection(format!(
                "Table element type must be funcref, got {:?}",
                table.ty.element_type
            )));
        }
    }
    Ok(())
}

// Checks that offset-expressions in active data segments consist of only one constant
// expression. Required because of OP. See also:
// instrumentation.rs
fn validate_data_section(module: &Module) -> Result<(), WasmValidationError> {
    fn validate_segment(
        s: &DataSegment,
        mem_type: WasmMemoryType,
    ) -> Result<(), WasmValidationError> {
        match (&s.kind, mem_type) {
            (DataSegmentKind::Passive, _) => Ok(()),
            (
                DataSegmentKind::Active {
                    memory_index: _,
                    offset_expr,
                },
                WasmMemoryType::Wasm32,
            ) => match offset_expr.instructions() {
                [InitInstr::Value(Value::I32(_))] => Ok(()),
                other => Err(WasmValidationError::InvalidDataSection(format!(
                    "Invalid offset expression in data segment for 32bit memory: {other:?}"
                ))),
            },
            (
                DataSegmentKind::Active {
                    memory_index: _,
                    offset_expr,
                },
                WasmMemoryType::Wasm64,
            ) => match offset_expr.instructions() {
                [InitInstr::Value(Value::I64(_))] => Ok(()),
                _ => Err(WasmValidationError::InvalidDataSection(format!(
                    "Invalid offset expression in data segment for 64bit memory: {offset_expr:?}"
                ))),
            },
        }
    }

    let mem_type = main_memory_type(module);

    for d in &module.data {
        validate_segment(d, mem_type)?;
    }
    Ok(())
}

// Checks that no more than `max_globals` are defined in the module
// and all globals have supported type.
fn validate_global_section(module: &Module, max_globals: usize) -> Result<(), WasmValidationError> {
    if module.globals.len() > max_globals {
        return Err(WasmValidationError::TooManyGlobals {
            defined: module.globals.len(),
            allowed: max_globals,
        });
    }
    for global in module.globals.iter() {
        let ty = match global.kind() {
            GlobalKind::Local(local) => local.ty,
            GlobalKind::Import(import) => import.ty,
        };
        match ty.content_type {
            ValType::I32 | ValType::I64 | ValType::F32 | ValType::F64 | ValType::V128 => (),
            other => {
                return Err(WasmValidationError::InvalidGlobalSection(format!(
                    "Unsupported global type: {:?}",
                    other
                )));
            }
        }
    }
    Ok(())
}

/// Checks that no more than `max_functions` are defined in the
/// module and all function names are less than MAX_WASM_FUNCTION_NAME_LENGTH
/// bytes.
/// Returns the maximum number of locals across all Wasm functions.
fn validate_function_section(
    module: &Module,
    max_functions: usize,
) -> Result<u64, WasmValidationError> {
    let local_indexes = module
        .functions
        .iter()
        .enumerate()
        .filter(|(_, f)| f.is_local())
        .map(|(i, _)| FunctionID(i as u32))
        .collect::<Vec<FunctionID>>();

    let func_count = local_indexes.len();
    if func_count > max_functions {
        return Err(WasmValidationError::TooManyFunctions {
            defined: func_count,
            allowed: max_functions,
        });
    }
    // We only need to look at local functions, since `validate_import_section`
    // already checks and only allows a fixed set of valid imports.
    let mut max_num_locals = 0;
    for id in local_indexes {
        if let Some(name) = module.functions.get_name(id)
            && name.len() > MAX_WASM_FUNCTION_NAME_LENGTH
        {
            let limit = std::cmp::min(name.len(), 100);
            let truncated_name: String = name.chars().take(limit).collect();
            let truncated_name = format!("{truncated_name}...");
            return Err(WasmValidationError::FunctionNameTooLarge {
                index: *id as usize,
                size: name.len(),
                allowed: MAX_WASM_FUNCTION_NAME_LENGTH,
                name: truncated_name,
            });
        }
        // Check number of locals
        let num_locals = module
            .functions
            .get(id) /* we retrieved the id from the same module */
            .kind()
            .unwrap_local() /* we are looping over locals only */
            .unwrap()
            .body
            .num_locals;
        if num_locals > MAX_WASM_FUNCTION_NUM_LOCALS as u32 {
            return Err(WasmValidationError::TooManyLocals {
                index: *id as usize,
                defined: num_locals as usize,
                allowed: MAX_WASM_FUNCTION_NUM_LOCALS,
            });
        }
        max_num_locals = max_num_locals.max(num_locals);
    }

    Ok(max_num_locals as u64)
}

// Checks if the module has a Wasm64 memory.
pub fn has_wasm64_memory(module: &Module) -> bool {
    module.memories.iter().next().is_some_and(|m| m.ty.memory64)
}

// Checks that the initial size of the wasm (heap) memory is not larger than
// the allowed maximum size. This is only needed for Wasm64, because in Wasm32 this
// is checked by Wasmtime.
fn validate_initial_wasm_memory_size(
    module: &Module,
    max_wasm_memory_size_in_bytes: NumBytes,
) -> Result<(), WasmValidationError> {
    for memory in module.memories.iter() {
        if memory.ty.memory64 {
            let declared_size_in_wasm_pages = memory.ty.initial;
            let allowed_size_in_wasm_pages =
                max_wasm_memory_size_in_bytes.get() / WASM_PAGE_SIZE as u64;
            if declared_size_in_wasm_pages > allowed_size_in_wasm_pages {
                return Err(WasmValidationError::InitialWasm64MemoryTooLarge {
                    declared_size: declared_size_in_wasm_pages,
                    allowed_size: allowed_size_in_wasm_pages,
                });
            }
        }
    }
    Ok(())
}

// Extracts the name of the custom section.
// Possible options:
//      * icp:public <name>
//      * icp:private <name>
// Where <name> is an arbitrary string (empty names are allowed).
// If the name starts with the prefix `icp:` but does not define
// the visibility `private` or `public` then this custom name is invalid.
#[doc(hidden)] // pub for usage in tests
pub fn extract_custom_section_name(
    section_name: &str,
) -> Result<Option<(&str, CustomSectionType)>, WasmValidationError> {
    if !section_name.starts_with("icp:") {
        // Ignore custom section name which does not start with `icp:`.
        return Ok(None);
    }

    if let Some(name) = section_name.strip_prefix("icp:public ") {
        return Ok(Some((name, CustomSectionType::Public)));
    }

    if let Some(name) = section_name.strip_prefix("icp:private ") {
        return Ok(Some((name, CustomSectionType::Private)));
    }

    if section_name == "icp:public" || section_name == "icp:private" {
        return Err(WasmValidationError::InvalidCustomSection(
            "'icp:' section names must have a space after the public/private scope".to_string(),
        ));
    }

    Err(WasmValidationError::InvalidCustomSection(format!(
        "Invalid custom section: Custom section '{section_name}' has no public/private scope defined."
    )))
}

#[test]
fn test_extract_section_name() {
    assert_eq!(
        extract_custom_section_name("icp:public "),
        Ok(Some(("", CustomSectionType::Public))),
    );
    assert_eq!(
        extract_custom_section_name("icp:private "),
        Ok(Some(("", CustomSectionType::Private))),
    );
    assert_eq!(
        extract_custom_section_name("icp:public name"),
        Ok(Some(("name", CustomSectionType::Public))),
    );
    assert_eq!(
        extract_custom_section_name("icp:private name"),
        Ok(Some(("name", CustomSectionType::Private))),
    );
    assert_eq!(
        extract_custom_section_name("icp:public   name"),
        Ok(Some(("  name", CustomSectionType::Public))),
    );
    assert_eq!(
        extract_custom_section_name("icp:private   name"),
        Ok(Some(("  name", CustomSectionType::Private))),
    );
    assert_eq!(
        extract_custom_section_name("icp:public static void main"),
        Ok(Some(("static void main", CustomSectionType::Public))),
    );
    assert_eq!(
        extract_custom_section_name("icp:private static void main"),
        Ok(Some(("static void main", CustomSectionType::Private))),
    );

    extract_custom_section_name("icp:protected name").unwrap_err();
    extract_custom_section_name("icp:public").unwrap_err();
    extract_custom_section_name("icp:private").unwrap_err();

    assert_eq!(extract_custom_section_name("eth:private name"), Ok(None));
    assert_eq!(extract_custom_section_name(" icp:private name"), Ok(None));
    assert_eq!(extract_custom_section_name(" icp:private name"), Ok(None));
    assert_eq!(extract_custom_section_name("eth:private"), Ok(None));
}

/// Performs the following checks to validate the custom sections:
/// * Ensures that the names of the custom sections are unique
/// * Check that visibility level is provided to a custom section
///      * `icp:public`
///      * `icp:private`
/// * Checks that no more than `max_custom_sections` are defined in the
///   module.
/// * Checks that the size of a custom section does not exceed
///   `max_custom_section_size`.
///
/// Returns the validated custom sections.
fn validate_custom_section(
    module: &Module,
    config: &EmbeddersConfig,
) -> Result<WasmMetadata, WasmValidationError> {
    let mut validated_custom_sections: BTreeMap<String, CustomSection> = BTreeMap::new();
    let mut total_custom_sections_size = NumBytes::from(0);

    for custom_section in module.custom_sections.iter() {
        let payload = &custom_section.data;
        let section_name = custom_section.name;

        // Extract the name.
        if let Some((name, visibility)) = extract_custom_section_name(section_name)? {
            if validated_custom_sections.contains_key(name) {
                return Err(WasmValidationError::InvalidCustomSection(format!(
                    "Invalid custom section: name {name} already exists"
                )));
            }

            // Check the total accumulated size of the custom sections.
            let size_custom_section = NumBytes::new((payload.len() + name.len()) as u64);
            total_custom_sections_size += size_custom_section;
            if total_custom_sections_size > config.max_custom_sections_size {
                return Err(WasmValidationError::InvalidCustomSection(format!(
                    "Invalid custom sections: total size of the custom sections exceeds the maximum allowed: size {} bytes, allowed {} bytes",
                    total_custom_sections_size, config.max_custom_sections_size
                )));
            }

            validated_custom_sections.insert(
                name.to_string(),
                CustomSection::new(visibility, payload.to_vec()),
            );

            // Check that adding a new custom section does not exceed `max_custom_sections`
            // allowed.
            if validated_custom_sections.len() > config.max_custom_sections {
                return Err(WasmValidationError::TooManyCustomSections {
                    defined: validated_custom_sections.len(),
                    allowed: config.max_custom_sections,
                });
            }
        }
    }

    Ok(WasmMetadata::new(validated_custom_sections))
}

fn wasm_function_complexity(
    index: usize,
    body: &Body<'_>,
) -> Result<Complexity, WasmValidationError> {
    use Operator::*;

    let mut complexity: u64 = 0;
    for instruction in body.instructions.get_ops() {
        complexity = complexity.saturating_add(match instruction {
            Block { .. }
            | Loop { .. }
            | If { .. }
            | Br { .. }
            | BrIf { .. }
            | BrTable { .. }
            | Call { .. }
            | CallIndirect { .. }
            | MemoryGrow { .. } => 50,
            TableGrow { .. } => {
                return Err(WasmValidationError::UnsupportedWasmInstruction {
                    index,
                    instruction: "table.grow".into(),
                });
            }
            TableGet { .. } => 14,
            RefFunc { .. } => 8,
            TableSet { .. } => {
                return Err(WasmValidationError::UnsupportedWasmInstruction {
                    index,
                    instruction: "table.set".into(),
                });
            }
            RefIsNull => 6,
            TableFill { .. } => {
                return Err(WasmValidationError::UnsupportedWasmInstruction {
                    index,
                    instruction: "table.fill".into(),
                });
            }
            I32TruncF32S | I32TruncF32U | I32TruncF64S | I32TruncF64U | I64ExtendI32S
            | I64ExtendI32U | I64TruncF32S | I64TruncF32U | I64TruncF64S | I64TruncF64U
            | F32ConvertI32S | F32ConvertI32U | F32ConvertI64S | F32ConvertI64U | F32DemoteF64
            | F64ConvertI32S | F64ConvertI32U | F64ConvertI64S | F64ConvertI64U => 5,
            F32Neg | F32Abs | F64Neg | F64Abs | MemoryCopy { .. } => 4,
            TableCopy { .. } => {
                return Err(WasmValidationError::UnsupportedWasmInstruction {
                    index,
                    instruction: "table.copy".into(),
                });
            }
            TableInit { .. } => {
                return Err(WasmValidationError::UnsupportedWasmInstruction {
                    index,
                    instruction: "table.init".into(),
                });
            }
            F32Copysign
            | F64Copysign
            | F64Eq
            | I32RemU
            | I32RemS
            | I64RemU
            | I64RemS
            | I32DivU
            | I32DivS
            | I64DivU
            | I64DivS
            | MemoryFill { .. }
            | I32Load { .. }
            | I64Load { .. }
            | F32Load { .. }
            | F64Load { .. }
            | I32Load8S { .. }
            | I32Load8U { .. }
            | I32Load16S { .. }
            | I32Load16U { .. }
            | I64Load8S { .. }
            | I64Load8U { .. }
            | I64Load16S { .. }
            | I64Load16U { .. }
            | I64Load32S { .. }
            | I64Load32U { .. }
            | I32TruncSatF32S
            | I32TruncSatF32U
            | I32TruncSatF64S
            | I32TruncSatF64U
            | I64TruncSatF32S
            | I64TruncSatF32U
            | I64TruncSatF64S
            | I64TruncSatF64U => 3,
            GlobalGet { .. }
            | I32Popcnt
            | I64Popcnt
            | Select
            | MemorySize { .. }
            | I32Store { .. }
            | I32Store16 { .. }
            | I32Store8 { .. }
            | I64Store { .. }
            | I64Store32 { .. }
            | I64Store16 { .. }
            | I64Store8 { .. }
            | F64Store { .. }
            | F32Store { .. }
            | I32Eqz
            | I32Eq
            | I32Ne
            | I32LtS
            | I32LtU
            | I32GtS
            | I32GtU
            | I32LeS
            | I32LeU
            | I32GeS
            | I32GeU
            | I64Eqz
            | I64Eq
            | I64Ne
            | I64LtS
            | I64LtU
            | I64GtS
            | I64GtU
            | I64LeS
            | I64LeU
            | I64GeS
            | I64GeU
            | F32Eq
            | F32Ne
            | F32Lt
            | F32Gt
            | F32Le
            | F32Ge
            | F64Ne
            | F64Lt
            | F64Gt
            | F64Le
            | F64Ge
            | F32Ceil
            | F64Ceil
            | F32Floor
            | F64Floor
            | F32Sqrt
            | F64Sqrt
            | F32Trunc
            | F64Trunc
            | I32ReinterpretF32
            | I64ReinterpretF64
            | F32ReinterpretI32
            | F64ReinterpretI64
            | I32WrapI64
            | I32Extend8S
            | I32Extend16S
            | I64Extend8S
            | I64Extend16S
            | I64Extend32S
            | F64PromoteF32 => 2,
            _ => 1,
        });
    }
    Ok(Complexity(complexity))
}

fn validate_code_section(
    module: &Module,
) -> Result<(NumInstructions, Complexity), WasmValidationError> {
    let mut max_function_size = NumInstructions::new(0);
    let mut max_complexity = Complexity(0);

    for (index, func) in module.functions.iter().enumerate() {
        let FuncKind::Local(local_func) = func.kind() else {
            continue;
        };
        let func_body = &local_func.body;
        let size = func_body.instructions.len();
        let complexity = wasm_function_complexity(index, func_body)?;
        if complexity > WASM_FUNCTION_COMPLEXITY_LIMIT {
            return Err(WasmValidationError::FunctionComplexityTooHigh {
                index,
                complexity: complexity.0 as usize,
                allowed: WASM_FUNCTION_COMPLEXITY_LIMIT.0 as usize,
            });
        } else {
            max_complexity = cmp::max(max_complexity, complexity);
        }

        if size > WASM_FUNCTION_SIZE_LIMIT {
            return Err(WasmValidationError::FunctionTooLarge {
                index,
                size,
                allowed: WASM_FUNCTION_SIZE_LIMIT,
            });
        } else {
            max_function_size = cmp::max(max_function_size, NumInstructions::new(size as u64));
        }
    }
    Ok((max_function_size, max_complexity))
}

/// Returns a Wasmtime config that is used for Wasm validation.
pub fn wasmtime_validation_config(_embedders_config: &EmbeddersConfig) -> wasmtime::Config {
    let mut config = wasmtime::Config::default();

    // Keep this in the alphabetical order to simplify comparison with new
    // `wasmtime::Config` methods in a new version of wasmtime.

    // NaN canonicalization is needed for determinism.
    config.cranelift_nan_canonicalization(true);
    // Disable optimizations to keep compilation simple and fast.
    // The assumption is that Wasm binaries have already been optimized.
    config.cranelift_opt_level(wasmtime::OptLevel::None);
    // Disabling the address map saves about 20% of compile code size.
    config.generate_address_map(false);
    // The signal handler uses Posix signals, not Mach ports on MacOS.
    config.macos_use_mach_ports(false);
    config.wasm_backtrace_max_frames(NonZero::new(20_usize));
    config.wasm_backtrace_details(wasmtime::WasmBacktraceDetails::Disable);
    config.wasm_bulk_memory(true);
    // The exception-handling proposal is enabled by default since wasmtime v47,
    // but it is not supported on the IC.
    config.wasm_exceptions(false);
    config.wasm_function_references(false);
    config.wasm_gc(false);
    config.wasm_memory64(true);
    // Wasm multi-memory feature is disabled during validation,
    // but enabled during execution for the Wasm-native stable memory
    // implementation.
    config.wasm_multi_memory(false);
    config.wasm_reference_types(true);
    // The relaxed SIMD instructions are disable for determinism.
    config.wasm_relaxed_simd(false);
    config.wasm_tail_call(true);
    // The wide-arithmetic proposal is enabled by default since wasmtime v49,
    // but it is not supported on the IC.
    config.wasm_wide_arithmetic(false);
    // WebAssembly extended-const proposal is disabled.
    config.wasm_extended_const(false);

    config
        // The maximum size in bytes where a linear memory is considered
        // static. Setting this to maximum Wasm memory size will guarantee
        // the memory is always static.
        //
        // If there is a change in the size of the largest memories we
        // expect to see then the changes will likely need to be coordinated
        // with a change in how we create the memories in the implementation
        // of `wasmtime::MemoryCreator`.
        .memory_reservation(MAX_STABLE_MEMORY_IN_BYTES)
        .guard_before_linear_memory(true)
        .memory_guard_size(MIN_GUARD_REGION_SIZE as u64)
        .max_wasm_stack(MAX_WASM_STACK_SIZE)
        // We don't use wasmtime's async support, but since wasmtime v47 the
        // engine refuses to be created unless `async_stack_size` is at least
        // as large as `max_wasm_stack`.
        .async_stack_size(MAX_WASM_STACK_SIZE);
    config
}

#[test]
fn can_create_engine_from_validation_config() {
    let config = wasmtime_validation_config(&EmbeddersConfig::default());
    wasmtime::Engine::new(&config).expect("Cannot create engine from validation config");
}

fn can_compile(
    wasm: &BinaryEncodedWasm,
    embedders_config: &EmbeddersConfig,
) -> Result<(), WasmValidationError> {
    let config = wasmtime_validation_config(embedders_config);
    let engine = wasmtime::Engine::new(&config).expect("Failed to create wasmtime::Engine");
    wasmtime::Module::validate(&engine, wasm.as_slice()).map_err(|err| {
        WasmValidationError::WasmtimeValidation(format!(
            "wasmtime::Module::validate() failed with {err}"
        ))
    })
}

fn decoding_error(err: wasmparser::BinaryReaderError) -> WasmValidationError {
    WasmValidationError::DecodingError(format!("{err}"))
}

/// Returns the offset of an active segment if it is a single integer constant.
fn constant_offset(expr: &wasmparser::ConstExpr<'_>) -> Option<u64> {
    let mut ops = expr.get_operators_reader();
    let offset = match ops.read().ok()? {
        wasmparser::Operator::I32Const { value } => u64::from(value.cast_unsigned()),
        wasmparser::Operator::I64Const { value } => value.cast_unsigned(),
        _ => return None,
    };
    matches!(ops.read(), Ok(wasmparser::Operator::End)).then_some(offset)
}

/// Rejects passive element segments and bounds the entries of active ones, see
/// [`MAX_NONSTATIC_ELEMENT_ENTRIES`].
///
/// `tables` holds, for each table of the module, the initial size if the table
/// can be the target of a static segment and `None` otherwise.
fn check_element_section(
    reader: wasmparser::ElementSectionReader<'_>,
    tables: &[Option<u64>],
) -> Result<(), WasmValidationError> {
    let mut active_entries: u64 = 0;
    let mut all_static = true;
    for element in reader {
        let element = element.map_err(decoding_error)?;
        let (entries, function_indices) = match &element.items {
            wasmparser::ElementItems::Functions(items) => (u64::from(items.count()), true),
            wasmparser::ElementItems::Expressions(_, items) => (u64::from(items.count()), false),
        };
        match element.kind {
            // Canister code cannot use a passive segment because `table.init`
            // is not supported, but Wasmtime still initializes its entries on
            // every instantiation.
            wasmparser::ElementKind::Passive => {
                return Err(WasmValidationError::PassiveElementSegment);
            }
            // A declared segment only makes its functions referenceable.
            wasmparser::ElementKind::Declared => {}
            wasmparser::ElementKind::Active {
                table_index,
                offset_expr,
            } => {
                active_entries = active_entries.saturating_add(entries);
                let table_size = tables
                    .get(table_index.unwrap_or(0) as usize)
                    .copied()
                    .flatten();
                let end = constant_offset(&offset_expr).and_then(|o| o.checked_add(entries));
                all_static &= function_indices
                    && matches!(
                        (end, table_size),
                        (Some(end), Some(size)) if end <= size.min(MAX_STORE_TABLE_ELEMENTS as u64)
                    );
            }
        }
    }
    if !all_static && active_entries > MAX_NONSTATIC_ELEMENT_ENTRIES {
        return Err(WasmValidationError::TooManyElementEntries {
            defined: active_entries,
            allowed: MAX_NONSTATIC_ELEMENT_ENTRIES,
        });
    }
    Ok(())
}

/// Streams the module once, before Wasmtime or Wirm parse it.
///
/// Counts every custom section and rejects the module once the count exceeds
/// [`MAX_RAW_CUSTOM_SECTIONS`]. Also records the code-section size and rejects an oversized
/// code section. The code section body is skipped rather than parsed. Element
/// segments are checked by [`check_element_section`].
fn check_custom_sections_and_code_size(
    wasm: &BinaryEncodedWasm,
) -> Result<NumBytes, WasmValidationError> {
    let mut parser = wasmparser::Parser::new(0);
    let mut data = wasm.as_slice();
    let mut custom_sections: usize = 0;
    // For each table, in index order: its initial size if a static element
    // segment can target it, i.e. if it is a funcref table that the module
    // defines; `None` otherwise.
    let mut tables: Vec<Option<u64>> = vec![];
    // Running total of function-name entries across every name section in the module.
    let mut name_section_entries: usize = 0;
    let mut code_section_size = NumBytes::from(0);
    let mut seen_code_section = false;
    loop {
        let payload = match parser.parse(data, true) {
            Ok(wasmparser::Chunk::Parsed { consumed, payload }) => {
                data = &data[consumed..];
                payload
            }
            // `eof` is true, so the parser never asks for more bytes.
            Ok(wasmparser::Chunk::NeedMoreData(_)) => unreachable!(),
            Err(err) => {
                // Structural errors will be reported by Wasmtime. Modules
                // that Wasmtime accepts also parse here, so this still counts
                // every custom section of a module that will be materialized.
                if seen_code_section {
                    return Ok(code_section_size);
                }
                return Err(WasmValidationError::DecodingError(format!(
                    "Error finding code section: {err}"
                )));
            }
        };
        match payload {
            // Reject component model feature.
            wasmparser::Payload::Version { encoding, .. }
                if encoding != wasmparser::Encoding::Module =>
            {
                return Ok(code_section_size);
            }
            wasmparser::Payload::CustomSection(reader) => {
                custom_sections += 1;
                if custom_sections > MAX_RAW_CUSTOM_SECTIONS {
                    return Err(WasmValidationError::TooManyCustomSections {
                        defined: custom_sections,
                        allowed: MAX_RAW_CUSTOM_SECTIONS,
                    });
                }
                // Bound the function name subsections of the name section(s).
                // A well-formed module has a single name section naming each
                // function at most once, so the module-wide total cannot
                // legitimately exceed the function limit.
                if let wasmparser::KnownCustom::Name(name_reader) = reader.as_known() {
                    for subsection in name_reader {
                        // A malformed name section is reported later by Wasmtime.
                        let Ok(subsection) = subsection else { break };
                        if let wasmparser::Name::Function(map) = subsection {
                            // The declared number of entries, read without
                            // parsing the entries themselves.
                            name_section_entries =
                                name_section_entries.saturating_add(map.names.len());
                            if name_section_entries > MAX_FUNCTIONS {
                                return Err(WasmValidationError::TooManyNameSectionEntries {
                                    allowed: MAX_FUNCTIONS,
                                });
                            }
                        }
                    }
                }
            }
            wasmparser::Payload::ImportSection(reader) => {
                // Bound the number of imports.
                let num_imports = reader.count() as usize;
                if num_imports > MAX_NUMBER_IMPORTS {
                    return Err(WasmValidationError::TooManyImports {
                        allowed: MAX_NUMBER_IMPORTS,
                    });
                }
                for import in reader.into_imports() {
                    if let wasmparser::TypeRef::Table(_) = import.map_err(decoding_error)?.ty {
                        tables.push(None);
                    }
                }
            }
            wasmparser::Payload::TableSection(reader) => {
                for table in reader {
                    let ty = table.map_err(decoding_error)?.ty;
                    tables.push(ty.element_type.is_func_ref().then_some(ty.initial));
                }
            }
            wasmparser::Payload::ElementSection(reader) => {
                check_element_section(reader, &tables)?;
            }
            wasmparser::Payload::CodeSectionStart { size, .. } => {
                if !seen_code_section {
                    if size > MAX_CODE_SECTION_SIZE_IN_BYTES {
                        return Err(WasmValidationError::CodeSectionTooLarge {
                            size,
                            allowed: MAX_CODE_SECTION_SIZE_IN_BYTES,
                        });
                    }
                    code_section_size = NumBytes::from(size as u64);
                    seen_code_section = true;
                }
                // `size` is the unread body. Skip it so each function is not parsed.
                parser.skip_section();
                let size = size as usize;
                if data.len() < size {
                    // The declared body does not fit. Wasmtime reports the
                    // malformed module; no further section can follow it.
                    return Ok(code_section_size);
                }
                data = &data[size..];
            }
            wasmparser::Payload::End(_) => break,
            _ => {}
        }
    }
    Ok(code_section_size)
}

/// Validates a Wasm binary against the requirements of the interface spec
/// defined in https://docs.internetcomputer.org/references/ic-interface-spec/canister-interface/.
///
/// It constructs a module by parsing the input Wasm binary and then calls into
/// more specific methods that validate different sections of the Wasm binary.
/// Currently, the sections we verify are:
/// * Import
/// * Export
/// * Code
/// * Data
/// * Global
/// * Function
/// * CustomSections
///
/// Additionally, it ensures that the wasm binary can actually compile.
pub(super) fn validate_wasm_binary<'a>(
    wasm: &'a BinaryEncodedWasm,
    config: &EmbeddersConfig,
) -> Result<(WasmValidationDetails, Module<'a>), WasmValidationError> {
    let code_section_size = check_custom_sections_and_code_size(wasm)?;
    can_compile(wasm, config)?;
    let module = Module::parse(wasm.as_slice(), false, false)
        .map_err(|err| WasmValidationError::DecodingError(format!("{err}")))?;
    let imports_details = validate_import_section(&module)?;
    validate_export_section(
        &module,
        config.max_number_exported_functions,
        config.max_number_exports,
        config.max_sum_exported_function_name_lengths,
    )?;
    validate_table_section(&module)?;
    validate_data_section(&module)?;
    validate_global_section(&module, MAX_ALLOWED_GLOBALS_COUNT)?;
    let max_num_locals = validate_function_section(&module, config.max_functions)?;
    // The maximum Wasm memory size is different for Wasm32 and Wasm64 and
    // each needs to be validated accordingly.
    let max_wasm_memory_size = if has_wasm64_memory(&module) {
        config.max_wasm64_memory_size
    } else {
        config.max_wasm_memory_size
    };
    validate_initial_wasm_memory_size(&module, max_wasm_memory_size)?;
    let (largest_function_instruction_count, max_complexity) = validate_code_section(&module)?;
    let wasm_metadata = validate_custom_section(&module, config)?;
    Ok((
        WasmValidationDetails {
            imports_details,
            wasm_metadata,
            largest_function_instruction_count,
            max_complexity,
            code_section_size,
            max_num_locals,
        },
        module,
    ))
}
