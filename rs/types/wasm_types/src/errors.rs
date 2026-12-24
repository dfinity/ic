use ic_heap_bytes::DeterministicHeapBytes;
use serde::{Deserialize, Serialize};

/// Create a link to this section of the Execution Errors documentation.
pub fn doc_ref(section: &str) -> String {
    format!("https://docs.internetcomputer.org/references/execution-errors#{section}")
}

pub enum ErrorHelp {
    UserError {
        suggestion: String,
        doc_link: String,
    },
    ToolchainError,
    InternalError,
}

impl std::fmt::Display for ErrorHelp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ErrorHelp::UserError {
                suggestion,
                doc_link,
            } => {
                if !suggestion.is_empty() {
                    write!(f, "{suggestion}")?;
                    if !doc_link.is_empty() {
                        write!(f, " See documentation: {doc_link}")
                    } else {
                        Ok(())
                    }
                } else {
                    Ok(())
                }
            }
            ErrorHelp::ToolchainError => write!(
                f,
                "If you are running this canister in a test environment (e.g., dfx), make sure the test environment is up to date. Otherwise, this is likely an error with the compiler/CDK toolchain being used to build the canister. Please report the error to IC devs on the forum: https://forum.dfinity.org and include which language/CDK was used to create the canister."
            ),
            ErrorHelp::InternalError => write!(
                f,
                "This is an internal error on the IC. Please report it to IC devs on the forum: https://forum.dfinity.org"
            ),
        }
    }
}

pub trait AsErrorHelp {
    fn error_help(&self) -> ErrorHelp;
}

/// Represents an error that can happen when parsing or encoding a Wasm module
#[derive(Clone, Eq, PartialEq, Debug, Deserialize, DeterministicHeapBytes, Serialize)]
pub struct WasmError(String);

impl WasmError {
    /// Creates a new `WasmError` out of an error message.
    pub fn new(error_message: String) -> Self {
        Self(error_message)
    }
}

impl std::fmt::Display for WasmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Different errors that be returned by `validate_wasm_binary`
#[derive(Clone, Eq, PartialEq, Debug, Deserialize, DeterministicHeapBytes, Serialize)]
pub enum WasmValidationError {
    /// wasmtime::Module::validate() failed
    WasmtimeValidation(String),
    /// Failed to decode the canister module.
    DecodingError(String),
    /// Module contains an invalid function signature
    InvalidFunctionSignature(String),
    /// Module contains an invalid import section
    InvalidImportSection(String),
    /// Module contains an invalid export section
    InvalidExportSection(String),
    /// Same function name is exported multiple times (with different types).
    DuplicateExport {
        name: String,
    },
    /// There are too many exports defined in the module.
    TooManyExports {
        defined: usize,
        allowed: usize,
    },
    /// There are too many exports of any kind defined in the module.
    TooManyTotalExports {
        defined: usize,
        allowed: usize,
    },
    /// The total length of exported function names is too large.
    ExportedNamesTooLong {
        total_length: usize,
        allowed: usize,
    },
    /// Module contains an invalid data section
    InvalidDataSection(String),
    // Module contains an invalid table section.
    InvalidTableSection(String),
    /// Module contains an invalid custom section
    InvalidCustomSection(String),
    /// Module contains an invalid global section
    InvalidGlobalSection(String),
    /// Module contains too many globals.
    TooManyGlobals {
        defined: usize,
        allowed: usize,
    },
    /// Module contains too many functions.
    TooManyFunctions {
        defined: usize,
        allowed: usize,
    },
    /// Module contains too many imports.
    TooManyImports {
        allowed: usize,
    },
    /// The name custom section names too many functions.
    TooManyNameSectionEntries {
        allowed: usize,
    },
    /// Module contains a passive element segment.
    PassiveElementSegment,
    /// Module contains too many element segment entries that have to be written
    /// into a table every time the module is instantiated.
    TooManyElementEntries {
        defined: u64,
        allowed: u64,
    },
    /// Module contains too many custom sections.
    TooManyCustomSections {
        defined: usize,
        allowed: usize,
    },
    /// A function was too complex.
    FunctionComplexityTooHigh {
        index: usize,
        complexity: usize,
        allowed: usize,
    },
    /// A function contains an unsupported Wasm instruction.
    UnsupportedWasmInstruction {
        index: usize,
        instruction: String,
    },
    /// A function was too large.
    FunctionTooLarge {
        index: usize,
        size: usize,
        allowed: usize,
    },
    /// A function name was too large.
    FunctionNameTooLarge {
        index: usize,
        size: usize,
        allowed: usize,
        name: String,
    },
    /// A function contains too many locals.
    TooManyLocals {
        index: usize,
        defined: usize,
        allowed: usize,
    },
    /// The code section is too large.
    CodeSectionTooLarge {
        size: u32,
        allowed: u32,
    },
    /// The total module size is too large.
    ModuleTooLarge {
        size: u64,
        allowed: u64,
    },
    // The initial Wasm64 heap memory is too large.
    InitialWasm64MemoryTooLarge {
        declared_size: u64,
        allowed_size: u64,
    },
}

impl std::fmt::Display for WasmValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WasmtimeValidation(err) => {
                write!(f, "Wasmtime failed to validate wasm module {err}")
            }
            Self::DecodingError(err) => {
                write!(f, "Failed to decode wasm module: {err}")
            }
            Self::InvalidFunctionSignature(err) => {
                write!(f, "Wasm module has an invalid function signature. {err}")
            }
            Self::InvalidImportSection(err) => {
                write!(f, "Wasm module has an invalid import section. {err}")
            }
            Self::InvalidExportSection(err) => {
                write!(f, "Wasm module has an invalid export section. {err}")
            }
            Self::DuplicateExport { name } => {
                write!(
                    f,
                    "Duplicate function '{name}' exported multiple times \
                    with different call types: update, query, or composite_query."
                )
            }
            Self::TooManyExports { defined, allowed } => {
                write!(
                    f,
                    "The number of exported functions called \
                    `canister_update <name>`, `canister_query <name>`, or \
                    `canister_composite_query <name>` is {defined} which exceeds {allowed}."
                )
            }
            Self::TooManyTotalExports { defined, allowed } => {
                write!(
                    f,
                    "The total number of exported items is {defined} which exceeds {allowed}."
                )
            }
            Self::ExportedNamesTooLong {
                total_length,
                allowed,
            } => {
                write!(
                    f,
                    "The sum of `<name>` lengths in exported \
                    functions called `canister_update <name>`, `canister_query <name>`, \
                    or `canister_composite_query <name>` is {total_length} which exceeds \
                    the allowed limit of {allowed}."
                )
            }
            Self::InvalidDataSection(err) => {
                write!(f, "Wasm module has an invalid data section. {err}")
            }
            Self::InvalidTableSection(err) => {
                write!(f, "Wasm module has an invalid table section. {err}")
            }
            Self::InvalidCustomSection(err) => {
                write!(f, "Wasm module has an invalid custom section. {err}")
            }
            Self::InvalidGlobalSection(err) => {
                write!(f, "Wasm module has an invalid global section. {err}")
            }
            Self::TooManyGlobals { defined, allowed } => write!(
                f,
                "Wasm module defined {defined} \
                    globals which exceeds the maximum number allowed {allowed}.",
            ),
            Self::TooManyFunctions { defined, allowed } => write!(
                f,
                "Wasm module defined {defined} \
                    functions which exceeds the maximum number allowed {allowed}.",
            ),
            Self::TooManyImports { allowed } => write!(
                f,
                "Wasm module has more imports than the maximum number allowed {allowed}.",
            ),
            Self::TooManyNameSectionEntries { allowed } => write!(
                f,
                "The name section names more functions than the maximum number allowed {allowed}.",
            ),
            Self::PassiveElementSegment => write!(
                f,
                "Wasm module contains a passive element segment, which is not supported.",
            ),
            Self::TooManyElementEntries { defined, allowed } => write!(
                f,
                "Wasm module has {defined} entries in active element segments, at least one of \
                    which is not a list of function indices at a constant offset within the \
                    initial size of its table. Such a module may have at most {allowed} entries \
                    in its active element segments.",
            ),
            Self::TooManyCustomSections { defined, allowed } => write!(
                f,
                "Wasm module defined {defined} \
                    custom sections which exceeds the maximum number allowed {allowed}.",
            ),
            Self::FunctionComplexityTooHigh {
                index,
                complexity,
                allowed,
            } => write!(
                f,
                "Wasm module contains a function at index {index} \
                    with complexity {complexity} \
                    which exceeds the maximum complexity allowed {allowed}.",
            ),
            Self::UnsupportedWasmInstruction { index, instruction } => write!(
                f,
                "Wasm module contains a function at index {index} \
                    with unsupported instruction {instruction}.",
            ),
            Self::FunctionTooLarge {
                index,
                size,
                allowed,
            } => write!(
                f,
                "Wasm module contains a function at index {index} \
                    of size {size} that exceeds the maximum allowed size of {allowed}.",
            ),
            Self::FunctionNameTooLarge {
                index,
                size,
                allowed,
                name,
            } => write!(
                f,
                "Wasm module contains a function at index {index} \
                    with name '{name}' of size {size} bytes that exceeds the maximum allowed size of {allowed} bytes.",
            ),
            Self::TooManyLocals {
                index,
                defined,
                allowed,
            } => write!(
                f,
                "Wasm module contains a function at index {index} \
                    with {defined} locals that exceeds the maximum allowed number of locals {allowed}"
            ),
            Self::CodeSectionTooLarge { size, allowed } => write!(
                f,
                "Wasm module code section size of {size} \
                    exceeds the maximum allowed size of {allowed}.",
            ),
            WasmValidationError::ModuleTooLarge { size, allowed } => write!(
                f,
                "Wasm module size of {size} exceeds the maximum \
                    allowed size of {allowed}.",
            ),
            Self::InitialWasm64MemoryTooLarge {
                declared_size,
                allowed_size,
            } => write!(
                f,
                "Wasm module declares an initial Wasm64 heap memory size of {declared_size} pages \
                    which exceeds the maximum allowed size of {allowed_size} pages.",
            ),
        }
    }
}

impl AsErrorHelp for WasmValidationError {
    fn error_help(&self) -> ErrorHelp {
        match self {
            WasmValidationError::DecodingError(_)
            | WasmValidationError::WasmtimeValidation(_)
            | WasmValidationError::InvalidExportSection(_)
            | WasmValidationError::InvalidFunctionSignature(_)
            | WasmValidationError::InvalidImportSection(_)
            | WasmValidationError::InvalidDataSection(_)
            | WasmValidationError::InvalidTableSection(_)
            | WasmValidationError::InvalidCustomSection(_)
            | WasmValidationError::InvalidGlobalSection(_)
            | WasmValidationError::UnsupportedWasmInstruction { .. }
            | WasmValidationError::TooManyCustomSections { .. } => ErrorHelp::ToolchainError,
            WasmValidationError::DuplicateExport { name } => ErrorHelp::UserError {
                suggestion: format!(
                    "Try defining different versions of the function for each \
                call type, e.g. `{name}_update`, `{name}_query`, etc."
                ),
                doc_link: doc_ref("wasm-module-duplicate-exports"),
            },
            WasmValidationError::TooManyExports { .. } => ErrorHelp::UserError {
                suggestion: "Try combining multiple endpoints into a single endpoint.".to_string(),
                doc_link: doc_ref("wasm-module-exports-too-many-methods"),
            },
            WasmValidationError::TooManyTotalExports { .. } => ErrorHelp::UserError {
                suggestion: "Try reducing the number of exported items.".to_string(),
                doc_link: doc_ref("wasm-module-exports-too-many-methods"),
            },
            WasmValidationError::ExportedNamesTooLong { .. } => ErrorHelp::UserError {
                suggestion: "Try using shorter method names.".to_string(),
                doc_link: doc_ref("wasm-module-sum-of-exported-name-lengths-too-large"),
            },
            WasmValidationError::TooManyFunctions { .. } => ErrorHelp::UserError {
                suggestion: "Try spliting this canister into multiple canisters.".to_string(),
                doc_link: doc_ref("wasm-module-too-many-functions"),
            },
            WasmValidationError::TooManyImports { .. } => ErrorHelp::UserError {
                suggestion: "Try reducing the number of imported functions.".to_string(),
                doc_link: doc_ref("wasm-module-imports-too-many"),
            },
            WasmValidationError::TooManyNameSectionEntries { .. } => ErrorHelp::UserError {
                suggestion: "Try stripping the name section (debug symbols) from the module."
                    .to_string(),
                doc_link: doc_ref("wasm-module-name-section-too-many-entries"),
            },
            WasmValidationError::PassiveElementSegment => ErrorHelp::UserError {
                suggestion: "Try turning the passive element segment into an active one."
                    .to_string(),
                doc_link: doc_ref("wasm-module-passive-element-segment"),
            },
            WasmValidationError::TooManyElementEntries { .. } => ErrorHelp::UserError {
                suggestion: "Try writing the element segments as lists of function indices \
                at constant offsets within the initial size of the table."
                    .to_string(),
                doc_link: doc_ref("wasm-module-too-many-element-entries"),
            },
            WasmValidationError::TooManyGlobals { .. } => ErrorHelp::UserError {
                suggestion: "Try collecting multiple globals into a single \
                structured which can be stored on the heap."
                    .to_string(),
                doc_link: doc_ref("wasm-module-too-many-globals"),
            },
            WasmValidationError::FunctionComplexityTooHigh { .. } => ErrorHelp::UserError {
                suggestion: "Try breaking large functions up into multiple \
                smaller functions."
                    .to_string(),
                doc_link: doc_ref("wasm-module-function-complexity-too-high"),
            },
            WasmValidationError::FunctionTooLarge { .. } => ErrorHelp::UserError {
                suggestion: "Try breaking large functions up into multiple \
                smaller functions."
                    .to_string(),
                doc_link: doc_ref("wasm-module-function-too-large"),
            },
            WasmValidationError::FunctionNameTooLarge { .. } => ErrorHelp::UserError {
                suggestion: "Try using shorter function names.".to_string(),
                doc_link: doc_ref("wasm-module-function-name-too-large"),
            },
            WasmValidationError::TooManyLocals { .. } => ErrorHelp::UserError {
                suggestion: "Try different optimizer settings.".to_string(),
                doc_link: doc_ref("wasm-module-too-many-locals"),
            },
            WasmValidationError::CodeSectionTooLarge { .. } => ErrorHelp::UserError {
                suggestion: "Try shrinking the module code section using tools like \
                `ic-wasm` or splitting the logic across multiple canisters."
                    .to_string(),
                doc_link: doc_ref("wasm-module-code-section-too-large"),
            },
            WasmValidationError::ModuleTooLarge { .. } => ErrorHelp::UserError {
                suggestion: "Try shrinking the module using tools like \
                `ic-wasm` or splitting the logic across multiple canisters."
                    .to_string(),
                doc_link: doc_ref("wasm-module-too-large"),
            },
            WasmValidationError::InitialWasm64MemoryTooLarge { .. } => ErrorHelp::UserError {
                suggestion: "Try reducing the initial Wasm64 heap memory size.".to_string(),
                doc_link: doc_ref("wasm-module-initial-wasm64-memory-too-large"),
            },
        }
    }
}

/// Different errors that can be returned by `instrument`
#[derive(Clone, Eq, PartialEq, Debug, Deserialize, DeterministicHeapBytes, Serialize)]
pub enum WasmInstrumentationError {
    /// Failure in deserialization the wasm module
    WasmDeserializeError(WasmError),
    /// Failure in serialization the wasm module
    WasmSerializeError(WasmError),
    /// Incorrect number of memory sections
    IncorrectNumberMemorySections {
        expected: usize,
        got: usize,
    },
    InvalidDataSegment {
        offset: usize,
        len: usize,
    },
    InvalidFunctionType(String),
}

impl std::fmt::Display for WasmInstrumentationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WasmDeserializeError(err) => {
                write!(f, "Failed to deserialize wasm module with {err}")
            }
            Self::WasmSerializeError(err) => {
                write!(f, "Failed to serialize wasm module with {err}")
            }
            Self::IncorrectNumberMemorySections { expected, got } => write!(
                f,
                "Wasm module has {got} memory sections but should have had {expected}"
            ),
            Self::InvalidDataSegment { offset, len } => write!(
                f,
                "Wasm module has invalid data segment of {len} bytes at {offset}"
            ),
            Self::InvalidFunctionType(err) => write!(f, "Invalid function type: {err}"),
        }
    }
}

impl AsErrorHelp for WasmInstrumentationError {
    fn error_help(&self) -> ErrorHelp {
        match self {
            WasmInstrumentationError::WasmDeserializeError(_)
            | WasmInstrumentationError::WasmSerializeError(_) => ErrorHelp::InternalError,
            WasmInstrumentationError::IncorrectNumberMemorySections { .. }
            | WasmInstrumentationError::InvalidDataSegment { .. }
            | WasmInstrumentationError::InvalidFunctionType(_) => ErrorHelp::ToolchainError,
        }
    }
}

/// Different errors that be returned by the Wasm engine
#[derive(Clone, Eq, PartialEq, Debug, Deserialize, DeterministicHeapBytes, Serialize)]
pub enum WasmEngineError {
    FailedToInitializeEngine,
    FailedToInstantiateModule(String),
    FailedToSetAsyncStack,
    FailedToSetWasmStack,
    FailedToSerializeModule(String),
    FailedToDeserializeModule(String),
    FailedToApplySystemChanges(String),
    Other(String),
    Unexpected(String),
}

impl std::fmt::Display for WasmEngineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FailedToInitializeEngine => {
                write!(f, "Failed to initialize engine")
            }
            Self::FailedToInstantiateModule(s) => {
                write!(f, "Failed to instantiate module: {s}")
            }
            Self::FailedToSetWasmStack => {
                write!(f, "Failed to set Wasm stack")
            }
            Self::FailedToSetAsyncStack => {
                write!(f, "Failed to set async stack")
            }
            Self::FailedToSerializeModule(s) => {
                write!(f, "Failed to serialize module: {s}")
            }
            Self::FailedToDeserializeModule(s) => {
                write!(f, "Failed to deserialize module: {s}")
            }
            Self::FailedToApplySystemChanges(s) => {
                write!(f, "Failed to apply system changes: {s}")
            }
            Self::Other(s) => {
                write!(f, "WasmEngineError: {s}")
            }
            Self::Unexpected(s) => {
                write!(f, "Unexpected WasmEngineError: {s}")
            }
        }
    }
}
