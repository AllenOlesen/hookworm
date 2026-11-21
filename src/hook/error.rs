//! Error type for the hook engine.
//!
//! [`HookError`] is a flat, matchable enum: consumers can distinguish a
//! structurally un-hookable target ([`HookError::PrologueTooShort`],
//! [`HookError::TargetTooShort`], [`HookError::NotRelocatable`],
//! [`HookError::ScratchRegisterInUse`], [`HookError::PointerAuthentication`])
//! from a transient OS failure ([`HookError::Os`]) or a lookup miss ([`HookError::SymbolNotFound`]) and
//! react accordingly. Addresses are carried as `usize` (not raw pointers) so the
//! error stays `Send + Sync + 'static`, and no `zydis` types appear in any
//! variant, keeping the decoder out of the public API.

/// Result alias for the hook engine. Equivalent to
/// `core::result::Result<T, HookError>`.
pub type Result<T> = core::result::Result<T, HookError>;

/// Everything that can go wrong installing, mutating, or removing a hook.
///
/// `#[non_exhaustive]` — match with a wildcard arm; new variants may be added in
/// future minor releases.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HookError {
    /// A symbol name could not be resolved in the scope
    /// [`resolve_symbol`](crate::hook::resolve_symbol) searches.
    #[error("symbol '{0}' not found")]
    SymbolNotFound(String),

    /// A module (shared library / DLL) is not loaded in the process. The engine
    /// never triggers a load, so an unloaded module is an error rather than a
    /// `dlopen` / `LoadLibrary`.
    #[error("module '{0}' is not loaded")]
    ModuleNotLoaded(String),

    /// The module is loaded but does not export the requested symbol.
    #[error("export '{export}' not found in module '{module}'")]
    ExportNotFound {
        /// The module that was searched.
        module: String,
        /// The export name that wasn't found in it.
        export: String,
    },

    /// A name passed for symbol/export lookup contained an interior NUL byte and
    /// could not be converted to a C string.
    #[error("name '{0}' contains an interior NUL byte")]
    InvalidName(String),

    /// The target's prologue is too short to hold the jump stub: a
    /// control-flow terminator was reached before covering enough bytes. The
    /// function cannot be inline-hooked — use a different technique (GOT/IAT).
    #[error(
        "target at {address:#x} is too short to hook: hit {mnemonic} after \
         {covered} bytes but need at least {needed}"
    )]
    PrologueTooShort {
        /// The target function's entry point.
        address: usize,
        /// The instruction mnemonic that terminated decoding.
        mnemonic: String,
        /// How many prologue bytes were covered before hitting it.
        covered: usize,
        /// How many bytes the hook stub needs.
        needed: usize,
    },

    /// The caller supplied a known target function length that is shorter than
    /// the hook stub, so the target was rejected before any prologue decoding —
    /// a stronger, non-heuristic version of [`HookError::PrologueTooShort`].
    #[error(
        "target at {address:#x} is too short to hook: caller-supplied length is \
         {len} but need at least {needed}"
    )]
    TargetTooShort {
        /// The target function's entry point.
        address: usize,
        /// The caller-supplied length of the target.
        len: usize,
        /// How many bytes the hook stub needs.
        needed: usize,
    },

    /// A displaced prologue instruction has a PC-relative operand, and such
    /// instructions aren't relocated into the trampoline: a relative jump or call
    /// (including conditional jumps) or a RIP-relative memory operand on x86_64;
    /// `adr`/`adrp`, a literal load, or a branch leaving the overwritten bytes on
    /// AArch64.
    #[error(
        "instruction '{0}' has a PC-relative operand (branch, literal load, or \
         RIP/PC-relative address) and cannot be relocated"
    )]
    NotRelocatable(String),

    /// A displaced prologue instruction writes the scratch register that the
    /// trampoline's jump back to the target overwrites (X16 on AArch64), so the
    /// value would be lost before the rest of the function reads it.
    #[error("instruction '{0}' writes the scratch register the trampoline's jump back uses")]
    ScratchRegisterInUse(String),

    /// The target signs its return address with pointer authentication (AArch64
    /// `paciasp`/`pacibsp` on a CPU that implements it). The detour would be
    /// entered with the signed address and crash when it returns, so hooking such
    /// targets isn't supported yet.
    #[error("target at {address:#x} uses pointer authentication, which hooks don't support yet")]
    PointerAuthentication {
        /// The target function's entry point.
        address: usize,
    },

    /// An instruction could not be decoded while reading the target's prologue —
    /// the bytes at `address` are not valid x86-64, or the target isn't a real
    /// function entry point.
    #[error("failed to decode instruction at {address:#x}: {detail}")]
    Decode {
        /// Where decoding failed.
        address: usize,
        /// The decoder's failure reason.
        detail: String,
    },

    /// A raw code pointer / range failed validation before use. Match on `kind`
    /// to distinguish the failure modes without inspecting message text.
    #[error("invalid code range at {address:#x}: {kind}")]
    InvalidCodeRange {
        /// The address that failed validation.
        address: usize,
        /// Which validation check failed.
        kind: CodeRangeError,
    },

    /// A lifecycle method was called in a state that doesn't allow it — e.g.
    /// enabling an already-active hook, or uninstalling one that isn't
    /// installed. These indicate a caller logic error, not an environmental
    /// failure.
    #[error("invalid hook state: {0}")]
    InvalidState(&'static str),

    /// A hook slot (e.g. the `OnceLock` in `install_into`) was already
    /// initialized.
    #[error("hook slot already initialized")]
    SlotInitialized,

    /// An OS memory or query operation (`mprotect`, `mmap`, `VirtualProtect`,
    /// …) failed. The underlying `errno` / `GetLastError` is carried as the
    /// source `std::io::Error`.
    #[error("OS operation '{op}' failed")]
    Os {
        /// The name of the failing operation (e.g. `"mprotect"`).
        op: &'static str,
        /// The underlying `errno` / `GetLastError`.
        #[source]
        source: std::io::Error,
    },

    /// An internal invariant was violated (e.g. a page size that isn't a power
    /// of two). Indicates a bug in the engine or a pathological environment.
    #[error("internal invariant violated: {0}")]
    Internal(&'static str),

    /// A `Mutex` guarding hook state was poisoned by a panic in another
    /// thread while it was held, so the data it protects may be
    /// inconsistent. The operation was refused rather than silently
    /// proceeding on unknown state. `context` names which lock (e.g.
    /// `"write_code"` or `"TypedHook"`).
    #[error("internal lock '{context}' is poisoned by a prior panic")]
    LockPoisoned {
        /// Which lock was poisoned (e.g. `"write_code"` or `"TypedHook"`).
        context: &'static str,
    },

    /// The range `[address, address + len)` being installed overlaps a range
    /// already claimed by another currently-installed hookworm hook. Installing
    /// anyway would let one hook's `uninstall` restore bytes that clobber the
    /// other's JMP stub. Only catches overlap between two hookworm-managed
    /// targets in this process — see "Overlapping hooks" in
    /// [`InlineHook`](crate::hook::InlineHook)'s rustdoc for what it can't see.
    #[error(
        "target at {address:#x} (len {len}) overlaps an already-installed hook \
         at {conflict_address:#x} (len {conflict_len})"
    )]
    OverlappingHook {
        /// The target address that was being installed.
        address: usize,
        /// The length of the range that was checked: the full patch range, or
        /// the JMP stub's length when the overlap was caught before decoding.
        len: usize,
        /// The start of the already-installed hook's patch range.
        conflict_address: usize,
        /// The length of the already-installed hook's patch range.
        conflict_len: usize,
    },
}

/// The specific way a raw code pointer / range failed validation, carried by
/// [`HookError::InvalidCodeRange`].
///
/// A closed, matchable category — callers can branch on the failure mode without
/// parsing message text. `#[non_exhaustive]` — match with a wildcard arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CodeRangeError {
    /// The code pointer was null.
    #[error("code pointer is null")]
    Null,

    /// The code range had zero length.
    #[error("code range has zero length")]
    ZeroLength,

    /// A base address plus its length (or a derived address) overflowed the
    /// address space.
    #[error("address computation overflows the address space")]
    AddressOverflow,

    /// The range length exceeded `isize::MAX`, which `slice::from_raw_parts`
    /// forbids.
    #[error("code range length exceeds isize::MAX")]
    LengthExceedsIsizeMax,

    /// A jump destination (detour or trampoline) is outside the range the
    /// architecture's jump stub can encode: the low 48 bits on AArch64.
    #[error("address is outside the range the jump stub can encode")]
    BeyondJumpRange,

    /// The target isn't aligned to the architecture's instruction size (4 bytes
    /// on AArch64), so it can't be the start of an instruction.
    #[error("code pointer is not aligned to an instruction boundary")]
    Misaligned,
}

impl HookError {
    /// Construct an [`HookError::Os`] from the current OS error (`errno` /
    /// `GetLastError`). Call immediately after the failing syscall, before any
    /// other call can clobber the thread-local error.
    pub(crate) fn os(op: &'static str) -> Self {
        HookError::Os {
            op,
            source: std::io::Error::last_os_error(),
        }
    }

    /// Construct an [`HookError::Os`] from an `std::io::Error` the standard
    /// library already captured (e.g. a failed file read), rather than one
    /// read from `errno` / `GetLastError` here — more precise than
    /// [`HookError::os`] when the failing call isn't a direct OS API wrapper.
    // Only the Linux backend has a std-captured error to wrap today.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn os_from(op: &'static str, source: std::io::Error) -> Self {
        HookError::Os { op, source }
    }
}
