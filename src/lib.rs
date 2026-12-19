//! Runtime inline function hooking for x86_64 Linux and Windows, and aarch64 Linux.
//!
//! `hookworm` patches a function's prologue with an absolute jump (14 bytes on
//! x86_64, 20 on aarch64) that redirects execution to a detour of your choosing.
//! The target's displaced instructions are copied to a trampoline you can call
//! to invoke the original behavior, so detours can observe-and-forward as well
//! as replace.
//!
//! ## Quick start
//!
//! Install a hook, call through the original via a typed wrapper, and tear it
//! down when you're done:
//!
//! ```
//! use hookworm::hook::TypedHook;
//! use std::hint::black_box;
//! use std::sync::OnceLock;
//!
//! type ComputeFn = extern "C" fn(i32) -> i32;
//! static COMPUTE_HOOK: OnceLock<TypedHook<ComputeFn>> = OnceLock::new();
//!
//! // A one-line body like `x * 2` optimizes down to a couple of bytes — too
//! // short for the hook stub. Chaining a few ops keeps the compiled
//! // prologue long enough to hook in a release build.
//! #[inline(never)]
//! extern "C" fn compute(x: i32) -> i32 {
//!     let a = x.wrapping_add(1);
//!     let b = a.wrapping_mul(3);
//!     let c = b ^ 0x55;
//!     let d = c.wrapping_add(a);
//!     d.wrapping_add(b).wrapping_add(c)
//! }
//!
//! extern "C" fn detour(x: i32) -> i32 {
//!     let original = COMPUTE_HOOK.get().unwrap().original();
//!     original(x) + 1    // observe-and-forward pattern
//! }
//!
//! # fn main() -> hookworm::hook::Result<()> {
//! // `black_box` on both sides of each call below is load-bearing, not
//! // decoration: `compute` looks pure to the optimizer, which doesn't know
//! // hookworm rewrites its machine code between calls. Without it, the
//! // compiler treats repeated `compute(21)` call sites as redundant and
//! // reuses the first result — silently hiding the hook taking effect.
//! let baseline = black_box(compute(black_box(21)));
//! unsafe {
//!     TypedHook::install_into(
//!         &COMPUTE_HOOK,
//!         "compute",
//!         compute as ComputeFn,
//!         detour as ComputeFn,
//!     )
//! }?;
//! assert_eq!(black_box(compute(black_box(21))), baseline + 1);
//!
//! // `enable`/`disable`/`uninstall` take `&self`, so they're reachable
//! // through the static even though the hook now lives inside it — a static
//! // is never dropped, so this is how you actually tear one down.
//! unsafe { COMPUTE_HOOK.get().unwrap().uninstall() }?;
//! assert_eq!(black_box(compute(black_box(21))), baseline); // original restored
//! # Ok(()) }
//! ```
//!
//! For raw-pointer installation and symbol-name resolution, see
//! [`hook::InlineHook::install_at`] and [`hook::InlineHook::install`].
//!
//! ## Key types
//!
//! - [`hook::InlineHook`] — raw hook handle; owns the patched target and trampoline.
//! - [`hook::TypedHook`] — type-safe wrapper that returns the trampoline as a
//!   typed function pointer via [`TypedHook::original`](hook::TypedHook::original).
//!
//! ## Supported platforms
//!
//! | Architecture | OS      | Status      |
//! | ------------ | ------- | ----------- |
//! | x86_64       | Linux   | Supported   |
//! | x86_64       | Windows | Supported   |
//! | aarch64      | Linux   | Supported, except pointer authentication (see below) |
//! | aarch64      | Windows | Unsupported |
//! | Other        | Other   | Unsupported |
//!
//! ## Constraints
//!
//! Inline hooking is fundamentally thread-hostile and has several inherent
//! limitations the library does not try to paper over:
//!
//! - **Single-threaded install / uninstall.** Patching is a non-atomic
//!   multi-byte write; a thread executing the target mid-patch can observe a
//!   half-written JMP. Quiesce workers, or install during startup before
//!   spawning them.
//! - **Target prologue at least as long as the jump stub**, in non-terminating
//!   instructions. Leaf functions shorter than the stub are detected and rejected.
//! - **No relative instructions** in the displaced prologue. RIP-relative
//!   operands and relative jumps or calls (including a conditional early-return
//!   jump) in the overwritten bytes are rejected, not relocated. Classic
//!   `push rbp; mov rbp, rsp; sub rsp, N` prologues have none. On aarch64 the
//!   same goes for `adr`/`adrp`, literal loads and every PC-relative branch
//!   (except a `b` that stays within the overwritten bytes), and for
//!   instructions that write X16, which the trampoline uses to jump back.
//! - **No pointer authentication on aarch64 yet.** Hooking a function that
//!   starts with `paciasp`/`pacibsp` fails with
//!   [`hook::HookError::PointerAuthentication`] on CPUs that implement it
//!   (ARMv8.3+, e.g. recent Android phones).
//! - **No jumps back into the prologue.** If code later in the target branches
//!   back past the entry point into the overwritten bytes (a loop whose head
//!   sits in the overwritten bytes, say), it lands mid-jump once hooked. This isn't
//!   detected.
//!
//! See [`hook::InlineHook`]'s rustdoc for the complete constraints
//! list and the threading safety contract.
//!
//! ## Error handling
//!
//! All fallible operations return [`hook::Result`], a `Result` aliased to the
//! crate's own [`hook::HookError`] enum. `HookError` is matchable, so callers
//! can distinguish a structurally un-hookable target
//! ([`hook::HookError::PrologueTooShort`], [`hook::HookError::TargetTooShort`],
//! [`hook::HookError::NotRelocatable`], [`hook::HookError::ScratchRegisterInUse`],
//! [`hook::HookError::PointerAuthentication`]) from a transient OS failure
//! ([`hook::HookError::Os`], which carries the
//! underlying [`std::io::Error`]) or a lookup miss
//! ([`hook::HookError::SymbolNotFound`]).
//!
//! ## Logging
//!
//! The library uses the [`log`] crate. It never initializes a logger itself —
//! downstream consumers wire one up (e.g. `env_logger`, `tracing-log`). At
//! `trace` level you get per-instruction decode output; at `debug`, hook
//! install/uninstall/trampoline-allocation events; at `error`, unrecoverable
//! failures inside `Drop` impls.

#![warn(missing_docs)]

// Lets code generated by `hookworm-macros` (and this crate's own
// `#[cfg(test)]` modules) refer to `::hookworm::...` uniformly, whether
// `hookworm` is used as an external dependency or compiled as itself.
extern crate self as hookworm;

/// The hook engine: [`hook::InlineHook`], [`hook::TypedHook`], and [`hook::HookError`].
pub mod hook;

// `#[macro_export]` hoists `static_detour!` to the crate root on its own;
// this module doesn't need to be `pub`.
mod macros;

/// Wrap a detour function's body in [`hook::detour_guard`], catching a panic
/// inside and returning a fallback value instead of unwinding across the
/// (typically C) ABI boundary.
///
/// ```
/// #[hookworm::detour]
/// extern "C" fn add_one(x: i32) -> i32 {
///     x + 1
/// }
///
/// assert_eq!(add_one(41), 42);
/// ```
///
/// The fallback defaults to `Default::default()` for the function's return
/// type. Return types that don't implement `Default` — raw pointers
/// (`*mut T`), most `#[repr(C)]` structs, non-`Default` enums — must supply
/// one explicitly:
///
/// ```
/// #[hookworm::detour(fallback = -1)]
/// extern "C" fn risky(x: i32) -> i32 {
///     if x < 0 {
///         panic!("negative input");
///     }
///     x
/// }
///
/// assert_eq!(risky(5), 5);
/// assert_eq!(risky(-1), -1); // panic caught, fallback returned
/// ```
///
/// # Limitations
///
/// `fallback` is evaluated on *every* call, not just on panic — see
/// [`hook::detour_guard`].
pub use hookworm_macros::detour;

#[cfg(doctest)]
mod readme_doctests {
    #![doc = include_str!("../README.md")]
}
