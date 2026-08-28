//! Runtime inline function hooking for x86_64 Linux and Windows.
//!
//! `hookworm` patches a function's prologue with a 14-byte absolute JMP that
//! redirects execution to a detour of your choosing. The target's displaced
//! instructions are copied to a trampoline you can call to invoke the
//! original behavior, so detours can observe-and-forward as well as replace.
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
//! // short for the 14-byte hook stub. Chaining a few ops keeps the compiled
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
//! let hook = unsafe {
//!     TypedHook::install("compute", compute as ComputeFn, detour as ComputeFn)
//! }?;
//! COMPUTE_HOOK.set(hook).ok();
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
//! | Other        | Other   | Unsupported |
//!
//! ## Constraints
//!
//! Inline hooking is fundamentally thread-hostile and has several inherent
//! limitations the library does not try to paper over:
//!
//! - **Single-threaded install / uninstall.** Patching is a non-atomic
//!   ~14-byte write; a thread executing the target mid-patch can observe a
//!   half-written JMP. Quiesce workers, or install during startup before
//!   spawning them.
//! - **Target prologue ≥ ~14 bytes** of non-terminating instructions. Leaf
//!   functions shorter than the JMP stub are detected and rejected.
//! - **No RIP-relative instructions** in the displaced prologue. Typical
//!   compiler-emitted prologues don't use them; tail-call functions do and
//!   will be rejected.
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
//! [`hook::HookError::NotRelocatable`]) from a transient OS failure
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

/// The hook engine: [`hook::InlineHook`], [`hook::TypedHook`], and [`hook::HookError`].
pub mod hook;

#[cfg(doctest)]
mod readme_doctests {
    #![doc = include_str!("../README.md")]
}
