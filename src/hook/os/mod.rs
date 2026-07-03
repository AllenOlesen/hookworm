// This module abstracts OS-specific memory operations so the hook engine stays platform-agnostic
// @todo add a "raw_syscalls" feature flag that swaps unix.rs for a unix_raw.rs using inline asm
//       syscalls (mmap=9, mprotect=10) instead of libc, eliminating libc/libloading deps.
//       resolve_symbol would either do manual ELF parsing or return an error directing callers
//       to use InlineHook::install_at with raw addresses.
// @todo add no_std + alloc support, stacked on raw_syscalls. Requires: replacing std types
//       with alloc/core equivalents (String, Vec, CString), replacing HookError::Os's
//       std::io::Error payload with a raw errno/status code, configuring thiserror and log
//       with default-features=false, and verifying zydis no_std compatibility. Enables use
//       in kernel modules or injected code without libc.

mod common;

#[cfg(unix)]
mod unix;

#[cfg(windows)]
mod windows;

#[cfg(not(any(unix, windows)))]
mod unsupported;

#[cfg(unix)]
pub use unix::*;

#[cfg(windows)]
pub use windows::*;

#[cfg(not(any(unix, windows)))]
pub use unsupported::*;
