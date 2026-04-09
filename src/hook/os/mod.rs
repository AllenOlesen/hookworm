// This module abstracts OS-specific memory operations so the hook engine stays platform-agnostic
// @todo add a "raw_syscalls" feature flag that swaps unix.rs for a unix_raw.rs using inline asm
//       syscalls (mmap=9, mprotect=10) instead of libc, eliminating libc/errno/libloading deps.
//       resolve_symbol would either do manual ELF parsing or return an error directing callers
//       to use install_inline_hook_at with raw addresses.
// @todo add no_std + alloc support, stacked on raw_syscalls. Requires: removing all println!
//       (already a TODO), replacing std types with alloc/core equivalents (String, Vec, CString),
//       configuring anyhow with default-features=false, and verifying zydis no_std compatibility.
//       Enables use in kernel modules or injected code without libc.

#[cfg(unix)]
mod unix;

#[cfg(not(unix))]
mod unsupported;

#[cfg(unix)]
pub use unix::*;

#[cfg(not(unix))]
pub use unsupported::*;
