// Windows OS layer — STUB. Real implementation is task 3 in WINDOWS_SUPPORT.md.
// Signatures here must match `os/unix.rs` exactly so the engine compiles unchanged.
// Every function currently bails at runtime; the crate builds but does not actually
// hook on Windows yet.

// Remove this once task 3 wires up real Win32 impls and the engine calls into them.
#![allow(dead_code)]

use anyhow::bail;

pub fn page_size() -> anyhow::Result<usize> {
    bail!("os/windows.rs is a stub — page_size not yet implemented");
}

/// # Safety
/// See `os/unix.rs::make_writable` — signature must stay identical.
pub unsafe fn make_writable(_address: *mut u8, _len: usize) -> anyhow::Result<i32> {
    bail!("os/windows.rs is a stub — make_writable not yet implemented");
}

/// # Safety
/// See `os/unix.rs::restore_permissions` — signature must stay identical.
pub unsafe fn restore_permissions(
    _address: *mut u8,
    _len: usize,
    _flags: i32,
) -> anyhow::Result<()> {
    bail!("os/windows.rs is a stub — restore_permissions not yet implemented");
}

pub fn alloc_executable(_data: &[u8]) -> anyhow::Result<*mut u8> {
    bail!("os/windows.rs is a stub — alloc_executable not yet implemented");
}

/// # Safety
/// See `os/unix.rs::free_executable` — signature must stay identical.
pub unsafe fn free_executable(_ptr: *mut u8, _len: usize) -> anyhow::Result<()> {
    bail!("os/windows.rs is a stub — free_executable not yet implemented");
}

pub fn resolve_symbol(_func_name: &str) -> anyhow::Result<*mut u8> {
    bail!("os/windows.rs is a stub — resolve_symbol not yet implemented");
}
