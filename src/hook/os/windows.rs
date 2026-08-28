use super::common::page_aligned_range;
use crate::hook::error::{HookError, Result};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
    PAGE_PROTECTION_FLAGS, PAGE_READWRITE, VirtualAlloc, VirtualFree, VirtualProtect,
};
use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};

/// Query the system page size via `GetSystemInfo().dwPageSize`.
/// `GetSystemInfo` is infallible per the Win32 contract; we still sanity-check
/// the returned size is a positive power of two because `page_aligned_range`
/// requires it for the bitmask to be correct.
pub fn page_size() -> Result<usize> {
    let mut info = SYSTEM_INFO::default();
    unsafe { GetSystemInfo(&mut info) };
    let page_len = info.dwPageSize as usize;
    if page_len == 0 || !page_len.is_power_of_two() {
        return Err(HookError::Internal(
            "GetSystemInfo returned a page size that is not a positive power of two",
        ));
    }
    Ok(page_len)
}

/// Make the page(s) covering `[address, address + len)` writable.
/// Returns the actual original protection flags — `VirtualProtect` reports the
/// prior protection of the page(s) it changed — so `restore_permissions` can
/// revert to exactly that, including on JIT pages that were already
/// `PAGE_EXECUTE_READWRITE` rather than the `PAGE_EXECUTE_READ` ordinary code
/// has. The flags are returned as `i32` for signature parity with the Unix
/// module; they're actually `PAGE_PROTECTION_FLAGS` (u32) under the hood,
/// converted with a checked `try_from` rather than a bare cast, and converted
/// back the same way on restore.
///
/// # Safety
/// `address` must be a valid pointer into executable code memory.
pub unsafe fn make_writable(address: *mut u8, len: usize) -> Result<i32> {
    let page_len = page_size()?;
    let (page_ptr, total_len) = page_aligned_range(address, len, page_len)?;

    let mut old_flags: PAGE_PROTECTION_FLAGS = 0;
    let ok = unsafe {
        VirtualProtect(
            page_ptr.cast(),
            total_len,
            PAGE_EXECUTE_READWRITE,
            &mut old_flags,
        )
    };
    if ok == 0 {
        return Err(HookError::os("VirtualProtect (make writable)"));
    }

    // No documented PAGE_* protection constant sets bit 31, so this never fails in
    // practice; checked explicitly rather than silently reinterpreting the bits with `as`.
    i32::try_from(old_flags).map_err(|_| {
        HookError::Internal("VirtualProtect reported a protection value that doesn't fit in i32")
    })
}

/// Restore memory protection flags on the page(s) covering `[address, address + len)`.
///
/// # Safety
/// `address` must be a valid pointer.
pub unsafe fn restore_permissions(address: *mut u8, len: usize, flags: i32) -> Result<()> {
    let page_len = page_size()?;
    let (page_ptr, total_len) = page_aligned_range(address, len, page_len)?;

    // Mirrors the try_from in make_writable — flags only ever originates from there.
    let flags = u32::try_from(flags).map_err(|_| {
        HookError::Internal("protection value doesn't fit in PAGE_PROTECTION_FLAGS")
    })?;

    let mut old_flags: PAGE_PROTECTION_FLAGS = 0;
    let ok = unsafe { VirtualProtect(page_ptr.cast(), total_len, flags, &mut old_flags) };
    if ok == 0 {
        return Err(HookError::os("VirtualProtect (restore)"));
    }
    Ok(())
}

/// Allocate a region of executable memory and copy `data` into it.
/// Returns a pointer to the allocated region, mapped R|X (not writable).
///
/// Follows W^X: allocate as `PAGE_READWRITE`, copy the bytes in, then
/// `VirtualProtect` to `PAGE_EXECUTE_READ`. Compatible with systems that
/// refuse simultaneous W|X mappings (CFG-strict processes, hardened configs).
pub fn alloc_executable(data: &[u8]) -> Result<*mut u8> {
    let ptr = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            data.len(),
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    };
    if ptr.is_null() {
        return Err(HookError::os("VirtualAlloc"));
    }
    let ptr = ptr as *mut u8;

    unsafe {
        std::ptr::copy_nonoverlapping(data.as_ptr(), ptr, data.len());
    }

    // Flip to R|X now that the bytes are in place. If this fails, free the
    // mapping so we don't leak — the caller was promised R|X or an error.
    let mut old_flags: PAGE_PROTECTION_FLAGS = 0;
    let ok = unsafe { VirtualProtect(ptr.cast(), data.len(), PAGE_EXECUTE_READ, &mut old_flags) };
    if ok == 0 {
        // Capture the VirtualProtect failure before VirtualFree clobbers the last error.
        let err = HookError::os("VirtualProtect (R|X downgrade)");
        let free_ok = unsafe { VirtualFree(ptr.cast(), 0, MEM_RELEASE) };
        if free_ok == 0 {
            // Both calls failed. Log the leak with enough detail to investigate;
            // the outer VirtualProtect error is what we propagate to the caller.
            log::error!(
                "alloc_executable: leaking {} bytes at {ptr:p} — VirtualFree cleanup \
                 also failed ({free_err}) after VirtualProtect failure",
                data.len(),
                free_err = std::io::Error::last_os_error(),
            );
        }
        return Err(err);
    }

    Ok(ptr)
}

/// Free a region of executable memory previously allocated by `alloc_executable`.
/// `len` is accepted for signature parity with `os/unix.rs::free_executable`;
/// Windows ignores it — `VirtualFree(ptr, 0, MEM_RELEASE)` releases the whole
/// reservation regardless of size.
///
/// # Safety
/// `ptr` must have been returned by `alloc_executable` and must not be used after this call.
pub unsafe fn free_executable(ptr: *mut u8, _len: usize) -> Result<()> {
    let ok = unsafe { VirtualFree(ptr.cast(), 0, MEM_RELEASE) };
    if ok == 0 {
        return Err(HookError::os("VirtualFree"));
    }
    Ok(())
}

/// Resolve a symbol by name in the current process's main module (equivalent to
/// `GetProcAddress(GetModuleHandle(NULL), name)`). To hook a symbol in a specific
/// DLL, use `InlineHook::install_at` with an address obtained via manual
/// `GetModuleHandleW` + `GetProcAddress`.
pub fn resolve_symbol(func_name: &str) -> Result<*mut u8> {
    let lib = libloading::os::windows::Library::this()
        .map_err(|_| HookError::os("GetModuleHandleExW"))?;

    let c_string_name = std::ffi::CString::new(func_name)
        .map_err(|_| HookError::InvalidName(func_name.to_string()))?;
    let c_string_name = c_string_name.as_bytes_with_nul();

    // FARPROC is Option<unsafe extern "system" fn() -> isize>; None means the symbol
    // isn't exported. `into_raw` hands us that Option directly so we can distinguish
    // "not found" cleanly from any other load error.
    let sym: libloading::os::windows::Symbol<unsafe extern "system" fn() -> isize> = unsafe {
        lib.get(c_string_name)
            .map_err(|_| HookError::SymbolNotFound(func_name.to_string()))?
    };
    let farproc = sym.into_raw();
    let func_addr = farproc.ok_or_else(|| HookError::SymbolNotFound(func_name.to_string()))?;

    // Function pointer → raw pointer. Route through usize to stay on the supported
    // cast path (Rust permits `fn as usize` and `usize as *mut _`).
    Ok(func_addr as usize as *mut u8)
}

/// Resolve a named export of a specific loaded module.
///
/// Uses `GetModuleHandleW(module)` + `GetProcAddress(handle, export)`. Returns
/// `Err` if the module is not already loaded into the current process (we do
/// not `LoadLibrary` — auto-loading inside a DllMain context risks loader-lock
/// deadlock, and consumers typically want to hook modules that are definitely
/// already mapped).
pub fn resolve_export_in(module: &str, export: &str) -> Result<*mut u8> {
    // Module names are UTF-16 on Win32; build a null-terminated wide string.
    let module_wide: Vec<u16> = module.encode_utf16().chain(std::iter::once(0)).collect();

    let handle = unsafe { GetModuleHandleW(module_wide.as_ptr()) };
    if handle.is_null() {
        return Err(HookError::ModuleNotLoaded(module.to_string()));
    }

    // Export names are ASCII / narrow (PCSTR). CString forbids interior nulls
    // and ensures the trailing null GetProcAddress requires.
    let export_c =
        std::ffi::CString::new(export).map_err(|_| HookError::InvalidName(export.to_string()))?;
    let farproc = unsafe { GetProcAddress(handle, export_c.as_ptr().cast()) };
    let f = farproc.ok_or_else(|| HookError::ExportNotFound {
        module: module.to_string(),
        export: export.to_string(),
    })?;

    log::debug!(
        "resolved export '{module}!{export}' @ {f:p}",
        f = f as *const u8
    );
    Ok(f as usize as *mut u8)
}
