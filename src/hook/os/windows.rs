use super::common::page_starts;
use crate::hook::error::{HookError, Result};
use std::ffi::c_void;
use windows_sys::Win32::Foundation::HMODULE;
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

/// A page's `PAGE_*` protection value.
pub type PageFlags = PAGE_PROTECTION_FLAGS;

/// Make the page(s) covering `[address, address + len)` writable.
/// Returns each page's start address with the protection `VirtualProtect` reported
/// for it, so `restore_permissions` can give every page back exactly what it had —
/// including JIT pages that were already `PAGE_EXECUTE_READWRITE` rather than the
/// `PAGE_EXECUTE_READ` ordinary code has.
///
/// # Safety
/// `address` must be a valid pointer into executable code memory.
pub unsafe fn make_writable(address: *mut u8, len: usize) -> Result<Vec<(usize, PageFlags)>> {
    let page_len = page_size()?;
    let mut changed = Vec::new();
    // One call per page: over a range, VirtualProtect reports only the first page's
    // old protection.
    for page in page_starts(address, len, page_len)? {
        let mut old_flags: PageFlags = 0;
        let ok = unsafe {
            VirtualProtect(
                page as *const c_void,
                page_len,
                PAGE_EXECUTE_READWRITE,
                &mut old_flags,
            )
        };
        if ok == 0 {
            let err = HookError::os("VirtualProtect (make writable)");
            if let Err(e) = unsafe { restore_permissions(&changed) } {
                log::error!("make_writable: failed to roll back already-changed pages: {e:?}");
            }
            return Err(err);
        }
        changed.push((page, old_flags));
    }
    Ok(changed)
}

/// Give each page back the protection `make_writable` recorded for it. Attempts
/// every page even if one fails, and returns the first failure.
///
/// # Safety
/// Every entry must be a `(page, flags)` pair `make_writable` returned.
pub unsafe fn restore_permissions(pages: &[(usize, PageFlags)]) -> Result<()> {
    let page_len = page_size()?;
    let mut result = Ok(());
    for &(page, flags) in pages {
        let mut old_flags: PageFlags = 0;
        let ok = unsafe { VirtualProtect(page as *const c_void, page_len, flags, &mut old_flags) };
        if ok == 0 && result.is_ok() {
            result = Err(HookError::os("VirtualProtect (restore)"));
        }
    }
    result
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

/// `GetProcAddress(module, name)`, or `None` if `module` doesn't export `name`.
fn get_proc_address(module: HMODULE, name: &str) -> Result<Option<*mut u8>> {
    // Export names are ASCII / narrow (PCSTR). CString forbids interior nulls
    // and ensures the trailing null GetProcAddress requires.
    let name_c =
        std::ffi::CString::new(name).map_err(|_| HookError::InvalidName(name.to_string()))?;
    let farproc = unsafe { GetProcAddress(module, name_c.as_ptr().cast()) };
    // Function pointer → raw pointer. Route through usize to stay on the supported
    // cast path (Rust permits `fn as usize` and `usize as *mut _`).
    Ok(farproc.map(|f| f as usize as *mut u8))
}

/// Resolve a symbol by name in the current process's main module (equivalent to
/// `GetProcAddress(GetModuleHandleW(NULL), name)`). To hook a symbol in a specific
/// DLL, use [`resolve_export_in`].
pub fn resolve_symbol(func_name: &str) -> Result<*mut u8> {
    // A null module name yields the handle of the process's own executable.
    let handle = unsafe { GetModuleHandleW(std::ptr::null()) };
    if handle.is_null() {
        return Err(HookError::os("GetModuleHandleW"));
    }
    get_proc_address(handle, func_name)?
        .ok_or_else(|| HookError::SymbolNotFound(func_name.to_string()))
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

    let func_addr = get_proc_address(handle, export)?.ok_or_else(|| HookError::ExportNotFound {
        module: module.to_string(),
        export: export.to_string(),
    })?;

    log::debug!("resolved export '{module}!{export}' @ {func_addr:p}");
    Ok(func_addr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Memory::{
        MEMORY_BASIC_INFORMATION, PAGE_NOACCESS, VirtualQuery,
    };

    fn protection_of(page: *const u8) -> PageFlags {
        let mut info = MEMORY_BASIC_INFORMATION::default();
        let written = unsafe {
            VirtualQuery(
                page.cast(),
                &mut info,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        assert_ne!(written, 0, "VirtualQuery failed");
        info.Protect
    }

    /// A write straddling two pages with different protections must give each page
    /// back its own protection, not copy the first page's onto both.
    #[test]
    fn write_code_restores_each_page_to_its_own_protection() {
        let page_len = page_size().expect("page_size");
        let first = unsafe {
            VirtualAlloc(
                std::ptr::null(),
                2 * page_len,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE,
            )
        } as *mut u8;
        assert!(!first.is_null(), "VirtualAlloc of two RWX pages failed");
        let second = first.wrapping_add(page_len);
        let mut old_flags: PageFlags = 0;
        let ok =
            unsafe { VirtualProtect(second.cast(), page_len, PAGE_EXECUTE_READ, &mut old_flags) };
        assert_ne!(ok, 0, "VirtualProtect of the second page failed");

        crate::hook::write_code(second.wrapping_sub(8), &[0x90; 16]).expect("write_code");

        assert_eq!(protection_of(first), PAGE_EXECUTE_READWRITE);
        assert_eq!(protection_of(second), PAGE_EXECUTE_READ);

        unsafe { VirtualFree(first.cast(), 0, MEM_RELEASE) };
    }

    /// If VirtualProtect fails on a later page, pages it already changed must be put
    /// back before the error is returned.
    #[test]
    fn write_code_rolls_back_when_a_later_page_fails() {
        let page_len = page_size().expect("page_size");
        let first =
            unsafe { VirtualAlloc(std::ptr::null(), 2 * page_len, MEM_RESERVE, PAGE_NOACCESS) }
                as *mut u8;
        assert!(!first.is_null(), "VirtualAlloc reserve of two pages failed");
        let committed =
            unsafe { VirtualAlloc(first.cast(), page_len, MEM_COMMIT, PAGE_EXECUTE_READ) };
        assert_eq!(committed, first.cast(), "committing the first page failed");

        // The second page stays reserved but uncommitted, which VirtualProtect
        // refuses (ERROR_INVALID_ADDRESS) without touching it.
        let result = crate::hook::write_code(first.wrapping_add(page_len - 8), &[0x90; 16]);
        assert!(
            result.is_err(),
            "write_code should fail on the uncommitted page"
        );
        assert_eq!(protection_of(first), PAGE_EXECUTE_READ);

        unsafe { VirtualFree(first.cast(), 0, MEM_RELEASE) };
    }
}
