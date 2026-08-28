use super::common::page_aligned_range;
use crate::hook::error::{HookError, Result};
use libc::{MAP_ANON, MAP_PRIVATE, PROT_EXEC, PROT_READ, PROT_WRITE};

pub fn page_size() -> Result<usize> {
    // sysconf returns -1 (as c_long) on failure, setting errno. Check before casting,
    // since `-1 as usize` would become usize::MAX and silently break all alignment math.
    let ret = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if ret <= 0 {
        return Err(HookError::os("sysconf(_SC_PAGESIZE)"));
    }
    Ok(ret as usize)
}

/// Query the true current protection of the mapping containing `address` by parsing
/// `/proc/self/maps`, so `make_writable` can restore a JIT page's actual R|W|X (or any
/// other combination) instead of assuming the R|X that ordinary compiled code has.
///
/// Applying the result across a whole page-aligned range assumes that range doesn't
/// straddle two mappings with different protections — true for any real function entry
/// point, since a 14-byte patch straddling two mappings would mean the function itself
/// is split across them.
fn query_protection(address: *mut u8) -> Result<i32> {
    let maps = std::fs::read_to_string("/proc/self/maps")
        .map_err(|e| HookError::os_from("read /proc/self/maps", e))?;
    let target = address as usize;

    for line in maps.lines() {
        let mut fields = line.splitn(3, ' ');
        let (Some(range), Some(perms)) = (fields.next(), fields.next()) else {
            continue;
        };
        let Some((start, end)) = range.split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (
            usize::from_str_radix(start, 16),
            usize::from_str_radix(end, 16),
        ) else {
            continue;
        };
        if target < start || target >= end {
            continue;
        }

        let perms = perms.as_bytes();
        if perms.len() < 3 {
            return Err(HookError::Internal(
                "malformed /proc/self/maps permissions field",
            ));
        }
        let mut flags = 0;
        if perms[0] == b'r' {
            flags |= PROT_READ;
        }
        if perms[1] == b'w' {
            flags |= PROT_WRITE;
        }
        if perms[2] == b'x' {
            flags |= PROT_EXEC;
        }
        return Ok(flags);
    }

    Err(HookError::Internal(
        "address not found in any /proc/self/maps mapping",
    ))
}

/// Make the page(s) covering `address` through `address + len` writable.
/// Returns the actual original protection flags, queried from `/proc/self/maps`,
/// so the caller can restore them exactly — including on JIT pages that were
/// already R|W|X.
///
/// # Safety
/// `address` must be a valid pointer into executable code memory.
pub unsafe fn make_writable(address: *mut u8, len: usize) -> Result<i32> {
    let original_flags = query_protection(address)?;
    let page_len = page_size()?;
    let (page_ptr, total_len) = page_aligned_range(address, len, page_len)?;

    let ret = unsafe {
        libc::mprotect(
            page_ptr.cast(),
            total_len,
            PROT_READ | PROT_WRITE | PROT_EXEC,
        )
    };
    if ret != 0 {
        return Err(HookError::os("mprotect (make writable)"));
    }

    Ok(original_flags)
}

/// Restore memory protection flags on the page(s) covering `address` through `address + len`.
///
/// # Safety
/// `address` must be a valid pointer.
pub unsafe fn restore_permissions(address: *mut u8, len: usize, flags: i32) -> Result<()> {
    let page_len = page_size()?;
    let (page_ptr, total_len) = page_aligned_range(address, len, page_len)?;

    let ret = unsafe { libc::mprotect(page_ptr.cast(), total_len, flags) };
    if ret != 0 {
        return Err(HookError::os("mprotect (restore)"));
    }

    Ok(())
}

/// Allocate a region of executable memory and copy `data` into it.
/// Returns a pointer to the allocated region, mapped R|X (not writable).
///
/// Follows W^X: the mapping is never simultaneously writable and executable.
/// mmap it as R|W, copy the bytes in, then mprotect to R|X. This is compatible
/// with hardened kernels (grsecurity, SELinux in strict mode, some embedded
/// policies) that refuse to create R|W|X mappings at all.
pub fn alloc_executable(data: &[u8]) -> Result<*mut u8> {
    let mmapped_ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            data.len(),
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANON,
            -1,
            0,
        )
    };
    if mmapped_ptr == libc::MAP_FAILED {
        return Err(HookError::os("mmap"));
    }
    let mmapped_ptr = mmapped_ptr as *mut u8;

    unsafe {
        std::ptr::copy_nonoverlapping(data.as_ptr(), mmapped_ptr, data.len());
    }

    // Flip to R|X now that the bytes are in place. If this fails, unmap so we
    // don't leak — the caller was promised an executable allocation or an error.
    let ret = unsafe { libc::mprotect(mmapped_ptr.cast(), data.len(), PROT_READ | PROT_EXEC) };
    if ret != 0 {
        // Capture the mprotect failure before munmap, which would clobber errno.
        let err = HookError::os("mprotect (R|X downgrade)");
        let munmap_ret = unsafe { libc::munmap(mmapped_ptr.cast(), data.len()) };
        if munmap_ret != 0 {
            // Both calls failed. Log the leak with enough detail to investigate;
            // the outer mprotect error is what we propagate to the caller.
            log::error!(
                "alloc_executable: leaking {len} bytes at {mmapped_ptr:p} — \
                 munmap cleanup also failed ({munmap_err}) after mprotect failure",
                len = data.len(),
                munmap_err = std::io::Error::last_os_error(),
            );
        }
        return Err(err);
    }

    Ok(mmapped_ptr)
}

/// Free a region of executable memory previously allocated by `alloc_executable`.
///
/// # Safety
/// `ptr` must have been returned by `alloc_executable` with an allocation of `len` bytes,
/// and must not be used after this call.
pub unsafe fn free_executable(ptr: *mut u8, len: usize) -> Result<()> {
    unsafe {
        let ret = libc::munmap(ptr.cast(), len);
        if ret != 0 {
            return Err(HookError::os("munmap"));
        }
    }
    Ok(())
}

/// Resolve a symbol by name in the current process.
pub fn resolve_symbol(func_name: &str) -> Result<*mut u8> {
    let lib = libloading::os::unix::Library::this();

    let c_string_name = std::ffi::CString::new(func_name)
        .map_err(|_| HookError::InvalidName(func_name.to_string()))?;
    let c_string_name = c_string_name.as_bytes_with_nul();

    let func_addr = unsafe {
        // Signature is a placeholder — never called, only converted to a raw pointer.
        let func_to_hook: libloading::os::unix::Symbol<unsafe extern "C" fn()> = lib
            .get(c_string_name)
            .map_err(|_| HookError::SymbolNotFound(func_name.to_string()))?;
        func_to_hook.as_raw_ptr() as *mut u8
    };

    Ok(func_addr)
}

/// Resolve a named export of a specific loaded shared library.
///
/// Uses `dlopen(module, RTLD_NOLOAD | RTLD_LAZY)` + `dlsym(handle, export)`.
/// `RTLD_NOLOAD` means `dlopen` will return a handle to the library only if
/// it's *already* loaded; it will not load it. Returns `Err` if the library
/// isn't loaded — consumers who need to hook a not-yet-loaded library should
/// `dlopen` it themselves and then use [`resolve_symbol`] or pass the address
/// to `InlineHook::install_at`.
///
/// `module` is typically a `soname` like `"libc.so.6"`, `"libssl.so.3"`, or
/// an absolute path. Whatever `dlopen(3)` accepts.
pub fn resolve_export_in(module: &str, export: &str) -> Result<*mut u8> {
    // RTLD_NOLOAD | RTLD_LAZY: return an existing handle if loaded, otherwise
    // fail rather than triggering a load.
    let flags = libc::RTLD_NOLOAD | libc::RTLD_LAZY;
    let lib = unsafe { libloading::os::unix::Library::open(Some(module), flags) }
        .map_err(|_| HookError::ModuleNotLoaded(module.to_string()))?;

    let export_c =
        std::ffi::CString::new(export).map_err(|_| HookError::InvalidName(export.to_string()))?;

    let func_addr = unsafe {
        // Signature is a placeholder — we immediately convert to a raw pointer.
        let sym: libloading::os::unix::Symbol<unsafe extern "C" fn()> = lib
            .get(export_c.as_bytes_with_nul())
            .map_err(|_| HookError::ExportNotFound {
                module: module.to_string(),
                export: export.to_string(),
            })?;
        sym.as_raw_ptr() as *mut u8
    };

    log::debug!("resolved export '{module}!{export}' @ {func_addr:p}");
    Ok(func_addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A JIT-style page (already mapped R|W|X, unlike ordinary R|X compiled code) must
    /// survive a make_writable/restore_permissions round trip with its true protection
    /// intact, not be downgraded to the R|X assumed for ordinary code.
    #[test]
    fn make_writable_preserves_rwx_on_jit_pages() {
        let page_len = page_size().expect("page_size");
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                page_len,
                PROT_READ | PROT_WRITE | PROT_EXEC,
                MAP_PRIVATE | MAP_ANON,
                -1,
                0,
            )
        };
        assert_ne!(ptr, libc::MAP_FAILED, "mmap of RWX page failed");
        let ptr = ptr as *mut u8;
        let rwx = PROT_READ | PROT_WRITE | PROT_EXEC;
        let patch = [0xC3u8; 4]; // arbitrary bytes to exercise the writable window

        let original_flags = unsafe { make_writable(ptr, patch.len()) }.expect("make_writable");
        assert_eq!(
            original_flags, rwx,
            "should report the JIT page's true R|W|X protection, not assume R|X"
        );

        unsafe { std::ptr::copy_nonoverlapping(patch.as_ptr(), ptr, patch.len()) };
        unsafe { restore_permissions(ptr, patch.len(), original_flags) }
            .expect("restore_permissions");

        let written = unsafe { std::slice::from_raw_parts(ptr, patch.len()) };
        assert_eq!(
            written, patch,
            "write through the make_writable window didn't land"
        );

        // Query real OS state after restore, independent of what make_writable reported.
        let restored = query_protection(ptr).expect("query_protection after restore");
        assert_eq!(
            restored, rwx,
            "restore left the JIT page downgraded instead of R|W|X"
        );

        unsafe { libc::munmap(ptr.cast(), page_len) };
    }
}
