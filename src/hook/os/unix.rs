use super::common::page_aligned_range;
use anyhow::{Context, anyhow};
use errno::errno;
use libc::{MAP_ANON, MAP_PRIVATE, PROT_EXEC, PROT_READ, PROT_WRITE};

pub fn page_size() -> anyhow::Result<usize> {
    // sysconf returns -1 (as c_long) on failure, setting errno. Check before casting,
    // since `-1 as usize` would become usize::MAX and silently break all alignment math.
    let ret = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if ret <= 0 {
        return Err(anyhow!(
            "sysconf(_SC_PAGESIZE) failed: returned {ret}, errno {}",
            errno().0
        ));
    }
    Ok(ret as usize)
}

/// Make the page(s) covering `address` through `address + len` writable.
/// Returns the canonical original protection flags (R|X) so the caller can restore them.
///
/// We assume code pages are R|X — the universal case for compiled code on every
/// supported platform. JIT mappings already marked R|W|X would be silently downgraded
/// to R|X on restore, since we don't query the actual prior permissions.
///
/// @todo query actual page permissions portably (e.g. mach_vm_region on macOS, parsing
///       VMM region info on linux) to preserve R|W|X on JIT pages instead of downgrading
///
/// # Safety
/// `address` must be a valid pointer into executable code memory.
pub unsafe fn make_writable(address: *mut u8, len: usize) -> anyhow::Result<i32> {
    let original_flags = PROT_READ | PROT_EXEC;
    let page_len = page_size().context("failed to query system page size")?;
    let (page_ptr, total_len) = page_aligned_range(address, len, page_len)?;

    let ret = unsafe {
        libc::mprotect(
            page_ptr.cast(),
            total_len,
            PROT_READ | PROT_WRITE | PROT_EXEC,
        )
    };
    if ret != 0 {
        return Err(anyhow!(
            "mprotect failed for {total_len} bytes at {page_ptr:p}: errno {}",
            errno().0
        ));
    }

    Ok(original_flags)
}

/// Restore memory protection flags on the page(s) covering `address` through `address + len`.
///
/// # Safety
/// `address` must be a valid pointer.
pub unsafe fn restore_permissions(address: *mut u8, len: usize, flags: i32) -> anyhow::Result<()> {
    let page_len = page_size().context("failed to query system page size")?;
    let (page_ptr, total_len) = page_aligned_range(address, len, page_len)?;

    let ret = unsafe { libc::mprotect(page_ptr.cast(), total_len, flags) };
    if ret != 0 {
        return Err(anyhow!(
            "mprotect restore failed for {total_len} bytes at {page_ptr:p}: errno {}",
            errno().0
        ));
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
pub fn alloc_executable(data: &[u8]) -> anyhow::Result<*mut u8> {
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
        return Err(anyhow!(
            "mmap failed for executable allocation: errno {}",
            errno().0
        ));
    }
    let mmapped_ptr = mmapped_ptr as *mut u8;

    unsafe {
        std::ptr::copy_nonoverlapping(data.as_ptr(), mmapped_ptr, data.len());
    }

    // Flip to R|X now that the bytes are in place. If this fails, unmap so we
    // don't leak — the caller was promised an executable allocation or an error.
    let ret = unsafe { libc::mprotect(mmapped_ptr.cast(), data.len(), PROT_READ | PROT_EXEC) };
    if ret != 0 {
        let err = errno().0;
        let munmap_ret = unsafe { libc::munmap(mmapped_ptr.cast(), data.len()) };
        if munmap_ret != 0 {
            // Both calls failed. Log the leak with enough detail to investigate;
            // the outer mprotect error is what we propagate to the caller.
            log::error!(
                "alloc_executable: leaking {len} bytes at {mmapped_ptr:p} — \
                 munmap cleanup also failed (errno {munmap_errno}) after mprotect failure",
                len = data.len(),
                munmap_errno = errno().0,
            );
        }
        return Err(anyhow!(
            "mprotect R|X downgrade failed for {len} bytes at {mmapped_ptr:p}: errno {err}",
            len = data.len(),
        ));
    }

    Ok(mmapped_ptr)
}

/// Free a region of executable memory previously allocated by `alloc_executable`.
///
/// # Safety
/// `ptr` must have been returned by `alloc_executable` with an allocation of `len` bytes,
/// and must not be used after this call.
pub unsafe fn free_executable(ptr: *mut u8, len: usize) -> anyhow::Result<()> {
    unsafe {
        let ret = libc::munmap(ptr.cast(), len);
        if ret != 0 {
            return Err(anyhow!(
                "munmap failed for executable memory: errno {}",
                errno().0
            ));
        }
    }
    Ok(())
}

/// Resolve a symbol by name in the current process.
pub fn resolve_symbol(func_name: &str) -> anyhow::Result<*mut u8> {
    let lib = libloading::os::unix::Library::this();

    // Convert into a null terminated C compatible representation
    let c_string_name =
        std::ffi::CString::new(func_name).context("failed to create CString from function name")?;
    let c_string_name = c_string_name.as_bytes_with_nul();

    let func_addr = unsafe {
        // Note that the signature doesn't actually matter since we will never be calling this function in reality, it's just immediately converted into a raw ptr
        let func_to_hook: libloading::os::unix::Symbol<unsafe extern "C" fn()> =
            lib.get(c_string_name).context("failed to find symbol")?;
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
pub fn resolve_export_in(module: &str, export: &str) -> anyhow::Result<*mut u8> {
    // RTLD_NOLOAD | RTLD_LAZY: return an existing handle if loaded, otherwise
    // fail rather than triggering a load.
    let flags = libc::RTLD_NOLOAD | libc::RTLD_LAZY;
    let lib = unsafe { libloading::os::unix::Library::open(Some(module), flags) }
        .with_context(|| format!("module '{module}' is not loaded"))?;

    let export_c =
        std::ffi::CString::new(export).context("failed to create CString from export name")?;

    let func_addr = unsafe {
        // Signature is a placeholder — we immediately convert to a raw pointer.
        let sym: libloading::os::unix::Symbol<unsafe extern "C" fn()> = lib
            .get(export_c.as_bytes_with_nul())
            .with_context(|| format!("export '{export}' not found in '{module}'"))?;
        sym.as_raw_ptr() as *mut u8
    };

    log::debug!("resolved export '{module}!{export}' @ {func_addr:p}");
    Ok(func_addr)
}
