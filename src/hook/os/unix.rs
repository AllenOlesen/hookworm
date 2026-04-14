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

/// Compute the page-aligned range covering `[address, address + len)`.
/// Returns `(first_page_start, total_length)` suitable for a single mprotect call.
fn page_aligned_range(address: *mut u8, len: usize) -> anyhow::Result<(*mut u8, usize)> {
    anyhow::ensure!(len > 0, "page_aligned_range requires len > 0");

    let page_len = page_size().context("failed to query system page size")?;
    let start = address as usize;
    let end = start
        .checked_add(len)
        .context("address range overflows while computing page bounds")?;

    let mask = !(page_len - 1);
    let first_page = start & mask;
    let last_byte = end - 1;
    let last_page = last_byte & mask;
    // +page_len extends past the last page's start to cover all of it.
    let total_len = last_page + page_len - first_page;

    Ok((first_page as *mut u8, total_len))
}

/// Make the page(s) covering `address` through `address + len` writable.
/// Returns the canonical original protection flags (R|X) so the caller can restore them.
///
/// Code pages are always R|X in practice, so we assume that rather than querying
/// the OS (which was previously Linux-only via /proc/self/maps and buggy across
/// page boundaries).
///
/// @todo query actual page permissions portably (e.g. mach_vm_region on macOS) to
///       handle edge cases like JIT code mapped R|W|X that would be downgraded to
///       R|X on restore
///
/// # Safety
/// `address` must be a valid pointer into executable code memory.
pub unsafe fn make_writable(address: *mut u8, len: usize) -> anyhow::Result<i32> {
    let original_flags = PROT_READ | PROT_EXEC;
    let (page_ptr, total_len) = page_aligned_range(address, len)?;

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
    let (page_ptr, total_len) = page_aligned_range(address, len)?;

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
        unsafe {
            libc::munmap(mmapped_ptr.cast(), data.len());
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
