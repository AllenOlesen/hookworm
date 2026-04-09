use anyhow::{Context, anyhow};
use errno::errno;
use libc::{MAP_ANON, MAP_PRIVATE, PROT_EXEC, PROT_READ, PROT_WRITE};

fn page_size() -> usize {
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize }
}

/// Set memory permissions on the page containing `address`.
///
/// # Safety
/// `address` must be a valid page-aligned pointer.
pub unsafe fn set_permissions_rwx(address: *mut u8) -> anyhow::Result<()> {
    let return_value =
        unsafe { libc::mprotect(address.cast(), page_size(), PROT_READ | PROT_EXEC | PROT_WRITE) };
    if return_value != 0 {
        return Err(anyhow!(
            "mprotect failed with return {return_value}: errno {}",
            errno().0
        ));
    }
    Ok(())
}

/// Allocate a region of executable memory and copy `data` into it.
/// Returns a pointer to the allocated region.
pub fn alloc_executable(data: &[u8]) -> anyhow::Result<*mut u8> {
    let mmapped_ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            data.len(),
            PROT_READ | PROT_WRITE | PROT_EXEC,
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

    Ok(mmapped_ptr)
}

/// Calculate the page boundary for a given address.
pub fn page_boundary(address: *mut u8) -> *mut u8 {
    let page_len = page_size();
    let addr = address as usize;
    (addr & !(page_len - 1)) as *mut u8
}

/// Resolve a symbol by name in the current process.
pub fn resolve_symbol(func_name: &str) -> anyhow::Result<*mut u8> {
    let lib = libloading::os::unix::Library::this();

    // Convert into a null terminated C compatible representation
    let c_string_name = std::ffi::CString::new(func_name)
        .context("failed to create CString from function name")?;
    let c_string_name = c_string_name.as_bytes_with_nul();

    let func_addr = unsafe {
        // Note that the signature doesn't actually matter since we will never be calling this function in reality, it's just immediately converted into a raw ptr
        let func_to_hook: libloading::os::unix::Symbol<unsafe extern "C" fn()> = lib
            .get(c_string_name)
            .context("failed to find symbol")?;
        func_to_hook.as_raw_ptr() as *mut u8
    };

    Ok(func_addr)
}
