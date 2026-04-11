use anyhow::{Context, anyhow};
use errno::errno;
use libc::{MAP_ANON, MAP_PRIVATE, PROT_EXEC, PROT_READ, PROT_WRITE};

pub fn page_size() -> usize {
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize }
}

/// Query the current memory protection flags for the page containing `address`
/// by parsing /proc/self/maps.
fn get_page_permissions(address: *const u8) -> anyhow::Result<i32> {
    let addr = address as usize;
    let maps =
        std::fs::read_to_string("/proc/self/maps").context("failed to read /proc/self/maps")?;

    for line in maps.lines() {
        // Each line starts with: start-end perms ...
        let mut parts = line.split_whitespace();
        let range = parts.next().context("malformed /proc/self/maps line")?;
        let perms = parts.next().context("malformed /proc/self/maps line")?;

        let mut range_parts = range.split('-');
        let start =
            usize::from_str_radix(range_parts.next().context("malformed address range")?, 16)
                .context("failed to parse start address")?;
        let end = usize::from_str_radix(range_parts.next().context("malformed address range")?, 16)
            .context("failed to parse end address")?;

        if addr >= start && addr < end {
            let mut flags = 0;
            let perms_bytes = perms.as_bytes();
            if perms_bytes.first() == Some(&b'r') {
                flags |= PROT_READ;
            }
            if perms_bytes.get(1) == Some(&b'w') {
                flags |= PROT_WRITE;
            }
            if perms_bytes.get(2) == Some(&b'x') {
                flags |= PROT_EXEC;
            }
            return Ok(flags);
        }
    }

    Err(anyhow!("address {addr:#x} not found in /proc/self/maps"))
}

/// Make the page(s) covering `address` through `address + len` writable.
/// Returns the original protection flags so the caller can restore them.
///
/// # Safety
/// `address` must be a valid pointer.
pub unsafe fn make_writable(address: *mut u8, len: usize) -> anyhow::Result<i32> {
    let original_flags = get_page_permissions(address as *const u8)
        .context("failed to get current page permissions")?;

    if original_flags & PROT_WRITE != 0 {
        return Ok(original_flags);
    }

    let page_len = page_size();
    let start = address as usize;
    let end = start + len;

    let first_page = (start & !(page_len - 1)) as *mut u8;
    unsafe {
        let ret = libc::mprotect(first_page.cast(), page_len, original_flags | PROT_WRITE);
        if ret != 0 {
            return Err(anyhow!(
                "mprotect failed on first page: errno {}",
                errno().0
            ));
        }
    }

    // Handle writes that span a page boundary
    let second_page_start = (start & !(page_len - 1)) + page_len;
    if end > second_page_start {
        let second_page = second_page_start as *mut u8;
        unsafe {
            let ret = libc::mprotect(second_page.cast(), page_len, original_flags | PROT_WRITE);
            if ret != 0 {
                return Err(anyhow!(
                    "mprotect failed on second page: errno {}",
                    errno().0
                ));
            }
        }
    }

    Ok(original_flags)
}

/// Restore memory protection flags on the page(s) covering `address` through `address + len`.
///
/// # Safety
/// `address` must be a valid pointer.
pub unsafe fn restore_permissions(address: *mut u8, len: usize, flags: i32) -> anyhow::Result<()> {
    let page_len = page_size();
    let start = address as usize;
    let end = start + len;

    let first_page = (start & !(page_len - 1)) as *mut u8;
    unsafe {
        let ret = libc::mprotect(first_page.cast(), page_len, flags);
        if ret != 0 {
            return Err(anyhow!(
                "mprotect restore failed on first page: errno {}",
                errno().0
            ));
        }
    }

    let second_page_start = (start & !(page_len - 1)) + page_len;
    if end > second_page_start {
        let second_page = second_page_start as *mut u8;
        unsafe {
            let ret = libc::mprotect(second_page.cast(), page_len, flags);
            if ret != 0 {
                return Err(anyhow!(
                    "mprotect restore failed on second page: errno {}",
                    errno().0
                ));
            }
        }
    }

    Ok(())
}

/// Allocate a region of executable memory and copy `data` into it.
/// Returns a pointer to the allocated region.
/// @todo downgrade permissions to R|X after the copy completes
/// @todo add a corresponding free_executable(ptr, len) wrapping munmap for use in Drop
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
