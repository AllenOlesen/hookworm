use super::common::page_starts;
use crate::hook::error::{HookError, Result};
use libc::{MAP_ANON, MAP_PRIVATE, PROT_EXEC, PROT_READ, PROT_WRITE};
use std::fs::File;
use std::io::{BufRead, BufReader};

pub fn page_size() -> Result<usize> {
    // sysconf returns -1 (as c_long) on failure, setting errno. Check before casting,
    // since `-1 as usize` would become usize::MAX and silently break all alignment math.
    let ret = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if ret <= 0 {
        return Err(HookError::os("sysconf(_SC_PAGESIZE)"));
    }
    Ok(ret as usize)
}

/// A page's `PROT_*` protection flags.
pub type PageFlags = i32;

/// arm64's mprotect clears a page's BTI guard unless this is passed again
/// (`asm/mman.h`), so it's carried through `make_writable` and the restore.
#[cfg(target_arch = "aarch64")]
const PROT_BTI: PageFlags = 0x10;

/// AT_HWCAP2 bit for BTI (`asm/hwcap.h`).
#[cfg(target_arch = "aarch64")]
const HWCAP2_BTI: u64 = 1 << 17;

/// An address no process can map: above the user address space on x86_64 (47
/// bits) and on aarch64 (at most 52 bits). Tests use it to make OS calls fail
/// without racing other tests' mappings.
#[cfg(test)]
pub const NEVER_MAPPED: usize = if cfg!(target_arch = "aarch64") {
    1 << 52
} else {
    1 << 47
};

/// The address range at the start of a `/proc/self/maps` or `smaps` mapping line.
fn parse_range(line: &[u8]) -> Option<(usize, usize)> {
    let range = line.split(|&byte| byte == b' ').next()?;
    // The address range is always ASCII; only the path field may not be UTF-8.
    let (start, end) = std::str::from_utf8(range).ok()?.split_once('-')?;
    Some((
        usize::from_str_radix(start, 16).ok()?,
        usize::from_str_radix(end, 16).ok()?,
    ))
}

/// Query the current protection of each page in `pages` (ascending page addresses)
/// from `/proc/self/maps`, so a JIT page's actual R|W|X (or any other combination)
/// can be restored instead of an assumed R|X. On aarch64 this includes `PROT_BTI`.
///
/// Reads line by line and stops at the mapping holding the last page, so a process
/// with a huge map doesn't pay for the whole file on every patch. Lines are read as
/// bytes because the kernel prints mapped file paths verbatim, and those needn't be
/// UTF-8.
fn query_protection(pages: &[usize]) -> Result<Vec<PageFlags>> {
    let maps =
        File::open("/proc/self/maps").map_err(|e| HookError::os_from("open /proc/self/maps", e))?;
    let mut maps = BufReader::new(maps);
    let mut line = Vec::new();
    let mut flags = Vec::with_capacity(pages.len());

    while flags.len() < pages.len() {
        line.clear();
        let read = maps
            .read_until(b'\n', &mut line)
            .map_err(|e| HookError::os_from("read /proc/self/maps", e))?;
        if read == 0 {
            return Err(HookError::Internal(
                "address not found in any /proc/self/maps mapping",
            ));
        }

        let Some((start, end)) = parse_range(&line) else {
            continue;
        };
        let Some(perms) = line.split(|&byte| byte == b' ').nth(1) else {
            continue;
        };

        if perms.len() < 3 {
            return Err(HookError::Internal(
                "malformed /proc/self/maps permissions field",
            ));
        }
        let mut mapping_flags = 0;
        if perms[0] == b'r' {
            mapping_flags |= PROT_READ;
        }
        if perms[1] == b'w' {
            mapping_flags |= PROT_WRITE;
        }
        if perms[2] == b'x' {
            mapping_flags |= PROT_EXEC;
        }

        // One mapping may hold several of the pages.
        while let Some(&page) = pages.get(flags.len())
            && start <= page
            && page < end
        {
            flags.push(mapping_flags);
        }
    }

    // Reading smaps makes each query several times slower, and without BTI in
    // the CPU no page can be guarded.
    #[cfg(target_arch = "aarch64")]
    if unsafe { libc::getauxval(libc::AT_HWCAP2) } as u64 & HWCAP2_BTI != 0 {
        for (flags, guarded) in flags.iter_mut().zip(query_bti(pages)?) {
            if guarded {
                *flags |= PROT_BTI;
            }
        }
    }

    Ok(flags)
}

/// Whether each page in `pages` (ascending page addresses) is BTI-guarded.
/// `/proc/self/maps` doesn't show the guard; `/proc/self/smaps` shows it as `bt`
/// in the `VmFlags` line that ends each mapping's entry.
#[cfg(target_arch = "aarch64")]
fn query_bti(pages: &[usize]) -> Result<Vec<bool>> {
    let smaps = File::open("/proc/self/smaps")
        .map_err(|e| HookError::os_from("open /proc/self/smaps", e))?;
    parse_bti(BufReader::new(smaps), pages)
}

#[cfg(target_arch = "aarch64")]
fn parse_bti(mut smaps: impl BufRead, pages: &[usize]) -> Result<Vec<bool>> {
    let mut line = Vec::new();
    let mut guarded = Vec::with_capacity(pages.len());
    // The range of the mapping whose fields are being read.
    let mut mapping = None;

    while guarded.len() < pages.len() {
        line.clear();
        let read = smaps
            .read_until(b'\n', &mut line)
            .map_err(|e| HookError::os_from("read /proc/self/smaps", e))?;
        if read == 0 {
            return Err(HookError::Internal(
                "address not found in any /proc/self/smaps mapping",
            ));
        }

        if let Some(vm_flags) = line.strip_prefix(b"VmFlags:") {
            let Some((start, end)) = mapping else {
                continue;
            };
            let bt = vm_flags
                .split(|byte| byte.is_ascii_whitespace())
                .any(|flag| flag == b"bt");
            while let Some(&page) = pages.get(guarded.len())
                && start <= page
                && page < end
            {
                guarded.push(bt);
            }
        } else if let Some(range) = parse_range(&line) {
            mapping = Some(range);
        }
    }

    Ok(guarded)
}

/// Make the page(s) covering `[address, address + len)` writable.
/// Returns each page's start address with its original protection, so
/// `restore_permissions` can give every page back exactly what it had.
///
/// # Safety
/// `address` must be a valid pointer into executable code memory.
pub unsafe fn make_writable(address: *mut u8, len: usize) -> Result<Vec<(usize, PageFlags)>> {
    let page_len = page_size()?;
    let pages = page_starts(address, len, page_len)?;
    let original: Vec<_> = pages
        .iter()
        .copied()
        .zip(query_protection(&pages)?)
        .collect();

    // One page at a time, because each keeps any flag other than R/W/X it had
    // (PROT_BTI), and pages may differ in it.
    for &(page, flags) in &original {
        let writable = flags | PROT_READ | PROT_WRITE | PROT_EXEC;
        let ret = unsafe { libc::mprotect(page as *mut libc::c_void, page_len, writable) };
        if ret != 0 {
            // Earlier pages may already be changed. Capture errno before rolling back.
            let err = HookError::os("mprotect (make writable)");
            if let Err(e) = unsafe { restore_permissions(&original) } {
                log::error!("make_writable: failed to roll back already-changed pages: {e:?}");
            }
            return Err(err);
        }
    }

    Ok(original)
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
        let ret = unsafe { libc::mprotect(page as *mut libc::c_void, page_len, flags) };
        if ret != 0 && result.is_ok() {
            result = Err(HookError::os("mprotect (restore)"));
        }
    }
    result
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
/// `dlopen` it themselves, then call this again or pass the address to
/// `InlineHook::install_at`. ([`resolve_symbol`] won't find it: a default
/// `dlopen` is `RTLD_LOCAL`, outside the global scope that searches.)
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
    use libc::{MAP_FIXED, MAP_SHARED};
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;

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

        let original = unsafe { make_writable(ptr, patch.len()) }.expect("make_writable");
        assert_eq!(
            original,
            [(ptr as usize, rwx)],
            "should report the JIT page's true R|W|X protection, not assume R|X"
        );

        unsafe { std::ptr::copy_nonoverlapping(patch.as_ptr(), ptr, patch.len()) };
        unsafe { restore_permissions(&original) }.expect("restore_permissions");

        let written = unsafe { std::slice::from_raw_parts(ptr, patch.len()) };
        assert_eq!(
            written, patch,
            "write through the make_writable window didn't land"
        );

        // Query real OS state after restore, independent of what make_writable reported.
        let restored = query_protection(&[ptr as usize]).expect("query_protection after restore");
        assert_eq!(
            restored,
            [rwx],
            "restore left the JIT page downgraded instead of R|W|X"
        );

        unsafe { libc::munmap(ptr.cast(), page_len) };
    }

    /// A write straddling two pages with different protections must give each page
    /// back its own protection, not copy the first page's onto both.
    #[test]
    fn write_code_restores_each_page_to_its_own_protection() {
        let page_len = page_size().expect("page_size");
        let rwx = PROT_READ | PROT_WRITE | PROT_EXEC;
        let rx = PROT_READ | PROT_EXEC;
        let first = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                2 * page_len,
                rwx,
                MAP_PRIVATE | MAP_ANON,
                -1,
                0,
            )
        };
        assert_ne!(first, libc::MAP_FAILED, "mmap of two RWX pages failed");
        let first = first as *mut u8;
        let second = first.wrapping_add(page_len);
        assert_eq!(unsafe { libc::mprotect(second.cast(), page_len, rx) }, 0);

        crate::hook::write_code(second.wrapping_sub(8), &[0x90; 16]).expect("write_code");

        let restored = query_protection(&[first as usize, second as usize]).expect("query");
        assert_eq!(restored, [rwx, rx]);

        unsafe { libc::munmap(first.cast(), 2 * page_len) };
    }

    /// Map two anonymous R|X pages and return the first.
    fn map_two_rx_pages(page_len: usize) -> *mut u8 {
        let first = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                2 * page_len,
                PROT_READ | PROT_EXEC,
                MAP_PRIVATE | MAP_ANON,
                -1,
                0,
            )
        };
        assert_ne!(first, libc::MAP_FAILED, "mmap of two R|X pages failed");
        first as *mut u8
    }

    /// The common case: a patch crossing a page boundary inside one mapping.
    #[test]
    fn write_code_handles_two_pages_in_one_mapping() {
        let page_len = page_size().expect("page_size");
        let first = map_two_rx_pages(page_len);
        let second = first.wrapping_add(page_len);

        crate::hook::write_code(second.wrapping_sub(8), &[0x90; 16]).expect("write_code");

        let written = unsafe { std::slice::from_raw_parts(second.wrapping_sub(8), 16) };
        assert_eq!(written, [0x90; 16]);
        let restored = query_protection(&[first as usize, second as usize]).expect("query");
        assert_eq!(restored, [PROT_READ | PROT_EXEC; 2]);

        unsafe { libc::munmap(first.cast(), 2 * page_len) };
    }

    #[cfg(target_arch = "aarch64")]
    const SMAPS: &[u8] = b"\
1000-3000 r-xp 00000000 b3:02 2575                       /usr/lib/libc.so.6
Size:                  8 kB
VmFlags: rd ex mr mw me bt
3000-4000 r-xp 00002000 b3:02 2575                       /usr/lib/libc.so.6
Size:                  4 kB
VmFlags: rd ex mr mw me
";

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn parse_bti_reads_the_bt_vm_flag() {
        let guarded = parse_bti(SMAPS, &[0x1000, 0x2000, 0x3000]).expect("parse");
        assert_eq!(guarded, [true, true, false]);
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn parse_bti_reports_an_unmapped_page() {
        let result = parse_bti(SMAPS, &[0x4000]);
        assert!(
            matches!(result, Err(HookError::Internal(_))),
            "expected Internal, got {result:?}"
        );
    }

    /// Covers reading the real smaps file. Only BTI-built code on a BTI CPU is
    /// guarded, so a fresh anonymous page never is.
    #[cfg(target_arch = "aarch64")]
    #[test]
    fn query_bti_reports_an_unguarded_page() {
        let page_len = page_size().expect("page_size");
        let page = map_two_rx_pages(page_len);
        assert_eq!(query_bti(&[page as usize]).expect("query"), [false]);
        unsafe { libc::munmap(page.cast(), 2 * page_len) };
    }

    #[test]
    fn query_protection_reports_an_unmapped_page() {
        let result = query_protection(&[NEVER_MAPPED]);
        assert!(
            matches!(result, Err(HookError::Internal(_))),
            "expected Internal, got {result:?}"
        );
    }

    /// If mprotect changes the first page and then fails on the second, the first
    /// page must not be left writable.
    #[test]
    fn write_code_rolls_back_a_partly_applied_mprotect() {
        let page_len = page_size().expect("page_size");
        let first = map_two_rx_pages(page_len);
        let second = first.wrapping_add(page_len);
        // A shared mapping of a read-only fd can never be made writable, so mprotect
        // fails on this page after it has already changed the first.
        let exe = File::open(std::env::current_exe().expect("current_exe")).expect("open exe");
        let mapped = unsafe {
            libc::mmap(
                second.cast(),
                page_len,
                PROT_READ,
                MAP_SHARED | MAP_FIXED,
                exe.as_raw_fd(),
                0,
            )
        };
        assert_eq!(mapped, second.cast(), "mmap over the second page failed");

        let result = crate::hook::write_code(second.wrapping_sub(8), &[0x90; 16]);
        assert!(
            result.is_err(),
            "write_code should fail on the read-only page"
        );
        let restored = query_protection(&[first as usize]).expect("query");
        assert_eq!(restored, [PROT_READ | PROT_EXEC]);

        unsafe { libc::munmap(first.cast(), 2 * page_len) };
    }

    /// The kernel prints mapped file paths as raw bytes, so a non-UTF-8 name ahead of
    /// the target's line must not stop the scan.
    #[test]
    fn write_code_tolerates_non_utf8_paths_in_proc_maps() {
        let page_len = page_size().expect("page_size");
        let first = map_two_rx_pages(page_len);
        let second = first.wrapping_add(page_len);

        let mut name = format!("hookworm-maps-test-{}-", std::process::id()).into_bytes();
        name.push(0xFF);
        let path = std::env::temp_dir().join(std::ffi::OsStr::from_bytes(&name));
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .expect("create non-UTF-8 file");
        file.set_len(page_len as u64).expect("set_len");
        // Over the first page, so its maps line comes before the target's.
        let mapped = unsafe {
            libc::mmap(
                first.cast(),
                page_len,
                PROT_READ,
                MAP_PRIVATE | MAP_FIXED,
                file.as_raw_fd(),
                0,
            )
        };
        std::fs::remove_file(&path).expect("remove non-UTF-8 file");
        assert_eq!(mapped, first.cast(), "mmap over the first page failed");

        crate::hook::write_code(second, &[0x90; 4]).expect("write_code");
        let written = unsafe { std::slice::from_raw_parts(second, 4) };
        assert_eq!(written, [0x90; 4]);

        unsafe { libc::munmap(first.cast(), 2 * page_len) };
    }
}
