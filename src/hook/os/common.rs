// OS-agnostic helpers shared by the per-OS modules (unix, windows, …).
// Keep this module free of any syscall or platform-specific API — it must compile
// for every target the library supports. Each OS module supplies its own values
// (page size, etc.) to these helpers.

use crate::hook::error::{HookError, Result};

/// Compute the page-aligned range covering `[address, address + len)`.
/// Returns `(first_page_start, total_length)` suitable for a single mprotect /
/// VirtualProtect call. Takes `page_len` as a parameter so each OS module supplies
/// its own source (sysconf, GetSystemInfo, etc.).
pub(super) fn page_aligned_range(
    address: *mut u8,
    len: usize,
    page_len: usize,
) -> Result<(*mut u8, usize)> {
    if len == 0 {
        return Err(HookError::Internal("page_aligned_range requires len > 0"));
    }
    if page_len == 0 || !page_len.is_power_of_two() {
        return Err(HookError::Internal(
            "page size must be a positive power of two",
        ));
    }

    let start = address as usize;
    let end = start.checked_add(len).ok_or(HookError::InvalidCodeRange {
        address: start,
        reason: "address range overflows while computing page bounds",
    })?;

    let mask = !(page_len - 1);
    let first_page = start & mask;
    let last_byte = end - 1;
    let last_page = last_byte & mask;
    // +page_len extends past the last page's start to cover all of it.
    let total_len = last_page + page_len - first_page;

    Ok((first_page as *mut u8, total_len))
}
