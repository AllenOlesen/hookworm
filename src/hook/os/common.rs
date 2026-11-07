// OS-agnostic helpers shared by the per-OS modules (unix, windows, …).
// Keep this module free of any syscall or platform-specific API — it must compile
// for every target the library supports. Each OS module supplies its own values
// (page size, etc.) to these helpers.

use crate::hook::error::{CodeRangeError, HookError, Result};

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
        kind: CodeRangeError::AddressOverflow,
    })?;

    let mask = !(page_len - 1);
    let first_page = start & mask;
    let last_byte = end - 1;
    let last_page = last_byte & mask;
    // +page_len extends past the last page's start to cover all of it.
    let total_len = last_page + page_len - first_page;

    Ok((first_page as *mut u8, total_len))
}

/// Start address of every page covering `[address, address + len)`, in ascending order.
pub(super) fn page_starts(address: *mut u8, len: usize, page_len: usize) -> Result<Vec<usize>> {
    let (first_page, total_len) = page_aligned_range(address, len, page_len)?;
    Ok((0..total_len)
        .step_by(page_len)
        .map(|offset| first_page as usize + offset)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: usize = 4096;

    #[test]
    fn page_aligned_range_rejects_zero_length() {
        let result = page_aligned_range(0x1000 as *mut u8, 0, PAGE);
        assert!(
            matches!(result, Err(HookError::Internal(_))),
            "expected Internal, got {result:?}"
        );
    }

    #[test]
    fn page_aligned_range_rejects_non_power_of_two_page_len() {
        for bad_page_len in [0, 3000] {
            let result = page_aligned_range(0x1000 as *mut u8, 16, bad_page_len);
            assert!(
                matches!(result, Err(HookError::Internal(_))),
                "page_len={bad_page_len}: expected Internal, got {result:?}"
            );
        }
    }

    #[test]
    fn page_aligned_range_rejects_address_overflow() {
        let result = page_aligned_range(usize::MAX as *mut u8, 16, PAGE);
        assert!(
            matches!(
                result,
                Err(HookError::InvalidCodeRange {
                    kind: CodeRangeError::AddressOverflow,
                    ..
                })
            ),
            "expected AddressOverflow, got {result:?}"
        );
    }

    #[test]
    fn page_aligned_range_covers_single_page_for_aligned_address() {
        let (page_ptr, total_len) =
            page_aligned_range((PAGE * 3) as *mut u8, 16, PAGE).expect("should succeed");
        assert_eq!(page_ptr as usize, PAGE * 3);
        assert_eq!(total_len, PAGE);
    }

    #[test]
    fn page_aligned_range_floors_unaligned_address_to_its_page() {
        let address = PAGE * 3 + 100;
        let (page_ptr, total_len) =
            page_aligned_range(address as *mut u8, 16, PAGE).expect("should succeed");
        assert_eq!(page_ptr as usize, PAGE * 3);
        assert_eq!(total_len, PAGE);
    }

    #[test]
    fn page_aligned_range_spans_two_pages_when_range_straddles_boundary() {
        // Starts 16 bytes before a page boundary and runs 32 bytes past it.
        let address = PAGE * 3 - 16;
        let (page_ptr, total_len) =
            page_aligned_range(address as *mut u8, 48, PAGE).expect("should succeed");
        assert_eq!(page_ptr as usize, PAGE * 2);
        assert_eq!(total_len, PAGE * 2);
    }

    #[test]
    fn page_starts_lists_each_covered_page() {
        let one = page_starts((PAGE * 3 + 100) as *mut u8, 16, PAGE).expect("should succeed");
        assert_eq!(one, [PAGE * 3]);
        let two = page_starts((PAGE * 3 - 16) as *mut u8, 48, PAGE).expect("should succeed");
        assert_eq!(two, [PAGE * 2, PAGE * 3]);
    }
}
