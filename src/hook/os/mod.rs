// OS-specific memory operations live here, behind a uniform interface, so the
// hook engine stays platform-agnostic.

mod common;

#[cfg(unix)]
mod unix;

#[cfg(windows)]
mod windows;

#[cfg(not(any(unix, windows)))]
mod unsupported;

#[cfg(unix)]
pub use unix::*;

#[cfg(windows)]
pub use windows::*;

#[cfg(not(any(unix, windows)))]
pub use unsupported::*;
