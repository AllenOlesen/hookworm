// OS-specific memory operations live here, behind a uniform interface, so the
// hook engine stays platform-agnostic.

mod common;

// The unix backend reads /proc/self/maps, so it only works on Linux.
#[cfg(target_os = "linux")]
mod unix;

#[cfg(windows)]
mod windows;

#[cfg(not(any(target_os = "linux", windows)))]
mod unsupported;

#[cfg(target_os = "linux")]
pub use unix::*;

#[cfg(windows)]
pub use windows::*;

#[cfg(not(any(target_os = "linux", windows)))]
pub use unsupported::*;
