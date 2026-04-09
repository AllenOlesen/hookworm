// This module abstracts OS-specific memory operations so the hook engine stays platform-agnostic

#[cfg(unix)]
mod unix;

#[cfg(not(unix))]
mod unsupported;

#[cfg(unix)]
pub use unix::*;

#[cfg(not(unix))]
pub use unsupported::*;
