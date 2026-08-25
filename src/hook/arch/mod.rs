// Arch-specific code lives here, behind a uniform interface, so the rest of
// the hook engine stays arch-agnostic.

#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(not(target_arch = "x86_64"))]
mod unsupported;

#[cfg(target_arch = "x86_64")]
pub use x86_64::*;

#[cfg(not(target_arch = "x86_64"))]
pub use unsupported::*;
