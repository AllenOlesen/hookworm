// Arch-specific code lives here, behind a uniform interface, so the rest of
// the hook engine stays arch-agnostic.

#[cfg(target_arch = "x86_64")]
mod x86_64;

// The aarch64 backend relies on Linux allowing cache maintenance from user space,
// and on getauxval to detect pointer authentication.
#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
mod aarch64;

#[cfg(not(any(
    target_arch = "x86_64",
    all(target_arch = "aarch64", target_os = "linux")
)))]
mod unsupported;

#[cfg(target_arch = "x86_64")]
pub use x86_64::*;

#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
pub use aarch64::*;

#[cfg(not(any(
    target_arch = "x86_64",
    all(target_arch = "aarch64", target_os = "linux")
)))]
pub use unsupported::*;
