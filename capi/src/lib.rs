//! Minimal C ABI over `hookworm`, built as a cdylib so a C program can link it
//! and drive the hook lifecycle across the FFI boundary. See `capi/harness.c`
//! for the consumer and `capi/run.sh` / `capi/run.ps1` to build and run it.
//!
//! The handle is an opaque `*mut InlineHook` (a leaked `Box`); the caller must
//! hand it back to [`hookworm_free`] exactly once. `install`/`enable`/`disable`/
//! `uninstall`/`free` map straight onto the Rust methods of the same name.

use hookworm::hook::InlineHook;

/// Install an inline hook at `target`, redirecting to `detour`. Returns an
/// opaque handle to pass to the other functions, or null on failure (the error
/// is logged to stderr).
///
/// # Safety
/// `target` must be a valid function entry point with a prologue at least as
/// long as the jump stub (14 bytes on x86_64, 20 on aarch64, or 24 if it starts
/// with a BTI or PAC instruction) in non-terminating instructions, and `detour`
/// a function whose
/// calling convention matches the target's.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hookworm_install_at(
    target: *mut u8,
    detour: *const u8,
) -> *mut InlineHook {
    match unsafe { InlineHook::install_at("capi", target, detour, None) } {
        Ok(hook) => Box::into_raw(Box::new(hook)),
        Err(e) => {
            eprintln!("hookworm_install_at failed: {e:?}");
            std::ptr::null_mut()
        }
    }
}

/// Re-route the target to the detour after a `disable`. Returns 0 on success,
/// -1 on failure or if `hook` is null.
///
/// # Safety
/// `hook` must be a handle returned by [`hookworm_install_at`] that has not been
/// freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hookworm_enable(hook: *mut InlineHook) -> i32 {
    result_to_code(hook, |h| h.enable())
}

/// Re-route the target to the trampoline so calls run the original. Returns 0 on
/// success, -1 on failure or if `hook` is null.
///
/// # Safety
/// `hook` must be a handle returned by [`hookworm_install_at`] that has not been
/// freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hookworm_disable(hook: *mut InlineHook) -> i32 {
    result_to_code(hook, |h| h.disable())
}

/// Restore the target's original prologue and free the trampoline. The handle
/// itself is still owned by the caller — call [`hookworm_free`] to release it.
/// Returns 0 on success, -1 on failure or if `hook` is null.
///
/// # Safety
/// `hook` must be a handle returned by [`hookworm_install_at`] that has not been
/// freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hookworm_uninstall(hook: *mut InlineHook) -> i32 {
    result_to_code(hook, |h| h.uninstall())
}

/// Free a handle returned by [`hookworm_install_at`]. If the hook is still
/// installed, its `Drop` restores the target and frees the trampoline. Null is
/// ignored. Passing a handle twice, or after `free`, is undefined behavior.
///
/// # Safety
/// `hook` must be a handle returned by [`hookworm_install_at`] and not
/// previously freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hookworm_free(hook: *mut InlineHook) {
    if !hook.is_null() {
        drop(unsafe { Box::from_raw(hook) });
    }
}

/// Shared adapter: null-check the handle, run `op`, collapse to a 0/-1 C code.
/// Generic over the error type so this crate needn't name `hookworm::hook::HookError`.
fn result_to_code<E: std::fmt::Debug>(
    hook: *mut InlineHook,
    op: impl FnOnce(&mut InlineHook) -> Result<(), E>,
) -> i32 {
    let Some(hook) = (unsafe { hook.as_mut() }) else {
        eprintln!("hookworm: null hook handle");
        return -1;
    };
    match op(hook) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("hookworm: operation failed: {e:?}");
            -1
        }
    }
}
