use hookworm::hook;

// Each test uses its own target function — hooks mutate prologue bytes in memory,
// so two tests sharing a target would step on each other's installs/uninstalls
// (especially across panic-unwinds). #[inline(never)] keeps the body from being
// inlined away; the function is referenced by raw address only, so no
// #[no_mangle] / -rdynamic is needed for the cross-platform tests.

macro_rules! define_target {
    ($name:ident) => {
        #[inline(never)]
        pub extern "C" fn $name() -> u64 {
            let mut x: u64 = 1;
            x += 2;
            x += 3;
            x += 4;
            x += 5;
            x += 6;
            x += 7;
            x += 8;
            x
        }
    };
}

/// Install a hook on `$target` that redirects to `test_destination`, looked up by raw
/// address (no symbol resolution). Works on every platform the library supports.
macro_rules! install {
    ($target:ident) => {
        unsafe {
            hook::install_inline_hook_at(
                stringify!($target),
                $target as *mut u8,
                test_destination as *const u8,
            )
        }
        .expect("failed to install hook")
    };
}

define_target!(test_target_install);
define_target!(test_target_disable);
define_target!(test_target_disable_twice);
define_target!(test_target_enable);
define_target!(test_target_enable_uninstalled);
define_target!(test_target_uninstall_restores);
define_target!(test_target_uninstall_reinstall);
define_target!(test_target_uninstall_reinstall2);
define_target!(test_target_double_install);
define_target!(test_target_uninstall_twice);
define_target!(test_target_drop_without_uninstall);
define_target!(test_target_disable_then_uninstall);

const ORIGINAL_RESULT: u64 = 36; // 1+2+3+4+5+6+7+8
const HOOKED_RESULT: u64 = 0xDEAD;

#[inline(never)]
pub extern "C" fn test_destination() -> u64 {
    0xDEAD
}

#[test]
fn test_install_and_call() {
    assert_eq!(test_target_install(), ORIGINAL_RESULT);

    let _hook = install!(test_target_install);

    assert_eq!(
        test_target_install(),
        HOOKED_RESULT,
        "hook destination was not called"
    );
}

#[test]
fn test_disable_resumes_original() {
    let mut hook = install!(test_target_disable);

    assert_eq!(test_target_disable(), HOOKED_RESULT, "hook was not called");

    hook.disable().expect("failed to disable hook");

    assert_eq!(
        test_target_disable(),
        ORIGINAL_RESULT,
        "original function was not called after disable"
    );
}

#[test]
fn test_disable_twice_returns_error() {
    let mut hook = install!(test_target_disable_twice);

    hook.disable().expect("first disable should succeed");
    let result = hook.disable();
    assert!(result.is_err(), "second disable should return an error");
}

#[test]
fn test_enable_after_disable() {
    let mut hook = install!(test_target_enable);

    // Hook is active — should detour
    assert_eq!(test_target_enable(), HOOKED_RESULT, "hook was not called");

    // Disable — should run original
    hook.disable().expect("failed to disable hook");
    assert_eq!(
        test_target_enable(),
        ORIGINAL_RESULT,
        "original was not called after disable"
    );

    // Re-enable — should detour again
    hook.enable().expect("failed to enable hook");
    assert_eq!(
        test_target_enable(),
        HOOKED_RESULT,
        "hook was not called after re-enable"
    );
}

#[test]
fn test_enable_without_disable_returns_error() {
    let mut hook = install!(test_target_enable_uninstalled);

    // Hook starts active — enabling again should fail
    let result = hook.enable();
    assert!(
        result.is_err(),
        "enable on already-active hook should return an error"
    );
}

#[test]
fn test_uninstall_restores_original() {
    assert_eq!(test_target_uninstall_restores(), ORIGINAL_RESULT);

    let mut hook = install!(test_target_uninstall_restores);

    assert_eq!(
        test_target_uninstall_restores(),
        HOOKED_RESULT,
        "hook was not called after install"
    );

    hook.uninstall().expect("failed to uninstall hook");

    assert!(
        !hook.is_installed(),
        "hook should not be installed after uninstall"
    );
    assert!(
        !hook.is_active(),
        "hook should not be active after uninstall"
    );

    assert_eq!(
        test_target_uninstall_restores(),
        ORIGINAL_RESULT,
        "original function was not restored after uninstall"
    );
}

#[test]
fn test_uninstall_then_reinstall() {
    let mut hook1 = install!(test_target_uninstall_reinstall);

    assert_eq!(
        test_target_uninstall_reinstall(),
        HOOKED_RESULT,
        "first hook was not called"
    );

    hook1.uninstall().expect("failed to uninstall first hook");

    assert_eq!(
        test_target_uninstall_reinstall(),
        ORIGINAL_RESULT,
        "original was not restored after first uninstall"
    );

    // Install a new hook on a different target to verify the library works after an uninstall cycle
    let _hook2 = install!(test_target_uninstall_reinstall2);

    assert_eq!(
        test_target_uninstall_reinstall2(),
        HOOKED_RESULT,
        "second hook was not called after reinstall"
    );
}

#[test]
fn test_double_install_returns_error() {
    let _hook1 = install!(test_target_double_install);

    assert_eq!(
        test_target_double_install(),
        HOOKED_RESULT,
        "first hook was not called"
    );

    // Second install on the same target should error — the prologue is already patched
    let result = unsafe {
        hook::install_inline_hook_at(
            "test_target_double_install",
            test_target_double_install as *mut u8,
            test_destination as *const u8,
        )
    };
    assert!(
        result.is_err(),
        "second install on the same target should return an error"
    );
}

#[test]
fn test_uninstall_twice_returns_error() {
    let mut hook = install!(test_target_uninstall_twice);

    hook.uninstall().expect("first uninstall should succeed");
    let result = hook.uninstall();
    assert!(result.is_err(), "second uninstall should return an error");
}

#[test]
fn test_hook_dropped_without_uninstall() {
    // Install a hook and then drop it without calling uninstall.
    // The Drop impl should free the trampoline without crashing.
    {
        let _hook = install!(test_target_drop_without_uninstall);

        assert_eq!(
            test_target_drop_without_uninstall(),
            HOOKED_RESULT,
            "hook was not called"
        );
        // _hook is dropped here
    }

    // The trampoline should have been freed by Drop.
    // We can't easily verify the memory was freed, but we can verify no crash occurred.
    // Note: the function prologue is still patched (Drop only frees the trampoline,
    // it does not restore original bytes), so we do not call the target again.
}

#[test]
fn test_disable_then_uninstall() {
    let mut hook = install!(test_target_disable_then_uninstall);

    assert_eq!(
        test_target_disable_then_uninstall(),
        HOOKED_RESULT,
        "hook was not called"
    );

    hook.disable().expect("failed to disable hook");

    assert_eq!(
        test_target_disable_then_uninstall(),
        ORIGINAL_RESULT,
        "original was not called after disable"
    );

    hook.uninstall()
        .expect("failed to uninstall from disabled state");

    assert!(
        !hook.is_installed(),
        "hook should not be installed after uninstall"
    );
    assert!(
        !hook.is_active(),
        "hook should not be active after uninstall"
    );

    assert_eq!(
        test_target_disable_then_uninstall(),
        ORIGINAL_RESULT,
        "original was not restored after uninstall from disabled state"
    );
}

// ---------------------------------------------------------------------------
// TypedHook: typed original() accessor
// ---------------------------------------------------------------------------

use std::sync::OnceLock;

type TypedTargetFn = extern "C" fn() -> u64;

define_target!(test_target_typed_hook);

static TYPED_HOOK: OnceLock<hook::TypedHook<TypedTargetFn>> = OnceLock::new();

extern "C" fn typed_detour_adds_one_to_original() -> u64 {
    // Call the original through the trampoline and add 1. This is the canonical
    // "observe and modify" pattern that Option A unblocks.
    let original = TYPED_HOOK.get().expect("TYPED_HOOK not set").original();
    original() + 1
}

#[test]
fn test_typed_hook_detour_can_call_original() {
    assert_eq!(test_target_typed_hook(), ORIGINAL_RESULT);

    let hook = unsafe {
        hook::install_typed_hook(
            "test_target_typed_hook",
            test_target_typed_hook as TypedTargetFn,
            typed_detour_adds_one_to_original as TypedTargetFn,
        )
    }
    .expect("typed hook install failed");
    TYPED_HOOK
        .set(hook)
        .map_err(|_| "TYPED_HOOK already set")
        .unwrap();

    // The detour should call the original (36) and add 1, yielding 37.
    assert_eq!(
        test_target_typed_hook(),
        ORIGINAL_RESULT + 1,
        "typed detour did not call original + 1"
    );
}

// ---------------------------------------------------------------------------
// Linux-only: symbol-resolution coverage
// ---------------------------------------------------------------------------
//
// Windows test binaries do not export Rust symbols by default, and forcing
// exports requires a .def file or per-symbol /EXPORT linker args — too much
// ceremony for the small payoff of testing dlsym vs GetProcAddress equivalents.
// On Linux, -rdynamic (configured in .cargo/config.toml) makes the `pub
// extern "C"` symbol below reachable via dlsym, so we keep two tests there
// that exercise the symbol-resolution path end-to-end. Dropping these would
// leave `resolve_symbol` and the name-based `install_inline_hook` untested.

#[cfg(target_os = "linux")]
#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn test_target_resolve_symbol() -> u64 {
    let mut x: u64 = 1;
    x += 2;
    x += 3;
    x += 4;
    x += 5;
    x += 6;
    x += 7;
    x += 8;
    x
}

#[cfg(target_os = "linux")]
#[test]
fn test_resolve_symbol_returns_correct_address() {
    let resolved =
        hook::resolve_symbol("test_target_resolve_symbol").expect("failed to resolve symbol");
    assert_eq!(
        resolved, test_target_resolve_symbol as *mut u8,
        "resolved address did not match the function pointer"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn test_install_inline_hook_by_name() {
    // End-to-end: name resolution → install → detour fires.
    let _hook = unsafe {
        hook::install_inline_hook("test_target_resolve_symbol", test_destination as *const u8)
    }
    .expect("failed to install via symbol name");

    assert_eq!(
        test_target_resolve_symbol(),
        HOOKED_RESULT,
        "name-resolved hook destination was not called"
    );
}
