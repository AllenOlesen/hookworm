use rusthook::hook;

// Each test needs its own target function since hooking mutates the function's code in memory.
// Uses only stack-local operations to avoid RIP-relative instructions in the prologue.
// #[inline(never)] prevents the compiler from optimizing away the call.

macro_rules! define_target {
    ($name:ident) => {
        #[inline(never)]
        #[unsafe(no_mangle)]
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

define_target!(test_target_install);
define_target!(test_target_disable);
define_target!(test_target_disable_twice);
define_target!(test_target_enable);
define_target!(test_target_enable_uninstalled);

const ORIGINAL_RESULT: u64 = 36; // 1+2+3+4+5+6+7+8
const HOOKED_RESULT: u64 = 0xDEAD;

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn test_destination() -> u64 {
    0xDEAD
}

#[test]
fn test_install_and_call() {
    assert_eq!(test_target_install(), ORIGINAL_RESULT);

    let _hook =
        unsafe { hook::install_inline_hook("test_target_install", test_destination as *const u8) }
            .expect("failed to install hook");

    assert_eq!(
        test_target_install(),
        HOOKED_RESULT,
        "hook destination was not called"
    );
}

#[test]
fn test_disable_resumes_original() {
    let mut hook =
        unsafe { hook::install_inline_hook("test_target_disable", test_destination as *const u8) }
            .expect("failed to install hook");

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
    let mut hook = unsafe {
        hook::install_inline_hook("test_target_disable_twice", test_destination as *const u8)
    }
    .expect("failed to install hook");

    hook.disable().expect("first disable should succeed");
    let result = hook.disable();
    assert!(result.is_err(), "second disable should return an error");
}

#[test]
fn test_enable_after_disable() {
    let mut hook =
        unsafe { hook::install_inline_hook("test_target_enable", test_destination as *const u8) }
            .expect("failed to install hook");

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
    let mut hook = unsafe {
        hook::install_inline_hook(
            "test_target_enable_uninstalled",
            test_destination as *const u8,
        )
    }
    .expect("failed to install hook");

    // Hook starts active — enabling again should fail
    let result = hook.enable();
    assert!(
        result.is_err(),
        "enable on already-active hook should return an error"
    );
}
