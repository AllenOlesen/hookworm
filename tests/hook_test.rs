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

#[test]
fn test_uninstall_restores_original() {
    assert_eq!(test_target_uninstall_restores(), ORIGINAL_RESULT);

    let mut hook = unsafe {
        hook::install_inline_hook(
            "test_target_uninstall_restores",
            test_destination as *const u8,
        )
    }
    .expect("failed to install hook");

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
    // Install and uninstall on the first target
    let mut hook1 = unsafe {
        hook::install_inline_hook(
            "test_target_uninstall_reinstall",
            test_destination as *const u8,
        )
    }
    .expect("failed to install first hook");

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
    let _hook2 = unsafe {
        hook::install_inline_hook(
            "test_target_uninstall_reinstall2",
            test_destination as *const u8,
        )
    }
    .expect("failed to install second hook after uninstall cycle");

    assert_eq!(
        test_target_uninstall_reinstall2(),
        HOOKED_RESULT,
        "second hook was not called after reinstall"
    );
}

#[test]
fn test_double_install_returns_error() {
    let _hook1 = unsafe {
        hook::install_inline_hook("test_target_double_install", test_destination as *const u8)
    }
    .expect("failed to install first hook");

    assert_eq!(
        test_target_double_install(),
        HOOKED_RESULT,
        "first hook was not called"
    );

    // Second install on the same symbol should error — the prologue is already patched
    let result = unsafe {
        hook::install_inline_hook("test_target_double_install", test_destination as *const u8)
    };
    assert!(
        result.is_err(),
        "second install on the same symbol should return an error"
    );
}

#[test]
fn test_uninstall_twice_returns_error() {
    let mut hook = unsafe {
        hook::install_inline_hook("test_target_uninstall_twice", test_destination as *const u8)
    }
    .expect("failed to install hook");

    hook.uninstall().expect("first uninstall should succeed");
    let result = hook.uninstall();
    assert!(result.is_err(), "second uninstall should return an error");
}

#[test]
fn test_hook_dropped_without_uninstall() {
    // Install a hook and then drop it without calling uninstall.
    // The Drop impl should free the trampoline without crashing.
    {
        let _hook = unsafe {
            hook::install_inline_hook(
                "test_target_drop_without_uninstall",
                test_destination as *const u8,
            )
        }
        .expect("failed to install hook");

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
    let mut hook = unsafe {
        hook::install_inline_hook(
            "test_target_disable_then_uninstall",
            test_destination as *const u8,
        )
    }
    .expect("failed to install hook");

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
