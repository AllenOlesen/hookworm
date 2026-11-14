use hookworm::hook;

// Each test uses its own target function — hooks mutate prologue bytes in memory,
// so two tests sharing a target would step on each other's installs/uninstalls
// (especially across panic-unwinds). #[inline(never)] keeps the body from being
// inlined away; the function is referenced by raw address only, so no
// #[no_mangle] / -rdynamic is needed for the cross-platform tests.

// `seed` (line!(), unique per call site) is routed through black_box so
// release builds can't constant-fold the body down below the 14-byte JMP
// stub, or identical-code-fold this target with the other targets this
// macro defines — both of which defeated per-target hook isolation.
macro_rules! define_target {
    ($name:ident) => {
        #[inline(never)]
        pub extern "C" fn $name() -> u64 {
            let seed: u64 = line!() as u64;
            let mut x: u64 = std::hint::black_box(seed);
            x += 2;
            x += 3;
            x += 4;
            x += 5;
            x += 6;
            x += 7;
            x += 8;
            std::hint::black_box(x) - (seed - 1)
        }
    };
}

/// Install a hook on `$target` that redirects to `test_destination`, looked up by raw
/// address (no symbol resolution). Works on every platform the library supports.
macro_rules! install {
    ($target:ident) => {
        unsafe {
            hook::InlineHook::install_at(
                stringify!($target),
                $target as *mut u8,
                test_destination as *const u8,
                None,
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
define_target!(test_target_short_target_len);
define_target!(test_target_sufficient_target_len);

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

    // Second install on the same target must be rejected by the hook registry.
    let result = unsafe {
        hook::InlineHook::install_at(
            "test_target_double_install",
            test_target_double_install as *mut u8,
            test_destination as *const u8,
            None,
        )
    };
    let err = result.unwrap_err();
    assert!(
        matches!(err, hook::HookError::OverlappingHook { .. }),
        "second install should fail with OverlappingHook, got {err:?}"
    );
}

#[test]
fn test_install_at_rejects_too_short_target_len() {
    // A caller-supplied length shorter than the ~14-byte JMP stub is rejected
    // up front, even though this target's real prologue would pass the
    // flow-terminator heuristic just fine.
    let result = unsafe {
        hook::InlineHook::install_at(
            "test_target_short_target_len",
            test_target_short_target_len as *mut u8,
            test_destination as *const u8,
            Some(4),
        )
    };
    // x86_64: 6-byte JMP + 8-byte absolute address. aarch64: movz/movk/movk + br
    // (this target has no BTI/PAC instruction at its start to skip over).
    #[cfg(target_arch = "x86_64")]
    let expected_needed = 14;
    #[cfg(target_arch = "aarch64")]
    let expected_needed = 16;
    match result.unwrap_err() {
        hook::HookError::TargetTooShort { len, needed, .. } => {
            assert_eq!(len, 4);
            assert_eq!(needed, expected_needed);
        }
        other => panic!("expected TargetTooShort, got {other:?}"),
    }
}

#[test]
fn test_install_at_accepts_sufficient_target_len() {
    // A caller-supplied length that covers the hook stub must not block an
    // otherwise-valid install.
    let mut hook = unsafe {
        hook::InlineHook::install_at(
            "test_target_sufficient_target_len",
            test_target_sufficient_target_len as *mut u8,
            test_destination as *const u8,
            Some(64),
        )
    }
    .expect("install with a sufficient target_len should succeed");

    assert_eq!(
        test_target_sufficient_target_len(),
        HOOKED_RESULT,
        "hook was not called"
    );

    hook.uninstall().expect("uninstall should succeed");
}

// A target that starts with a BTI landing pad, written in assembly because the
// compiler only emits one under branch protection. `bti c` is a NOP on CPUs
// without BTI, so this runs anywhere.
#[cfg(target_arch = "aarch64")]
std::arch::global_asm!(
    ".text",
    ".p2align 2",
    ".globl hookworm_test_bti_target",
    ".type hookworm_test_bti_target, %function",
    "hookworm_test_bti_target:",
    "bti c",
    "mov x0, #30",
    "add x0, x0, #1",
    "add x0, x0, #2",
    "add x0, x0, #3",
    "ret",
);

#[cfg(target_arch = "aarch64")]
unsafe extern "C" {
    fn hookworm_test_bti_target() -> u64;
}

#[cfg(target_arch = "aarch64")]
#[test]
fn test_landing_pad_stays_in_place() {
    const BTI_C: [u8; 4] = 0xd503245f_u32.to_le_bytes();
    let target = hookworm_test_bti_target as *mut u8;
    let call = || unsafe { hookworm_test_bti_target() };
    let first_word = || unsafe { *target.cast::<[u8; 4]>() };

    let mut hook = unsafe {
        hook::InlineHook::install_at(
            "hookworm_test_bti_target",
            target,
            test_destination as *const u8,
            None,
        )
    }
    .expect("failed to install hook");
    assert_eq!(first_word(), BTI_C, "install overwrote the landing pad");
    assert_eq!(call(), HOOKED_RESULT, "hook was not called");

    hook.disable().expect("disable should succeed");
    assert_eq!(first_word(), BTI_C, "disable overwrote the landing pad");
    assert_eq!(
        call(),
        ORIGINAL_RESULT,
        "disabled hook should run the original"
    );

    hook.enable().expect("enable should succeed");
    assert_eq!(first_word(), BTI_C, "enable overwrote the landing pad");
    assert_eq!(call(), HOOKED_RESULT, "re-enabled hook was not called");

    hook.uninstall().expect("uninstall should succeed");
    assert_eq!(
        call(),
        ORIGINAL_RESULT,
        "uninstall should restore the original"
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
    // Drop calls uninstall() internally, which restores the original prologue
    // and frees the trampoline.
    {
        let _hook = install!(test_target_drop_without_uninstall);

        assert_eq!(
            test_target_drop_without_uninstall(),
            HOOKED_RESULT,
            "hook was not called"
        );
        // _hook is dropped here
    }

    assert_eq!(
        test_target_drop_without_uninstall(),
        ORIGINAL_RESULT,
        "Drop should have restored the original prologue"
    );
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
    // The canonical "observe and modify" pattern.
    let original = TYPED_HOOK.get().expect("TYPED_HOOK not set").original();
    original() + 1
}

#[test]
fn test_typed_hook_detour_can_call_original() {
    assert_eq!(test_target_typed_hook(), ORIGINAL_RESULT);

    unsafe {
        hook::TypedHook::install_into(
            &TYPED_HOOK,
            "test_target_typed_hook",
            test_target_typed_hook as TypedTargetFn,
            typed_detour_adds_one_to_original as TypedTargetFn,
        )
    }
    .expect("typed hook install failed");

    // The detour should call the original (36) and add 1, yielding 37.
    assert_eq!(
        test_target_typed_hook(),
        ORIGINAL_RESULT + 1,
        "typed detour did not call original + 1"
    );
}

define_target!(test_target_install_into);
define_target!(test_target_install_into_double_first);

static INSTALL_INTO_HOOK: OnceLock<hook::TypedHook<TypedTargetFn>> = OnceLock::new();
static INSTALL_INTO_DOUBLE_HOOK: OnceLock<hook::TypedHook<TypedTargetFn>> = OnceLock::new();

extern "C" fn install_into_detour() -> u64 {
    HOOKED_RESULT
}

#[test]
fn test_typed_hook_install_into_populates_slot() {
    assert_eq!(test_target_install_into(), ORIGINAL_RESULT);

    let hook_ref = unsafe {
        hook::TypedHook::install_into(
            &INSTALL_INTO_HOOK,
            "test_target_install_into",
            test_target_install_into as TypedTargetFn,
            install_into_detour as TypedTargetFn,
        )
    }
    .expect("install_into failed");

    assert!(
        hook_ref.is_active().unwrap(),
        "returned hook should be active"
    );
    assert_eq!(test_target_install_into(), HOOKED_RESULT);
}

#[test]
fn test_typed_hook_install_into_double_install_errors() {
    unsafe {
        hook::TypedHook::install_into(
            &INSTALL_INTO_DOUBLE_HOOK,
            "test_target_install_into_double_first",
            test_target_install_into_double_first as TypedTargetFn,
            install_into_detour as TypedTargetFn,
        )
    }
    .expect("first install_into should succeed");

    assert_eq!(test_target_install_into_double_first(), HOOKED_RESULT);

    // Reuse the already-hooked target: the full slot must be rejected before
    // install is attempted, or this would fail with OverlappingHook instead.
    let err = unsafe {
        hook::TypedHook::install_into(
            &INSTALL_INTO_DOUBLE_HOOK,
            "test_target_install_into_double_first",
            test_target_install_into_double_first as TypedTargetFn,
            install_into_detour as TypedTargetFn,
        )
    }
    .expect_err("second install_into should fail");

    assert!(
        matches!(err, hook::HookError::SlotInitialized),
        "unexpected error: {err:?}"
    );

    assert_eq!(
        test_target_install_into_double_first(),
        HOOKED_RESULT,
        "first hook should remain live after second install_into failure"
    );
}

define_target!(test_target_install_at_export_into_full_slot);

static INSTALL_AT_EXPORT_INTO_HOOK: OnceLock<hook::TypedHook<TypedTargetFn>> = OnceLock::new();

#[test]
fn test_typed_hook_install_at_export_into_full_slot_errors_before_lookup() {
    unsafe {
        hook::TypedHook::install_into(
            &INSTALL_AT_EXPORT_INTO_HOOK,
            "test_target_install_at_export_into_full_slot",
            test_target_install_at_export_into_full_slot as TypedTargetFn,
            install_into_detour as TypedTargetFn,
        )
    }
    .expect("first install_into should succeed");

    // The module isn't loaded, so a lookup would fail with ModuleNotLoaded; the
    // full slot must be rejected first.
    let err = unsafe {
        hook::TypedHook::install_at_export_into(
            &INSTALL_AT_EXPORT_INTO_HOOK,
            "hookworm_definitely_not_loaded_xyzzy",
            "nope",
            install_into_detour as TypedTargetFn,
        )
    }
    .expect_err("install_at_export_into on a full slot should fail");
    assert!(
        matches!(err, hook::HookError::SlotInitialized),
        "expected SlotInitialized, got {err:?}"
    );
}

// ---------------------------------------------------------------------------
// TypedHook: install_at_raw and the enable/disable/uninstall wrappers
// ---------------------------------------------------------------------------

define_target!(test_target_install_at_raw_lifecycle);

#[test]
fn test_typed_hook_install_at_raw_and_lifecycle() {
    let target_ptr = test_target_install_at_raw_lifecycle as *mut u8;

    let hook = unsafe {
        hook::TypedHook::<TypedTargetFn>::install_at_raw(
            "test_target_install_at_raw_lifecycle",
            target_ptr,
            install_into_detour as TypedTargetFn,
            None,
        )
    }
    .expect("install_at_raw failed");

    assert_eq!(
        test_target_install_at_raw_lifecycle(),
        HOOKED_RESULT,
        "install_at_raw hook destination was not called"
    );

    unsafe { hook.disable() }.expect("typed disable failed");
    assert_eq!(
        test_target_install_at_raw_lifecycle(),
        ORIGINAL_RESULT,
        "original was not called after typed disable"
    );

    unsafe { hook.enable() }.expect("typed enable failed");
    assert_eq!(
        test_target_install_at_raw_lifecycle(),
        HOOKED_RESULT,
        "hook was not called after typed re-enable"
    );

    unsafe { hook.uninstall() }.expect("typed uninstall failed");
    assert!(
        !hook.is_installed().unwrap(),
        "hook should not be installed after typed uninstall"
    );
    assert_eq!(
        test_target_install_at_raw_lifecycle(),
        ORIGINAL_RESULT,
        "original was not restored after typed uninstall"
    );
}

// A hook installed the documented static-detour way is only reachable through
// the `&'static Self` that `install_into` hands back (or reads back out of the
// `OnceLock`), so `enable`/`disable`/`uninstall` must work through a shared
// reference. This drives the full lifecycle through exactly that `&'static`
// reference, not an owned variable.
define_target!(test_target_static_lifecycle);

static STATIC_LIFECYCLE_HOOK: OnceLock<hook::TypedHook<TypedTargetFn>> = OnceLock::new();

extern "C" fn static_lifecycle_detour() -> u64 {
    HOOKED_RESULT
}

#[test]
fn test_typed_hook_lifecycle_through_static_reference() {
    assert_eq!(test_target_static_lifecycle(), ORIGINAL_RESULT);

    let hook_ref = unsafe {
        hook::TypedHook::install_into(
            &STATIC_LIFECYCLE_HOOK,
            "test_target_static_lifecycle",
            test_target_static_lifecycle as TypedTargetFn,
            static_lifecycle_detour as TypedTargetFn,
        )
    }
    .expect("install_into failed");

    assert_eq!(test_target_static_lifecycle(), HOOKED_RESULT);

    unsafe { hook_ref.disable() }.expect("disable through &'static Self failed");
    assert_eq!(
        test_target_static_lifecycle(),
        ORIGINAL_RESULT,
        "original was not called after disabling through the static reference"
    );

    unsafe { hook_ref.enable() }.expect("enable through &'static Self failed");
    assert_eq!(
        test_target_static_lifecycle(),
        HOOKED_RESULT,
        "detour was not called after re-enabling through the static reference"
    );

    // Re-fetch from the OnceLock, as a detour body would, to prove this isn't
    // just working because `hook_ref` happens to be the same borrow.
    unsafe { STATIC_LIFECYCLE_HOOK.get().unwrap().uninstall() }
        .expect("uninstall through &'static Self failed");
    assert!(!hook_ref.is_installed().unwrap());
    assert_eq!(
        test_target_static_lifecycle(),
        ORIGINAL_RESULT,
        "original was not restored after uninstalling through the static reference"
    );
}

// After uninstall the trampoline is freed, so there is no valid F to hand back.
define_target!(test_target_original_after_uninstall);

#[test]
#[should_panic(expected = "TypedHook::original() called after uninstall")]
fn test_typed_hook_original_panics_after_uninstall() {
    let hook = unsafe {
        hook::TypedHook::<TypedTargetFn>::install_at_raw(
            "test_target_original_after_uninstall",
            test_target_original_after_uninstall as *mut u8,
            install_into_detour as TypedTargetFn,
            None,
        )
    }
    .expect("install_at_raw failed");
    unsafe { hook.uninstall() }.expect("uninstall failed");

    let _ = hook.original();
}

// `enable` / `disable` / `uninstall` / `is_installed` / `is_active` must refuse
// a poisoned lock rather than silently proceeding on bookkeeping state a prior
// panic may have left inconsistent. `as_inner()` and `function_name()` are
// the deliberate exceptions -- they're read-only, so recovering is safe, and
// `as_inner()` is the only way this test can force the poison in the first
// place (the `Mutex` itself is a private field).
define_target!(test_target_poisoned_typed_hook);

#[test]
fn test_typed_hook_lifecycle_methods_refuse_a_poisoned_lock() {
    let hook = unsafe {
        hook::TypedHook::<TypedTargetFn>::install_at_raw(
            "test_target_poisoned_typed_hook",
            test_target_poisoned_typed_hook as *mut u8,
            install_into_detour as TypedTargetFn,
            None,
        )
    }
    .expect("install_at_raw failed");

    let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = hook.as_inner();
        panic!("intentional poison for test_typed_hook_lifecycle_methods_refuse_a_poisoned_lock");
    }));
    assert!(poisoned.is_err(), "closure should have panicked");

    assert!(
        matches!(
            unsafe { hook.enable() },
            Err(hook::HookError::LockPoisoned {
                context: "TypedHook"
            })
        ),
        "enable should refuse a poisoned lock"
    );
    assert!(
        matches!(
            unsafe { hook.disable() },
            Err(hook::HookError::LockPoisoned {
                context: "TypedHook"
            })
        ),
        "disable should refuse a poisoned lock"
    );
    assert!(
        matches!(
            hook.is_installed(),
            Err(hook::HookError::LockPoisoned {
                context: "TypedHook"
            })
        ),
        "is_installed should refuse a poisoned lock"
    );
    assert!(
        matches!(
            hook.is_active(),
            Err(hook::HookError::LockPoisoned {
                context: "TypedHook"
            })
        ),
        "is_active should refuse a poisoned lock"
    );

    // The read-only exceptions still work.
    assert_eq!(hook.function_name(), "test_target_poisoned_typed_hook");
    assert!(hook.as_inner().is_installed());

    // Dropping the hook restores the original bytes via `InlineHook::drop`,
    // which runs directly on the `Mutex`'s contents and so isn't blocked by
    // the poison -- proving a poisoned static doesn't leave the target
    // permanently hooked.
    drop(hook);
    assert_eq!(
        test_target_poisoned_typed_hook(),
        ORIGINAL_RESULT,
        "original was not restored when the poisoned hook was dropped"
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
// leave `resolve_symbol` and the name-based `InlineHook::install` untested.

#[cfg(target_os = "linux")]
#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn test_target_resolve_symbol() -> u64 {
    let seed: u64 = line!() as u64;
    let mut x: u64 = std::hint::black_box(seed);
    x += 2;
    x += 3;
    x += 4;
    x += 5;
    x += 6;
    x += 7;
    x += 8;
    std::hint::black_box(x) - (seed - 1)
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
fn test_inline_hook_install_by_name() {
    // End-to-end: name resolution → install → detour fires.
    let _hook = unsafe {
        hook::InlineHook::install("test_target_resolve_symbol", test_destination as *const u8)
    }
    .expect("failed to install via symbol name");

    assert_eq!(
        test_target_resolve_symbol(),
        HOOKED_RESULT,
        "name-resolved hook destination was not called"
    );
}

#[test]
fn test_resolve_symbol_missing_symbol_errors() {
    let result = hook::resolve_symbol("this_symbol_does_not_exist_xyzzy");
    assert!(
        matches!(result, Err(hook::HookError::SymbolNotFound(_))),
        "expected SymbolNotFound, got {result:?}"
    );
}

// CString::new rejects interior NUL bytes identically on every OS's
// resolve_symbol (see os/unix.rs and os/windows.rs), so this needs no cfg gate.
#[test]
fn test_resolve_symbol_interior_nul_returns_invalid_name() {
    let result = hook::resolve_symbol("bad\0name");
    assert!(
        matches!(result, Err(hook::HookError::InvalidName(_))),
        "expected InvalidName, got {result:?}"
    );
}

// ---------------------------------------------------------------------------
// Cross-module export resolution (install_at_export machinery)
// ---------------------------------------------------------------------------
//
// install_at_export routes through resolve_export_in (cross-module lookup)
// then install_at (already well-covered). We test resolve_export_in directly
// rather than installing on a specific system-library export — function sizes
// vary across OS library versions and the ≥14-byte prologue requirement rejects
// some leaf functions (e.g. glibc 2.38's `abs` is 12 bytes). The install path is
// already proven by the existing install_at tests; what these add is the
// cross-module resolution, which we exercise explicitly on each OS.

#[cfg(target_os = "linux")]
#[test]
fn test_resolve_export_in_returns_libc_symbol_address() {
    // `abs` is the simplest stable libc export to resolve.
    let resolved =
        hook::resolve_export_in("libc.so.6", "abs").expect("resolve_export_in libc!abs failed");

    unsafe extern "C" {
        fn abs(n: i32) -> i32;
    }
    assert_eq!(
        resolved, abs as *mut u8,
        "resolve_export_in returned an address that doesn't match libc's abs"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn test_resolve_export_in_unloaded_module_errors() {
    let result = hook::resolve_export_in("libdefinitely_not_loaded_xyzzy.so.99", "anything");
    assert!(
        matches!(result, Err(hook::HookError::ModuleNotLoaded(_))),
        "expected ModuleNotLoaded, got {result:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn test_resolve_export_in_missing_symbol_errors() {
    let result = hook::resolve_export_in("libc.so.6", "this_symbol_does_not_exist_xyzzy");
    assert!(
        matches!(result, Err(hook::HookError::ExportNotFound { .. })),
        "expected ExportNotFound, got {result:?}"
    );
}

// Windows counterparts. kernel32.dll is mapped into every Win32 process. Only
// non-null is asserted: kernel32 forwards many exports to kernelbase, and a Rust
// `fn` pointer to the same import can be a thunk, so address equality would be
// a false failure.

#[cfg(windows)]
#[test]
fn test_resolve_export_in_returns_kernel32_symbol_address() {
    let resolved = hook::resolve_export_in("kernel32.dll", "GetCurrentProcessId")
        .expect("resolve_export_in kernel32!GetCurrentProcessId failed");
    assert!(!resolved.is_null());
}

#[cfg(windows)]
#[test]
fn test_resolve_export_in_unloaded_module_errors() {
    let result = hook::resolve_export_in("definitely_not_loaded_xyzzy.dll", "anything");
    assert!(
        matches!(result, Err(hook::HookError::ModuleNotLoaded(_))),
        "expected ModuleNotLoaded, got {result:?}"
    );
}

#[cfg(windows)]
#[test]
fn test_resolve_export_in_missing_symbol_errors() {
    let result = hook::resolve_export_in("kernel32.dll", "this_symbol_does_not_exist_xyzzy");
    assert!(
        matches!(result, Err(hook::HookError::ExportNotFound { .. })),
        "expected ExportNotFound, got {result:?}"
    );
}

#[cfg(any(target_os = "linux", windows))]
#[test]
fn test_install_at_export_unloaded_module_errors() {
    type DummyFn = extern "C" fn() -> i32;
    extern "C" fn dummy_detour() -> i32 {
        0
    }

    #[cfg(target_os = "linux")]
    let module = "libdefinitely_not_loaded_xyzzy.so.99";
    #[cfg(windows)]
    let module = "definitely_not_loaded_xyzzy.dll";

    let result = unsafe {
        hook::TypedHook::<DummyFn>::install_at_export(module, "anything", dummy_detour as DummyFn)
    };

    assert!(
        matches!(result, Err(hook::HookError::ModuleNotLoaded(_))),
        "expected ModuleNotLoaded, got {:?}",
        result.as_ref().err()
    );
}

// Success-path coverage for install_at_export: we can't point it at the test
// binary itself (dlopen(RTLD_NOLOAD) never matches the main executable, and
// glibc refuses to dlopen a PIE executable a second time), and hooking a real
// libc export risks the exact prologue-length / live-internal-use flakiness the
// resolve_export_in tests above deliberately avoid. Instead we compile a tiny
// cdylib on the fly (rustc reads the source from stdin, mirroring the approach
// libloading's own test suite uses for the same problem) and load it as a
// genuine second shared object, which dlopen accepts and RTLD_NOLOAD can then
// find.

#[cfg(target_os = "linux")]
fn install_at_export_fixture_path() -> &'static std::path::Path {
    static PATH: OnceLock<std::path::PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        // CARGO_TARGET_TMPDIR is set by cargo for every integration test binary — no
        // fallback to a shared temp dir, which would make the loaded-and-executed
        // path depend on a world-writable, predictably-named file.
        let out_dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
        let out_path = out_dir.join("hookworm_install_at_export_fixture.so");

        // Two distinct exports so the InlineHook and TypedHook tests each get
        // their own target, per this file's one-target-per-test convention.
        // Compiled without optimization (rustc's default with no -C opt-level),
        // so unlike define_target! above, no black_box is needed to stop
        // constant-folding — plain arithmetic keeps the prologue call-free and
        // therefore relocatable.
        let source = r#"
#![crate_type = "cdylib"]
#[unsafe(no_mangle)]
pub extern "C" fn fixture_target_inline() -> u64 {
    let mut x: u64 = 1;
    x += 2; x += 3; x += 4; x += 5; x += 6; x += 7; x += 8;
    x
}
#[unsafe(no_mangle)]
pub extern "C" fn fixture_target_typed() -> u64 {
    let mut x: u64 = 1;
    x += 2; x += 3; x += 4; x += 5; x += 6; x += 7; x += 8;
    x
}
"#;

        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let mut child = std::process::Command::new(rustc)
            .args(["--crate-type", "cdylib", "-o"])
            .arg(&out_path)
            .arg("-")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .expect("failed to spawn rustc to build the install_at_export fixture cdylib");
        {
            use std::io::Write;
            child
                .stdin
                .take()
                .expect("child stdin was not piped")
                .write_all(source.as_bytes())
                .expect("failed to write fixture source to rustc's stdin");
        }
        let status = child.wait().expect("failed to wait on rustc");
        assert!(status.success(), "rustc failed to build the fixture cdylib");

        out_path
    })
}

// FIXTURE_ORIGINAL_RESULT matches the fixture source's own arithmetic (1+2+3+4+5+6+7+8).
#[cfg(target_os = "linux")]
const FIXTURE_ORIGINAL_RESULT: u64 = 36;

#[cfg(target_os = "linux")]
#[test]
fn test_install_at_export_hooks_a_loaded_shared_library() {
    let path = install_at_export_fixture_path();
    let lib = unsafe { libloading::Library::new(path) }.expect("failed to load fixture cdylib");
    let symbol: libloading::Symbol<unsafe extern "C" fn() -> u64> =
        unsafe { lib.get(b"fixture_target_inline\0") }.expect("failed to resolve fixture export");

    assert_eq!(unsafe { symbol() }, FIXTURE_ORIGINAL_RESULT);

    let _hook = unsafe {
        hook::InlineHook::install_at_export(
            path.to_str().expect("path is not valid UTF-8"),
            "fixture_target_inline",
            test_destination as *const u8,
        )
    }
    .expect("install_at_export failed");

    assert_eq!(
        unsafe { symbol() },
        HOOKED_RESULT,
        "install_at_export hook destination was not called"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn test_typed_hook_install_at_export_hooks_a_loaded_shared_library() {
    let path = install_at_export_fixture_path();
    let lib = unsafe { libloading::Library::new(path) }.expect("failed to load fixture cdylib");
    let symbol: libloading::Symbol<unsafe extern "C" fn() -> u64> =
        unsafe { lib.get(b"fixture_target_typed\0") }.expect("failed to resolve fixture export");

    assert_eq!(unsafe { symbol() }, FIXTURE_ORIGINAL_RESULT);

    let hook = unsafe {
        hook::TypedHook::<TypedTargetFn>::install_at_export(
            path.to_str().expect("path is not valid UTF-8"),
            "fixture_target_typed",
            install_into_detour as TypedTargetFn,
        )
    }
    .expect("typed install_at_export failed");

    assert_eq!(
        unsafe { symbol() },
        HOOKED_RESULT,
        "typed install_at_export hook destination was not called"
    );

    unsafe { hook.uninstall() }.expect("typed uninstall failed");
    assert_eq!(
        unsafe { symbol() },
        FIXTURE_ORIGINAL_RESULT,
        "original was not restored after typed uninstall"
    );
}

// ---------------------------------------------------------------------------
// detour_guard — panic-safety wrapper
// ---------------------------------------------------------------------------

#[test]
fn test_detour_guard_returns_body_value_on_success() {
    let result = hook::detour_guard(99, || 42);
    assert_eq!(result, 42);
}

#[test]
fn test_detour_guard_returns_fallback_on_panic() {
    // Silence the default panic hook so the intentional panic doesn't clutter
    // test output. catch_unwind still observes the panic and returns Err.
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));

    let result = hook::detour_guard(99_i32, || -> i32 {
        panic!("intentional test panic — detour_guard should catch me");
    });

    std::panic::set_hook(prev_hook);

    assert_eq!(
        result, 99,
        "detour_guard returned body output instead of fallback on panic"
    );
}

#[test]
fn test_detour_guard_passes_through_complex_return_types() {
    // Make sure the helper works with types that aren't naturally UnwindSafe.
    let result: Vec<u32> = hook::detour_guard(vec![], || vec![1, 2, 3]);
    assert_eq!(result, vec![1, 2, 3]);
}

// The tests above call detour_guard directly; this one calls it from inside a
// detour reached via a real installed hook, its only actual use — proving a
// panicking detour returns its fallback across the JMP-patched call instead
// of unwinding into the target's caller.

define_target!(test_target_detour_guard_in_real_detour);

extern "C" fn panicking_detour_with_guard() -> u64 {
    hook::detour_guard(HOOKED_RESULT, || -> u64 {
        panic!("intentional test panic inside a real detour — detour_guard should catch me");
    })
}

#[test]
fn test_detour_guard_catches_panic_from_inside_installed_hook() {
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));

    let _hook = unsafe {
        hook::InlineHook::install_at(
            "test_target_detour_guard_in_real_detour",
            test_target_detour_guard_in_real_detour as *mut u8,
            panicking_detour_with_guard as *const u8,
            None,
        )
    }
    .expect("failed to install hook");

    let result = test_target_detour_guard_in_real_detour();

    std::panic::set_hook(prev_hook);

    assert_eq!(
        result, HOOKED_RESULT,
        "detour_guard did not return the fallback across the hooked call"
    );
}
