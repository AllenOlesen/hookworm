use hookworm::hook::HookError;
use hookworm::static_detour;
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};

// Each test uses its own target function — hooks mutate prologue bytes in memory,
// so two tests sharing a target would step on each other's installs/uninstalls.
// A one-line body like `x * 2` optimizes down to a couple of bytes — too short
// for the 14-byte hook stub — so each target chains a few ops, matching the
// shape used throughout hookworm's own doctests (e.g. TypedHook's, in
// src/hook/mod.rs). Each target's constant differs so release builds can't
// identical-code-fold them into one shared function.

#[inline(never)]
extern "C" fn lifecycle_target(x: i32) -> i32 {
    let a = x.wrapping_add(1);
    let b = a.wrapping_mul(3);
    let c = b ^ 0x55;
    let d = c.wrapping_add(a);
    d.wrapping_add(b).wrapping_add(c)
}

#[inline(never)]
extern "C" fn capturing_target(x: i32) -> i32 {
    let a = x.wrapping_add(2);
    let b = a.wrapping_mul(5);
    let c = b ^ 0xAA;
    let d = c.wrapping_add(a);
    d.wrapping_add(b).wrapping_add(c)
}

#[inline(never)]
extern "C" fn double_init_target(x: i32) -> i32 {
    let a = x.wrapping_add(3);
    let b = a.wrapping_mul(7);
    let c = b ^ 0xF0;
    let d = c.wrapping_add(a);
    d.wrapping_add(b).wrapping_add(c)
}

static_detour! {
    static LIFECYCLE_HOOK: extern "C" fn(x: i32) -> i32;
}

// `enable`/`disable`/`call` all exercised on one hook: `initialize` installs
// but leaves it disabled, `enable` routes to the detour (which reaches the
// original via `.call`, not itself — proving no infinite recursion), and
// `disable` restores the original behavior.
#[test]
fn lifecycle_initialize_enable_call_disable() {
    let baseline = black_box(lifecycle_target(black_box(21)));

    unsafe {
        LIFECYCLE_HOOK
            .initialize(lifecycle_target, |x| LIFECYCLE_HOOK.call(x) + 1)
            .expect("initialize failed");
    }
    // `initialize` leaves the hook disabled — target still behaves normally.
    assert_eq!(black_box(lifecycle_target(black_box(21))), baseline);

    unsafe { LIFECYCLE_HOOK.enable() }.expect("enable failed");
    assert_eq!(black_box(lifecycle_target(black_box(21))), baseline + 1);

    unsafe { LIFECYCLE_HOOK.disable() }.expect("disable failed");
    assert_eq!(black_box(lifecycle_target(black_box(21))), baseline);
}

static_detour! {
    static CAPTURING_HOOK: extern "C" fn(x: i32) -> i32;
}

// The whole ergonomic point of `static_detour!` over a bare `extern "C" fn`
// detour: the closure can capture and mutate state across calls.
#[test]
fn detour_closure_can_capture_state() {
    let baseline = black_box(capturing_target(black_box(10)));
    let call_count = std::sync::Arc::new(AtomicUsize::new(0));
    let counted = call_count.clone();

    unsafe {
        CAPTURING_HOOK
            .initialize(capturing_target, move |x| {
                counted.fetch_add(1, Ordering::SeqCst);
                CAPTURING_HOOK.call(x)
            })
            .expect("initialize failed");
        CAPTURING_HOOK.enable().expect("enable failed");
    }

    assert_eq!(black_box(capturing_target(black_box(10))), baseline);
    assert_eq!(black_box(capturing_target(black_box(10))), baseline);
    assert_eq!(call_count.load(Ordering::SeqCst), 2);

    unsafe { CAPTURING_HOOK.disable() }.expect("disable failed");
}

static_detour! {
    static DOUBLE_INIT_HOOK: extern "C" fn(x: i32) -> i32;
}

static VOID_TARGET_CALLS: AtomicUsize = AtomicUsize::new(0);

#[inline(never)]
extern "C" fn void_target(x: i32) {
    let a = x.wrapping_add(4);
    let b = a.wrapping_mul(9);
    let c = b ^ 0x0F;
    let d = c.wrapping_add(a);
    black_box(d.wrapping_add(b).wrapping_add(c));
    VOID_TARGET_CALLS.fetch_add(1, Ordering::SeqCst);
}

// Exercises the macro's `-> ()`-omitted arm (which delegates to the `-> $ret`
// arm) and a non-empty `$vis`, neither of which the other tests cover.
static_detour! {
    pub static VOID_HOOK: extern "C" fn(x: i32);
}

#[test]
fn void_return_type_and_pub_visibility() {
    static DETOUR_CALLS: AtomicUsize = AtomicUsize::new(0);

    unsafe {
        VOID_HOOK
            .initialize(void_target, |x| {
                DETOUR_CALLS.fetch_add(1, Ordering::SeqCst);
                VOID_HOOK.call(x)
            })
            .expect("initialize failed");
    }
    void_target(black_box(1));
    assert_eq!(VOID_TARGET_CALLS.load(Ordering::SeqCst), 1);
    assert_eq!(
        DETOUR_CALLS.load(Ordering::SeqCst),
        0,
        "still disabled after initialize"
    );

    unsafe { VOID_HOOK.enable() }.expect("enable failed");
    void_target(black_box(1));
    assert_eq!(VOID_TARGET_CALLS.load(Ordering::SeqCst), 2);
    assert_eq!(DETOUR_CALLS.load(Ordering::SeqCst), 1);

    unsafe { VOID_HOOK.disable() }.expect("disable failed");
    void_target(black_box(1));
    assert_eq!(VOID_TARGET_CALLS.load(Ordering::SeqCst), 3);
    assert_eq!(
        DETOUR_CALLS.load(Ordering::SeqCst),
        1,
        "no longer routed to detour"
    );
}

#[test]
fn double_initialize_returns_slot_initialized() {
    unsafe {
        DOUBLE_INIT_HOOK
            .initialize(double_init_target, |x| DOUBLE_INIT_HOOK.call(x))
            .expect("first initialize failed");

        let err = DOUBLE_INIT_HOOK
            .initialize(double_init_target, |x| DOUBLE_INIT_HOOK.call(x))
            .expect_err("second initialize should fail");
        assert!(matches!(err, HookError::SlotInitialized));
    }
}

#[inline(never)]
extern "C" fn retry_target(x: i32) -> i32 {
    let a = x.wrapping_add(5);
    let b = a.wrapping_mul(11);
    let c = b ^ 0x3C;
    let d = c.wrapping_add(a);
    d.wrapping_add(b).wrapping_add(c)
}

extern "C" fn retry_blocker_detour(x: i32) -> i32 {
    x
}

static_detour! {
    static RETRY_HOOK: extern "C" fn(x: i32) -> i32;
}

// A failed `initialize` must leave the static empty so a later call can succeed.
#[test]
fn initialize_can_be_retried_after_a_failed_install() {
    let baseline = black_box(retry_target(black_box(4)));

    // Hooking the target first makes RETRY_HOOK's install fail.
    let blocker = unsafe {
        hookworm::hook::InlineHook::install_at(
            "retry_target",
            retry_target as *mut u8,
            retry_blocker_detour as *const u8,
            None,
        )
    }
    .expect("blocker install failed");
    let err = unsafe { RETRY_HOOK.initialize(retry_target, |x| RETRY_HOOK.call(x) + 1) }
        .expect_err("initialize on an already-hooked target should fail");
    assert!(
        !matches!(err, HookError::SlotInitialized),
        "the install error should surface, got {err:?}"
    );
    drop(blocker);

    unsafe {
        RETRY_HOOK
            .initialize(retry_target, |x| RETRY_HOOK.call(x) + 1)
            .expect("retry after the blocker is gone should succeed");
        RETRY_HOOK.enable().expect("enable failed");
    }
    assert_eq!(black_box(retry_target(black_box(4))), baseline + 1);
    unsafe { RETRY_HOOK.disable() }.expect("disable failed");
}
