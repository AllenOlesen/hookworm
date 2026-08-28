// `#[hookworm::detour]` is tested directly against the plain wrapped function —
// no real hook install / prologue-length dance needed (see hook_test.rs for
// that): the macro's only job is wrapping the body in `hookworm::hook::detour_guard`.

#[hookworm::detour]
extern "C" fn doubles(x: i32) -> i32 {
    if x < 0 {
        panic!("doubles: negative input");
    }
    x * 2
}

#[hookworm::detour(fallback = -1)]
extern "C" fn doubles_with_fallback(x: i32) -> i32 {
    if x < 0 {
        panic!("doubles_with_fallback: negative input");
    }
    x * 2
}

// Raw-pointer returns don't implement `Default`, so they're the realistic
// case for an explicit fallback — not just an edge case.
#[hookworm::detour(fallback = std::ptr::null_mut())]
extern "C" fn maybe_null(x: i32) -> *mut u8 {
    if x < 0 {
        panic!("maybe_null: negative input");
    }
    x as *mut u8
}

#[test]
fn default_fallback_returns_computed_value() {
    assert_eq!(doubles(21), 42);
}

#[test]
fn default_fallback_returns_default_on_panic() {
    assert_eq!(doubles(-1), 0); // i32::default()
}

#[test]
fn explicit_fallback_returns_computed_value() {
    assert_eq!(doubles_with_fallback(21), 42);
}

#[test]
fn explicit_fallback_returns_fallback_on_panic() {
    assert_eq!(doubles_with_fallback(-1), -1);
}

#[test]
fn pointer_return_uses_explicit_null_fallback() {
    assert_eq!(maybe_null(-1), std::ptr::null_mut());
}

// `pub unsafe extern "C" fn` is the realistic shape of a real detour — confirms
// visibility, `unsafe`, and the ABI all pass through the rewrite unchanged.
#[hookworm::detour(fallback = 0)]
pub unsafe extern "C" fn reads_ptr(p: *const i32) -> i32 {
    unsafe { *p }
}

#[test]
fn unsafe_pub_extern_fn_signature_is_preserved() {
    let x = 7;
    assert_eq!(unsafe { reads_ptr(&x) }, 7);
}
