//! `install_into` and `static_detour!` must never route the target to a detour
//! whose slot is still empty. hookworm itself can call the target mid-install: it
//! logs, and it changes page permissions.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};

use hookworm::hook::TypedHook;

type TargetFn = extern "C" fn(u64) -> u64;

static HOOK: OnceLock<TypedHook<TargetFn>> = OnceLock::new();
static CALLS_FROM_LOGGER: AtomicU32 = AtomicU32::new(0);
static CALLS_WITH_EMPTY_SLOT: AtomicU32 = AtomicU32::new(0);

// Each target gets its own constant so release builds can't fold them into one.
macro_rules! target_fn {
    ($name:ident, $seed:literal) => {
        #[inline(never)]
        extern "C" fn $name(x: u64) -> u64 {
            let a = x.wrapping_mul($seed);
            let b = a.rotate_left(13) ^ x;
            let c = b.wrapping_add(0xC2B2_AE3D_27D4_EB4F);
            c.rotate_right(7).wrapping_add(a)
        }
    };
}

target_fn!(slot_target, 0x9E37_79B9_7F4A_7C15);
target_fn!(static_detour_target, 0xD6E8_FEB8_6659_FD93);
target_fn!(panicking_logger_target, 0xA076_1D64_78BD_642F);

hookworm::static_detour! {
    static STATIC_HOOK: extern "C" fn(x: u64) -> u64;
}

extern "C" fn detour(x: u64) -> u64 {
    match HOOK.get() {
        Some(hook) => hook.original()(x).wrapping_add(1),
        None => {
            CALLS_WITH_EMPTY_SLOT.fetch_add(1, SeqCst);
            0
        }
    }
}

/// Calls whichever target is being installed, from inside hookworm's own logging, or
/// panics there for `panicking_logger_target`.
struct CallsTarget;

impl log::Log for CallsTarget {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, record: &log::Record) {
        let message = record.args().to_string();
        if message.starts_with("installed hook for 'slot_target'") {
            CALLS_FROM_LOGGER.fetch_add(1, SeqCst);
            slot_target(std::hint::black_box(1));
        } else if message.starts_with("installed hook for 'STATIC_HOOK'") {
            CALLS_FROM_LOGGER.fetch_add(1, SeqCst);
            static_detour_target(std::hint::black_box(1));
        } else if message.starts_with("installed hook for 'panicking_logger_target'") {
            panic!("intentional logger panic");
        }
    }
    fn flush(&self) {}
}

fn call_targets_from_the_logger() {
    static LOGGER: CallsTarget = CallsTarget;
    // Fails if another test in this binary already set it, which is fine.
    let _ = log::set_logger(&LOGGER);
    log::set_max_level(log::LevelFilter::Debug);
    CALLS_FROM_LOGGER.store(0, SeqCst);
}

#[test]
fn install_into_fills_the_slot_before_the_detour_goes_live() {
    call_targets_from_the_logger();
    let baseline = slot_target(std::hint::black_box(7));

    let hook =
        unsafe { TypedHook::install_into(&HOOK, "slot_target", slot_target as TargetFn, detour) }
            .expect("install_into");

    assert_eq!(CALLS_FROM_LOGGER.load(SeqCst), 1, "logger never ran");
    assert_eq!(
        CALLS_WITH_EMPTY_SLOT.load(SeqCst),
        0,
        "detour ran before its slot was filled"
    );
    assert!(hook.is_active().expect("is_active"));
    // The trampoline returns to the `bti j` after the 16-byte jump.
    #[cfg(target_arch = "aarch64")]
    assert_eq!(
        unsafe { *(slot_target as *const u8).add(16).cast::<u32>() },
        0xd503_249f,
        "install dropped the patch's `bti j`"
    );
    assert_eq!(slot_target(std::hint::black_box(7)), baseline + 1);

    unsafe { hook.uninstall() }.expect("uninstall");
    assert_eq!(slot_target(std::hint::black_box(7)), baseline);
}

/// A failure here aborts the process: the shim panics when it has no closure.
#[test]
fn static_detour_initialize_never_routes_to_an_empty_shim() {
    call_targets_from_the_logger();
    let baseline = static_detour_target(std::hint::black_box(7));

    unsafe {
        STATIC_HOOK.initialize(static_detour_target, |x| {
            STATIC_HOOK.call(x).wrapping_add(1)
        })
    }
    .expect("initialize");

    assert_eq!(CALLS_FROM_LOGGER.load(SeqCst), 1, "logger never ran");
    assert_eq!(static_detour_target(std::hint::black_box(7)), baseline);
    unsafe { STATIC_HOOK.enable() }.expect("enable");
    assert_eq!(static_detour_target(std::hint::black_box(7)), baseline + 1);
    unsafe { STATIC_HOOK.disable() }.expect("disable");
}

/// A failure here crashes the process: the target jumps into a freed trampoline.
#[test]
fn a_panicking_logger_leaves_the_target_restored() {
    static HOOK: OnceLock<TypedHook<TargetFn>> = OnceLock::new();
    call_targets_from_the_logger();
    let baseline = panicking_logger_target(std::hint::black_box(7));

    let install = std::panic::catch_unwind(|| unsafe {
        TypedHook::install_into(
            &HOOK,
            "panicking_logger_target",
            panicking_logger_target as TargetFn,
            detour,
        )
        .map(|_| ())
    });

    assert!(install.is_err(), "logger never panicked");
    assert_eq!(panicking_logger_target(std::hint::black_box(7)), baseline);
}

/// hookworm calls `VirtualProtect` to finish every patch, including the one that
/// hooks `VirtualProtect`.
#[cfg(windows)]
mod virtual_protect {
    use super::*;
    use std::ffi::c_void;

    type VirtualProtectFn = unsafe extern "system" fn(*const c_void, usize, u32, *mut u32) -> i32;

    static HOOK: OnceLock<TypedHook<VirtualProtectFn>> = OnceLock::new();
    static CALLS: AtomicU32 = AtomicU32::new(0);
    static CALLS_WITH_EMPTY_SLOT: AtomicU32 = AtomicU32::new(0);

    unsafe extern "system" fn detour(
        address: *const c_void,
        size: usize,
        new: u32,
        old: *mut u32,
    ) -> i32 {
        CALLS.fetch_add(1, SeqCst);
        match HOOK.get() {
            Some(hook) => unsafe { hook.original()(address, size, new, old) },
            None => {
                CALLS_WITH_EMPTY_SLOT.fetch_add(1, SeqCst);
                0
            }
        }
    }

    #[test]
    fn can_be_hooked_with_a_forwarding_detour() {
        let hook = unsafe {
            TypedHook::install_at_export_into(&HOOK, "kernelbase.dll", "VirtualProtect", detour)
        }
        .expect("install_at_export_into");

        assert_eq!(
            CALLS_WITH_EMPTY_SLOT.load(SeqCst),
            0,
            "detour ran before its slot was filled"
        );
        assert_ne!(CALLS.load(SeqCst), 0, "hookworm's own call was not seen");

        unsafe { hook.uninstall() }.expect("uninstall");
    }
}
