//! Cross-platform smoke-test harness for `hookworm`.
//!
//! Runs the full hook lifecycle against real functions in this process and
//! prints a per-step PASS/FAIL report. Exits non-zero if any check fails, so it
//! doubles as a manual sanity check on a fresh machine and as something CI can
//! gate on. Identical on every supported OS — no C toolchain, no linker flags.
//!
//! ```text
//! cargo run --example harness
//! ```
//!
//! The core lifecycle (install / disable / enable / uninstall, plus the typed
//! observe-and-forward pattern) runs everywhere. Symbol-by-name and
//! cross-module export resolution are exercised only where the platform makes a
//! process's own symbols reachable (Linux, via the `-rdynamic` flag configured
//! in `.cargo/config.toml`); on other targets those steps are skipped and noted.

use hookworm::hook::{self, TypedHook};
use std::sync::OnceLock;

type TargetFn = extern "C" fn(u64) -> u64;

/// Deterministic target with a prologue comfortably larger than the 14-byte JMP
/// stub. `#[inline(never)]` keeps it from being folded away in release builds.
#[inline(never)]
extern "C" fn compute(seed: u64) -> u64 {
    let a = seed.wrapping_add(1);
    let b = a.wrapping_mul(3);
    let c = b ^ 0x55;
    let d = c.wrapping_add(a);
    d.wrapping_add(b).wrapping_add(c)
}

/// Full-replacement detour: ignores the original entirely.
extern "C" fn replace_detour(_seed: u64) -> u64 {
    0xDEAD
}

/// Calls `compute` through a black_box barrier on both the argument and the
/// result. `compute` is pure from the optimizer's point of view, so without
/// this, release builds CSE repeated `compute(7)` call sites into one and
/// reuse the pre-hook value — the optimizer has no way to know the hook
/// rewrites `compute`'s code between calls.
fn call_compute(seed: u64) -> u64 {
    std::hint::black_box(compute(std::hint::black_box(seed)))
}

static FORWARD_HOOK: OnceLock<TypedHook<TargetFn>> = OnceLock::new();

/// Observe-and-forward detour: calls the original through the trampoline and
/// adds 1, proving the trampoline path works from inside a detour.
extern "C" fn forward_detour(seed: u64) -> u64 {
    let original = FORWARD_HOOK.get().expect("FORWARD_HOOK set").original();
    original(seed).wrapping_add(1)
}

/// Tiny check harness: records pass/fail and prints a line per check.
struct Report {
    passed: u32,
    failed: u32,
}

impl Report {
    fn new() -> Self {
        Report {
            passed: 0,
            failed: 0,
        }
    }

    fn check(&mut self, label: &str, ok: bool, detail: impl std::fmt::Display) {
        if ok {
            self.passed += 1;
            println!("[PASS] {label}: {detail}");
        } else {
            self.failed += 1;
            println!("[FAIL] {label}: {detail}");
        }
    }

    /// Like `check`, but for steps that returned a `Result` — a failure to even
    /// perform the operation is itself a failed check.
    fn check_ok(&mut self, label: &str, result: hook::Result<()>) {
        match result {
            Ok(()) => {
                self.passed += 1;
                println!("[PASS] {label}");
            }
            Err(e) => {
                self.failed += 1;
                println!("[FAIL] {label}: {e:?}");
            }
        }
    }
}

fn main() {
    println!(
        "hookworm harness ({} / {})",
        std::env::consts::ARCH,
        std::env::consts::OS
    );

    let mut r = Report::new();
    let baseline = call_compute(7);

    // --- core lifecycle via install_at (works on every supported OS) ---------
    r.check(
        "baseline",
        baseline != 0xDEAD,
        format!("compute(7) = {baseline}"),
    );

    // SAFETY: `compute` is a valid entry point with a >14-byte prologue and
    // `replace_detour` shares its `extern "C"` signature.
    let install = unsafe {
        hook::InlineHook::install_at(
            "compute",
            compute as *mut u8,
            replace_detour as *const u8,
            None,
        )
    };
    let mut hook = match install {
        Ok(h) => h,
        Err(e) => {
            println!("[FAIL] install: {e:?}");
            std::process::exit(1);
        }
    };
    r.check(
        "install",
        call_compute(7) == 0xDEAD,
        format!("detour returned {:#x}", call_compute(7)),
    );

    r.check_ok("disable", hook.disable());
    r.check(
        "disable runs original",
        call_compute(7) == baseline,
        format!("compute(7) = {}", call_compute(7)),
    );

    r.check_ok("enable", hook.enable());
    r.check(
        "enable re-routes to detour",
        call_compute(7) == 0xDEAD,
        format!("compute(7) = {:#x}", call_compute(7)),
    );

    r.check_ok("uninstall", hook.uninstall());
    r.check(
        "uninstall restores original",
        call_compute(7) == baseline,
        format!("compute(7) = {}", call_compute(7)),
    );

    // --- typed observe-and-forward ------------------------------------------
    let forward = unsafe {
        TypedHook::install_into(
            &FORWARD_HOOK,
            "compute",
            compute as TargetFn,
            forward_detour as TargetFn,
        )
    };
    match forward {
        Ok(_) => {
            r.check(
                "typed forward",
                call_compute(7) == baseline + 1,
                format!("detour returned original + 1 = {}", call_compute(7)),
            );

            // `TypedHook::uninstall` takes `&self`, so it's reachable through
            // the `&'static Self` this static-detour pattern hands back --
            // unlike the `InlineHook` path above, no owned `&mut` is needed.
            r.check_ok("typed uninstall", unsafe {
                FORWARD_HOOK.get().expect("FORWARD_HOOK set").uninstall()
            });
            r.check(
                "typed uninstall restores original",
                call_compute(7) == baseline,
                format!("compute(7) = {}", call_compute(7)),
            );
        }
        Err(e) => r.check("typed forward", false, format!("install failed: {e:?}")),
    }

    // --- platform-specific symbol resolution --------------------------------
    symbol_checks(&mut r);

    println!("\n{} passed, {} failed", r.passed, r.failed);
    if r.failed > 0 {
        std::process::exit(1);
    }
}

/// Symbol-by-name and cross-module export resolution. These only work where the
/// process exposes its own dynamic symbols and a system C library is loadable by
/// soname, so they're gated to Linux; elsewhere they're reported as skipped.
#[cfg(target_os = "linux")]
fn symbol_checks(r: &mut Report) {
    // resolve_export_in against a stable libc export.
    match hook::resolve_export_in("libc.so.6", "abs") {
        Ok(addr) => r.check(
            "resolve export libc!abs",
            !addr.is_null(),
            format!("@ {addr:p}"),
        ),
        Err(e) => r.check("resolve export libc!abs", false, format!("{e:?}")),
    }

    // An unloaded module must fail cleanly rather than load it.
    let missing = hook::resolve_export_in("libnot_loaded_xyzzy.so.99", "anything");
    r.check(
        "unloaded module rejected",
        missing.is_err(),
        "resolve_export_in returned Err as expected",
    );
}

#[cfg(not(target_os = "linux"))]
fn symbol_checks(r: &mut Report) {
    // Not a failure — just not exercised on this target. Recorded as a pass so
    // the summary reflects that the harness ran to completion.
    r.check(
        "symbol resolution (skipped)",
        true,
        "not exercised on this OS; see .cargo/config.toml note",
    );
}
