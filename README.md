# hookworm

Runtime inline function hooking for x86_64 Linux and Windows, and aarch64
Linux.

Note that this project is still in **very early** beta. 
There is a lot of work to be done before the API is stable or the features
are fully fleshed out.

Patch any function's prologue to redirect execution to a detour of your
choosing, optionally calling the original from inside the detour. Written
in Rust, layered so the engine is OS- and arch-agnostic, with
platform-specific pieces confined to small modules.

## Features

- **x86_64 Linux and Windows, aarch64 Linux** — single codebase, cfg-gated
  OS and architecture layers.
- **Safe lifecycle** — install / enable / disable / uninstall, with
  automatic cleanup on `Drop`.
- **Trampoline is W^X** — allocated R|W, filled, then flipped to R|X before
  any execution, never simultaneously writable and executable. The target's
  patched prologue is not; see [Threading](#threading) for why and what
  that means for hardened kernels.
- **Typed detours** — `TypedHook<F>` wraps a hook with a function-pointer
  type and a typed `original()` accessor, so your detour can call the
  pre-hook behavior without `transmute`.
- **Panic-safe detours** — `#[hookworm::detour]` wraps a detour's body in
  `hookworm::hook::detour_guard`, returning `Default::default()` (or an
  explicit `#[detour(fallback = ...)]`) instead of unwinding across the ABI
  boundary on panic.
- **Ergonomic static detours** — `static_detour!` hides the
  `static OnceLock<TypedHook<F>>` boilerplate and lets the detour be a
  closure that can capture state, calling `.call(args)` to reach the
  original.
- **Incremental instruction decoding** — reads exactly the bytes zydis
  needs, per instruction, rather than over-reading into adjacent pages.
- **Flow-terminator detection** — refuses to hook functions too short to
  safely patch, instead of silently overwriting whatever is laid out next.
  If you know the target's length, `install_at`/`install_at_raw` can take
  it as an optional check that catches short functions the heuristic misses.

## Install

hookworm needs Rust 1.88 or newer. On x86_64 targets, building it also needs
**cmake** and a **C compiler** on `PATH`: the `zydis` dependency compiles a
vendored C library through cmake, so even `cargo check` fails without them.

From git (not published to crates.io):

```toml
[dependencies]
hookworm = { git = "https://github.com/AllenOlesen/hookworm" }
# Or, local path:
# hookworm = { path = "../hookworm" }
```

The package and library names are both `hookworm`:

```rust
use hookworm::hook;
```

## Quick start

### Basic hook on Linux

```rust
use hookworm::hook;
use std::hint::black_box;

// `x * 2` compiles too short to hook; chaining a few ops keeps the
// prologue long enough for a release build.
#[inline(never)]
extern "C" fn compute(x: i32) -> i32 {
    let a = x.wrapping_add(1);
    let b = a.wrapping_mul(3);
    let c = b ^ 0x55;
    let d = c.wrapping_add(a);
    d.wrapping_add(b).wrapping_add(c)
}

extern "C" fn my_detour(x: i32) -> i32 {
    x + 1000 // completely replace the original behavior
}

fn main() -> hook::Result<()> {
    // black_box stops the optimizer from reusing the pre-hook result below.
    assert_eq!(black_box(compute(black_box(5))), 166);

    // SAFETY: `compute` is a valid function entry point with a prologue
    // longer than the jump stub; `my_detour` has the same signature.
    let _hook = unsafe {
        hook::InlineHook::install_at(
            "compute",
            compute as *mut u8,
            my_detour as *const u8,
            None, // no caller-known length; rely on the flow-terminator heuristic
        )
    }?;

    assert_eq!(black_box(compute(black_box(5))), 1005); // detour ran

    // Dropping `_hook` restores the target's original prologue.
    Ok(())
}
```

### Basic hook on Windows

Identical, except Win32 APIs require `extern "system"`. On x86_64 Windows
`extern "C"` and `extern "system"` both lower to the Microsoft x64 ABI, so
they're interchangeable here — but prefer `extern "system"` when hooking
Win32 functions for clarity and portability.

```rust
use hookworm::hook;

// A one-line body like `arg * 3` optimizes down to a couple of bytes — too
// short for the hook stub. Chaining a few ops keeps the compiled
// prologue long enough to hook in a release build.
#[inline(never)]
extern "system" fn my_message_box(arg: i32) -> i32 {
    // stand-in for an actual Win32 call
    let a = arg.wrapping_add(1);
    let b = a.wrapping_mul(3);
    let c = b ^ 0x55;
    let d = c.wrapping_add(a);
    d.wrapping_add(b).wrapping_add(c)
}

extern "system" fn my_detour(arg: i32) -> i32 {
    arg + 1
}

fn main() -> hook::Result<()> {
    let _hook = unsafe {
        hook::InlineHook::install_at(
            "my_message_box",
            my_message_box as *mut u8,
            my_detour as *const u8,
            None,
        )
    }?;

    assert_eq!(my_message_box(10), 11);
    Ok(())
}
```

To hook a symbol in a specific DLL (e.g. `MessageBoxW` in `user32.dll`),
use `install_at_export` — it folds the `GetModuleHandleW` + `GetProcAddress`
lookup into the install call, and doesn't trigger `LoadLibrary`, so it's
safe inside `DllMain`:

```rust
use hookworm::hook;

type MessageBoxWFn = unsafe extern "system" fn(
    isize,          // HWND
    *const u16,     // lpText (PCWSTR)
    *const u16,     // lpCaption (PCWSTR)
    u32,            // uType
) -> i32;

unsafe extern "system" fn my_detour(
    hwnd: isize, text: *const u16, caption: *const u16, style: u32,
) -> i32 {
    // ... observe or modify, then optionally call the original via hook.original()
    0
}

fn install() -> hook::Result<hook::TypedHook<MessageBoxWFn>> {
    unsafe {
        hook::TypedHook::<MessageBoxWFn>::install_at_export(
            "user32.dll",
            "MessageBoxW",
            my_detour,
        )
    }
}
```

If you'd rather resolve the address separately, `hook::resolve_export_in`
returns the `*mut u8` without installing, and `TypedHook::install_at_raw`
accepts a raw target pointer (avoids a `transmute` at the call site when
the address came from an OS lookup API).

### Calling the original from your detour

Use `TypedHook<F>` — the function-pointer type parameter lets you get a
typed original back. The hook handle needs to live somewhere the detour
can reach; a `static OnceLock` is the canonical pattern. `install_into`
(and the sibling `install_at_export_into`) install the hook and place it
into the slot in one call.

```rust
use hookworm::hook::{self, TypedHook};
use std::hint::black_box;
use std::sync::OnceLock;

type ComputeFn = extern "C" fn(i32) -> i32;

static COMPUTE_HOOK: OnceLock<TypedHook<ComputeFn>> = OnceLock::new();

// A one-line body like `x * 2` optimizes down to a couple of bytes — too
// short for the hook stub. Chaining a few ops keeps the compiled
// prologue long enough to hook in a release build.
#[inline(never)]
extern "C" fn compute(x: i32) -> i32 {
    let a = x.wrapping_add(1);
    let b = a.wrapping_mul(3);
    let c = b ^ 0x55;
    let d = c.wrapping_add(a);
    d.wrapping_add(b).wrapping_add(c)
}

extern "C" fn logging_detour(x: i32) -> i32 {
    let original = COMPUTE_HOOK.get().unwrap().original();
    println!("compute({x}) was called");
    let result = original(x);
    println!("  returned {result}");
    result
}

fn main() -> hook::Result<()> {
    // `black_box` on both sides of each call below is load-bearing, not
    // decoration: `compute` looks pure to the optimizer, which doesn't know
    // hookworm rewrites its machine code between calls. Without it, the
    // compiler treats repeated `compute(21)` call sites as redundant and
    // reuses the first result.
    let baseline = black_box(compute(black_box(21)));

    // SAFETY: detour signature matches target; the detour doesn't escape
    // the hook's lifetime.
    unsafe {
        TypedHook::install_into(
            &COMPUTE_HOOK,
            "compute",
            compute as ComputeFn,
            logging_detour as ComputeFn,
        )
    }?;

    // logging_detour forwards to the original and returns its result
    // unchanged, so the value here matches the pre-hook baseline above —
    // that's the point of an observe-and-forward detour.
    assert_eq!(black_box(compute(black_box(21))), baseline);
    Ok(())
}
```

`TypedHook::enable`, `disable`, and `uninstall` take `&self` rather than
`&mut self`, so they're reachable through the `&'static Self` this pattern
hands back (or through `COMPUTE_HOOK.get()` from anywhere, including the
detour body itself) — no owned `&mut` binding is needed to tear the hook
down. They're `unsafe`: the underlying prologue patch is still a non-atomic
write that must not race with the target executing on another thread, and
`uninstall` frees the trampoline, which is a use-after-free if some other
thread is mid-call through `original()`'s returned pointer at the time. See
`TypedHook`'s rustdoc (`src/hook/mod.rs`) for the full contract.

```rust,ignore
unsafe { COMPUTE_HOOK.get().unwrap().uninstall() }?;
```

### Symbol-name resolution (Linux)

When the target lives in the main executable, name-based installation
works:

```rust,no_run
use hookworm::hook;

// A one-line body like a bare literal optimizes down to a couple of bytes —
// too short for the hook stub. Chaining a few ops keeps the compiled
// prologue long enough to hook in a release build. `black_box` on the seed
// keeps the whole chain from folding to a single constant, since this
// function (unlike the examples above) takes no runtime argument to anchor
// it. `#[inline(never)]` is required too — see "Target function
// requirements" below.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn exported_fn() -> u64 {
    let seed = std::hint::black_box(12345u64);
    let a = seed.wrapping_add(1);
    let b = a.wrapping_mul(3);
    let c = b ^ 0x55;
    let d = c.wrapping_add(a);
    d.wrapping_add(b).wrapping_add(c)
}

extern "C" fn detour() -> u64 {
    99
}

fn main() -> hook::Result<()> {
    // Uses dlsym under the hood, so `exported_fn` must be exported: see below.
    let _hook = unsafe {
        hook::InlineHook::install("exported_fn", detour as *const u8)
    }?;

    assert_eq!(exported_fn(), 99);
    Ok(())
}
```

`dlsym` only sees symbols in the executable's dynamic symbol table, so the
binary must be linked with `-rdynamic`. This repo's `.cargo/config.toml` sets
that for its own tests, but Cargo config doesn't carry over to crates that
depend on hookworm, so a binary using this pattern needs it in its own config:

```toml
[target.'cfg(target_os = "linux")']
rustflags = ["-C", "link-args=-rdynamic"]
```

On Linux, name-based lookup searches the process's global symbol scope: the
main executable, then every library loaded `RTLD_GLOBAL` (libc included), in
load order, so `"malloc"` typically resolves to libc's `malloc`. A library you
`dlopen` yourself defaults to `RTLD_LOCAL` and isn't searched.

On Windows, name-based lookup searches the main module only (equivalent
to `GetProcAddress(GetModuleHandleW(NULL), ...)`). For a function in a
specific loaded library or DLL, use `install_at_export`, or resolve the
address yourself and pass it to `install_at`.

## Platform notes

### Calling conventions

| Platform | Target ABI        | Detour declaration                            |
| -------- | ----------------- | --------------------------------------------- |
| Linux    | System V x86_64   | `extern "C"`                                  |
| Linux    | AAPCS64 (aarch64) | `extern "C"`                                  |
| Windows  | Microsoft x64     | `extern "system"` (preferred) or `extern "C"` |

Mismatched calling conventions cause silent stack corruption, not a
clean crash.

### Threading

`InlineHook` and `TypedHook` are only safe to install / enable / disable /
uninstall from a single thread. The patch itself is a non-atomic multi-byte
write; a thread executing the target mid-patch can observe a partial
JMP and branch to garbage. Best practice: install hooks during process
startup before spawning workers; tear them down after joining.

"Executing the target" includes threads blocked in a system call, or inside a
function the target called, from within the patched bytes (common in short
libc syscall wrappers). Those threads can wait there indefinitely and crash
when they return into the patch, so a moment when the target seems idle isn't
enough.

`TypedHook<F>` is `Send + Sync` because an internal `Mutex` serializes its
own bookkeeping, but that does not make its lifecycle methods safe to race:
`enable` / `disable` / `uninstall` take `&self` and are `unsafe fn`, and the
caller must still serialize them against the target executing elsewhere.
The narrow invariant is documented in the type's rustdoc.

Distinct hooks may still be installed/enabled/disabled/uninstalled
concurrently from different threads, even when their targets share a code
page: the underlying page-protection toggle (`mprotect` on Linux,
`VirtualProtect` on Windows) is serialized process-wide, so one hook's
write can't land on a page another hook just made read-only.

Writing the jump stub over the target briefly makes its page
R|W|X (`mprotect(PROT_READ|PROT_WRITE|PROT_EXEC)` / `VirtualProtect
PAGE_EXECUTE_READWRITE`), unlike the trampoline. A code page almost always
holds more than one function, and any of them may be executing on another
thread at the time of the write — dropping the page's execute permission
during the write would fault whichever of those functions runs next, not
just the target being patched. Kernels or policies that forbid R|W|X
mappings outright (PaX/grsecurity MPROTECT, SELinux `deny_execmem`, and
similar) will reject the target patch and no hook can be installed.

### Target function requirements

- Entry point must have enough non-terminating instructions to hold the jump
  stub: 14 bytes on x86_64, 20 on aarch64 (24 if the function starts with a
  BTI or PAC instruction, which is left in place). Very small leaf functions
  (e.g. `mov eax, X; ret` in 5 bytes) will be rejected at install time with a
  clear error.
- Prologue must not contain relative instructions in the overwritten bytes:
  RIP-relative operands, or relative jumps and calls (including a
  conditional early-return jump). They're rejected, not relocated. Classic
  `push rbp; mov rbp, rsp; sub rsp, N` prologues have none. On aarch64 that
  covers `adr`/`adrp`, literal loads (`ldr x0, label`) and every PC-relative
  branch except a `b` that stays within the overwritten bytes, and the
  overwritten instructions also may not write X16, which the trampoline uses
  to jump back.
- aarch64: functions that start with `paciasp`/`pacibsp` (built with pointer
  authentication, e.g. `-mbranch-protection=standard`, common on Android) aren't
  supported yet. On CPUs with pointer authentication (ARMv8.3+) install fails
  with `HookError::PointerAuthentication`; on older CPUs those instructions do
  nothing and the hook works.
- No code later in the function may jump back into the overwritten bytes, past
  the entry point (a loop whose head sits there, for example). Once hooked, that jump lands in
  the middle of the jump stub. This isn't detected at install time.
- If a caller can see the target's body at compile time and calls it
  directly, mark the target `#[inline(never)]`. The patch only takes effect
  at the target's own address — a call site the compiler inlined the
  target's body into never reaches it. `install` still succeeds in this
  case; the miss is silent. This risk tracks whatever the compiler can
  inline across: any caller in the same crate, plus, under LTO, callers in
  a dependent crate that hooks a function from this one. A target reached
  only through dynamic linking (a loaded DLL or shared object) isn't
  affected — there's no body for the compiler to see.

## Build and test

On x86_64, requires cmake and a C compiler on `PATH` (see [Install](#install)).

```bash
# Linux (native)
cargo build
cargo clippy
cargo test

# Windows (cross-compile from Linux)
cargo build --target x86_64-pc-windows-gnu

# Windows (native)
cargo build --target x86_64-pc-windows-msvc
```

Tests run one at a time (`RUST_TEST_THREADS=1` in `.cargo/config.toml`)
because some unit tests deliberately poison process-wide locks.

### Test harnesses

Two runnable harnesses exercise the full hook lifecycle end-to-end and print a
per-step PASS/FAIL report, exiting non-zero on any failure.

- **Pure-Rust** (`examples/harness.rs`) — cross-platform, no C toolchain:

  ```bash
  cargo run --example harness
  ```

  Covers install / disable / enable / uninstall and the typed
  observe-and-forward pattern on every OS; export resolution is additionally
  checked on Linux.

- **C consumer** (`capi/`) — proves the FFI boundary by linking a C driver
  against a minimal cdylib shim over the library. Needs a C compiler:

  ```bash
  ./capi/run.sh      # Linux (set CC to override the compiler)
  ./capi/run.ps1     # Windows (MSVC `cl`; see the script header)
  ```

  `capi/` is a standalone crate, kept separate so the library's own manifest
  and published artifacts stay untouched.

## Further reading

The crate's rustdoc is the authoritative reference — it documents the calling-
convention rules, threading contract, symbol-resolution scope, and the full
supported-use-case envelope:

```bash
cargo doc --open
```

Start from the `hook::InlineHook` and `hook::TypedHook` types.

## License

Licensed under the [Apache License, Version 2.0](https://github.com/AllenOlesen/hookworm/blob/main/LICENSE).

The Apache 2.0 license applies to the entire repository history,
including all commits made before the `LICENSE` file was added. All
prior contributions are retroactively licensed under Apache 2.0 by the
copyright holder.

```text
Copyright 2026 Allen Olesen

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
```
