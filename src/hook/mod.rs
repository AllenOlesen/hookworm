mod arch;
mod error;
mod os;
pub use error::{CodeRangeError, HookError, Result};
use std::fmt;
use std::marker::PhantomData;
use std::ops::Deref;
use std::ptr::copy_nonoverlapping;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};

/// RAII guard that makes a code region writable and restores its original permissions on drop.
/// If `restore()` is called explicitly, its result is returned to the caller; otherwise the
/// Drop impl restores permissions on a best-effort basis (failures are logged, not propagated).
///
/// Ensures that code memory cannot be left writable if the caller returns early, panics,
/// or forgets to restore.
struct PermissionGuard {
    // Each page's start address and the protection to give it back. Emptied once
    // restored, so Drop doesn't restore a second time.
    pages: Vec<(usize, os::PageFlags)>,
}

impl PermissionGuard {
    /// Make `[address, address + len)` writable and return a guard that restores it.
    ///
    /// # Safety
    /// `address` must be a valid pointer into executable code memory, and every page
    /// covering `[address, address + len)` must be mapped.
    unsafe fn make_writable(address: *mut u8, len: usize) -> Result<Self> {
        let pages = unsafe { os::make_writable(address, len) }?;
        Ok(PermissionGuard { pages })
    }

    /// Restore permissions explicitly, consuming the guard and returning any error.
    /// Prefer this over letting Drop run so restore failures can be observed by the caller.
    fn restore(mut self) -> Result<()> {
        let pages = std::mem::take(&mut self.pages);
        unsafe { os::restore_permissions(&pages) }
    }
}

impl Drop for PermissionGuard {
    fn drop(&mut self) {
        if !self.pages.is_empty()
            && let Err(e) = unsafe { os::restore_permissions(&self.pages) }
        {
            log::error!(
                "PermissionGuard: failed to restore permissions at {:#x}: {:?}",
                self.pages[0].0,
                e
            );
        }
    }
}

/// Validate a raw pointer + length before constructing a slice over code memory.
/// Does not verify the memory is actually readable — that is impossible without a SIGSEGV
/// handler — but rejects the obvious garbage (null, zero-length, overflow) so bad input
/// produces a clean error rather than UB.
pub(crate) fn validate_code_ptr(ptr: *const u8, len: usize) -> Result<()> {
    let address = ptr as usize;
    if ptr.is_null() {
        return Err(HookError::InvalidCodeRange {
            address,
            kind: CodeRangeError::Null,
        });
    }
    if len == 0 {
        return Err(HookError::InvalidCodeRange {
            address,
            kind: CodeRangeError::ZeroLength,
        });
    }
    if address.checked_add(len).is_none() {
        return Err(HookError::InvalidCodeRange {
            address,
            kind: CodeRangeError::AddressOverflow,
        });
    }
    // slice::from_raw_parts requires total size <= isize::MAX.
    if len > isize::MAX as usize {
        return Err(HookError::InvalidCodeRange {
            address,
            kind: CodeRangeError::LengthExceedsIsizeMax,
        });
    }
    Ok(())
}

/// Handle to a single installed inline hook.
///
/// # Detour calling convention (platform-dependent)
///
/// The engine patches bytes — it doesn't know or care what ABI the target uses. The
/// *detour* does: it must match the target's calling convention, otherwise you get
/// silent stack corruption rather than a crash.
///
/// | Platform | Target ABI        | Detour declaration                            |
/// | -------- | ----------------- | --------------------------------------------- |
/// | Linux    | System V x86_64   | `extern "C"`                                  |
/// | Linux    | AAPCS64 (aarch64) | `extern "C"`                                  |
/// | Windows  | Microsoft x64     | `extern "system"` (preferred) or `extern "C"` |
///
/// System V (Linux) passes the first six integer args in `RDI, RSI, RDX, RCX, R8, R9`.
/// Microsoft x64 (Windows) uses `RCX, RDX, R8, R9` plus a 32-byte shadow space. On
/// **x86_64 Windows specifically**, `extern "C"` and `extern "system"` both lower to
/// Microsoft x64 — they're equivalent on this target. The `__cdecl` / `__stdcall`
/// distinction only matters on 32-bit x86, which this library doesn't support. Use
/// `extern "system"` when hooking Win32 APIs purely for clarity of intent and
/// portability to potential future 32-bit support.
///
/// # Symbol resolution scope
///
/// [`InlineHook::install`] and [`resolve_symbol`] search a different scope on each
/// platform:
/// - Linux: the global symbol scope — the main executable, then every library
///   loaded `RTLD_GLOBAL` (its dependencies, such as libc, included), in load
///   order. `resolve_symbol("malloc")` typically finds libc's `malloc`. A library
///   you `dlopen` yourself defaults to `RTLD_LOCAL` and isn't searched.
/// - Windows: the main module only, `GetProcAddress(GetModuleHandleW(NULL), name)`.
///
/// To hook a symbol in a specific shared library / DLL, use
/// [`InlineHook::install_at_export`], or resolve the address yourself and pass it to
/// [`InlineHook::install_at`].
///
/// # Unsupported use cases
///
/// These are inherent to inline hooking, not library bugs. The caller is responsible
/// for staying inside the supported envelope.
///
/// ## Overlapping hooks
///
/// Two hooks whose patched prologues overlap would silently corrupt each other —
/// uninstalling the first restores bytes that clobber the second hook's JMP. Installing
/// a target whose `[address, address + overwrite_size)` range overlaps an
/// already-installed hookworm hook is rejected with [`HookError::OverlappingHook`]
/// instead. This only sees other hookworm-managed targets in this process, though: it
/// can't detect overlap with non-hookworm code sharing the same page — that's a
/// separate, page-level hazard this registry doesn't address.
///
/// ## Inlining
///
/// The patch only takes effect at the target's own address. If a caller can see the
/// target's body at compile time and calls it directly, and the target isn't marked
/// `#[inline(never)]`, the compiler may inline that body into the call site — which
/// then never reaches the patched code. `install` still succeeds; the miss is silent.
/// This risk tracks whatever the compiler can inline across: any caller in the same
/// crate, plus, under LTO, callers in a dependent crate that hooks a function from
/// this one. A target reached only through dynamic linking (a loaded DLL or shared
/// object) isn't affected — there's no body for the compiler to see.
///
/// ## Pointer authentication (aarch64)
///
/// A target that starts with `paciasp`/`pacibsp` keeps that instruction in place, so
/// the detour would be entered with a signed return address in LR, and its `ret`
/// would jump to an invalid address. On CPUs that implement pointer authentication
/// (ARMv8.3+), installing such a hook fails with [`HookError::PointerAuthentication`].
/// On CPUs without it those instructions are NOPs and hooks work.
///
/// ## Jumps back into the prologue
///
/// Install checks only the instructions it displaces, not the rest of the target. If
/// later code branches back to an address inside `[target + 1, target +
/// overwrite_size)` — a loop whose head sits in the overwritten bytes, for example —
/// that branch lands in the middle of the jump stub once the hook is installed, and
/// runs garbage. `install` still succeeds.
///
/// ## Threading
///
/// `InlineHook` is **`!Send` and `!Sync`** (enforced by the raw pointers it holds).
/// This is intentional — hooking is fundamentally thread-hostile:
///
/// - **Non-atomic patches.** `enable` / `disable` / `uninstall` rewrite the target's
///   prologue via a multi-byte `copy_nonoverlapping`. Another thread executing the
///   hooked function at the same instant may observe a half-written JMP and branch
///   to garbage. There is no cross-thread coordination in this library.
/// - **No shared-state protection.** `uninstall` frees the trampoline mapping;
///   concurrent calls would race on the `munmap`.
/// - **Target execution is global.** Even if you serialize access to the `InlineHook`
///   struct, the *target function* can still be running on any thread at the moment
///   you patch it. That includes threads blocked in a system call, or inside a
///   function the target called, from within the patched bytes: they can wait there
///   indefinitely and crash when they return into the patch, so a moment when the
///   target seems idle isn't enough.
///
/// ## Recommended usage
///
/// Install, enable/disable, and uninstall hooks from a single thread. Ideally, install
/// hooks during process startup before spawning worker threads, and tear them down only
/// after joining them.
///
/// ## Opting in to `Send` (advanced)
///
/// If your application serializes all hook operations *and* can quiesce threads that
/// may be executing the target at the moment of a patch, you can opt in with:
///
/// ```
/// struct MyHook(hookworm::hook::InlineHook);
/// unsafe impl Send for MyHook {}
/// ```
///
/// `Sync` should not be opted in to — there is no safe way to share a live hook
/// reference between threads given the non-atomic write behavior.
pub struct InlineHook {
    function_name: String,
    installed: bool,
    active: bool, // true: target routed to detour. false: routed to trampoline (runs original).
    // Whether *this* hook currently owns a HOOK_REGISTRY reservation for target_address.
    // Keyed separately from `installed`: reserve_range is claimed before write_code runs
    // (see install_at), so a write failure can leave installed = false with the range
    // still genuinely reserved by this hook — release must be driven by ownership, not
    // installed state, or Drop/uninstall could release (or fail to release) a
    // reservation that isn't theirs.
    range_reserved: bool,
    // The jump is written at target_address + patch_offset; bytes before it (e.g. an
    // AArch64 BTI landing pad) are left in place.
    patch_offset: usize,
    overwrite_size: usize,
    target_address: *mut u8,
    detour_address: *const u8,
    trampoline_address: *const u8, // original displaced bytes + JMP back to the target
    trampoline_size: usize,        // allocation size, needed for munmap
}

impl InlineHook {
    /// Install a hook by symbol name. Resolves the target via
    /// [`resolve_symbol`] (see ["Symbol resolution scope"](InlineHook#symbol-resolution-scope)) then
    /// delegates to [`Self::install_at`].
    ///
    /// See [`InlineHook`] for threading constraints — the returned handle is `!Send + !Sync`.
    ///
    /// # Safety
    /// `detour` must point to a valid function with a calling convention compatible
    /// with the target. `detour` is never dereferenced during install — an invalid
    /// address only crashes when the hooked function is called.
    ///
    /// # Errors
    /// Returns `Err` if symbol lookup fails, the target overlaps an already-installed
    /// hook ([`HookError::OverlappingHook`]), the target's prologue can't be safely
    /// hooked (too short, or it contains relative instructions), executable
    /// memory for the trampoline can't be allocated, or writing the hook stub fails.
    pub unsafe fn install(name: &str, detour: *const u8) -> Result<Self> {
        let target = resolve_symbol(name)?;
        unsafe { Self::install_at(name, target, detour, None) }
    }

    /// Install a hook directly at a known address, without symbol resolution.
    ///
    /// See [`InlineHook`] for threading constraints — the returned handle is `!Send + !Sync`.
    ///
    /// `target_len`, if known, is the caller-supplied length of the target function
    /// in bytes. When it's shorter than the jump stub, the target is rejected
    /// with [`HookError::TargetTooShort`] before any prologue decoding, instead of
    /// depending on the flow-terminator heuristic below — which only catches a
    /// return, unconditional jump or trap (`ret` / `jmp` / `ud2` on x86_64, `ret` /
    /// `br` / `brk` / `udf` / `hlt` on aarch64) and misses a straight-line body that
    /// runs past the target's end without one. `target_len` makes that rejection reliable; it doesn't
    /// make a genuinely short function hookable. Pass `None` to rely on the heuristic
    /// alone.
    ///
    /// # Safety
    /// `target` must point to a valid function entry point. The target's prologue must
    /// have enough non-terminating instructions to fit the absolute jump stub (14 bytes
    /// on x86_64, 20 on aarch64). Without a `target_len`, the engine refuses to install
    /// if it detects one of those terminators before reaching that threshold, but cannot catch a function that ends without a terminator in the
    /// overwritten bytes — supplying `target_len` closes that gap. A function actually
    /// shorter than the stub still
    /// can't be inline-hooked; use a different technique (GOT/IAT, trampoline at a
    /// larger landing pad) instead.
    ///
    /// `detour` must point to a valid function with a compatible calling convention.
    /// It is never dereferenced during installation — an invalid address only crashes
    /// when the hooked function is called.
    ///
    /// # Errors
    /// Returns `Err` if the target overlaps an already-installed hook
    /// ([`HookError::OverlappingHook`]), the target's prologue can't be safely hooked
    /// (too short, or it contains relative instructions), executable memory for the
    /// trampoline can't be allocated, or writing the hook stub fails.
    pub unsafe fn install_at(
        name: &str,
        target: *mut u8,
        detour: *const u8,
        target_len: Option<usize>,
    ) -> Result<Self> {
        unsafe { Self::install_with_state(name, target, detour, target_len, true) }
    }

    /// [`Self::install_at`], with a choice of starting state. Starting Inactive gives
    /// the caller a chance to finish whatever the detour relies on before it can run.
    unsafe fn install_with_state(
        name: &str,
        target: *mut u8,
        detour: *const u8,
        target_len: Option<usize>,
        active: bool,
    ) -> Result<Self> {
        // An already-hooked target starts with a JMP stub, which decodes as a
        // too-short prologue, so check the registry before decoding to report the
        // real problem. JMP_LEN is the minimum overwrite_size, so any overlap found
        // here is one reserve_range (still the authoritative check) would find too.
        validate_code_ptr(target, arch::JMP_LEN)?;
        ensure_unclaimed(target as usize, arch::JMP_LEN)?;

        // Prepare the hook: decode instructions, build trampoline, generate JMP bytes.
        // prepare_inline_hook only reads from the target (R|X is sufficient) and allocates
        // its own executable memory for the trampoline — no write to target yet,
        // so no PermissionGuard is needed here. write_code() below handles its own W toggle.
        let prepared = arch::prepare_inline_hook(target, detour, target_len)?;

        // Construct with installed = false so Drop's fallback branch frees the trampoline
        // if a later step fails. `uninstall()` is only reachable once `installed = true`.
        let mut hook = InlineHook {
            function_name: name.to_string(),
            installed: false,
            active: false,
            range_reserved: false,
            target_address: target,
            detour_address: detour,
            trampoline_address: prepared.trampoline_address,
            trampoline_size: prepared.trampoline_size,
            patch_offset: prepared.patch_offset,
            overwrite_size: prepared.overwrite_size,
        };

        // Claim the target range before writing to it, so a concurrent install on an
        // overlapping range can't slip in between the check and the write. On failure,
        // `hook` (still `installed = false`, `range_reserved = false`) is dropped by
        // this early return, which frees the trampoline just allocated above.
        reserve_range(target as usize, prepared.overwrite_size)?;
        hook.range_reserved = true;

        let mut patch = prepared.hook_bytes;
        if !active {
            // Swap only the jump, as disable() does: on aarch64 a `bti j` follows it.
            let jmp = arch::generate_abs_jmp(
                prepared
                    .trampoline_address
                    .wrapping_add(prepared.patch_offset),
            );
            patch[..jmp.len()].copy_from_slice(&jmp);
        }
        write_code(target.wrapping_add(prepared.patch_offset), &patch)?;

        // Set before logging: if the logger panics, Drop must restore the target rather
        // than free a trampoline it still jumps to.
        hook.installed = true;
        hook.active = active;

        log::debug!("installed hook for '{name}' at {target:p} -> {detour:p}");
        Ok(hook)
    }

    /// Install a hook on a named export of a specific loaded module.
    ///
    /// Collapses the `GetModuleHandleW` + `GetProcAddress` (Windows) or
    /// `dlopen` + `dlsym` (Linux) lookup into one call, then delegates to
    /// [`Self::install_at`]. The hook is named `"{module}!{export}"` for
    /// log / debug output.
    ///
    /// The module must already be loaded — this function does **not** trigger
    /// `LoadLibrary` / `dlopen`-with-loading, to stay safe inside contexts
    /// like `DllMain` where auto-loading can deadlock the loader lock.
    ///
    /// On Linux, `module` is a soname or path that `dlopen(3)` accepts
    /// (e.g. `"libc.so.6"`, `"/usr/lib/libssl.so.3"`). On Windows it's a
    /// filename that `GetModuleHandleW` accepts (e.g. `"user32.dll"`).
    ///
    /// See [`InlineHook`] for threading constraints — the returned handle is `!Send + !Sync`.
    ///
    /// # Safety
    /// Same as [`Self::install_at`]: `detour` must have a calling convention
    /// compatible with the target. The resolved target must be a valid function
    /// entry point with a non-terminating prologue at least as long as the jump stub.
    ///
    /// # Errors
    /// Returns `Err` if the module isn't loaded, the export isn't found, or
    /// any of the install-path errors from [`Self::install_at`].
    pub unsafe fn install_at_export(module: &str, export: &str, detour: *const u8) -> Result<Self> {
        let target = os::resolve_export_in(module, export)?;
        let name = format!("{module}!{export}");
        unsafe { Self::install_at(&name, target, detour, None) }
    }

    /// The name this hook was installed under (see [`Self::install_at`]).
    pub fn function_name(&self) -> &str {
        &self.function_name
    }

    /// Whether the target patch is currently applied.
    pub fn is_installed(&self) -> bool {
        self.installed
    }

    /// Whether the target is currently routed to the detour (as opposed to
    /// the trampoline, after [`Self::disable`]).
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Address of the patched function entry point.
    pub fn target_address(&self) -> *const u8 {
        self.target_address
    }

    /// Address the hook redirects execution to when active.
    pub fn detour_address(&self) -> *const u8 {
        self.detour_address
    }

    /// Address of the trampoline — executable memory holding the target's original
    /// displaced instructions followed by a JMP back into the target past the hook.
    /// Calling through this pointer invokes the original function's behavior,
    /// bypassing the detour.
    ///
    /// Valid for as long as the hook is installed; dangling after [`Self::uninstall`]
    /// or after the `InlineHook` is dropped.
    ///
    /// For a type-safe alternative that returns a proper function pointer,
    /// use [`TypedHook`] and its `original()` accessor.
    pub fn trampoline(&self) -> *const u8 {
        self.trampoline_address
    }

    /// Re-route the target to the detour after a previous `disable`.
    ///
    /// Performs a non-atomic multi-byte write to the target prologue. See [`InlineHook`]'s
    /// threading notes — this write races with any thread currently executing the target.
    pub fn enable(&mut self) -> Result<()> {
        if !self.installed {
            return Err(HookError::InvalidState(
                "cannot enable a hook that is not installed",
            ));
        }
        if self.active {
            return Err(HookError::InvalidState("hook is already enabled"));
        }
        let patch = arch::generate_abs_jmp(self.detour_address);
        write_code(self.target_address.wrapping_add(self.patch_offset), &patch)?;
        self.active = true;
        Ok(())
    }

    /// Re-route the target to the trampoline so calls run the original code.
    ///
    /// Performs a non-atomic multi-byte write to the target prologue. See [`InlineHook`]'s
    /// threading notes — this write races with any thread currently executing the target.
    pub fn disable(&mut self) -> Result<()> {
        if !self.installed {
            return Err(HookError::InvalidState(
                "cannot disable a hook that is not installed",
            ));
        }
        if !self.active {
            return Err(HookError::InvalidState("hook is already disabled"));
        }
        // The bytes before patch_offset already ran in place, so skip their copies at
        // the start of the trampoline.
        let patch = arch::generate_abs_jmp(self.trampoline_address.wrapping_add(self.patch_offset));
        write_code(self.target_address.wrapping_add(self.patch_offset), &patch)?;
        self.active = false;
        Ok(())
    }

    /// Restore the target's original prologue and free the trampoline.
    ///
    /// Performs a non-atomic write to the target prologue and a `munmap` of the trampoline.
    /// See [`InlineHook`]'s threading notes — must not run concurrently with other threads
    /// executing the target or with any other hook operation.
    pub fn uninstall(&mut self) -> Result<()> {
        if !self.installed {
            return Err(HookError::InvalidState(
                "cannot uninstall a hook that is not installed",
            ));
        }

        // Copy original bytes out of the trampoline before we free it.
        validate_code_ptr(self.trampoline_address, self.overwrite_size)?;
        let original_bytes =
            unsafe { std::slice::from_raw_parts(self.trampoline_address, self.overwrite_size) }
                .to_vec();

        // Try to disable first so the target jumps to the trampoline (canonical execution).
        // This is best-effort — if it fails, we still attempt the full restore below.
        // Either write will target the same address with the same permissions, so if
        // disable fails the restore will likely fail too, but we lose nothing by trying.
        if self.active {
            let _ = self.disable();
        }

        // Restore the original prologue. If this fails, the hook stays in disabled state
        // (target -> trampoline -> original code) which is safe — the trampoline is kept
        // alive so the program continues to work correctly. If disable also failed above,
        // the target still points at the detour, which is at least a valid function.
        write_code(self.target_address, &original_bytes)?;

        // Consume the trampoline fields *before* the free syscall. If `free_executable`
        // fails, the OS mapping may or may not have actually been released — we can't
        // tell. Treat the pointer as committed either way so Drop's fallback branch
        // doesn't double-free
        let trampoline_addr =
            std::mem::replace(&mut self.trampoline_address, std::ptr::null()) as *mut u8;
        let trampoline_size = std::mem::replace(&mut self.trampoline_size, 0);
        self.installed = false;
        if std::mem::take(&mut self.range_reserved) {
            release_range(self.target_address as usize);
        }

        unsafe { os::free_executable(trampoline_addr, trampoline_size) }?;

        Ok(())
    }
}

impl fmt::Debug for InlineHook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InlineHook")
            .field("function_name", &self.function_name)
            .field("installed", &self.installed)
            .field("active", &self.active)
            .field("range_reserved", &self.range_reserved)
            .field("target_address", &self.target_address)
            .field("detour_address", &self.detour_address)
            .field("trampoline_address", &self.trampoline_address)
            .field("patch_offset", &self.patch_offset)
            .field("overwrite_size", &self.overwrite_size)
            .field("trampoline_size", &self.trampoline_size)
            .finish()
    }
}

impl Drop for InlineHook {
    fn drop(&mut self) {
        // Restore original bytes if the hook is still installed, so the target doesn't
        // jump to the trampoline after we free it.
        if self.installed
            && let Err(e) = self.uninstall()
        {
            log::error!(
                "failed to uninstall hook '{}' during drop: {:?}",
                self.function_name,
                e
            );
        }

        // If `installed` is still true here, the uninstall() above failed to restore the
        // original prologue, and neither the range reservation nor the trampoline below
        // should be released: the target still holds a JMP into the trampoline (freeing
        // it would turn the documented safe-disabled state into a jump to unmapped memory
        // on the next call), and the range is still, in effect, patched. When the hook was
        // never fully installed (or uninstall() succeeded), `installed` is false and both
        // are safe to release.
        if !self.installed {
            // range_reserved tracks whether *this* hook currently owns a registry
            // reservation, independently of `installed`: a hook that reached uninstall()
            // successfully already released it there (and cleared the flag), while one
            // whose install failed after claiming the range but before write_code ran
            // still owns it and must release it here. Gating on the flag rather than on
            // `installed` alone matters because `release_range` is keyed by address —
            // releasing a reservation this hook doesn't own would release someone else's.
            if std::mem::take(&mut self.range_reserved) {
                release_range(self.target_address as usize);
            }

            // Free the trampoline only if it was actually allocated.
            if !self.trampoline_address.is_null() && self.trampoline_size > 0 {
                unsafe {
                    if let Err(e) = os::free_executable(
                        self.trampoline_address as *mut u8,
                        self.trampoline_size,
                    ) {
                        log::error!(
                            "failed to free trampoline for '{}': {:?}",
                            self.function_name,
                            e
                        );
                    }
                }
                self.trampoline_address = std::ptr::null();
                self.trampoline_size = 0;
            }
        }
    }
}

/// Serializes all `write_code` calls process-wide. The page-protection toggle (see
/// [`os`]) operates on whole pages, so two targets sharing a page could otherwise
/// interleave their toggles and fault mid-write.
static WRITE_CODE_LOCK: Mutex<()> = Mutex::new(());

/// `[target_address, target_address + overwrite_size)` ranges currently claimed by an
/// installed hookworm hook, keyed by target address. Checked at install time so two
/// hookworm-managed targets can never overlap — see "Overlapping hooks" in
/// [`InlineHook`]'s rustdoc for the corruption this prevents, and for what it can't
/// see (non-hookworm code sharing the same page).
static HOOK_REGISTRY: Mutex<Vec<(usize, usize)>> = Mutex::new(Vec::new());

fn lock_registry() -> Result<MutexGuard<'static, Vec<(usize, usize)>>> {
    HOOK_REGISTRY.lock().map_err(|_| HookError::LockPoisoned {
        context: "hook_registry",
    })
}

/// Fail if `[address, address + len)` overlaps a claimed range. `address + len` must
/// not overflow, which `validate_code_ptr` accepting the range guarantees.
fn check_unclaimed(ranges: &[(usize, usize)], address: usize, len: usize) -> Result<()> {
    let end = address + len;
    if let Some(&(conflict_address, conflict_len)) = ranges
        .iter()
        .find(|&&(existing, existing_len)| address < existing + existing_len && existing < end)
    {
        return Err(HookError::OverlappingHook {
            address,
            len,
            conflict_address,
            conflict_len,
        });
    }
    Ok(())
}

/// Fail if `[address, address + len)` overlaps a range already claimed by another hook,
/// without claiming it. The range must have passed `validate_code_ptr`.
fn ensure_unclaimed(address: usize, len: usize) -> Result<()> {
    check_unclaimed(&lock_registry()?, address, len)
}

/// Claim `[address, address + len)`, failing if it overlaps a range already claimed by
/// another hook. The check and the claim happen under the same lock, so two concurrent
/// installs can't both pass the check and then race to claim overlapping ranges.
///
/// The range must have passed `validate_code_ptr`; `install_at` meets this because
/// `prepare_inline_hook` validates the decoded prologue range.
fn reserve_range(address: usize, len: usize) -> Result<()> {
    let mut ranges = lock_registry()?;
    check_unclaimed(&ranges, address, len)?;
    ranges.push((address, len));
    Ok(())
}

/// Release a previously claimed range, identified by its target address alone (a
/// hookworm target address is claimed by at most one hook at a time). A no-op if the
/// address isn't present — e.g. installation never got far enough to claim it.
///
/// Best-effort: a poisoned lock is logged and the range leaks rather than propagating
/// an error, since by the time this runs the operation it guards (the target no longer
/// being patched) has already happened. Losing the bookkeeping only risks a future
/// install being rejected for a range that's actually free again — never silent
/// corruption, so it doesn't need to fail closed the way `reserve_range` does.
fn release_range(address: usize) {
    match HOOK_REGISTRY.lock() {
        Ok(mut ranges) => ranges.retain(|&(existing, _)| existing != address),
        Err(_) => {
            log::error!("hook registry lock poisoned; leaking the reservation at {address:#x}")
        }
    }
}

/// Write raw bytes to code memory.
/// Uses a PermissionGuard to ensure the page is never left writable, even on panic or
/// early return.
///
/// A post-copy permission restore failure does **not** fail the call:
/// `copy_nonoverlapping` is infallible, so by the time restore runs the write is
/// already committed and the hook state is correct.
fn write_code(dest: *mut u8, src: &[u8]) -> Result<()> {
    validate_code_ptr(dest, src.len())?;
    // Held across the full make-writable/copy/restore sequence — see WRITE_CODE_LOCK.
    // A prior panic while holding this lock means some other write to code memory may
    // have been left half-done; refuse rather than risk compounding it.
    let _lock = WRITE_CODE_LOCK
        .lock()
        .map_err(|_| HookError::LockPoisoned {
            context: "write_code",
        })?;
    let guard = unsafe { PermissionGuard::make_writable(dest, src.len()) }?;
    unsafe {
        copy_nonoverlapping(src.as_ptr(), dest, src.len());
        arch::flush_icache(dest, src.len());
    }
    if let Err(e) = guard.restore() {
        log::error!("write_code: post-write permission restore failed at {dest:p}: {e:?}");
    }
    Ok(())
}

/// Resolve a symbol name to its address in the current process.
///
/// On Linux, searches the global symbol scope (the main executable and every
/// `RTLD_GLOBAL` library, in load order); on Windows, the main module only. See
/// ["Symbol resolution scope"](InlineHook#symbol-resolution-scope). For symbols in
/// a specific shared library / DLL, use [`resolve_export_in`].
///
/// # Errors
/// Returns `Err` if the symbol is not found in the searched scope or if `func_name`
/// contains an interior null byte (can't be converted to a C string).
pub fn resolve_symbol(func_name: &str) -> Result<*mut u8> {
    let func_addr = os::resolve_symbol(func_name)?;
    log::debug!("resolved symbol '{func_name}' @ {func_addr:p}");
    Ok(func_addr)
}

/// Resolve a named export of a specific loaded module.
///
/// On Windows, uses `GetModuleHandleW(module)` + `GetProcAddress(handle, export)`.
/// On Linux, uses `dlopen(module, RTLD_NOLOAD | RTLD_LAZY)` + `dlsym(handle, export)`.
///
/// The module must already be loaded — neither path triggers an active load
/// (`LoadLibrary` / `dlopen`-with-loading), which keeps this safe to call from
/// restricted contexts like `DllMain` on Windows. Pass an absolute path or
/// soname that the OS accepts: `"user32.dll"` / `"ntdll.dll"` on Windows,
/// `"libc.so.6"` / `"/usr/lib/libssl.so.3"` on Linux.
///
/// For the common "hook an export" flow, prefer [`InlineHook::install_at_export`]
/// or [`TypedHook::install_at_export`], which fold the resolution and install
/// steps into one call.
///
/// # Errors
/// Returns `Err` if the module isn't loaded, the export isn't found in that
/// module, or the export name contains an interior null byte.
pub fn resolve_export_in(module: &str, export: &str) -> Result<*mut u8> {
    os::resolve_export_in(module, export)
}

// -----------------------------------------------------------------------------
// Panic-safety helper
// -----------------------------------------------------------------------------

/// Run `body` inside [`std::panic::catch_unwind`] and return `fallback` if it
/// panics. Intended to wrap the body of a detour function so a panic can't
/// unwind across the C ABI boundary (which is undefined behavior).
///
/// The alternative — setting `panic = "abort"` in the consumer's Cargo profile
/// — is equally safe but heavier-handed. `detour_guard` lets a single hook
/// recover gracefully while leaving the rest of the process's panic behavior
/// unchanged.
///
/// The closure is wrapped in [`std::panic::AssertUnwindSafe`] internally so
/// callers don't need to think about `UnwindSafe` bounds. This is the
/// pragmatic choice for detours — they're already accepting "panic means
/// something went catastrophically wrong" and need to produce *some* return
/// value to hand back to the caller's C code.
///
/// On panic, an error is logged at `log::error!` level and `fallback` is
/// returned.
///
/// # Example
///
/// ```
/// use hookworm::hook::detour_guard;
///
/// extern "C" fn my_detour(x: i32) -> i32 {
///     detour_guard(0, || {
///         // Any panic in here returns 0 and logs at error! level.
///         x * 2
///     })
/// }
///
/// assert_eq!(my_detour(21), 42);
/// ```
pub fn detour_guard<F, R>(fallback: R, body: F) -> R
where
    F: FnOnce() -> R,
{
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(body)) {
        Ok(r) => r,
        Err(_) => {
            log::error!("hookworm: detour panicked — returning fallback");
            fallback
        }
    }
}

#[cfg(test)]
mod detour_macro_tests {
    // Exercises `#[hookworm::detour]`'s generated `::hookworm::hook::detour_guard`
    // path from inside the crate that defines it — this only resolves because of
    // `extern crate self as hookworm;` in lib.rs. External consumers (including
    // tests/detour_macro_test.rs) never need that line.
    #[hookworm::detour]
    extern "C" fn panics_on_negative(x: i32) -> i32 {
        if x < 0 {
            panic!("negative input");
        }
        x
    }

    #[test]
    fn detour_macro_resolves_inside_own_crate() {
        assert_eq!(panics_on_negative(5), 5);
        assert_eq!(panics_on_negative(-1), 0); // caught panic, i32::default()
    }
}

// -----------------------------------------------------------------------------
// Typed hook wrapper
// -----------------------------------------------------------------------------

/// Type-safe wrapper around [`InlineHook`] parameterized by the target's function
/// pointer type `F`. Use when you want to call the original function from within
/// a detour without hand-rolling `transmute`.
///
/// # Example
///
/// ```
/// use std::hint::black_box;
/// use std::sync::OnceLock;
/// use hookworm::hook::TypedHook;
///
/// type FooFn = extern "C" fn(i32) -> i32;
///
/// static FOO_HOOK: OnceLock<TypedHook<FooFn>> = OnceLock::new();
///
/// // A one-line body like `x * 2` optimizes down to a couple of bytes — too
/// // short for the hook stub. Chaining a few ops keeps the compiled
/// // prologue long enough to hook in a release build.
/// #[inline(never)]
/// extern "C" fn real_foo(x: i32) -> i32 {
///     let a = x.wrapping_add(1);
///     let b = a.wrapping_mul(3);
///     let c = b ^ 0x55;
///     let d = c.wrapping_add(a);
///     d.wrapping_add(b).wrapping_add(c)
/// }
///
/// extern "C" fn my_detour(x: i32) -> i32 {
///     let original = FOO_HOOK.get().unwrap().original();
///     original(x) + 1
/// }
///
/// fn install() {
///     unsafe { TypedHook::install_into(&FOO_HOOK, "foo", real_foo as FooFn, my_detour as FooFn) }
///         .expect("hook install failed");
/// }
///
/// // `black_box` on both sides of each call below is load-bearing, not
/// // decoration: `real_foo` looks pure to the optimizer, which doesn't know
/// // hookworm rewrites its machine code between calls. Without it, the
/// // compiler treats repeated `real_foo(20)` call sites as redundant and
/// // reuses the first result — silently hiding the hook taking effect.
/// let baseline = black_box(real_foo(black_box(20)));
/// install();
/// assert_eq!(black_box(real_foo(black_box(20))), baseline + 1);
///
/// // `enable`/`disable`/`uninstall` take `&self`, so they're reachable
/// // through the static that owns the hook.
/// unsafe { FOO_HOOK.get().unwrap().uninstall() }.expect("uninstall failed");
/// assert_eq!(black_box(real_foo(black_box(20))), baseline); // original restored
/// ```
///
/// The `OnceLock` (or another static) is still needed because detours are
/// invoked via raw JMP with no closure environment.
///
/// All threading, overlap, and calling-convention constraints from
/// [`InlineHook`] apply here too — this wrapper adds type safety, not additional
/// guarantees.
///
/// Unlike `InlineHook`, whose lifecycle methods take `&mut self`,
/// [`Self::enable`], [`Self::disable`], and [`Self::uninstall`] take `&self`
/// and are `unsafe`. Taking `&self` is what makes them reachable through the
/// `&'static Self` a static-detour pattern hands back (an `OnceLock` behind a
/// shared static never yields `&mut`); `unsafe` documents that this
/// reachability doesn't remove the underlying execution-time hazards — see the
/// safety docs on each method.
// Per C-STRUCT-BOUNDS: keep the struct definition bound-free. `PhantomData<F>`
// compiles for any F, and the `F: Copy` constraint only matters inside methods
// that transmute F to/from a raw pointer. Putting it on the struct would force
// callers to restate the bound in `impl` blocks for no benefit.
pub struct TypedHook<F> {
    // Duplicates InlineHook::function_name: `function_name() -> &str` can't
    // borrow through a temporary MutexGuard, so the name is cached here too.
    name: String,
    inner: Mutex<InlineHook>,
    // Lock-free snapshot of the trampoline address so `original()` — called on
    // every detour invocation — never has to contend with an in-progress
    // enable/disable/uninstall. Re-synced from `inner` after `uninstall()`.
    trampoline: AtomicPtr<u8>,
    _sig: PhantomData<F>,
}

// TypedHook is Send + Sync: `Mutex<InlineHook>` and `AtomicPtr` give the
// struct its own interior synchronization, so no Rust-level data race is
// possible on TypedHook's fields even though `InlineHook` itself is
// `!Send + !Sync` (it holds raw pointers with no synchronization of its own).
// The bound on F doesn't change the proof (F is in PhantomData, no F-values
// are stored), so we impl for all F.
//
// This is *not* a safety proof for `enable` / `disable` / `uninstall`
// themselves — hence they're `unsafe fn`. The Mutex serializes this struct's
// own bookkeeping, but it cannot serialize against the *target function*
// executing concurrently on another thread while its prologue is patched, nor
// against a concurrent `uninstall()` freeing the trampoline while another
// thread is mid-call through the pointer `original()` returned. Those hazards
// exist on `InlineHook` too (see its "Threading" docs); the difference is that
// a shared `&TypedHook` — e.g. the `&'static Self` `install_into` hands back —
// can reach them, since the lifecycle methods take `&self`. Callers must
// serialize hook operations and quiesce threads inside the target/trampoline,
// exactly as `InlineHook` requires.
unsafe impl<F> Send for TypedHook<F> {}
unsafe impl<F> Sync for TypedHook<F> {}

impl<F> fmt::Debug for TypedHook<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TypedHook")
            .field("signature", &std::any::type_name::<F>())
            .field("inner", &self.inner)
            .finish()
    }
}

impl<F: Copy> TypedHook<F> {
    /// Install a typed inline hook. `target` and `detour` must share the same
    /// function pointer type `F`, which the compiler enforces.
    ///
    /// See [`InlineHook::install_at`] for the underlying safety and error contract.
    ///
    /// # Safety
    /// Same as [`InlineHook::install_at`]: `target` must point to a valid function
    /// entry point with a non-terminating prologue at least as long as the jump stub, and the
    /// detour's calling convention must match the target's. `F` must be a
    /// pointer-sized function pointer type — the const assert below enforces the
    /// size, but call-convention compatibility is the caller's responsibility.
    ///
    /// No `F` that [`Self::original`] returns may be called after the hook is
    /// uninstalled or dropped: both free the trampoline it points into, and
    /// dropping the hook is safe code. `F` is `Copy`, so this covers every copy.
    ///
    /// # Errors
    /// Same as [`InlineHook::install_at`].
    pub unsafe fn install(name: &str, target: F, detour: F) -> Result<Self> {
        Self::assert_f_is_pointer_sized();
        let target_ptr = unsafe { std::mem::transmute_copy::<F, *mut u8>(&target) };
        unsafe { Self::install_at_raw(name, target_ptr, detour, None) }
    }

    /// Install a typed hook when the target address was resolved manually (e.g. via
    /// `GetProcAddress`, `dlsym`, or any other lookup API that hands you a raw
    /// pointer). Avoids the `transmute` round-trip users would otherwise need at the
    /// call site — we transmute the detour here and delegate to [`InlineHook::install_at`].
    ///
    /// See [`InlineHook::install_at`] for the full safety and error contract, including
    /// what `target_len` does.
    ///
    /// # Safety
    /// Same as [`Self::install`], except the caller supplies `target` as a raw
    /// pointer directly. The pointer must reference a function whose signature is
    /// compatible with `F`; nothing in the type system enforces this.
    ///
    /// # Errors
    /// Same as [`InlineHook::install_at`].
    pub unsafe fn install_at_raw(
        name: &str,
        target: *mut u8,
        detour: F,
        target_len: Option<usize>,
    ) -> Result<Self> {
        Self::assert_f_is_pointer_sized();
        let detour_ptr = unsafe { std::mem::transmute_copy::<F, *const u8>(&detour) };
        let inner = unsafe { InlineHook::install_at(name, target, detour_ptr, target_len) }?;
        Ok(Self::from_inner(inner))
    }

    /// Install a typed hook on a named export of a specific loaded module.
    ///
    /// Convenience wrapper over [`InlineHook::install_at_export`] that keeps the
    /// typed `F` signature. See that method's docs for platform semantics (Windows
    /// `GetModuleHandleW` + `GetProcAddress`; Linux `dlopen(RTLD_NOLOAD)` + `dlsym`)
    /// and the no-auto-load rule.
    ///
    /// The hook's display name is `"{module}!{export}"`.
    ///
    /// # Safety
    /// Same as [`Self::install`]: `detour`'s calling convention must match the
    /// resolved target's. `F` must be pointer-sized.
    ///
    /// # Errors
    /// Returns `Err` if the module isn't loaded, the export isn't found, or any of
    /// the install-path errors from [`InlineHook::install_at`].
    pub unsafe fn install_at_export(module: &str, export: &str, detour: F) -> Result<Self> {
        Self::assert_f_is_pointer_sized();
        let detour_ptr = unsafe { std::mem::transmute_copy::<F, *const u8>(&detour) };
        let inner = unsafe { InlineHook::install_at_export(module, export, detour_ptr) }?;
        Ok(Self::from_inner(inner))
    }

    /// Install a hook that leaves the target running its original code until
    /// [`Self::enable`]. Public only so `static_detour!` can reach it; not a stable API.
    ///
    /// # Safety
    /// Same as [`Self::install_at_raw`].
    ///
    /// # Errors
    /// Same as [`InlineHook::install_at`].
    #[doc(hidden)]
    pub unsafe fn __install_inactive(name: &str, target: *mut u8, detour: F) -> Result<Self> {
        Self::assert_f_is_pointer_sized();
        let detour_ptr = unsafe { std::mem::transmute_copy::<F, *const u8>(&detour) };
        let inner =
            unsafe { InlineHook::install_with_state(name, target, detour_ptr, None, false) }?;
        Ok(Self::from_inner(inner))
    }

    fn from_inner(inner: InlineHook) -> Self {
        TypedHook {
            name: inner.function_name().to_string(),
            trampoline: AtomicPtr::new(inner.trampoline() as *mut u8),
            inner: Mutex::new(inner),
            _sig: PhantomData,
        }
    }

    /// Install a typed hook and place it into `slot` in a single call, returning a
    /// reference to the now-live hook inside the [`OnceLock`]. Collapses the common
    /// two-line `install` + `slot.set(...).map_err(...)` pattern.
    ///
    /// If `slot` already contains a hook, this fails without touching the target.
    /// Treat a double-install as a programming error; the hook already inside
    /// `slot` is not disturbed.
    ///
    /// `slot` is filled before the detour goes live, so the detour can always reach
    /// its hook through it. The two-line pattern leaves a gap that matters when
    /// hookworm itself calls the target while installing (`VirtualProtect`, or
    /// anything the installed logger uses). A detour reached that way is limited in
    /// what it may call; see [`Self::enable`]'s Deadlocks section.
    ///
    /// A filled `slot` doesn't mean the install is finished. The target is patched
    /// once more after that, so other threads must not call it until this returns.
    ///
    /// The returned `&'static Self` supports the full lifecycle: [`Self::enable`],
    /// [`Self::disable`], and [`Self::uninstall`] all take `&self`.
    ///
    /// # Safety
    /// Same as [`Self::install`].
    ///
    /// # Errors
    /// Install errors from [`Self::install`], or `"hook slot already initialized"`
    /// if `slot` was already set. If only the final switch to the detour fails, the
    /// hook stays in `slot`, Inactive, and [`Self::enable`] can be retried on it.
    pub unsafe fn install_into(
        slot: &'static OnceLock<Self>,
        name: &str,
        target: F,
        detour: F,
    ) -> Result<&'static Self> {
        Self::assert_f_is_pointer_sized();
        let target_ptr = unsafe { std::mem::transmute_copy::<F, *mut u8>(&target) };
        Self::install_into_slot(slot, || unsafe {
            Self::__install_inactive(name, target_ptr, detour)
        })
    }

    /// Install a typed hook on a named export and place it into `slot` in a single
    /// call. See [`Self::install_at_export`] for module/export lookup semantics and
    /// [`Self::install_into`] for slot semantics, including the full-lifecycle
    /// note on the returned reference.
    ///
    /// # Safety
    /// Same as [`Self::install_at_export`].
    ///
    /// # Errors
    /// Resolve/install errors from [`Self::install_at_export`], or any other error
    /// [`Self::install_into`] returns.
    pub unsafe fn install_at_export_into(
        slot: &'static OnceLock<Self>,
        module: &str,
        export: &str,
        detour: F,
    ) -> Result<&'static Self> {
        Self::install_into_slot(slot, || {
            let target = resolve_export_in(module, export)?;
            unsafe { Self::__install_inactive(&format!("{module}!{export}"), target, detour) }
        })
    }

    /// Run `install_inactive` only if `slot` is empty, so a full slot never has its
    /// would-be target patched and then unpatched. The hook is enabled once it's in
    /// `slot`, never before: the detour looks itself up there.
    fn install_into_slot(
        slot: &'static OnceLock<Self>,
        install_inactive: impl FnOnce() -> Result<Self>,
    ) -> Result<&'static Self> {
        if slot.get().is_some() {
            return Err(HookError::SlotInitialized);
        }
        let hook = install_inactive()?;
        slot.set(hook).map_err(|_| HookError::SlotInitialized)?;
        let hook = slot.get().expect("slot was just set");
        unsafe { hook.enable() }?;
        Ok(hook)
    }

    /// Compile-time check that `F` is pointer-sized. Fails the build with a clear
    /// message if someone parameterizes `TypedHook<SomeStruct>` instead of a fn
    /// pointer, preventing the transmutes in the install paths from silently
    /// miscopying bytes.
    #[inline(always)]
    fn assert_f_is_pointer_sized() {
        const {
            assert!(
                size_of::<F>() == size_of::<*const u8>(),
                "TypedHook<F>: F must be a pointer-sized function pointer type"
            );
        }
    }

    /// Return the trampoline as a typed function pointer. Calling it runs the
    /// target's original displaced instructions and resumes the function past
    /// the hook — i.e. invokes the pre-hook behavior from inside your detour.
    ///
    /// The returned pointer is valid only while the hook stays installed: it dangles
    /// after [`Self::uninstall`] or once the hook is dropped. See [`Self::install`]'s
    /// Safety section.
    ///
    /// # Panics
    /// If the hook has been uninstalled: the trampoline is freed by then, so
    /// there is no function to return. Check [`Self::is_installed`] first when
    /// the hook's state isn't known.
    pub fn original(&self) -> F {
        // Compile-time assert that F is pointer-sized (function pointers are on
        // every target this library supports). If someone parameterizes
        // TypedHook<SomeStruct>, this fails to build with a clear message
        // instead of silently miscopying bytes.
        Self::assert_f_is_pointer_sized();

        let tramp = self.trampoline.load(Ordering::Acquire);
        // A successful `uninstall` nulls the cache, and a null fn pointer is UB
        // to even construct, so this must be checked before the transmute.
        assert!(
            !tramp.is_null(),
            "hookworm: TypedHook::original() called after uninstall"
        );
        // Safety: `F` is pointer-sized (checked above) and the caller supplied
        // a matching function pointer type at install time. transmute_copy
        // only copies min(size_of::<F>, size_of::<*const u8>) bytes, which the
        // assert above proves is the full value.
        unsafe { std::mem::transmute_copy::<*mut u8, F>(&tramp) }
    }

    /// See [`InlineHook::enable`].
    ///
    /// # Safety
    /// Taking `&self` (backed by an internal `Mutex`) is what makes this
    /// callable through a shared reference, such as the `&'static Self`
    /// [`Self::install_into`] returns — see the `Send`/`Sync` note above
    /// `TypedHook` for what the `Mutex` does and does not cover. The caller
    /// must still serialize hook operations and ensure no thread is currently
    /// executing inside the target function, exactly as required by
    /// [`InlineHook`]'s "Threading" docs.
    ///
    /// # Deadlocks
    /// hookworm changes page permissions (`VirtualProtect`, `mprotect`) while holding
    /// its internal locks, here and in [`Self::disable`], [`Self::uninstall`] and the
    /// `install_into` functions. If the target is one of those functions or something
    /// they call, the detour runs with the locks held. It may call [`Self::original`],
    /// but it hangs if it calls [`Self::is_active`], [`Self::is_installed`] or
    /// [`Self::as_inner`] on this hook, or installs, enables, disables or uninstalls
    /// any hook.
    ///
    /// # Errors
    /// [`HookError::LockPoisoned`] if a prior panic left the internal lock
    /// poisoned, in addition to the errors [`InlineHook::enable`] returns.
    pub unsafe fn enable(&self) -> Result<()> {
        let mut inner = self.inner.lock().map_err(|_| HookError::LockPoisoned {
            context: "TypedHook",
        })?;
        inner.enable()
    }

    /// See [`InlineHook::disable`].
    ///
    /// # Safety
    /// Same contract as [`Self::enable`].
    ///
    /// # Errors
    /// Same as [`Self::enable`], plus the errors [`InlineHook::disable`] returns.
    pub unsafe fn disable(&self) -> Result<()> {
        let mut inner = self.inner.lock().map_err(|_| HookError::LockPoisoned {
            context: "TypedHook",
        })?;
        inner.disable()
    }

    /// See [`InlineHook::uninstall`].
    ///
    /// # Safety
    /// Same contract as [`Self::enable`], plus: this frees the trampoline
    /// mapping. If another thread is concurrently executing through the
    /// function pointer [`Self::original`] returned, freeing it out from under
    /// that call is a use-after-free of executable memory. The caller must
    /// ensure no such call is in flight anywhere, and that no copy of that
    /// pointer is called afterwards.
    ///
    /// # Errors
    /// Same as [`Self::enable`], plus the errors [`InlineHook::uninstall`] returns.
    pub unsafe fn uninstall(&self) -> Result<()> {
        let mut inner = self.inner.lock().map_err(|_| HookError::LockPoisoned {
            context: "TypedHook",
        })?;
        let result = inner.uninstall();
        // Re-sync from `inner` rather than unconditionally nulling: `uninstall`
        // only clears its own trampoline_address once the prologue restore
        // actually succeeds (see InlineHook::uninstall), so mirroring its
        // post-call value preserves that same still-valid-on-failure behavior.
        self.trampoline
            .store(inner.trampoline() as *mut u8, Ordering::Release);
        result
    }

    /// Whether the hook's target patch is still installed.
    ///
    /// # Errors
    /// [`HookError::LockPoisoned`] if a prior panic left the internal lock poisoned.
    pub fn is_installed(&self) -> Result<bool> {
        let inner = self.inner.lock().map_err(|_| HookError::LockPoisoned {
            context: "TypedHook",
        })?;
        Ok(inner.is_installed())
    }

    /// Whether the target is currently routed to the detour (as opposed to the
    /// trampoline, after a [`Self::disable`]).
    ///
    /// # Errors
    /// [`HookError::LockPoisoned`] if a prior panic left the internal lock poisoned.
    pub fn is_active(&self) -> Result<bool> {
        let inner = self.inner.lock().map_err(|_| HookError::LockPoisoned {
            context: "TypedHook",
        })?;
        Ok(inner.is_active())
    }

    /// The name this hook was installed under (see [`InlineHook::install_at`]).
    pub fn function_name(&self) -> &str {
        &self.name
    }

    /// Escape hatch: access the underlying untyped [`InlineHook`].
    ///
    /// Returns a lock guard rather than a plain reference, since the
    /// lifecycle methods above need `&self` to be reachable through a shared
    /// static. Don't call [`Self::enable`], [`Self::disable`],
    /// [`Self::uninstall`], [`Self::is_installed`], or [`Self::is_active`] while
    /// the guard is alive — `std::sync::Mutex` is not reentrant and doing so
    /// deadlocks.
    ///
    /// Unlike the lifecycle and query methods, this recovers from a poisoned
    /// lock instead of failing: it hands out read access to whatever
    /// bookkeeping state exists rather than refusing outright, which is the
    /// appropriate behavior for a diagnostic escape hatch — the caller who
    /// reaches for `as_inner()` has already opted into inspecting internals
    /// directly and can judge the data for themselves.
    ///
    /// Note that panicking while *this* guard is held poisons the lock —
    /// permanently, since there is no public way to clear it. From that point
    /// on [`Self::enable`], [`Self::disable`], [`Self::uninstall`],
    /// [`Self::is_installed`], and [`Self::is_active`] will all refuse with
    /// [`HookError::LockPoisoned`] for the rest of the hook's life; only
    /// dropping it (which restores the target directly, bypassing the lock)
    /// recovers.
    ///
    /// Access is read-only:
    ///
    /// ```no_run
    /// # use hookworm::hook::TypedHook;
    /// fn installed(hook: &TypedHook<extern "C" fn()>) -> bool {
    ///     hook.as_inner().is_installed()
    /// }
    /// ```
    ///
    /// [`InlineHook`]'s `&mut self` lifecycle methods are safe to call, so mutable
    /// access here would let safe code skip the `unsafe` contract on this type's
    /// own lifecycle methods:
    ///
    /// ```compile_fail,E0596
    /// # use hookworm::hook::TypedHook;
    /// fn sneak_uninstall(hook: &TypedHook<extern "C" fn()>) {
    ///     let _ = hook.as_inner().uninstall();
    /// }
    /// ```
    pub fn as_inner(&self) -> impl Deref<Target = InlineHook> + fmt::Debug + '_ {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod drop_tests {
    use super::*;

    // Probe whether every page in [addr, addr + len) is currently mapped. mincore walks
    // the VMAs and returns ENOMEM if any page in the range is unmapped, without touching
    // the pages — a UB-free "is this still mapped?" check.
    fn is_mapped(addr: *const u8, len: usize) -> bool {
        let mut residency = vec![0u8; len.div_ceil(4096)];
        let ret = unsafe { libc::mincore(addr as *mut _, len, residency.as_mut_ptr().cast()) };
        ret == 0
    }

    fn map_page() -> (*mut u8, usize) {
        let len = 4096;
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        assert_ne!(p, libc::MAP_FAILED, "mmap failed");
        (p as *mut u8, len)
    }

    const UNMAPPABLE_TARGET: *mut u8 = os::NEVER_MAPPED as *mut u8;

    // If `uninstall()` fails to restore the original prologue during `Drop`, the target
    // still holds a JMP into the trampoline. `Drop` must leak the trampoline rather than
    // free it — freeing it would leave the target jumping into unmapped memory and crash
    // on the next call. We force the restore to fail by pointing `target_address` at
    // UNMAPPABLE_TARGET, so the restoring `mprotect` fails with ENOMEM and `installed`
    // stays true.
    #[test]
    fn drop_leaks_trampoline_when_restore_fails() {
        // A live trampoline mapping we can probe after Drop.
        let (tramp, tramp_len) = map_page();

        {
            let hook = InlineHook {
                function_name: "regression".to_string(),
                installed: true,
                active: false, // skip disable() so uninstall() goes straight to the restore
                range_reserved: false, // this test never calls reserve_range
                patch_offset: 0,
                overwrite_size: 14,
                target_address: UNMAPPABLE_TARGET,
                detour_address: std::ptr::null(),
                trampoline_address: tramp,
                trampoline_size: tramp_len,
            };
            drop(hook);
        }

        assert!(
            is_mapped(tramp, tramp_len),
            "trampoline was freed despite the target still pointing into it"
        );

        // Reclaim the intentionally-leaked mapping so the test process stays clean.
        unsafe { libc::munmap(tramp.cast(), tramp_len) };
    }
}

#[cfg(test)]
mod code_range_tests {
    use super::*;

    // Each rejected pointer/length maps to a distinct, matchable CodeRangeError kind —
    // the whole reason it's a nested enum rather than an opaque string.
    #[test]
    fn validate_code_ptr_reports_matchable_kinds() {
        let cases: [(*const u8, usize, CodeRangeError); 4] = [
            (std::ptr::null(), 8, CodeRangeError::Null),
            (0x1000 as *const u8, 0, CodeRangeError::ZeroLength),
            (usize::MAX as *const u8, 8, CodeRangeError::AddressOverflow),
            (
                0x1000 as *const u8,
                (isize::MAX as usize) + 1,
                CodeRangeError::LengthExceedsIsizeMax,
            ),
        ];

        for (ptr, len, expected) in cases {
            match validate_code_ptr(ptr, len) {
                Err(HookError::InvalidCodeRange { kind, .. }) => assert_eq!(kind, expected),
                other => panic!("expected InvalidCodeRange({expected:?}), got {other:?}"),
            }
        }
    }
}

#[cfg(test)]
mod write_code_concurrency_tests {
    use super::*;

    // Two offsets into one allocation stand in for two targets that happen to share
    // a page, which WRITE_CODE_LOCK must keep safe under concurrent writes.
    #[test]
    fn concurrent_write_code_on_shared_page_does_not_race() {
        let page = os::alloc_executable(&[0u8; 64]).expect("failed to allocate executable page");
        // Plain integers to cross the thread boundary — *mut u8 isn't Send/Sync, but both
        // offsets are known to lie in the same page for the whole test, so racing writes
        // through them from other threads is exactly the scenario under test.
        let dest_a = page as usize;
        let dest_b = page as usize + 32;

        let pattern_a = [0xAAu8; 16];
        let pattern_b = [0xBBu8; 16];

        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..2000 {
                        write_code(dest_a as *mut u8, &pattern_a).expect("write_code on A failed");
                    }
                });
                scope.spawn(|| {
                    for _ in 0..2000 {
                        write_code(dest_b as *mut u8, &pattern_b).expect("write_code on B failed");
                    }
                });
            }
        });

        unsafe {
            os::free_executable(page, 64).expect("failed to free executable page");
        }
    }

    // WRITE_CODE_LOCK is a process-wide static, so leaving it poisoned would strand
    // every other test in this binary that calls write_code (the test above
    // included) — hence the explicit clear_poison() at the end. This is also why
    // tests run one at a time (RUST_TEST_THREADS in .cargo/config.toml): a
    // concurrently-running test could observe the lock poisoned during the brief
    // window before it's cleared.
    #[test]
    fn write_code_refuses_a_poisoned_lock() {
        let poisoned = std::panic::catch_unwind(|| {
            let _guard = WRITE_CODE_LOCK.lock().unwrap();
            panic!("intentional poison for write_code_refuses_a_poisoned_lock");
        });
        assert!(poisoned.is_err(), "closure should have panicked");
        assert!(WRITE_CODE_LOCK.is_poisoned());

        let page = os::alloc_executable(&[0u8; 64]).expect("failed to allocate executable page");
        let result = write_code(page, &[0xAAu8; 4]);
        assert!(
            matches!(
                result,
                Err(HookError::LockPoisoned {
                    context: "write_code"
                })
            ),
            "expected LockPoisoned, got {result:?}"
        );

        WRITE_CODE_LOCK.clear_poison();
        write_code(page, &[0xBBu8; 4]).expect("write_code should succeed once the lock is cleared");

        unsafe {
            os::free_executable(page, 64).expect("failed to free executable page");
        }
    }
}

#[cfg(test)]
mod hook_registry_tests {
    use super::*;

    // HOOK_REGISTRY is a process-wide static shared by every test in this binary, so
    // each test below releases everything it reserves (mirroring WRITE_CODE_LOCK's
    // discipline) and reserves addresses no other test uses.

    #[test]
    fn reserve_range_rejects_overlap_but_not_adjacency() {
        reserve_range(0x1000, 0x0E).expect("first reservation should succeed");

        // Second range starts inside the first.
        let err = reserve_range(0x1005, 0x10).unwrap_err();
        assert!(
            matches!(
                err,
                HookError::OverlappingHook {
                    address: 0x1005,
                    len: 0x10,
                    conflict_address: 0x1000,
                    conflict_len: 0x0E,
                }
            ),
            "expected OverlappingHook with the first range's fields, got {err:?}"
        );

        // Second range fully contains the first.
        let err = reserve_range(0x0FF0, 0x30).unwrap_err();
        assert!(
            matches!(err, HookError::OverlappingHook { .. }),
            "expected OverlappingHook, got {err:?}"
        );

        // Half-open boundary: a range starting exactly where the first ends doesn't
        // overlap it.
        reserve_range(0x100E, 0x0E).expect("adjacent, non-overlapping range should succeed");

        release_range(0x1000);
        release_range(0x100E);
    }

    #[test]
    fn release_range_is_a_no_op_when_nothing_is_reserved() {
        // Nothing reserved at this address in this test — must not panic or affect
        // other entries.
        release_range(0x2000);
    }

    #[test]
    fn reserve_range_succeeds_again_after_release() {
        reserve_range(0x3000, 0x0E).expect("first reservation should succeed");
        release_range(0x3000);
        reserve_range(0x3000, 0x0E).expect("range should be reservable again after release");
        release_range(0x3000);
    }

    // Mirrors write_code_refuses_a_poisoned_lock: the registry lock is a process-wide
    // static, so leaving it poisoned would strand every other test that touches it —
    // hence the explicit clear_poison() at the end.
    #[test]
    fn reserve_range_refuses_a_poisoned_lock() {
        let poisoned = std::panic::catch_unwind(|| {
            let _guard = HOOK_REGISTRY.lock().unwrap();
            panic!("intentional poison for reserve_range_refuses_a_poisoned_lock");
        });
        assert!(poisoned.is_err(), "closure should have panicked");
        assert!(HOOK_REGISTRY.is_poisoned());

        let result = reserve_range(0x4000, 0x0E);
        assert!(
            matches!(
                result,
                Err(HookError::LockPoisoned {
                    context: "hook_registry"
                })
            ),
            "expected LockPoisoned, got {result:?}"
        );

        HOOK_REGISTRY.clear_poison();
        reserve_range(0x4000, 0x0E).expect("reserve_range should succeed once the lock is cleared");
        release_range(0x4000);
    }

    #[inline(never)]
    extern "C" fn registry_test_target() -> u64 {
        // Same shape as tests/hook_test.rs's define_target! macro: a chain of
        // plain adds on a black_box-seeded local, long enough to hook and
        // opaque enough that the optimizer can't fold repeated calls.
        let seed: u64 = 0xAB;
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

    extern "C" fn registry_test_detour() -> u64 {
        0
    }

    // Proves install_at/uninstall/Drop are actually wired to the registry (not just
    // that reserve_range/release_range work in isolation): a real install claims the
    // target's address, uninstall releases it, and a hook dropped without uninstall
    // releases it too.
    #[test]
    fn install_uninstall_and_drop_keep_the_registry_in_sync() {
        let is_reserved = |address: usize| {
            HOOK_REGISTRY
                .lock()
                .unwrap()
                .iter()
                .any(|&(a, _)| a == address)
        };

        let target_address = registry_test_target as *const () as usize;
        assert!(
            !is_reserved(target_address),
            "target should not be reserved before install"
        );

        let mut hook = unsafe {
            InlineHook::install_at(
                "registry_test_target",
                registry_test_target as *mut u8,
                registry_test_detour as *const u8,
                None,
            )
        }
        .expect("install should succeed");
        assert!(
            is_reserved(target_address),
            "target should be reserved once installed"
        );

        hook.uninstall().expect("uninstall should succeed");
        assert!(
            !is_reserved(target_address),
            "target should be released after uninstall"
        );

        // Re-install and drop without uninstalling — Drop's fallback cleanup should
        // release the range the same way uninstall() does.
        let hook = unsafe {
            InlineHook::install_at(
                "registry_test_target",
                registry_test_target as *mut u8,
                registry_test_detour as *const u8,
                None,
            )
        }
        .expect("re-install should succeed");
        assert!(is_reserved(target_address));
        drop(hook);
        assert!(
            !is_reserved(target_address),
            "target should be released after Drop"
        );
    }

    // Regression test: release_range is keyed by address alone, so Drop must only
    // release a reservation this hook actually made (tracked via range_reserved) —
    // never infer ownership from `installed` or `target_address` alone. A hook that
    // never reserved anything (e.g. install failed before reserve_range ran, or the
    // reservation belongs to a *different* hook at the same address) must not release
    // an entry it doesn't own when dropped.
    #[test]
    fn drop_does_not_release_a_reservation_it_never_made() {
        let address = 0x5000;
        reserve_range(address, 0x0E).expect("reservation should succeed");

        // A synthetic hook that was never installed and never reserved anything,
        // constructed at the same target_address as the real reservation above.
        let hook = InlineHook {
            function_name: "unrelated".to_string(),
            installed: false,
            active: false,
            range_reserved: false,
            patch_offset: 0,
            overwrite_size: 0x0E,
            target_address: address as *mut u8,
            detour_address: std::ptr::null(),
            trampoline_address: std::ptr::null(),
            trampoline_size: 0,
        };
        drop(hook);

        let still_reserved = HOOK_REGISTRY
            .lock()
            .unwrap()
            .iter()
            .any(|&(a, _)| a == address);
        assert!(
            still_reserved,
            "Drop released a reservation this hook never owned"
        );

        release_range(address);
    }
}
