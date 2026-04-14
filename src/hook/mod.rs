// @todo replace all println! usage with the log crate — a library should not write to stdout
mod arch;
mod os;
use anyhow::Context;
use std::ptr::copy_nonoverlapping;

pub struct InlineHook {
    function_name: String,
    installed: bool, // Is the original function actively patched
    active: bool, // Is the patch on the original function directing to just resume the function, or into our destination
    overwrite_size: usize,
    target_address: *mut u8, // Where we are actually placing the hook and intercepting control flow
    detour_address: *const u8, // The place the hook will jump to when active
    trampoline_address: *const u8, // Where the replaced bytes of the function are saved + the jump to return to the original code
    trampoline_size: usize,        // Total allocated size of the trampoline (for munmap)
}

impl InlineHook {
    fn new(name: String) -> Self {
        InlineHook {
            function_name: name,
            target_address: std::ptr::null_mut(),
            installed: false,
            detour_address: std::ptr::null(),
            active: false,
            trampoline_address: std::ptr::null(),
            trampoline_size: 0,
            overwrite_size: 0,
        }
    }

    pub fn function_name(&self) -> &str {
        &self.function_name
    }

    pub fn is_installed(&self) -> bool {
        self.installed
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    fn install(
        &mut self,
        target_address: *mut u8,
        detour_address: *const u8,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(!self.installed, "hook is already installed");

        // Prepare the hook: decode instructions, build trampoline, generate JMP bytes.
        // make_writable needs to cover the safety margin that instruction decoding reads past the hook.
        let writable_size = arch::HOOK_SIZE + arch::HOOK_SAFETY_MARGIN;
        let original_flags = unsafe { os::make_writable(target_address, writable_size) }
            .context("failed to make target writable")?;

        let result = arch::prepare_inline_hook(target_address, detour_address)
            .context("arch-specific hook preparation failed")?;

        unsafe { os::restore_permissions(target_address, writable_size, original_flags) }
            .context("failed to restore original permissions")?;

        // Store the trampoline immediately so Drop can free it if write_code fails below.
        self.target_address = target_address;
        self.detour_address = detour_address;
        self.trampoline_address = result.trampoline_address;
        self.trampoline_size = result.trampoline_size;
        self.overwrite_size = result.overwrite_size;

        // Write the JMP stub to the target
        write_code(target_address, &result.hook_bytes)
            .context("failed to write hook bytes to target")?;
        println!("Successfully installed hook");

        self.installed = true;
        self.active = true;
        Ok(())
    }

    pub fn enable(&mut self) -> anyhow::Result<()> {
        anyhow::ensure!(self.installed, "cannot enable a hook that is not installed");
        anyhow::ensure!(!self.active, "hook is already enabled");
        let patch = arch::generate_abs_jmp(self.detour_address);
        write_code(self.target_address, &patch)
            .context("failed to update inline hook for enable")?;
        self.active = true;
        Ok(())
    }

    pub fn disable(&mut self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.installed,
            "cannot disable a hook that is not installed"
        );
        anyhow::ensure!(self.active, "hook is already disabled");
        let patch = arch::generate_abs_jmp(self.trampoline_address);
        write_code(self.target_address, &patch)
            .context("failed to update inline hook for disable")?;
        self.active = false;
        Ok(())
    }

    pub fn uninstall(&mut self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.installed,
            "Cannot uninstall a hook that is not installed"
        );

        // Copy original bytes out of the trampoline before we free it.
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
        write_code(self.target_address, &original_bytes)
            .context("failed to write original bytes back to target")?;

        // The target no longer jumps to the trampoline, so free it.
        unsafe { os::free_executable(self.trampoline_address as *mut u8, self.trampoline_size) }
            .context("failed to free trampoline memory")?;
        self.trampoline_address = std::ptr::null();
        self.trampoline_size = 0;
        self.installed = false;

        Ok(())
    }
}

impl Drop for InlineHook {
    fn drop(&mut self) {
        // Restore original bytes if the hook is still installed, so the target doesn't
        // jump to the trampoline after we free it.
        if self.installed
            && let Err(e) = self.uninstall()
        {
            eprintln!(
                "failed to uninstall hook '{}' during drop: {:?}",
                self.function_name, e
            );
        }

        // Free the trampoline if it wasn't already freed by uninstall (e.g. if the hook
        // was never fully installed but the trampoline was allocated).
        if !self.trampoline_address.is_null() && self.trampoline_size > 0 {
            unsafe {
                if let Err(e) =
                    os::free_executable(self.trampoline_address as *mut u8, self.trampoline_size)
                {
                    eprintln!(
                        "failed to free trampoline for '{}': {:?}",
                        self.function_name, e
                    );
                }
            }
            self.trampoline_address = std::ptr::null();
            self.trampoline_size = 0;
        }
    }
}

/// Write raw bytes to code memory.
/// Ensures the destination is writable before writing, and restores original permissions after.
fn write_code(dest: *mut u8, src: &[u8]) -> anyhow::Result<()> {
    let original_flags = unsafe { os::make_writable(dest, src.len()) }
        .context("failed to make destination writable")?;
    unsafe {
        copy_nonoverlapping(src.as_ptr(), dest, src.len());
    }
    unsafe { os::restore_permissions(dest, src.len(), original_flags) }
        .context("failed to restore original permissions")?;
    Ok(())
}

/// Resolve a symbol name to its address in the current process.
/// @todo support noninline function hooking
pub fn resolve_symbol(func_name: &str) -> anyhow::Result<*mut u8> {
    let func_addr =
        os::resolve_symbol(func_name).context(format!("failed to resolve symbol '{func_name}'"))?;
    println!("Resolved {func_name:} @ {func_addr:?}");
    Ok(func_addr)
}

/// Convenience function that resolves a symbol by name and installs a hook on it.
///
/// # Safety
/// `detour` must point to a valid function with a compatible calling convention.
/// It is never dereferenced during installation — an invalid address will only crash
/// when the hooked function is called.
pub unsafe fn install_inline_hook(
    func_name: &str,
    detour: *const u8,
) -> anyhow::Result<InlineHook> {
    let target = resolve_symbol(func_name)?;
    unsafe { install_inline_hook_at(func_name, target, detour) }
}

/// Install a hook directly at a known address, without symbol resolution.
///
/// # Safety
/// `target` must point to a valid function entry point with enough bytes to fit the
/// hook stub plus the instruction decoding safety margin.
/// `detour` must point to a valid function with a compatible calling convention.
/// It is never dereferenced during installation — an invalid address will only crash
/// when the hooked function is called.
pub unsafe fn install_inline_hook_at(
    name: &str,
    target: *mut u8,
    detour: *const u8,
) -> anyhow::Result<InlineHook> {
    let mut hook = InlineHook::new(name.to_string());
    hook.install(target, detour)
        .context(format!("failed to install hook on {:}", hook.function_name))?;
    Ok(hook)
}
