// @todo replace all println! usage with the log crate — a library should not write to stdout
mod arch;
mod os;
use anyhow::Context;

// @todo implement Drop to munmap the resume stub and restore original bytes
pub struct InlineHook {
    function_name: String,
    installed: bool, // Is the original function actively patched
    active: bool, // Is the patch on the original function directing to just resume the function, or into our destination
    overwrite_size: usize,
    target_address: *mut u8, // Where we are actually placing the hook and intercepting control flow
    detour_address: *const u8, // The place the hook will jump to when active
    trampoline_address: *const u8, // Where the replaced bytes of the function are saved + the jump to return to the original code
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

    pub fn install(
        &mut self,
        target_address: *mut u8,
        detour_address: *const u8,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(!self.installed, "hook is already installed");

        // Find the page boundary because mprotect needs a page aligned address
        // @todo handle hooks that span two pages — if target_address + hook_size crosses a page boundary, protect both pages
        let page_len = os::page_size();
        let page_boundary = (target_address as usize & !(page_len - 1)) as *mut u8;
        println!("calculated page boundary is: {page_boundary:?}");
        // @todo save off original permissions and restore to R|X after the hook write completes
        unsafe { os::set_permissions_rwx(page_boundary) }
            .context("failed to set RWX permissions on target page")?;
        println!("Successfully set permissions to RWX");

        // Call the architecture specific inline hook functionality
        let result = arch::install_inline_hook(target_address, detour_address)
            .context("arch-specific hook installation failed")?;
        println!("Successfully installed hook");

        // Update the struct to show the installed & active status
        self.installed = true;
        self.active = true;
        self.target_address = target_address;
        self.detour_address = detour_address;
        self.trampoline_address = result.trampoline_address;
        self.overwrite_size = result.overwrite_size;
        Ok(())
    }

    pub fn enable(&mut self) -> anyhow::Result<()> {
        anyhow::ensure!(self.installed, "cannot enable a hook that is not installed");
        anyhow::ensure!(!self.active, "hook is already enabled");
        arch::update_inline_hook(self.target_address, self.detour_address)
            .context("failed to update inline hook for enable")?;
        self.active = true;
        Ok(())
    }

    pub fn disable(&mut self) -> anyhow::Result<()> {
        anyhow::ensure!(self.installed, "cannot disable a hook that is not installed");
        anyhow::ensure!(self.active, "hook is already disabled");
        arch::update_inline_hook(self.target_address, self.trampoline_address)
            .context("failed to update inline hook for disable")?;
        self.active = false;
        Ok(())
    }
}


/// Resolve a symbol name to its address in the current process.
/// @todo support noninline function hooking
pub fn resolve_symbol(func_name: &str) -> anyhow::Result<*mut u8> {
    let func_addr = os::resolve_symbol(func_name)
        .context(format!("failed to resolve symbol '{func_name}'"))?;
    println!("Resolved {func_name:} @ {func_addr:?}");
    Ok(func_addr)
}

/// Convenience function that resolves a symbol by name and installs a hook on it.
pub fn install_inline_hook(
    func_name: &str,
    detour: *const u8,
) -> anyhow::Result<InlineHook> {
    let target = resolve_symbol(func_name)?;
    install_inline_hook_at(func_name, target, detour)
}

/// Install a hook directly at a known address, without symbol resolution.
pub fn install_inline_hook_at(
    name: &str,
    target: *mut u8,
    detour: *const u8,
) -> anyhow::Result<InlineHook> {
    let mut hook = InlineHook::new(name.to_string());
    hook.install(target, detour)
        .context(format!("failed to install hook on {:}", hook.function_name))?;
    Ok(hook)
}
