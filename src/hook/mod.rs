// @todo replace all println! usage with the log crate — a library should not write to stdout
mod arch;
mod os;
use anyhow::Context;

// @todo implement Drop to munmap the resume stub and restore original bytes
// @todo implement enable() to re-activate a disabled hook
pub struct InlineHook {
    function_name: String,
    installed: bool, // Is the original function actively patched
    active: bool, // Is the patch on the original function directing to just resume the function, or into our destination
    overwrite_size: usize,
    intercept_address: *mut u8, // Where we are actually placing the hook and intercepting control flow
    destination_address: *const u8, // The place the intercept will jump to when the hook is active
    resume_address: *const u8, // Where the replaced bytes of the function are saved + the jump to return to the original code
}

impl InlineHook {

    fn new(name: String) -> Self {
        InlineHook {
            function_name: name,
            intercept_address: std::ptr::null_mut(),
            installed: false,
            destination_address: std::ptr::null(),
            active: false,
            resume_address: std::ptr::null(),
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
        install_address: *mut u8,
        destination_address: *const u8,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(!self.installed, "hook is already installed");

        // Find the page boundary because mprotect needs a page aligned address
        // @todo handle hooks that span two pages — if install_address + hook_size crosses a page boundary, protect both pages
        let page_len = os::page_size();
        let page_boundary = (install_address as usize & !(page_len - 1)) as *mut u8;
        println!("calculated page boundary is: {page_boundary:?}");
        // @todo save off original permissions and restore to R|X after the hook write completes
        unsafe { os::set_permissions_rwx(page_boundary) }
            .context("failed to set RWX permissions on target page")?;
        println!("Successfully set permissions to RWX");

        // Call the architecture specific inline hook functionality
        let result = arch::install_inline_hook(install_address, destination_address)
            .context("arch-specific hook installation failed")?;
        println!("Successfully installed hook");

        // Update the struct to show the installed & active status
        self.installed = true;
        self.active = true;
        self.intercept_address = install_address;
        self.destination_address = destination_address;
        self.resume_address = result.resume_address;
        self.overwrite_size = result.overwrite_size;
        Ok(())
    }

    pub fn disable(&mut self) -> anyhow::Result<()> {
        anyhow::ensure!(self.installed, "cannot disable a hook that is not installed");
        anyhow::ensure!(self.active, "hook is already disabled");
        arch::update_inline_hook(self.intercept_address, self.resume_address)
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
    destination: *const u8,
) -> anyhow::Result<InlineHook> {
    let func_addr = resolve_symbol(func_name)?;
    install_inline_hook_at(func_name, func_addr, destination)
}

/// Install a hook directly at a known address, without symbol resolution.
pub fn install_inline_hook_at(
    name: &str,
    target: *mut u8,
    destination: *const u8,
) -> anyhow::Result<InlineHook> {
    let mut hook = InlineHook::new(name.to_string());
    hook.install(target, destination)
        .context(format!("failed to install hook on {:}", hook.function_name))?;
    Ok(hook)
}
