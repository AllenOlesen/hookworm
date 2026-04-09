// @todo replace all println! usage with the log crate — a library should not write to stdout
mod arch;
use anyhow::{Context, anyhow};
use errno::errno;
use libc::{PROT_EXEC, PROT_READ, PROT_WRITE};
const PAGE_LEN: usize = 4096;

pub struct InlineHook {
    pub function_name: String,
    pub installed: bool, // Is the original function actively patched
    pub active: bool, // Is the patch on the original function directing to just resume the function, or into our destination
    overwrite_size: usize,
    intercept_address: *mut u8, // Where we are actually placing the hook and intercepting control flow
    destination_address: *const u8, // The place the intercept will jump to when the hook is active
    resume_address: *mut u8, // Where the replaced bytes of the function are saved + the jump to return to the original code
}

impl InlineHook {
    pub fn install(
        &mut self,
        install_address: *mut u8,
        destination_address: *const u8,
    ) -> anyhow::Result<()> {
        // Find the page boundary because mprotect needs a page aligned address
        // @todo handle hooks that span two pages — if install_address + hook_size crosses a page boundary, mprotect both pages
        let addr = install_address as usize;
        let page_boundary = (addr & !(PAGE_LEN - 1)) as *mut u8;
        println!("calculated page boundary is: {page_boundary:?}");
        // @todo save off original permissions and restore to R|X after the hook write completes
        unsafe { set_permissions(page_boundary, PROT_READ | PROT_EXEC | PROT_WRITE) }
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
        self.resume_address = result.0;
        self.overwrite_size = result.1;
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

/// # Safety
/// `address` must be a valid page-aligned pointer.
pub unsafe fn set_permissions(address: *mut u8, flags: i32) -> anyhow::Result<()> {
    let return_value = unsafe { libc::mprotect(address.cast(), PAGE_LEN, flags) };
    if return_value != 0 {
        return Err(anyhow!(
            "mprotect failed with return {return_value}: errno {}",
            errno().0
        ));
    }
    Ok(())
}

pub fn install_inline_hook(
    func_name: String,
    destination: *const u8,
) -> anyhow::Result<InlineHook> {
    // We can create this struct that we will update as we progress through each stage
    let mut this_hook = InlineHook {
        function_name: func_name,
        intercept_address: std::ptr::null_mut(),
        installed: false,
        destination_address: std::ptr::null(),
        active: false,
        resume_address: std::ptr::null_mut(),
        overwrite_size: 0,
    };

    // First, resolve this name to a location
    // @todo support noninline function hooking

    // For now, this means we load the current binary
    // @todo make this a generic load lib function
    let lib = libloading::os::unix::Library::this();

    // Convert the String passed in into a null terminated C compatible representation
    let c_string_name = std::ffi::CString::new(this_hook.function_name.clone())
        .context("failed to create CString from function name")?;
    let c_string_name = c_string_name.as_bytes_with_nul();

    let func_addr = unsafe {
        // Note that the signature doesn't actually matter since we will never be calling this function in reality, it's just immediately converted into a raw ptr
        let func_to_hook: libloading::os::unix::Symbol<unsafe extern "C" fn()> = lib
            .get(c_string_name)
            .context("failed to find symbol")?;
        func_to_hook.as_raw_ptr() as *mut u8
    };

    println!("Found {:} @ {func_addr:?}", this_hook.function_name);

    // Next, set the permissions as required
    this_hook
        .install(func_addr, destination)
        .context(format!("failed to install hook on {:}", this_hook.function_name))?;
    Ok(this_hook)
}
