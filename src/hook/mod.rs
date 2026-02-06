mod arch;
mod error;
use core::ffi::{self};
use errno::errno;
pub use error::*;
use libc::{PROT_EXEC, PROT_READ, PROT_WRITE};
use std::ptr::{NonNull, copy_nonoverlapping, null};
//use std::{fs::set_permissions, slice};
//num::Wrapping
const PAGE_LEN: usize = 4096;

pub struct InlineHook {
    pub function_name: String,
    pub installed: bool, // Is the original function actively patched
    pub active: bool, // Is the patch on the original function directing to just resume the function, or into our destination
    overwrite_size: usize,
    intercept_address: *mut ffi::c_void, // Where we are actually placing the hook and intercepting control flow
    destination_address: *const ffi::c_void, // The place the intercept will jump to when the hook is active
    resume_address: *mut ffi::c_void, // Where the replaced bytes of the function are saved + the jump to return to the original code
}

impl InlineHook {
    pub fn install(
        &mut self,
        install_address: *mut ffi::c_void,
        destination_address: *const ffi::c_void,
    ) -> Result<(), HookError> {
        // Find the page boundary because mprotect needs a page aligned address
        let addr = install_address as usize;
        let page_boundary = (addr & !(PAGE_LEN - 1)) as *mut ffi::c_void;
        println!("calculated page boundary is: {page_boundary:?}");
        // @todo save off and restore perms
        set_permissions(page_boundary, PROT_READ | PROT_EXEC | PROT_WRITE);
        println!("Successfully set permissions to RWX");

        // Call the architecture specific inline hook functionality
        //self.intercept_address = install_address;
        //self.destination_address = destination_address;
        let result =
            match arch::install_inline_hook(install_address.clone(), destination_address.clone()) {
                Ok(result) => {
                    println!("Successfully installed hook");
                    result
                }
                Err(e) => {
                    println!("Failed to install hook {e:?}");
                    return Err(e);
                }
            };

        // Update the struct to show the installed & active status
        self.installed = true;
        self.active = true;
        self.intercept_address = install_address;
        self.destination_address = destination_address;
        self.resume_address = result.0;
        self.overwrite_size = result.1;
        return Ok(());
    }

    pub fn disable(&mut self) -> Result<(), HookError> {
        match arch::update_inline_hook(self.intercept_address, self.resume_address) {
            Ok(result) => {
                println!("Installed hook of size: {result:}");
                Ok(())
            }
            Err(e) => {
                println!("Failed to install hook {e:?}");
                return Err(e);
            }
        }
    }
}

pub fn set_permissions(address: *mut ffi::c_void, flags: i32) {
    let return_value = unsafe { libc::mprotect(address, PAGE_LEN, flags) };
    if return_value != 0 {
        println!("Failed to mprotect: {return_value:} errno: {:}", errno().0);
        panic!("Failed to mprotect: {return_value:} errno: {:}", errno().0);
    }
}

pub fn install_inline_hook(
    func_name: String,
    destination: *const ffi::c_void,
) -> Result<InlineHook, i32> {
    // We can create this struct that we will update as we progress through each stage
    let mut this_hook = InlineHook {
        function_name: func_name,
        intercept_address: std::ptr::null_mut(),
        installed: false,
        destination_address: std::ptr::null_mut(),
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
        .expect("Failed to generate CString for {func_name:}");
    let c_string_name = c_string_name.as_bytes_with_nul();

    let func_addr = unsafe {
        // Note that the signature doesn't actually matter since we will never be calling this function in reality, it's just immedaitely converted into a raw ptr
        let func_to_hook: libloading::os::unix::Symbol<unsafe extern "C" fn()> =
            lib.get(c_string_name).expect("Failed to find symbol");
        func_to_hook.as_raw_ptr()
    };

    println!("Found {:} @ {func_addr:?}", this_hook.function_name);

    // Next, set the permissions as required
    this_hook.install(func_addr, destination);
    return Ok(this_hook);
}

// #[cfg(test)]
// mod tests {
//     use super::*;

//     #[test]
//     fn it_works() {
//         let result = add(2, 2);
//         assert_eq!(result, 4);
//     }
// }
