use core::ffi::{self};
use errno::errno;
use libc::{PROT_EXEC, PROT_READ, PROT_WRITE};
use std::ptr::{NonNull, copy_nonoverlapping, null};
//use std::{fs::set_permissions, slice};
//num::Wrapping
const PAGE_LEN: usize = 4096;
const JMP_STUB: [u8; 9] = [
    0x48, 0x8B, 0x05, 0x02, 0x00, 0x00, 0x00, // mov rax, [rip+0]
    0xFF, 0xE0, // jmp rax
          // 8 byte PTR goes here
];

pub struct InlineHook {
    function_name: String,
    installed: bool, // Is the original function actively patched
    active: bool, // Is the patch on the original function directing to just resume the function, or into our destination
    overwrite_size: u64,
    intercept_address: *mut ffi::c_void, // Where we are actually placing the hook and intercepting control flow
    destination_address: *mut ffi::c_void, // The place the intercept will jump to when the hook is active
    resume_address: *mut ffi::c_void, // Where the replaced bytes of the function are saved + the jump to return to the original code
}

impl InlineHook {
    // Find the page boundary because mprotect needs a page aligned address
    fn install_hook(
        &mut self,
        install_address: *mut ffi::c_void,
        destination_address: *mut ffi::c_void,
    ) {
        let addr = install_address as usize;
        let page_boundary = (addr & !(PAGE_LEN - 1)) as *mut ffi::c_void;
        println!("calculated page boundary is: {page_boundary:?}");
        // @todo save off and restore perms
        set_permissions(page_boundary, PROT_READ | PROT_EXEC | PROT_WRITE);
        println!("Successfully set permissions to RWX");

        // Generate the trampoline asm with the target address
        let mut generated_asm = Vec::from(JMP_STUB.clone());
        println!("Stub: {generated_asm:#X?}");
        // Write the pointer value itself into the stub
        generated_asm.extend_from_slice(&(destination_address as usize).to_le_bytes());
        println!("Stub: {generated_asm:#X?}");
        let install_address = install_address as *mut u8;
        println!("About to write to {install_address:?}");

        // Write the stub
        unsafe {
            copy_nonoverlapping(generated_asm.as_ptr(), install_address, generated_asm.len());
            //            core::arch::asm!(".byte 0xcc");
        }

        return;
    }
}

pub fn set_permissions(address: *mut ffi::c_void, flags: i32) {
    let return_value = unsafe { libc::mprotect(address, PAGE_LEN, flags) };
    if return_value != 0 {
        println!("Failed to mprotect: {return_value:} errno: {:}", errno().0);
        panic!("Failed to mprotect: {return_value:} errno: {:}", errno().0);
    }
}

pub fn install_single_hook(func_name: String) -> Result<InlineHook, i32> {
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
    this_hook.install_hook(func_addr, rust_hook as *mut ffi::c_void);
    return Err(-1);
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_hook() {
    println!("In hooked Rust func!!");
    return;
}

// Entry point to install the hooks when loaded via dlopen or some other dynamic loader
#[unsafe(no_mangle)]
pub extern "C" fn install_hooks_from_c() -> ffi::c_int {
    println!("In Rust, installing hooks");
    let func_name = String::from("hook_me");
    let install_hook_result = install_single_hook(func_name);

    let mut single_hook = match install_hook_result {
        Ok(hook) => hook,
        Err(e) => return e,
    };
    return 0;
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
