use core::ffi;
use errno::{Errno, errno, set_errno};
use libc::{PROT_EXEC, PROT_READ, PROT_WRITE};

// core::arch::global_asm!()

pub fn install_all_hooks(func_name: &[u8; 8]) -> i32 {
    unsafe {
        let lib = libloading::os::unix::Library::this();
        let func_to_hook: libloading::os::unix::Symbol<unsafe extern "C" fn()> =
            lib.get(func_name).expect("Failed to find symbol");
        let func_ptr = func_to_hook.clone().as_raw_ptr();
        println!(
            "Resolved function {:?} @ {:p}",
            str::from_utf8(func_name).expect("Invalid UTF-8"),
            func_ptr
        );
        let page_boundary = func_ptr.addr() & !(4096 - 1);
        func_to_hook();
        let page_boundary = page_boundary as *mut ffi::c_void;
        let ret = libc::mprotect(page_boundary, 4096, PROT_EXEC | PROT_WRITE | PROT_READ);
        if ret == -1 {
            let e = errno();
            set_errno(e);
            println!("failed to mprotect! {}", e.0);
        }

        let func_name = b"rust_hook\x00";
        let func: libloading::os::unix::Symbol<unsafe extern "C" fn()> =
            lib.get(func_name).expect("Failed to find symbol");
        let func_ptr = func.clone().as_raw_ptr();
        println!(
            "Resolved function {:?} @ {:p}",
            str::from_utf8(func_name).expect("Invalid UTF-8"),
            func_ptr
        );

        // write the absolute jmp
        let mut hook: Vec<u8> = Vec::new();
        hook.extend_from_slice(&[10u8, 42u8]);
        let c_ptr = hook.as_mut_ptr() as *mut ffi::c_void;
        libc::memcpy(func_to_hook.clone().as_raw_ptr(), c_ptr, hook.len());
    }

    return 0;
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
    return install_all_hooks(b"hook_me\x00");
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
