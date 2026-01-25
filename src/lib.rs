use core::ffi;

pub fn install_all_hooks() -> i32 {
    unsafe {
        let lib = libloading::os::unix::Library::this();
        let func: libloading::os::unix::Symbol<unsafe extern "C" fn()> =
            lib.get(b"hook_me\x00").expect("Failed to find symbol");
        func();
    }

    return 0;
}

// Entry point to install the hooks when loaded via dlopen or some other dynamic loader
#[unsafe(no_mangle)]
pub extern "C" fn install_hooks_from_c() -> ffi::c_int {
    println!("In Rust, installing hooks");
    return install_all_hooks();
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
