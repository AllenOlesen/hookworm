use core::ffi::{self};
pub mod hook;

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
    let install_hook_result = hook::install_inline_hook(func_name, rust_hook as *const ffi::c_void);

    let mut single_hook = match install_hook_result {
        Ok(hook) => hook,
        Err(e) => return e,
    };
    return 0;
}
