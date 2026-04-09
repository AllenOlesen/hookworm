use core::ffi::{self};
pub mod hook;

#[unsafe(no_mangle)]
pub extern "C" fn rust_hook() {
    println!("In hooked Rust func!!");
    return;
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn disable_hook_from_c(
    hook: *mut hook::InlineHook,
) -> *const hook::InlineHook {
    assert!(!hook.is_null());
    // Keep it all in an unsafe block without transferring the object so we can just return the same pointer to the caller
    unsafe {
        println!("Disabling hook: {:}", (*hook).function_name);

        match (*hook).disable() {
            Ok(_) => {
                println!("Successfully disabled hook {:}", (*hook).function_name);
                hook
            }
            Err(e) => {
                println!("Failed to disable hook: {e:#}");
                std::ptr::null_mut()
            }
        }
    }
}

// Entry point to install the hooks when loaded via dlopen or some other dynamic loader
#[unsafe(no_mangle)]
pub extern "C" fn install_hooks_from_c() -> *const hook::InlineHook {
    println!("In Rust, installing hooks");
    let func_name = String::from("hook_me");
    let install_hook_result = hook::install_inline_hook(func_name, rust_hook as *const ffi::c_void);

    match install_hook_result {
        Ok(hook) => {
            println!(
                "Successfully installed hook on function {:}",
                hook.function_name
            );
            let object = Box::new(hook);
            Box::into_raw(object)
        }
        Err(e) => {
            println!("Failed to install hook: {e:#}");
            std::ptr::null_mut()
        }
    }
}
