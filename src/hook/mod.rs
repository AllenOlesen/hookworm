use core::ffi::{self};

mod api;
mod errors;

pub fn install_single_hook(
    func_name: String,
    destination: *mut ffi::c_void,
) -> Result<api::InlineHook, i32> {
    return api::install_single_hook(func_name, destination);
}
