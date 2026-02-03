use crate::hook::error::HookError;
use core::ffi::{self};
use std::ptr::copy_nonoverlapping;
const JMP_STUB: [u8; 6] = [
    0xFF, 0x25, 0x00, 0x00, 0x00, 0x00, // jmp [rip+0]
         // PTR to function goes here
];

pub fn install_inline_hook(
    install_address: *mut ffi::c_void,
    destination_address: *mut ffi::c_void,
) -> Result<usize, HookError> {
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
    return Ok(5);
}
