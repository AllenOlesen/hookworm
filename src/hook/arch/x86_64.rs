use crate::hook::{self, error::HookError};
use core::ffi::{self};
use libc::{MAP_ANON, MAP_PRIVATE, PROT_EXEC, PROT_READ, PROT_WRITE, mmap, mprotect};
use std::ptr::copy_nonoverlapping;
use zydis::{Decoder, DecoderMode, Instruction, MachineMode, OperandType, VisibleOperands};

const JMP_STUB: [u8; 6] = [
    0xFF, 0x25, 0x00, 0x00, 0x00, 0x00, // jmp [rip+0]
         // PTR to function goes here
];

// This is how many bytes we read past the install location to ensure we read all of the last instruction
const HOOK_SAFTEY_MARGIN: usize = 0x10;

fn get_original_instructions(
    install_address: *mut ffi::c_void,
    hook_len: usize,
) -> Result<Vec<Instruction<VisibleOperands>>, HookError> {
    // x86_64 instruction size isn't fixed and we could only be partially replacing an instruction
    // We need to decode the instructions and make sure we save off the full instructions that the hook would conflict with
    let decoder = Decoder::new64();
    let mut saved_instructions: Vec<Instruction<VisibleOperands>> = Vec::new();
    let mut offset: usize = 0;
    let bytes = unsafe {
        // Get the bytes that we will replace plus some margin
        std::slice::from_raw_parts(install_address as *mut u8, hook_len + HOOK_SAFTEY_MARGIN)
    };
    // Loop through the instructions until we have passed where the end of our hook will live
    while offset < hook_len {
        // Pick up the instruction here, we should always have instructions availible. If we don't, something has gone wrong
        let instr = match decoder.decode_first::<VisibleOperands>(&bytes[offset..]) {
            Ok(instr) => {
                instr.expect("No instruction found! Safety margin too low or function to small?")
            }
            Err(e) => {
                panic!("Failed to decode at offset {offset:} for {install_address:#?} with {e:?}")
            }
        };
        println!("Instruction found: {instr:}");
        offset += instr.length as usize;
        saved_instructions.push(instr);
    }

    return Err(HookError::ResumeAllocationFailed);
}

pub fn create_return_stub(orig_instr: Vec<Instruction<VisibleOperands>>)
{
    
}

pub fn install_inline_hook(
    install_address: *mut ffi::c_void,
    destination_address: *mut ffi::c_void,
) -> Result<usize, HookError> {
    // Generate the trampoline asm with the target address
    let mut generated_asm = Vec::from(JMP_STUB.clone());

    // Put the pointer value itself into the stub
    generated_asm.extend_from_slice(&(destination_address as usize).to_le_bytes()); // @todo le/be

    // Get all of the original instruction's we need to move for our hook
    let orig_instr = match get_original_instructions(install_address.clone(), generated_asm.len()) {
        Ok(orig_instr) => orig_instr,
        Err(e) => return Err(e),
    };
    
    // Place the original instructions in a new memory segment and fix them up if they're RIP relative

    let install_address = install_address as *mut u8;
    println!("About to write to {install_address:?}");

    // Write the stub
    unsafe {
        copy_nonoverlapping(generated_asm.as_ptr(), install_address, generated_asm.len());
        //            core::arch::asm!(".byte 0xcc");
    }
    return Ok(5);
}
