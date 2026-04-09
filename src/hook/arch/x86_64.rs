use crate::hook::{self, InlineHook, error::HookError};
use core::ffi::{self};
use libc::{
    MAP_ANON, MAP_PRIVATE, MMAP_PAGE_ZERO, PROT_EXEC, PROT_READ, PROT_WRITE, memcpy, memset, mmap,
    mprotect,
};
use std::{ptr::copy_nonoverlapping, slice};
use zydis::{
    Decoder, DecoderMode, Instruction, MachineMode, OperandType, VisibleOperands,
    ffi::EncoderRequest,
};

const JMP_STUB: [u8; 6] = [
    0xFF, 0x25, 0x00, 0x00, 0x00, 0x00, // jmp [rip+0]
         // PTR to function goes here
];

// This is how many bytes we read past the install location to ensure we read all of the last instruction
const HOOK_SAFTEY_MARGIN: usize = 0x10;

fn get_original_instructions(
    install_address: *mut ffi::c_void,
    hook_len: usize,
) -> Result<(Vec<Instruction<VisibleOperands>>, usize), HookError> {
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

    println!("Offset to jump back to: {offset:}");
    return Ok((saved_instructions, offset));
}

pub fn generate_resume_stub(
    install_address: *mut ffi::c_void,
    instructions: Vec<Instruction<VisibleOperands>>,
    offset: usize,
) -> Result<(*mut ffi::c_void, usize), HookError> {
    let need_to_encode: bool = false;
    // Generate a byte array of each fixed up instruction from the passed in vector
    for instr in instructions {
        // @todo fixup RIP-relative addresses
        if instr
            .attributes
            .contains(zydis::InstructionAttributes::IS_RELATIVE)
        {
            println!("Instruction {instr:} contains relative instruction");
            todo!();
        };
        // If we have to re-encode we set the flag here
    }

    // Create a u8 vector from the original bytes that we can append the jmp back to
    let src = unsafe { slice::from_raw_parts(install_address as *const u8, offset) };
    let mut src = src.to_vec();

    // If we didn't alter any instructions dont waste time re-encoding
    // If we have to re-encode, save off all the original instructions we can and only re-encode the required ones
    if need_to_encode {
        // Duplicate the bytes at src and alter only the required bytes so we copy from a vector rather than the actual install address
        todo!()
    }

    // Add the jump
    src.append(&mut generate_abs_jmp((install_address as usize) + offset));

    // Now we can allocate the placeholder for the saved off instructions
    let mmapped_ptr = unsafe {
        mmap(
            std::ptr::null_mut(),
            src.len(),
            PROT_READ | PROT_WRITE | PROT_EXEC,
            MAP_PRIVATE | MAP_ANON,
            -1,
            0,
        )
    };
    if mmapped_ptr == libc::MAP_FAILED {
        println!("failed call to mmap");
        return Err(HookError::ResumeAllocationFailed);
    };

    // Copy over the bytes from our src to the mmapped location
    unsafe {
        // @todo, dont use memset to zero init, create a zero buffer of the same length
        memset(mmapped_ptr, 0, src.len());
        copy_nonoverlapping(src.as_ptr(), mmapped_ptr as *mut u8, src.len())
    };

    return Ok((mmapped_ptr, offset));
}

fn generate_abs_jmp(destination_address: usize) -> Vec<u8> {
    // Generate the trampoline asm with the target address
    let mut generated_asm = Vec::from(JMP_STUB.clone());

    // Put the pointer value itself into the stub
    generated_asm.extend_from_slice(&(destination_address).to_le_bytes());

    return generated_asm; // @todo le/be
}

pub fn install_inline_hook(
    install_address: *mut ffi::c_void,
    destination_address: *const ffi::c_void,
) -> Result<(*mut ffi::c_void, usize), HookError> {
    let generated_asm = generate_abs_jmp(destination_address as usize);

    // Get all of the original instruction's we need to move to make room for our hook
    let (orig_instructions, offset) =
        match get_original_instructions(install_address.clone(), generated_asm.len()) {
            Ok(result_tuple) => result_tuple,
            Err(e) => return Err(e),
        };

    // Place the original instructions in a new memory segment and fix them up if they're RIP relative
    let (resume_address, size) = generate_resume_stub(install_address, orig_instructions, offset)
        .expect("Failed to create resume stub");
    println!("Resume placed @ {resume_address:#?} with size {size:#}");

    let install_address = install_address as *mut u8;
    println!("About to write to {install_address:?}");

    // Write the stub
    unsafe {
        copy_nonoverlapping(generated_asm.as_ptr(), install_address, generated_asm.len());
    }
    return Ok((resume_address, size));
}

pub fn update_inline_hook(
    install_address: *mut ffi::c_void,
    destination_address: *const ffi::c_void,
) -> Result<usize, HookError> {
    // Skip past the JMP stub and just update the address after it
    let offset = JMP_STUB.len();
    let offset = (install_address as usize) + offset;

    let mut addr = Vec::new();
    addr.extend_from_slice(&(destination_address as usize).to_le_bytes());
    unsafe {
        copy_nonoverlapping(addr.as_ptr(), offset as *mut u8, addr.len());
    }
    return Ok(5);
}
