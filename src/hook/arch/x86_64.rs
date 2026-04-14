use crate::hook::os;
use crate::hook::validate_code_ptr;
use anyhow::Context;
use std::slice;
use zydis::{Decoder, Instruction, VisibleOperands};

pub struct HookPrepareResult {
    pub trampoline_address: *const u8,
    pub overwrite_size: usize,
    pub trampoline_size: usize,
    pub hook_bytes: Vec<u8>,
}

const JMP_STUB: [u8; 6] = [
    0xFF, 0x25, 0x00, 0x00, 0x00, 0x00, // jmp [rip+0]
         // PTR to function goes here
];

// Total size of the JMP stub: 6 byte opcode + 8 byte absolute address
pub const HOOK_SIZE: usize = JMP_STUB.len() + std::mem::size_of::<usize>();

// This is how many bytes we read past the install location to ensure we read all of the last instruction
pub const HOOK_SAFETY_MARGIN: usize = 0x10;

fn get_original_instructions(
    target_address: *const u8,
    hook_len: usize,
) -> anyhow::Result<(Vec<Instruction<VisibleOperands>>, usize)> {
    // x86_64 instruction size isn't fixed and we could only be partially replacing an instruction
    // We need to decode the instructions and make sure we save off the full instructions that the hook would conflict with
    let decoder = Decoder::new64();
    let mut saved_instructions: Vec<Instruction<VisibleOperands>> = Vec::new();
    let mut offset: usize = 0;
    let read_len = hook_len + HOOK_SAFETY_MARGIN;
    validate_code_ptr(target_address, read_len)
        .context("target address is invalid for instruction decoding")?;
    let bytes = unsafe {
        // Get the bytes that we will replace plus some margin
        std::slice::from_raw_parts(target_address, read_len)
    };
    // Loop through the instructions until we have passed where the end of our hook will live
    while offset < hook_len {
        let instr = decoder
            .decode_first::<VisibleOperands>(&bytes[offset..])
            .map_err(|e| {
                anyhow::anyhow!(
                    "failed to decode at offset {offset} for {target_address:#?}: {e:?}"
                )
            })?
            .context("no instruction found: safety margin too low or function too small")?;
        println!("Instruction found: {instr:}");
        offset += instr.length as usize;
        saved_instructions.push(instr);
    }

    println!("Offset to jump back to: {offset:}");
    Ok((saved_instructions, offset))
}

fn generate_trampoline(
    target_address: *const u8,
    instructions: Vec<Instruction<VisibleOperands>>,
    offset: usize,
) -> anyhow::Result<(*const u8, usize, usize)> {
    // Verify none of the displaced instructions use RIP-relative addressing
    for instr in &instructions {
        anyhow::ensure!(
            !instr
                .attributes
                .contains(zydis::InstructionAttributes::IS_RELATIVE),
            "instruction '{instr}' uses RIP-relative addressing which cannot be relocated"
        );
    }

    // Create a u8 vector from the original bytes that we can append the jmp back to
    validate_code_ptr(target_address, offset)
        .context("target address is invalid for trampoline copy")?;
    let src = unsafe { slice::from_raw_parts(target_address, offset) };
    let mut src = src.to_vec();

    // Append the jump back to the original function (past the hook)
    src.append(&mut generate_abs_jmp(
        (target_address as usize + offset) as *const u8,
    ));

    // Allocate executable memory for the trampoline and copy the bytes into it
    let trampoline_size = src.len();
    let trampoline_ptr = os::alloc_executable(&src)
        .context("failed to allocate executable memory for trampoline")?;

    Ok((trampoline_ptr, offset, trampoline_size))
}

pub fn generate_abs_jmp(destination_address: *const u8) -> Vec<u8> {
    // Generate the trampoline asm with the target address
    let mut generated_asm = Vec::from(JMP_STUB);

    // Put the pointer value itself into the stub
    generated_asm.extend_from_slice(&(destination_address as usize).to_le_bytes());

    generated_asm
}

/// Prepare an inline hook: decode the target's instructions, build a trampoline,
/// and generate the JMP stub bytes. Does not write anything to the target.
pub fn prepare_inline_hook(
    target_address: *const u8,
    detour_address: *const u8,
) -> anyhow::Result<HookPrepareResult> {
    let hook_bytes = generate_abs_jmp(detour_address);

    // Get all of the original instructions we need to move to make room for our hook
    let (orig_instructions, offset) = get_original_instructions(target_address, hook_bytes.len())
        .context("failed to get original instructions")?;

    // Place the original instructions in a new memory segment and fix them up if they're RIP relative
    let (trampoline_address, overwrite_size, trampoline_size) =
        generate_trampoline(target_address, orig_instructions, offset)
            .context("failed to create trampoline")?;

    println!("Trampoline placed @ {trampoline_address:#?} with size {overwrite_size:#}");

    Ok(HookPrepareResult {
        trampoline_address,
        overwrite_size,
        trampoline_size,
        hook_bytes,
    })
}
