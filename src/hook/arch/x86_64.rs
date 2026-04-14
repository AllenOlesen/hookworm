use crate::hook::os;
use crate::hook::validate_code_ptr;
use anyhow::Context;
use std::slice;
use zydis::{Decoder, Instruction, Mnemonic, VisibleOperands};

// x86_64 instructions are at most 15 bytes.
const MAX_X86_64_INSTR_LEN: usize = 15;

/// Mnemonics that terminate a basic block and cannot fall through to the next byte.
/// If we hit one of these before covering `hook_len` bytes during prologue decode,
/// the target function is too short to safely hook — continuing would walk into
/// adjacent code (padding, another function) that we'd then silently overwrite with
/// the JMP stub.
///
/// Excludes conditional jumps (execution can still fall through) and INT3 / NOP
/// (often appear mid-function as debugger breaks or alignment padding, not
/// termination). Tail-call JMPs are caught both here and by the RIP-relative check
/// in generate_trampoline — either rejection is fine.
fn is_flow_terminator(mnemonic: Mnemonic) -> bool {
    matches!(
        mnemonic,
        Mnemonic::RET
            | Mnemonic::JMP
            | Mnemonic::UD2
            | Mnemonic::IRET
            | Mnemonic::IRETD
            | Mnemonic::IRETQ
    )
}

/// Decode a single instruction at `base`, reading only as many bytes as zydis needs.
/// Starts at 1 byte and extends by 1 byte whenever zydis reports truncated input.
/// This minimizes the over-read past the end of the target function, reducing the
/// chance of faulting when the target is near the end of an executable mapping.
///
/// # Safety
/// `base` must point to readable code memory. At least one byte must be readable;
/// the function may read up to 15 bytes total but will stop as soon as the decoder
/// reports a complete instruction.
unsafe fn decode_one_instruction(
    decoder: &Decoder,
    base: *const u8,
) -> anyhow::Result<Instruction<VisibleOperands>> {
    // validate_code_ptr covers the maximum possible slice length up front so we don't
    // need to re-check inside the loop. Any shorter slice with the same base is also valid.
    validate_code_ptr(base, MAX_X86_64_INSTR_LEN)
        .context("instruction address is invalid for incremental decode")?;

    for len in 1..=MAX_X86_64_INSTR_LEN {
        let buf = unsafe { slice::from_raw_parts(base, len) };
        match decoder.decode_first::<VisibleOperands>(buf) {
            // zydis returned a full instruction — done.
            Ok(Some(instr)) => return Ok(instr),
            // zydis reports Status::NoMoreData (truncated input) as Ok(None) — extend and retry.
            Ok(None) => continue,
            Err(e) => {
                return Err(anyhow::anyhow!(
                    "zydis decode error at {base:p} with {len} bytes: {e:?}"
                ));
            }
        }
    }

    Err(anyhow::anyhow!(
        "no complete instruction within {MAX_X86_64_INSTR_LEN} bytes at {base:p}"
    ))
}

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

fn get_original_instructions(
    target_address: *const u8,
    hook_len: usize,
) -> anyhow::Result<(Vec<Instruction<VisibleOperands>>, usize)> {
    // x86 instruction size isn't fixed and we could only be partially replacing an instruction.
    // Decode full instructions incrementally, starting at the target and walking forward
    // until we've covered enough bytes to fit the hook stub. Only reads as many bytes as
    // the decoder actually consumes, so a small function near the end of a mapping is much
    // less likely to fault than a fixed over-read would be.
    //
    // @todo accept an optional caller-provided target length so we can refuse hooks
    //       on functions known to be shorter than `hook_len` without relying on the
    //       flow-terminator heuristic below. The heuristic covers the common cases
    //       (ret / tail-jmp / ud2) but misses functions that end without a
    //       terminator in their first 14 bytes (e.g. a long straight-line body).
    let decoder = Decoder::new64();
    let mut saved_instructions: Vec<Instruction<VisibleOperands>> = Vec::new();
    let mut offset: usize = 0;

    while offset < hook_len {
        let instr_ptr = (target_address as usize)
            .checked_add(offset)
            .with_context(|| {
                format!("target {target_address:p} + offset {offset} overflows the address space")
            })? as *const u8;
        let instr = unsafe { decode_one_instruction(&decoder, instr_ptr) }.with_context(|| {
            format!("failed to decode instruction at offset {offset} from {target_address:p}")
        })?;
        log::trace!("decoded instruction at offset {offset}: {instr}");
        offset += instr.length as usize;
        let mnemonic = instr.mnemonic;
        saved_instructions.push(instr);

        // If the last instruction terminates control flow and we still haven't covered
        // enough bytes for the hook stub, the target function is too short to hook
        // safely — continuing would decode bytes belonging to whatever is laid out
        // after the function (padding, another symbol) and then overwrite them when
        // the JMP stub is written.
        if offset < hook_len && is_flow_terminator(mnemonic) {
            anyhow::bail!(
                "target function at {target_address:p} is too short to hook: hit {mnemonic:?} \
                 after {offset} bytes but need at least {hook_len}. Inline hooking requires the \
                 target's prologue to have at least {hook_len} bytes of non-terminating \
                 instructions before any ret/jmp/ud2."
            );
        }
    }

    log::trace!("total prologue displaced: {offset} bytes");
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

    // Append the jump back to the original function (past the hook).
    // checked_add guards the same usize-overflow case as the decode loop.
    let return_address = (target_address as usize)
        .checked_add(offset)
        .with_context(|| {
            format!(
                "trampoline return address {target_address:p} + {offset} overflows the address space"
            )
        })? as *const u8;
    src.append(&mut generate_abs_jmp(return_address));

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

    log::debug!("trampoline placed @ {trampoline_address:p} (overwrite_size={overwrite_size})");

    Ok(HookPrepareResult {
        trampoline_address,
        overwrite_size,
        trampoline_size,
        hook_bytes,
    })
}
