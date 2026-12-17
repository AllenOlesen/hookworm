use crate::hook::error::{CodeRangeError, HookError, Result};
use crate::hook::os;
use crate::hook::validate_code_ptr;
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
/// termination). Tail-call JMPs are caught both here and by the relative-operand
/// check in generate_trampoline — either rejection is fine.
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
) -> Result<Instruction<VisibleOperands>> {
    // validate_code_ptr covers the maximum possible slice length up front so we don't
    // need to re-check inside the loop. Any shorter slice with the same base is also valid.
    validate_code_ptr(base, MAX_X86_64_INSTR_LEN)?;

    for len in 1..=MAX_X86_64_INSTR_LEN {
        let buf = unsafe { slice::from_raw_parts(base, len) };
        match decoder.decode_first::<VisibleOperands>(buf) {
            // zydis returned a full instruction — done.
            Ok(Some(instr)) => return Ok(instr),
            // zydis reports Status::NoMoreData (truncated input) as Ok(None) — extend and retry.
            Ok(None) => continue,
            Err(e) => {
                return Err(HookError::Decode {
                    address: base as usize,
                    detail: format!("zydis decode error with {len} bytes: {e:?}"),
                });
            }
        }
    }

    Err(HookError::Decode {
        address: base as usize,
        detail: format!("no complete instruction within {MAX_X86_64_INSTR_LEN} bytes"),
    })
}

pub struct HookPrepareResult {
    pub trampoline_address: *const u8,
    /// Where the jump is written, as an offset into the overwritten range.
    /// Bytes before it stay in place (and are also copied to the trampoline).
    pub patch_offset: usize,
    pub overwrite_size: usize,
    pub trampoline_size: usize,
    pub hook_bytes: Vec<u8>,
}

const JMP_STUB: [u8; 6] = [
    0xFF, 0x25, 0x00, 0x00, 0x00, 0x00, // jmp [rip+0]
         // PTR to function goes here
];

/// Length of the patch [`generate_abs_jmp`] produces, and so the minimum
/// `overwrite_size` of any hook.
pub const JMP_LEN: usize = JMP_STUB.len() + size_of::<usize>();

fn get_original_instructions(
    target_address: *const u8,
    hook_len: usize,
    target_len: Option<usize>,
) -> Result<(Vec<Instruction<VisibleOperands>>, usize)> {
    // If the caller knows the target's real length, reject upfront when it's too
    // short for the hook stub — catches the case the flow-terminator heuristic
    // below misses: a straight-line body that runs past the target's end without
    // hitting a terminator in its first `hook_len` bytes.
    if let Some(len) = target_len
        && len < hook_len
    {
        return Err(HookError::TargetTooShort {
            address: target_address as usize,
            len,
            needed: hook_len,
        });
    }

    // x86 instruction size isn't fixed and we could only be partially replacing an instruction.
    // Decode full instructions incrementally, starting at the target and walking forward
    // until we've covered enough bytes to fit the hook stub. Only reads as many bytes as
    // the decoder actually consumes, so a small function near the end of a mapping is much
    // less likely to fault than a fixed over-read would be.
    let decoder = Decoder::new64();
    let mut saved_instructions: Vec<Instruction<VisibleOperands>> = Vec::new();
    let mut offset: usize = 0;

    while offset < hook_len {
        let instr_ptr =
            (target_address as usize)
                .checked_add(offset)
                .ok_or(HookError::InvalidCodeRange {
                    address: target_address as usize,
                    kind: CodeRangeError::AddressOverflow,
                })? as *const u8;
        let instr = unsafe { decode_one_instruction(&decoder, instr_ptr) }?;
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
            return Err(HookError::PrologueTooShort {
                address: target_address as usize,
                mnemonic: format!("{mnemonic:?}"),
                covered: offset,
                needed: hook_len,
            });
        }
    }

    log::trace!("total prologue displaced: {offset} bytes");
    Ok((saved_instructions, offset))
}

fn generate_trampoline(
    target_address: *const u8,
    instructions: Vec<Instruction<VisibleOperands>>,
    offset: usize,
) -> Result<(*const u8, usize, usize)> {
    for instr in &instructions {
        if instr
            .attributes
            .contains(zydis::InstructionAttributes::IS_RELATIVE)
        {
            return Err(HookError::NotRelocatable(format!("{instr}")));
        }
    }

    validate_code_ptr(target_address, offset)?;
    let src = unsafe { slice::from_raw_parts(target_address, offset) };
    let mut src = src.to_vec();

    // Append the jump back to the original function (past the hook).
    // checked_add guards the same usize-overflow case as the decode loop.
    let return_address =
        (target_address as usize)
            .checked_add(offset)
            .ok_or(HookError::InvalidCodeRange {
                address: target_address as usize,
                kind: CodeRangeError::AddressOverflow,
            })? as *const u8;
    src.append(&mut generate_abs_jmp(return_address));

    let trampoline_size = src.len();
    let trampoline_ptr = os::alloc_executable(&src)?;

    Ok((trampoline_ptr, offset, trampoline_size))
}

/// Make freshly written code visible to instruction fetch. A no-op: x86 keeps
/// instruction fetch coherent with stores.
///
/// # Safety
/// `[start, start + len)` must be mapped.
pub unsafe fn flush_icache(_start: *const u8, _len: usize) {}

pub fn generate_abs_jmp(destination_address: *const u8) -> Vec<u8> {
    let mut generated_asm = Vec::from(JMP_STUB);
    generated_asm.extend_from_slice(&(destination_address as usize).to_le_bytes());

    generated_asm
}

/// Prepare an inline hook: decode the target's instructions, build a trampoline,
/// and generate the JMP stub bytes. Does not write anything to the target.
///
/// `target_len`, if given, is the caller's known length of the target function.
/// When it's shorter than the hook stub, the target is rejected immediately
/// instead of relying on the flow-terminator heuristic during decode.
pub fn prepare_inline_hook(
    target_address: *const u8,
    detour_address: *const u8,
    target_len: Option<usize>,
) -> Result<HookPrepareResult> {
    let hook_bytes = generate_abs_jmp(detour_address);

    let (orig_instructions, offset) =
        get_original_instructions(target_address, JMP_LEN, target_len)?;

    let (trampoline_address, overwrite_size, trampoline_size) =
        generate_trampoline(target_address, orig_instructions, offset)?;

    log::debug!("trampoline placed @ {trampoline_address:p} (overwrite_size={overwrite_size})");

    Ok(HookPrepareResult {
        trampoline_address,
        patch_offset: 0,
        overwrite_size,
        trampoline_size,
        hook_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepare_inline_hook_rejects_rip_relative_prologue() {
        // lea rax, [rip+0x10]  (48 8D 05 10 00 00 00, 7 bytes, RIP-relative)
        // followed by NOPs padding to the 14-byte hook length without hitting
        // a flow terminator.
        let mut code = vec![0x48, 0x8D, 0x05, 0x10, 0x00, 0x00, 0x00];
        code.extend(std::iter::repeat_n(0x90u8, 7));
        let target = os::alloc_executable(&code).expect("failed to allocate executable page");

        match prepare_inline_hook(target, std::ptr::null(), None) {
            Err(HookError::NotRelocatable(_)) => {}
            Ok(_) => panic!("expected NotRelocatable, got Ok"),
            Err(e) => panic!("expected NotRelocatable, got {e:?}"),
        }

        unsafe { os::free_executable(target, code.len()) }.expect("failed to free executable page");
    }

    #[test]
    fn get_original_instructions_rejects_a_prologue_that_returns_before_the_stub_fits() {
        let mut bytes = vec![0x31u8, 0xC0, 0xC3]; // xor eax, eax; ret
        bytes.extend(std::iter::repeat_n(0x90u8, MAX_X86_64_INSTR_LEN + JMP_LEN));
        match get_original_instructions(bytes.as_ptr(), JMP_LEN, None) {
            Err(HookError::PrologueTooShort {
                covered, needed, ..
            }) => assert_eq!((covered, needed), (3, JMP_LEN)),
            other => panic!(
                "expected PrologueTooShort, got {:?}",
                other.map(|(_, covered)| covered)
            ),
        }
    }

    #[test]
    fn get_original_instructions_reports_decode_error_for_undecodable_bytes() {
        // 0x66 is the operand-size-override prefix; a run of them never completes
        // into a valid instruction, forcing the decoder down the Decode-error path.
        let bytes = [0x66u8; MAX_X86_64_INSTR_LEN + 4];
        let result = get_original_instructions(bytes.as_ptr(), 14, None);
        assert!(
            matches!(result, Err(HookError::Decode { .. })),
            "expected Decode error, got {result:?}"
        );
    }

    #[test]
    fn get_original_instructions_rejects_short_target_len_before_decoding() {
        // Same undecodable bytes as above: if the length check didn't run first,
        // this would fail with Decode instead of TargetTooShort.
        let bytes = [0x66u8; MAX_X86_64_INSTR_LEN + 4];
        let result = get_original_instructions(bytes.as_ptr(), 14, Some(10));
        match result {
            Err(HookError::TargetTooShort { len, needed, .. }) => {
                assert_eq!(len, 10);
                assert_eq!(needed, 14);
            }
            other => panic!("expected TargetTooShort, got {other:?}"),
        }
    }

    #[test]
    fn get_original_instructions_accepts_sufficient_target_len() {
        // target_len >= hook_len must not short-circuit decoding — the undecodable
        // bytes should still be reached and reported as a Decode error.
        let bytes = [0x66u8; MAX_X86_64_INSTR_LEN + 4];
        let result = get_original_instructions(bytes.as_ptr(), 14, Some(14));
        assert!(
            matches!(result, Err(HookError::Decode { .. })),
            "expected Decode error, got {result:?}"
        );
    }
}
