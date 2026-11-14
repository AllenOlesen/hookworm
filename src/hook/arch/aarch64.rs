#![allow(clippy::unusual_byte_groupings)]
use crate::hook::error::{HookError, Result};
use crate::hook::validate_code_ptr;
use std::slice;

const INSTR_LEN: usize = 4;
pub const JMP_LEN: usize = 5 * INSTR_LEN;

pub struct HookPrepareResult {
    pub trampoline_address: *const u8,
    pub overwrite_size: usize,
    pub trampoline_size: usize,
    pub hook_bytes: Vec<u8>,
}

// Register helper so the Rust reads more like the actual assembly
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[rustfmt::skip]
#[allow(dead_code, reason = "full register set kept so encoders can target any register")]
pub enum XReg {
    X0 = 0, X1, X2, X3, X4, X5, X6, X7,
    X8, X9, X10, X11, X12, X13, X14, X15,
    X16, X17, X18, X19, X20, X21, X22, X23,
    X24, X25, X26, X27, X28, X29, X30,
    Xzr = 31,
}

// S tandard across instructions we *currently* use
const REG_RD_OFFSET: u32 = 0;

//                           z   op            A M rn    rm
const BR: u32 = 0b_110_101_1_0_0_00_11111_0000_0_0_00000_00000;
const BR_RN_OFFSET: u32 = 5;

const fn br(register: XReg) -> u32 {
    BR | (register as u32) << BR_RN_OFFSET
}

// MOV Instruction helpers
//                    sf opc class hw imm16            Rd
const MOVZ_X: u32 = 0b_1_10_100101_00_0000000000000000_00000;
const MOVK_X: u32 = 0b_1_11_100101_00_0000000000000000_00000;

// Values for the hw shift bits
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[rustfmt::skip]
pub enum Shift {
    Lsl0 = 0, Lsl16, Lsl32, Lsl48 = 3
}

const MOV_HW_OFFSET: u32 = 21;
const MOV_IMM16_OFFSET: u32 = 5;

const fn move_wide(base: u32, rd: XReg, imm16: u16, hw: Shift) -> u32 {
    base | (hw as u32) << MOV_HW_OFFSET
        | (imm16 as u32) << MOV_IMM16_OFFSET
        | (rd as u32) << REG_RD_OFFSET
}

// Move wide with zero
const fn movz(register: XReg, immediate: u16, shift_value: Shift) -> u32 {
    move_wide(MOVZ_X, register, immediate, shift_value)
}

const fn movk(register: XReg, immediate: u16, shift_value: Shift) -> u32 {
    move_wide(MOVK_X, register, immediate, shift_value)
}

// HINT instructions: NOPs on CPUs that don't implement them, which is why BTI
// and PAC use this space.
//                    class     L op0 op1 CRn CRm  op2 Rt
const HINT: u32 = 0b_1101010100_0_00_011_0010_0000_000_11111;
// CRm:op2 together form the 7-bit hint number
const HINT_IMM_OFFSET: u32 = 5;

const fn hint(imm7: u32) -> u32 {
    HINT | imm7 << HINT_IMM_OFFSET
}

const PACIASP: u32 = hint(25);
const PACIBSP: u32 = hint(27);
const BTI_C: u32 = hint(34);
const BTI_JC: u32 = hint(38);

/// Entry instructions that must stay at the function's start: BTI landing pads
/// (indirect callers must land on them; `paciasp`/`pacibsp` count as `bti c`).
const fn must_stay_in_place(word: u32) -> bool {
    matches!(word, BTI_C | BTI_JC | PACIASP | PACIBSP)
}

/// Instruction classes that encode an offset from their own address, as
/// (mask, value, name). Copied unchanged into the trampoline, they would point
/// somewhere else.
#[rustfmt::skip]
const PC_RELATIVE: [(u32, u32, &str); 7] = [
    (0x9F00_0000, 0x1000_0000, "adr"),
    (0x9F00_0000, 0x9000_0000, "adrp"),
    (0x7C00_0000, 0x1400_0000, "b/bl"),
    (0xFF00_0000, 0x5400_0000, "b.cond"),
    (0x7E00_0000, 0x3400_0000, "cbz/cbnz"),
    (0x7E00_0000, 0x3600_0000, "tbz/tbnz"),
    (0x3B00_0000, 0x1800_0000, "ldr (literal)"),
];

fn pc_relative_name(word: u32) -> Option<&'static str> {
    PC_RELATIVE
        .iter()
        .find(|&&(mask, value, _)| word & mask == value)
        .map(|&(_, _, name)| name)
}

/// `br`, `ret`, `eret` and their PAC forms: execution doesn't continue to the
/// next instruction. These are the "unconditional branch (register)" class
/// with bit 21 clear; bit 21 set is the linking `blr` forms, which do return
/// to the next instruction and so still work from the trampoline.
const fn is_flow_terminator(word: u32) -> bool {
    word & 0xFE20_0000 == 0xD600_0000
}

/// Rejects the instructions the patch would overwrite if they can't be moved
/// into the trampoline yet. `start` is the patch's offset from `target_address`.
fn check_relocatable(target_address: *const u8, start: usize, words: &[u32]) -> Result<()> {
    for (i, &word) in words.iter().enumerate() {
        if let Some(name) = pc_relative_name(word) {
            return Err(HookError::NotRelocatable(format!("{name} ({word:#010x})")));
        }
        // A terminator before the last overwritten instruction means the
        // function ends inside the patch, and the patch would overwrite
        // whatever comes after it.
        if is_flow_terminator(word) && i + 1 < words.len() {
            return Err(HookError::PrologueTooShort {
                address: target_address as usize,
                mnemonic: "br/ret/eret".to_string(),
                covered: start + (i + 1) * INSTR_LEN,
                needed: start + words.len() * INSTR_LEN,
            });
        }
    }
    Ok(())
}

pub fn generate_abs_jmp(destination_address: *const u8) -> Vec<u8> {
    let addr = destination_address as u64;
    let top_halfword = (addr >> 48) as u16;
    let high_halfword = (addr >> 32) as u16;
    let low_halfword = (addr >> 16) as u16;
    let bottom_halfword = addr as u16;

    // We use X16 because linker stubs already clobber X16/X17, and BTI accepts br x16/17 at a bti c landing pad
    let scratch_reg = XReg::X16;
    let generated_jump: [u32; 5] = [
        movz(scratch_reg, top_halfword, Shift::Lsl48),
        movk(scratch_reg, high_halfword, Shift::Lsl32),
        movk(scratch_reg, low_halfword, Shift::Lsl16),
        movk(scratch_reg, bottom_halfword, Shift::Lsl0),
        br(scratch_reg),
    ];

    // The api expects a vector since we want to support different sized hooks for different situations
    generated_jump
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect()
}

fn read_word(bytes: &[u8; INSTR_LEN]) -> u32 {
    // Instructions are always little-endian, even on big-endian AArch64.
    u32::from_le_bytes(*bytes)
}

pub fn prepare_inline_hook(
    target_address: *const u8,
    _detour_address: *const u8,
    target_len: Option<usize>,
) -> Result<HookPrepareResult> {
    validate_code_ptr(target_address, INSTR_LEN)?;
    let first = read_word(unsafe { &*target_address.cast::<[u8; INSTR_LEN]>() });
    let start = if must_stay_in_place(first) {
        INSTR_LEN
    } else {
        0
    };
    let needed = start + JMP_LEN;

    if let Some(len) = target_len
        && len < needed
    {
        return Err(HookError::TargetTooShort {
            address: target_address as usize,
            len,
            needed,
        });
    }

    validate_code_ptr(target_address, needed)?;
    let patched = unsafe { slice::from_raw_parts(target_address, needed) };
    let (chunks, _) = patched[start..].as_chunks::<INSTR_LEN>();
    let words: Vec<u32> = chunks.iter().map(read_word).collect();
    check_relocatable(target_address, start, &words)?;

    todo!("aarch64 prologue relocation and trampoline")
}
