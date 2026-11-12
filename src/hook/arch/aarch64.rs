use crate::hook::error::Result;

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

pub fn prepare_inline_hook(
    _target_address: *const u8,
    _detour_address: *const u8,
    _target_len: Option<usize>,
) -> Result<HookPrepareResult> {
    todo!("aarch64 prologue relocation and trampoline")
}
