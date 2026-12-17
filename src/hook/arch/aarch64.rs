#![allow(clippy::unusual_byte_groupings)]
use crate::hook::error::{CodeRangeError, HookError, Result};
use crate::hook::os;
use crate::hook::validate_code_ptr;
use std::arch::asm;
use std::slice;

const INSTR_LEN: usize = 4;
/// Length of the jump [`generate_abs_jmp`] produces. The patch is one
/// instruction longer: it ends with the `bti j` the trampoline jumps back to.
pub const JMP_LEN: usize = 4 * INSTR_LEN;
const PATCH_LEN: usize = JMP_LEN + INSTR_LEN;

pub struct HookPrepareResult {
    pub trampoline_address: *const u8,
    /// Where the jump is written, as an offset into the overwritten range.
    /// Bytes before it stay in place (and are also copied to the trampoline).
    pub patch_offset: usize,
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
#[allow(dead_code, reason = "full set of hw values kept so encoders can use any shift")]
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
const BTI_J: u32 = hint(36);
const BTI_JC: u32 = hint(38);

/// AT_HWCAP bit for address authentication (`asm/hwcap.h`).
const HWCAP_PACA: u64 = 1 << 30;

/// Whether the detour would be entered with a signed LR, which its `ret` can't
/// use: a kept `paciasp`/`pacibsp` signs LR on a CPU that authenticates pointers
/// (per `hwcap`), and is a NOP otherwise.
const fn signs_lr(first: u32, hwcap: u64) -> bool {
    matches!(first, PACIASP | PACIBSP) && hwcap & HWCAP_PACA != 0
}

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

/// Whether `word` is a `b` whose destination is within `[0, end]`, where `offset`
/// and `end` are offsets from the target's start. The trampoline holds the
/// overwritten bytes at the same offsets, followed by the jump back at `end`, so
/// such a branch still works when copied there unchanged. Unoptimized code puts a
/// `b` to the next instruction at many basic-block boundaries.
fn is_local_branch(word: u32, offset: usize, end: usize) -> bool {
    if word & 0xFC00_0000 != 0x1400_0000 {
        return false;
    }
    // imm26, sign-extended, counts instructions.
    let imm26 = ((word << 6) as i32 >> 6) as isize;
    let destination = offset as isize + imm26 * INSTR_LEN as isize;
    (0..=end as isize).contains(&destination)
}

/// Instructions after which execution doesn't continue to the next one, as
/// (mask, value, name). `br`, `ret`, `eret` and their PAC forms are the
/// "unconditional branch (register)" class with bit 21 clear; bit 21 set is the
/// linking `blr` forms, which do return to the next instruction and so still
/// work from the trampoline. The traps can end a function, like `ud2` on x86.
#[rustfmt::skip]
const FLOW_TERMINATORS: [(u32, u32, &str); 4] = [
    (0xFE20_0000, 0xD600_0000, "br/ret/eret"),
    (0xFFE0_001F, 0xD420_0000, "brk"),
    (0xFFE0_001F, 0xD440_0000, "hlt"),
    (0xFFFF_0000, 0x0000_0000, "udf"),
];

fn flow_terminator_name(word: u32) -> Option<&'static str> {
    FLOW_TERMINATORS
        .iter()
        .find(|&&(mask, value, _)| word & mask == value)
        .map(|&(_, _, name)| name)
}

/// Whether `word` may write X16, which the trampoline's jump back overwrites in
/// the middle of the function. X16 is free on entry, so it only holds a live value
/// there if a relocated instruction wrote it. Errs toward yes: these fields also
/// match some instructions that read X16 (e.g. stores), which only make sense
/// after a write that this would already have caught.
fn writes_x16(word: u32) -> bool {
    const X16: u32 = XReg::X16 as u32;
    let field = |lsb: u32| (word >> lsb) & 0x1F;
    // Rd / Rt: the destination for almost every instruction that writes one.
    if field(0) == X16 {
        return true;
    }
    // Load/store pair: the second register, Rt2.
    if word & 0x3A00_0000 == 0x2800_0000 && field(10) == X16 {
        return true;
    }
    // Load/store exclusive and compare-and-swap: the status or compare register,
    // Rs, and for exclusive pairs the second register, Rt2.
    word & 0x3F00_0000 == 0x0800_0000 && (field(16) == X16 || field(10) == X16)
}

/// Rejects the instructions the patch would overwrite if they can't be moved
/// into the trampoline yet. `start` is the patch's offset from `target_address`.
fn check_relocatable(target_address: *const u8, start: usize, words: &[u32]) -> Result<()> {
    let end = start + words.len() * INSTR_LEN;
    for (i, &word) in words.iter().enumerate() {
        if let Some(name) = pc_relative_name(word)
            && !is_local_branch(word, start + i * INSTR_LEN, end)
        {
            return Err(HookError::NotRelocatable(format!("{name} ({word:#010x})")));
        }
        if writes_x16(word) {
            return Err(HookError::ScratchRegisterInUse(format!("{word:#010x}")));
        }
        // A terminator before the last overwritten instruction means the
        // function ends inside the patch, and the patch would overwrite
        // whatever comes after it.
        if let Some(mnemonic) = flow_terminator_name(word)
            && i + 1 < words.len()
        {
            return Err(HookError::PrologueTooShort {
                address: target_address as usize,
                mnemonic: mnemonic.to_string(),
                covered: start + (i + 1) * INSTR_LEN,
                needed: start + words.len() * INSTR_LEN,
            });
        }
    }
    Ok(())
}

/// Highest address [`generate_abs_jmp`] can encode. User-space addresses fit in
/// 48 bits, so the patch skips the top halfword.
const MAX_JUMP_ADDRESS: u64 = (1 << 48) - 1;

fn check_jump_range(address: *const u8) -> Result<()> {
    if address as u64 > MAX_JUMP_ADDRESS {
        return Err(HookError::InvalidCodeRange {
            address: address as usize,
            kind: CodeRangeError::BeyondJumpRange,
        });
    }
    Ok(())
}

/// Always exactly [`JMP_LEN`] bytes: the shared hook code writes jumps to the
/// detour and to the trampoline over the same range, so they must be the same size.
pub fn generate_abs_jmp(destination_address: *const u8) -> Vec<u8> {
    let addr = destination_address as u64;
    debug_assert!(
        addr <= MAX_JUMP_ADDRESS,
        "{addr:#x} needs more than 48 bits"
    );

    // We use X16 because linker stubs already clobber X16/X17, and BTI accepts br x16/17 at a bti c landing pad
    let scratch_reg = XReg::X16;
    let generated_jump: [u32; 4] = [
        movz(scratch_reg, addr as u16, Shift::Lsl0),
        movk(scratch_reg, (addr >> 16) as u16, Shift::Lsl16),
        movk(scratch_reg, (addr >> 32) as u16, Shift::Lsl32),
        br(scratch_reg),
    ];

    generated_jump
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect()
}

/// Make freshly written code at `[start, start + len)` visible to instruction
/// fetch. AArch64 doesn't keep the instruction cache coherent with data writes,
/// so without this the CPU can keep executing the old bytes.
///
/// # Safety
/// `[start, start + len)` must be mapped: cache maintenance on an unmapped
/// address faults.
pub unsafe fn flush_icache(start: *const u8, len: usize) {
    let start = start as usize;
    let end = start + len;

    // Same sequence as compiler-rt's __clear_cache. CTR_EL0 is readable from
    // user space on Linux and gives the cache line sizes (as log2 of 4-byte
    // words) and whether each step is needed on this CPU.
    let ctr: u64;
    unsafe { asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack, preserves_flags)) };

    // IDC (bit 28) set: the data cache doesn't need cleaning for coherence.
    if ctr & (1 << 28) == 0 {
        let line = 4usize << ((ctr >> 16) & 0xF);
        for addr in (start & !(line - 1)..end).step_by(line) {
            unsafe { asm!("dc cvau, {}", in(reg) addr, options(nostack, preserves_flags)) };
        }
    }
    unsafe { asm!("dsb ish", options(nostack, preserves_flags)) };

    // DIC (bit 29) set: the instruction cache doesn't need invalidating.
    if ctr & (1 << 29) == 0 {
        let line = 4usize << (ctr & 0xF);
        for addr in (start & !(line - 1)..end).step_by(line) {
            unsafe { asm!("ic ivau, {}", in(reg) addr, options(nostack, preserves_flags)) };
        }
        unsafe { asm!("dsb ish", options(nostack, preserves_flags)) };
    }
    unsafe { asm!("isb", options(nostack, preserves_flags)) };
}

fn read_word(bytes: &[u8; INSTR_LEN]) -> u32 {
    // Instructions are always little-endian, even on big-endian AArch64.
    u32::from_le_bytes(*bytes)
}

pub fn prepare_inline_hook(
    target_address: *const u8,
    detour_address: *const u8,
    target_len: Option<usize>,
) -> Result<HookPrepareResult> {
    check_jump_range(detour_address)?;

    validate_code_ptr(target_address, INSTR_LEN)?;
    if !(target_address as usize).is_multiple_of(INSTR_LEN) {
        return Err(HookError::InvalidCodeRange {
            address: target_address as usize,
            kind: CodeRangeError::Misaligned,
        });
    }
    let first = read_word(unsafe { &*target_address.cast::<[u8; INSTR_LEN]>() });
    if signs_lr(first, unsafe { libc::getauxval(libc::AT_HWCAP) } as u64) {
        return Err(HookError::PointerAuthentication {
            address: target_address as usize,
        });
    }
    let start = if must_stay_in_place(first) {
        INSTR_LEN
    } else {
        0
    };
    let needed = start + PATCH_LEN;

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

    // The trampoline starts with the original bytes verbatim (uninstall restores
    // them from here), then jumps back to the patch's `bti j`, which falls through
    // to the first instruction after the patch. The jump back lands mid-function,
    // so on a BTI-guarded page it must land on a `bti`.
    // validate_code_ptr above already rejected target + needed overflowing.
    let return_address = (target_address as usize + needed - INSTR_LEN) as *const u8;
    check_jump_range(return_address)?;
    let mut trampoline = patched.to_vec();
    trampoline.extend(generate_abs_jmp(return_address));

    let trampoline_address = os::alloc_executable(&trampoline)?;
    // disable() jumps to the trampoline past the kept bytes.
    if let Err(e) = check_jump_range(trampoline_address.wrapping_add(start)) {
        if let Err(free) = unsafe { os::free_executable(trampoline_address, trampoline.len()) } {
            log::error!("prepare_inline_hook: failed to free out-of-range trampoline: {free:?}");
        }
        return Err(e);
    }
    unsafe { flush_icache(trampoline_address, trampoline.len()) };

    log::debug!("trampoline placed @ {trampoline_address:p} (overwrite_size={needed})");

    let mut hook_bytes = generate_abs_jmp(detour_address);
    // enable()/disable() later rewrite only the jump; the `bti j` stays.
    hook_bytes.extend(BTI_J.to_le_bytes());

    Ok(HookPrepareResult {
        trampoline_address,
        patch_offset: start,
        overwrite_size: needed,
        trampoline_size: trampoline.len(),
        hook_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Expected words come from GNU as 2.44 + objdump.

    #[test]
    fn hint_encodings() {
        assert_eq!(PACIASP, 0xd503233f);
        assert_eq!(PACIBSP, 0xd503237f);
        assert_eq!(BTI_C, 0xd503245f);
        assert_eq!(BTI_J, 0xd503249f);
        assert_eq!(BTI_JC, 0xd50324df);
    }

    #[test]
    fn signed_lr_only_with_pac_hardware() {
        for word in [PACIASP, PACIBSP] {
            assert!(signs_lr(word, HWCAP_PACA), "{word:#010x}");
            assert!(!signs_lr(word, 0), "{word:#010x}");
        }
        assert!(!signs_lr(BTI_C, HWCAP_PACA));
    }

    #[test]
    fn stays_in_place() {
        for word in [PACIASP, PACIBSP, BTI_C, BTI_JC] {
            assert!(must_stay_in_place(word), "{word:#010x}");
        }
        // nop, paciaz, bti j, stp x29, x30, [sp, #-16]!
        for word in [0xd503201f, 0xd503231f, 0xd503249f, 0xa9bf7bfd] {
            assert!(!must_stay_in_place(word), "{word:#010x}");
        }
    }

    #[test]
    fn pc_relative_detected() {
        let cases = [
            (0x10000000, "adr"),           // adr x0, .
            (0x90000009, "adrp"),          // adrp x9, .
            (0x14000000, "b/bl"),          // b .
            (0x94000000, "b/bl"),          // bl .
            (0x54000000, "b.cond"),        // b.eq .
            (0xb4000000, "cbz/cbnz"),      // cbz x0, .
            (0x35000003, "cbz/cbnz"),      // cbnz w3, .
            (0xb6f80000, "tbz/tbnz"),      // tbz x0, #63, .
            (0x37000001, "tbz/tbnz"),      // tbnz w1, #0, .
            (0x58000000, "ldr (literal)"), // ldr x0, .
            (0x18000005, "ldr (literal)"), // ldr w5, .
            (0x98000002, "ldr (literal)"), // ldrsw x2, .
            (0x9c000000, "ldr (literal)"), // ldr q0, .
            (0xd8000000, "ldr (literal)"), // prfm pldl1keep, .
        ];
        for (word, name) in cases {
            assert_eq!(pc_relative_name(word), Some(name), "{word:#010x}");
        }
    }

    #[test]
    fn ordinary_prologue_not_pc_relative() {
        // mov x29, sp; stp x29, x30, [sp, #-16]!; sub sp, sp, #0x40;
        // ldr x0, [x1]; ldr x0, [x1, #8]!; add x0, x1, x2; br x16; ret; blr x8
        for word in [
            0x910003fd, 0xa9bf7bfd, 0xd10103ff, 0xf9400020, 0xf8408c20, 0x8b020020, 0xd61f0200,
            0xd65f03c0, 0xd63f0100,
        ] {
            assert_eq!(pc_relative_name(word), None, "{word:#010x}");
        }
    }

    #[test]
    fn flow_terminators() {
        let cases = [
            (0xd61f0000, "br/ret/eret"), // br x0
            (0xd65f03c0, "br/ret/eret"), // ret
            (0xd65f0bff, "br/ret/eret"), // retaa
            (0xd71f0822, "br/ret/eret"), // braa x1, x2
            (0xd69f03e0, "br/ret/eret"), // eret
            (0xd4200000, "brk"),         // brk #0
            (0xd4207d00, "brk"),         // brk #0x3e8
            (0xd4400000, "hlt"),         // hlt #0
            (0xd45e0000, "hlt"),         // hlt #0xf000
            (0x00000000, "udf"),         // udf #0
            (0x0000ffff, "udf"),         // udf #65535
        ];
        for (word, name) in cases {
            assert_eq!(flow_terminator_name(word), Some(name), "{word:#010x}");
        }
        // blr x8, blraa x1, x2, stp x29, x30, [sp, #-16]!, svc #0, dcps1
        for word in [0xd63f0100, 0xd73f0822, 0xa9bf7bfd, 0xd4000001, 0xd4a00001] {
            assert_eq!(flow_terminator_name(word), None, "{word:#010x}");
        }
    }

    #[test]
    fn terminator_as_last_overwritten_word_is_allowed() {
        let target = 0x1000 as *const u8;
        let ret = 0xd65f03c0;
        let nop = 0xd503201f;
        assert!(check_relocatable(target, 0, &[nop, nop, nop, nop, ret]).is_ok());
        assert!(matches!(
            check_relocatable(target, 0, &[nop, ret, nop, nop, nop]),
            Err(HookError::PrologueTooShort {
                covered: 8,
                needed: 20,
                ..
            })
        ));
        let brk = 0xd4207d00; // brk #0x3e8
        assert!(matches!(
            check_relocatable(target, 0, &[brk, nop, nop, nop, nop]),
            Err(HookError::PrologueTooShort { mnemonic, covered: 4, .. }) if mnemonic == "brk"
        ));
    }

    #[test]
    fn local_branches_are_relocatable() {
        let target = 0x1000 as *const u8;
        let nop = 0xd503201f;
        let b_next = 0x14000001; // b .+4
        let b_skip = 0x14000002; // b .+8
        let b_back = 0x17ffffff; // b .-4
        let bl_next = 0x94000001; // bl .+4

        assert!(check_relocatable(target, 0, &[nop, nop, nop, b_next]).is_ok());
        // To the end of the overwritten range, where the trampoline jumps back.
        assert!(check_relocatable(target, 0, &[nop, nop, b_skip, nop]).is_ok());
        // Back to a kept instruction, which the trampoline also holds.
        assert!(check_relocatable(target, 4, &[b_back, nop, nop, nop]).is_ok());

        for words in [
            [nop, nop, nop, b_skip],
            [b_back, nop, nop, nop],
            [nop, bl_next, nop, nop],
        ] {
            assert!(
                matches!(
                    check_relocatable(target, 0, &words),
                    Err(HookError::NotRelocatable(_))
                ),
                "{words:#010x?}"
            );
        }
    }

    #[test]
    fn patch_ends_with_the_landing_pad_the_trampoline_returns_to() {
        let target = 0xd503201fu32.to_le_bytes().repeat(8); // nops
        let detour = 0x1234_5678 as *const u8;
        let prepared = prepare_inline_hook(target.as_ptr(), detour, None).expect("prepare");

        assert_eq!(prepared.overwrite_size, PATCH_LEN);
        assert_eq!(prepared.hook_bytes[..JMP_LEN], generate_abs_jmp(detour));
        assert_eq!(prepared.hook_bytes[JMP_LEN..], BTI_J.to_le_bytes());
        let trampoline =
            unsafe { slice::from_raw_parts(prepared.trampoline_address, prepared.trampoline_size) };
        assert_eq!(
            trampoline[PATCH_LEN..],
            generate_abs_jmp(target.as_ptr().wrapping_add(JMP_LEN))
        );

        unsafe {
            os::free_executable(
                prepared.trampoline_address.cast_mut(),
                prepared.trampoline_size,
            )
        }
        .expect("free");
    }

    #[test]
    fn misaligned_target_rejected() {
        let target = 0xd503201fu32.to_le_bytes().repeat(8); // nops
        let result =
            prepare_inline_hook(target.as_ptr().wrapping_add(2), 0x1000 as *const u8, None);
        assert!(matches!(
            result,
            Err(HookError::InvalidCodeRange {
                kind: CodeRangeError::Misaligned,
                ..
            })
        ));
    }

    fn jmp_words(addr: u64) -> Vec<u32> {
        let bytes = generate_abs_jmp(addr as *const u8);
        let (chunks, rest) = bytes.as_chunks::<INSTR_LEN>();
        assert!(rest.is_empty());
        chunks.iter().map(read_word).collect()
    }

    #[test]
    fn abs_jmp_is_fixed_length() {
        let br_x16 = 0xd61f0200;
        // movz x16, #0x100; movk x16, #0, lsl #16; movk x16, #0, lsl #32
        assert_eq!(
            jmp_words(0x100),
            [0xd2802010, 0xf2a00010, 0xf2c00010, br_x16]
        );
        // movz x16, #0; movk x16, #0x1234, lsl #16; movk x16, #0x7fff, lsl #32
        assert_eq!(
            jmp_words(0x7fff_1234_0000),
            [0xd2800010, 0xf2a24690, 0xf2cffff0, br_x16]
        );
        // movz x16, #0xdef0; movk x16, #0x9abc, lsl #16; movk x16, #0x5678, lsl #32
        assert_eq!(
            jmp_words(0x5678_9abc_def0),
            [0xd29bde10, 0xf2b35790, 0xf2cacf10, br_x16]
        );
    }

    #[test]
    fn jump_range_rejects_above_48_bits() {
        assert!(check_jump_range(MAX_JUMP_ADDRESS as *const u8).is_ok());
        assert!(matches!(
            check_jump_range((MAX_JUMP_ADDRESS + 1) as *const u8),
            Err(HookError::InvalidCodeRange {
                kind: CodeRangeError::BeyondJumpRange,
                ..
            })
        ));
    }

    #[test]
    fn x16_writes_detected() {
        // mov x16, x0; add x16, x0, #1; ldr x16, [sp]; ldr w16, [x0, #8]!;
        // ldp x16, x17, [sp]; ldp x0, x16, [sp, #16]; stxr w16, x0, [x1]; movz x16, #1;
        // ldxp x0, x16, [x1]; ldaxp x16, x1, [x2]
        for word in [
            0xaa0003f0, 0x91000410, 0xf94003f0, 0xb8408c10, 0xa94047f0, 0xa94143e0, 0xc8107c20,
            0xd2800030, 0xc87f4020, 0xc87f8450,
        ] {
            assert!(writes_x16(word), "{word:#010x}");
        }
        // mov x0, x16; mov x17, x0; add x0, x1, x16; ldr x0, [x16];
        // stp x29, x30, [sp, #-16]!; ldp x0, x1, [sp]; ldxp x0, x1, [x2]
        for word in [
            0xaa1003e0, 0xaa0003f1, 0x8b100020, 0xf9400200, 0xa9bf7bfd, 0xa94007e0, 0xc87f0440,
        ] {
            assert!(!writes_x16(word), "{word:#010x}");
        }
    }

    #[test]
    fn x16_write_rejected_in_patch_range() {
        let target = 0x1000 as *const u8;
        let nop = 0xd503201f;
        let mov_x16_x0 = 0xaa0003f0;
        assert!(matches!(
            check_relocatable(target, 0, &[nop, mov_x16_x0, nop, nop]),
            Err(HookError::ScratchRegisterInUse(_))
        ));
    }
}
