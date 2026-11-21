# AArch64 hooking: BTI, PAC, and the jumps

Notes on how branch protection (BTI and PAC) affects the jumps a hook makes on
AArch64, and the choices that follow from it.

## Current state

Done:

- The patch is `movz`/`movk`/`movk x16` + `br x16`, then a `bti j` landing pad
  for the resume jump (20 bytes).
- A `bti c`, `bti jc`, `paciasp` or `pacibsp` at the start of the target is left
  in place, and the patch starts after it (`patch_offset`).
- The trampoline starts with a copy of every overwritten byte, including the kept
  instruction, then jumps back with X16.
- Hooks are rejected if an overwritten instruction writes X16.

Not done yet:

- Removing the signature from LR before entering the hook, so hooking a PAC
  target fails with `HookError::PointerAuthentication` on CPUs with PAC.
- The FEAT_PAuth_LR instructions.

## The pieces

A hook involves three jumps:

1. **Entry jump**: the patch written over the start of the target function jumps
   to the hook function.
2. **Call original**: the hook calls the trampoline, which runs the copied
   (relocated) instructions from the target's start.
3. **Resume jump**: the trampoline jumps back into the target, just past the
   patch, so the rest of the original function runs.

All three are indirect jumps (`br`/`blr` through a register), because the target,
the hook and the trampoline can be more than 128 MB apart.

## Which scratch register: X16

The entry jump needs a register to hold the destination address. Use **X16** (or
X17).

- The calling convention reserves X16 and X17 (called IP0 and IP1) for exactly
  this. Linker-generated stubs already overwrite them between a call and the
  function it calls, so every function expects their contents to be garbage on
  entry.
- X9–X15 are also safe to overwrite at function entry, so this isn't the main
  reason. The main reason is BTI (below).

The "free to overwrite" guarantee only holds **at function entry**. In the middle
of a function, the compiler may use X16/X17 like any other register. X16 can only
hold a live value at the resume point if one of the relocated instructions wrote
it, so hookworm refuses to hook when one does (`HookError::ScratchRegisterInUse`).

## BTI in short

BTI (Branch Target Identification, ARMv8.5+) protects pages of code marked as
*guarded*. An indirect jump into a guarded page must land on a `bti`
instruction of the right kind, or the program crashes (SIGILL on Linux).

Each indirect jump records what kind of jump it was:

| Jump | Kind |
|---|---|
| `blr` (any register) | call |
| `br x16` or `br x17` | accepted by both `bti c` and `bti j` |
| `br` with another register, **from a guarded page** | jump only |
| `br` with any register, **from a non-guarded page** | accepted by both `bti c` and `bti j` |

What each landing instruction accepts:

| Landing instruction | Accepts |
|---|---|
| `bti c` (start of a function) | calls, and `br x16`/`br x17` |
| `paciasp` / `pacibsp` | treated like `bti c` |
| `bti j` (jump targets) | all `br` jumps |
| `bti jc` | everything |

On CPUs without BTI, the `bti` instructions do nothing, so adding them is always
safe.

## How BTI affects each jump

**Entry jump.** The patch lives inside the target function, which is in a
guarded page if the binary was built with BTI. The hook function starts with
`bti c` (or `paciasp`) if it was built with BTI. `br x9` from there would crash;
`br x16` is accepted. This is why the patch uses X16.

**Call original.** The trampoline is our own memory. If it is mapped without
`PROT_BTI`, it isn't guarded and BTI doesn't check jumps into it. If we ever map
it with `PROT_BTI`, it must start with `bti c`.

**Resume jump.** This jumps into the *middle* of the target function, where there
is no `bti` instruction. Any indirect jump there crashes on a guarded page,
whatever register it uses.

The fix: make the patch one instruction longer and end it with `bti j`. The
trampoline jumps back to that `bti j`, which then falls through to the
original code.

```
target+0   movz x16, ...     \
target+4   movk x16, ...      |  entry patch
target+8   movk x16, ...      |
target+12  br   x16          /
target+16  bti  j            <- the trampoline jumps back here
target+20  original code continues
```

This means relocating one more original instruction into the trampoline. While
the hook is installed it also adds one extra valid jump target inside the
function, which slightly weakens BTI's protection. The original bytes come back
on unhook.

`ret` is never checked by BTI, so the hook function returning to its caller is
not a problem.

## Don't overwrite the first instruction if it's a landing pad or PAC

If the target starts with any of these, leave it in place and start the patch at
the next instruction:

- `bti c`, `bti jc`
- `paciasp`, `pacibsp`
- the FEAT_PAuth_LR versions (`paciasppc`, `pacibsppc`, and related)

Some compilers emit two of these in a row (for example `bti c` then a PAC
instruction). Check what the compilers we care about actually produce rather than
assuming it's always one instruction.

Why:

- **Callers still need a landing pad.** Code that calls the target through a
  pointer uses `blr`, which must land on `bti c` or `paciasp`. If we overwrite it
  with `movz`, every indirect call into the hooked function crashes.
- **PAuth_LR signatures depend on where the signing instruction is.**
  `paciasppc` mixes its own address into the signature, and the function's
  epilogue checks the signature using that same address. If we copy
  `paciasppc` into the trampoline, it signs with the wrong address and the
  epilogue's check fails.

## Problems that come with keeping PAC in place

Once `paciasp` runs at `target+0`, the return address in LR (X30) is *signed*: it
has a code stored in its upper bits.

### The hook gets a signed return address

The patch jumps to the hook with LR still signed. When the hook returns with
`ret`, it jumps to that signed address, which isn't a valid address, and
crashes. The hook's own `paciasp`/`autiasp` doesn't help, because that only adds
and removes its own layer of signing.

The patch must remove the signature before jumping to the hook:

- `autiasp` checks and removes it. SP hasn't changed since `target+0`, so the
  check passes. This keeps the safety check. For PAuth_LR, use the matching
  `autiasppc`; its offset back to `target+0` is a known constant.
- `xpaclri` just removes it without checking. Simpler, but loses the check.

Use the key that the prologue used: `pacibsp` pairs with `autibsp`, not the A-key
versions.

### The original needs its signed return address back

When the hook calls the original through the trampoline, the original's epilogue
expects LR to be signed the way `target+0` would have signed it. But LR now holds
a fresh, unsigned return address into the hook, so the trampoline must sign it
again:

- **Plain `paciasp` / `pacibsp`:** these only use SP for signing, so put the same
  instruction at the start of the trampoline. hookworm's trampoline already
  starts with it, because it begins with a copy of every overwritten byte.
- **PAuth_LR (`paciasppc`):** it can't run from the trampoline, because the
  address would be wrong. PAuth_LR adds instructions that sign using an address
  given in a register (for example `pacia171615`), so the trampoline can sign as
  if it were at `target+0`. **Check the exact register roles in the Arm
  Architecture Reference Manual before using these.**

## Does calling the original have to use `blr`?

If the hook calls the original through a Rust function pointer, yes: the compiler
always emits `blr`, which creates a fresh, unsigned return address. That is the
reason for the re-signing above. It comes from the hook's design rather than from
the instruction, and there are three designs to choose from:

1. **Replace (the hook calls the original when it wants).** The most flexible
   design. It needs the signature removed on entry and added again in the
   trampoline, as described above.
2. **Callback (a stub calls the hook, then continues into the original).** The
   patch jumps to a stub that saves LR (still signed) and the argument
   registers, calls the hook with `blr`, restores everything, then runs the
   relocated instructions and jumps back to the `bti j`. The original's signed
   LR is never touched, so nothing needs removing or re-signing, and PAuth_LR
   just works. The tradeoff: the hook can look at and change arguments (and
   return values, with an exit callback), but can't skip the original or call
   it twice.
3. **Tail call (the hook ends with a `br` to the trampoline, leaving LR
   alone).** The signed LR passes straight through. But Rust can't guarantee a
   tail call (`become` isn't stable yet), and the hook can't run anything after
   the original returns, so this is of limited use.

The callback design is worth offering alongside the replace design, especially
for PAuth_LR targets.

## Future: one-instruction patches

If the trampoline is allocated within ±128 MB of the target, the patch can be a
single `b`, and the trampoline area holds the long jump to the hook instead:

```
target+0:   b  near_block                    <- enabled
            b  near_block + trampoline       <- disabled

near_block: movz/movk x16 ... + br x16       <- jump to the hook, wherever it is
            [overwritten instruction]        <- the trampoline
            b  target+4                      <- direct jump back
```

This removes most of the problems above:

- The resume jump is a direct `b`, which BTI doesn't check, so no `bti j` is
  needed, and X16 isn't overwritten in the middle of the function.
- Only one instruction is overwritten, so relocation problems and jumps back into
  the patched bytes become rare.
- A single aligned 4-byte write is atomic, and Arm allows changing a `B` while
  another core may be running it, so the "half-written jump" race goes away.
  (Check the exact list of instructions Arm allows this for in the Arm ARM before
  relying on it.)

The far patch stays as the fallback when no memory is free near the target.
