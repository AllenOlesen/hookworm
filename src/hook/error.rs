#[derive(Debug)]
pub enum HookError {
    UnsupportedArchitecture,
    InstructionDecodeFailed,
    RelocationUnsupported,
    MemoryProtectionFailed,
    ResumeAllocationFailed,
}
