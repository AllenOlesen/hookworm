#[derive(Debug, thiserror::Error)]
pub enum HookError {
    #[error("unsupported architecture")]
    UnsupportedArchitecture,
    #[error("instruction decode failed")]
    InstructionDecodeFailed,
    #[error("relocation unsupported")]
    RelocationUnsupported,
    #[error("memory protection failed")]
    MemoryProtectionFailed,
    #[error("resume stub allocation failed")]
    ResumeAllocationFailed,
}
