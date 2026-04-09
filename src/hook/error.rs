#[derive(Debug, thiserror::Error)]
pub enum HookError {
    #[error("resume stub allocation failed")]
    ResumeAllocationFailed,
}
