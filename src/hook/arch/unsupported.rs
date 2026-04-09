pub struct HookInstallResult {
    pub resume_address: *mut u8,
    pub overwrite_size: usize,
}

pub fn install_inline_hook(
    _install_address: *mut u8,
    _destination_address: *const u8,
) -> anyhow::Result<HookInstallResult> {
    Err(anyhow::anyhow!("inline hooking not supported on this architecture"))
}

pub fn update_inline_hook(
    _install_address: *mut u8,
    _destination_address: *const u8,
) -> anyhow::Result<()> {
    Err(anyhow::anyhow!("inline hooking not supported on this architecture"))
}
