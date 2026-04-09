/// # Safety
/// Not implemented on this platform.
pub unsafe fn set_permissions_rwx(_address: *mut u8) -> anyhow::Result<()> {
    Err(anyhow::anyhow!("set_permissions_rwx not supported on this platform"))
}

pub fn alloc_executable(_data: &[u8]) -> anyhow::Result<*mut u8> {
    Err(anyhow::anyhow!("alloc_executable not supported on this platform"))
}

pub fn page_size() -> usize {
    panic!("page_size not supported on this platform")
}

pub fn resolve_symbol(_func_name: &str) -> anyhow::Result<*mut u8> {
    Err(anyhow::anyhow!("resolve_symbol not supported on this platform"))
}
