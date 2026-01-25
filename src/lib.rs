use core::ffi;

#[unsafe(no_mangle)]
pub extern "C" fn add_rust(left: ffi::c_ulonglong, right: ffi::c_ulonglong) -> ffi::c_ulonglong {
    println!("In rust with args [{left}] and [{right}]");
    let sum = add(left, right);
    println!("In Rust return: [{sum}]");
    return sum;
}

pub fn add(left: u64, right: u64) -> u64 {
    left + right
}

pub fn install_hooks() -> i32 {
    return 0;
}

#[unsafe(no_mangle)]
pub extern "C" fn install_hooks_from_c() -> ffi::c_int {
    return 0;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_works() {
        let result = add(2, 2);
        assert_eq!(result, 4);
    }
}
