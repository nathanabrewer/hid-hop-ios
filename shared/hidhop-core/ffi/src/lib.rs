//! Narrow C ABI for Swift and JNI. No allocations or retained pointers cross it.
#![deny(unsafe_op_in_unsafe_fn)]
use hidhop_protocol::{decode, encode, Error, MAX_TEXT};

#[repr(C)]
pub struct HhResponse {
    pub command: u32,
    pub values: [u32; 5],
    pub text_len: u32,
    pub text: [u8; MAX_TEXT],
}

impl Default for HhResponse {
    fn default() -> Self {
        // [u8; 64] does not derive Default (std only to 32); zero it explicitly.
        Self { command: 0, values: [0; 5], text_len: 0, text: [0; MAX_TEXT] }
    }
}

#[no_mangle]
pub extern "C" fn hh_abi_version() -> u32 {
    1
}

/// # Safety
/// data must be readable for data_len bytes (or null when length is zero).
/// out must be writable for out_capacity bytes. Pointers are never retained.
/// Input and output may overlap: encoding completes before output is written.
#[no_mangle]
pub unsafe extern "C" fn hh_encode(
    command: u8,
    a: i64,
    b: i64,
    c: i64,
    data: *const u8,
    data_len: usize,
    out: *mut u8,
    out_capacity: usize,
) -> i32 {
    if (data.is_null() && data_len != 0) || data_len > isize::MAX as usize {
        return -(Error::InvalidArgument as i32);
    }
    let input = if data_len == 0 {
        &[]
    } else {
        // SAFETY: the caller supplies readable memory for the declared length.
        unsafe { core::slice::from_raw_parts(data, data_len) }
    };
    let packet = match encode(command, [a, b, c], input) {
        Ok(packet) => packet,
        Err(error) => return -(error as i32),
    };
    let bytes = packet.as_bytes();
    if out.is_null() || out_capacity < bytes.len() {
        return -(Error::BufferTooSmall as i32);
    }
    // SAFETY: output capacity was checked; packet is a separate owned stack value.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
    }
    bytes.len() as i32
}

/// # Safety
/// data must be readable for data_len bytes, and out must be aligned/writable for
/// one HhResponse. Neither pointer is retained. Output is unchanged on failure.
#[no_mangle]
pub unsafe extern "C" fn hh_decode(data: *const u8, data_len: usize, out: *mut HhResponse) -> i32 {
    if data.is_null() || out.is_null() || data_len > hidhop_protocol::MAX_PACKET {
        return -(Error::InvalidFrame as i32);
    }
    // SAFETY: caller guarantees the input range is readable; length is bounded.
    let input = unsafe { core::slice::from_raw_parts(data, data_len) };
    let parsed = match decode(input) {
        Ok(r) => r,
        Err(e) => return -(e as i32),
    };
    let mut result = HhResponse {
        command: parsed.command as u32,
        values: parsed.values,
        text_len: parsed.text.len() as u32,
        ..HhResponse::default()
    };
    result.text[..parsed.text.len()].copy_from_slice(parsed.text);
    // SAFETY: the caller supplies aligned writable output. All input was copied.
    unsafe {
        core::ptr::write(out, result);
    }
    0
}
