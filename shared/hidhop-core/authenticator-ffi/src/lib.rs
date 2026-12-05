#![cfg_attr(target_os = "none", no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

/// Internal key generation helper, not a BLE operation or public key export.
/// # Safety
/// out and random each point to 32 bytes. contribution points to 32 bytes when
/// length is 32, or may be null when length is zero. These ranges do not alias.
/// Output is cleared on failure; no pointer is retained.
#[no_mangle]
pub unsafe extern "C" fn hh_fido_generate_master(
    random: *const u8,
    contribution: *const u8,
    length: usize,
    slot: u8,
    out: *mut u8,
) -> bool {
    if out.is_null() {
        return false;
    }
    // SAFETY: caller supplies 32 writable, non-aliasing output bytes.
    unsafe {
        core::ptr::write_bytes(out, 0, 32);
    }
    if random.is_null() || (length != 0 && length != 32) || (length == 32 && contribution.is_null())
    {
        return false;
    }
    // SAFETY: caller supplies the readable ranges checked above.
    let generated = unsafe {
        hidhop_authenticator::generate_master_key(
            &*random.cast::<[u8; 32]>(),
            if length == 32 {
                Some(&*contribution.cast::<[u8; 32]>())
            } else {
                None
            },
            slot,
        )
    };
    if let Some(key) = generated {
        // SAFETY: output is writable and disjoint from this owned key.
        unsafe {
            core::ptr::copy_nonoverlapping(key.as_ptr(), out, 32);
        }
        true
    } else {
        false
    }
}

#[cfg(target_os = "none")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // Abort the device instead of continuing with potentially inconsistent state.
    unsafe extern "C" {
        fn hh_fido_fatal() -> !;
    }
    unsafe { hh_fido_fatal() }
}

/// # Safety
/// roots points to 256 readable bytes, nonce to 32; input/output have their stated
/// lengths and do not alias. Caller serializes all access and supplies true UP only
/// after a physical touch for this request. No pointers are retained.
#[no_mangle]
pub unsafe extern "C" fn hh_fido_ctap(
    roots: *const u8,
    occupied: u8,
    active: u8,
    input: *const u8,
    len: usize,
    nonce: *const u8,
    touched: bool,
    out: *mut u8,
    capacity: usize,
) -> usize {
    if roots.is_null()
        || input.is_null()
        || nonce.is_null()
        || out.is_null()
        || len > 1024
        || capacity > 1024
        || capacity == 0
    {
        return 0;
    }
    unsafe {
        hidhop_authenticator::respond(
            &*roots.cast::<[[u8; 32]; 8]>(),
            occupied,
            active,
            core::slice::from_raw_parts(input, len),
            &*nonce.cast::<[u8; 32]>(),
            touched,
            core::slice::from_raw_parts_mut(out, capacity),
        )
    }
}
