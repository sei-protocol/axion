//! [`KvReader`] over a PebbleDB directory, via the Go shim in `pebble-go/`.
//!
//! Ownership follows the sei-wasmvm `libwasmvm` convention: buffers are freed by the side that
//! allocated them. Values come back in Go-`malloc`ed memory and are released with
//! `seth_pebble_free` as soon as they are copied into a `Vec`.

use std::ffi::{c_char, c_int, CStr, CString};
use std::path::Path;

use crate::{Error, KvReader, Result};

extern "C" {
    fn seth_pebble_open(dir: *const c_char, ignore_lock: c_int) -> u64;
    fn seth_pebble_close(handle: u64);
    fn seth_pebble_get(
        handle: u64,
        key: *const u8,
        key_len: usize,
        out: *mut *mut u8,
        out_len: *mut usize,
    ) -> c_int;
    fn seth_pebble_free(p: *mut u8);
    fn seth_pebble_last_error(handle: u64) -> *mut c_char;
}

/// A read-only PebbleDB handle.
#[derive(Debug)]
pub struct PebbleDb {
    handle: u64,
}

// The Go side guards its handle table with a mutex and pebble.DB is goroutine-safe.
unsafe impl Send for PebbleDb {}
unsafe impl Sync for PebbleDb {}

fn take_error(handle: u64) -> String {
    // SAFETY: the returned pointer is either NULL or a malloc'ed NUL-terminated string we own.
    unsafe {
        let p = seth_pebble_last_error(handle);
        if p.is_null() {
            return "unknown pebble error".into();
        }
        let s = CStr::from_ptr(p).to_string_lossy().into_owned();
        seth_pebble_free(p.cast());
        s
    }
}

impl PebbleDb {
    /// Opens `dir` read-only. With `ignore_lock`, pebble's directory `LOCK` is not honoured, which
    /// is only safe for directories nobody writes to any more (sealed FlatKV snapshots, copies).
    pub fn open(dir: &Path, ignore_lock: bool) -> Result<Self> {
        let c = CString::new(dir.to_string_lossy().as_bytes())
            .map_err(|e| Error::Engine(format!("invalid path: {e}")))?;
        // SAFETY: `c` outlives the call; the shim copies the string.
        let handle = unsafe { seth_pebble_open(c.as_ptr(), ignore_lock as c_int) };
        if handle == 0 {
            return Err(Error::Engine(format!(
                "open {}: {}",
                dir.display(),
                take_error(0)
            )));
        }
        Ok(Self { handle })
    }
}

impl KvReader for PebbleDb {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let mut out: *mut u8 = std::ptr::null_mut();
        let mut out_len: usize = 0;
        // SAFETY: key is borrowed for the duration of the call; out/out_len are valid pointers.
        let rc = unsafe {
            seth_pebble_get(self.handle, key.as_ptr(), key.len(), &mut out, &mut out_len)
        };
        match rc {
            0 => Ok(None),
            1 => {
                // SAFETY: on rc==1 the shim set `out` to a malloc'ed buffer of `out_len` bytes.
                let v = unsafe { std::slice::from_raw_parts(out, out_len).to_vec() };
                unsafe { seth_pebble_free(out) };
                Ok(Some(v))
            }
            _ => Err(Error::Engine(take_error(self.handle))),
        }
    }
}

impl Drop for PebbleDb {
    fn drop(&mut self) {
        // SAFETY: handle came from seth_pebble_open and is closed exactly once.
        unsafe { seth_pebble_close(self.handle) };
    }
}
