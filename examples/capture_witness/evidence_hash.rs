//! Windows SHA-256 for file identity and bounded streaming qualification oracles.
use super::R;
use std::{ffi::c_void, fs, io::Read, path::Path};
#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptOpenAlgorithmProvider(
        h: *mut *mut c_void,
        name: *const u16,
        implementation: *const u16,
        flags: u32,
    ) -> i32;
    fn BCryptCloseAlgorithmProvider(h: *mut c_void, flags: u32) -> i32;
    fn BCryptGetProperty(
        h: *mut c_void,
        name: *const u16,
        buffer: *mut u8,
        size: u32,
        written: *mut u32,
        flags: u32,
    ) -> i32;
    fn BCryptCreateHash(
        h: *mut c_void,
        hash: *mut *mut c_void,
        object: *mut u8,
        size: u32,
        secret: *mut u8,
        secret_size: u32,
        flags: u32,
    ) -> i32;
    fn BCryptHashData(h: *mut c_void, data: *const u8, size: u32, flags: u32) -> i32;
    fn BCryptFinishHash(h: *mut c_void, data: *mut u8, size: u32, flags: u32) -> i32;
    fn BCryptDestroyHash(h: *mut c_void) -> i32;
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
/// One native hash context. The CNG object buffer stays allocated until after the
/// hash is destroyed; moving this owner does not move that heap allocation.
pub struct Sha256 {
    algorithm: *mut c_void,
    hash: *mut c_void,
    object: Vec<u8>,
}
impl Sha256 {
    pub fn new() -> R<Self> {
        let mut algorithm = std::ptr::null_mut();
        if unsafe {
            BCryptOpenAlgorithmProvider(
                &mut algorithm,
                wide("SHA256").as_ptr(),
                std::ptr::null(),
                0,
            )
        } < 0
        {
            return Err("OS SHA-256 unavailable".into());
        }
        let mut owned = Self {
            algorithm,
            hash: std::ptr::null_mut(),
            object: Vec::new(),
        };
        let mut len = 0u32;
        let mut written = 0;
        if unsafe {
            BCryptGetProperty(
                algorithm,
                wide("ObjectLength").as_ptr(),
                &mut len as *mut _ as *mut u8,
                4,
                &mut written,
                0,
            )
        } < 0
            || written != 4
            || len > 1024 * 1024
        {
            return Err("OS hash object unavailable".into());
        }
        owned.object = vec![0; len as usize];
        let mut hash = std::ptr::null_mut();
        if unsafe {
            BCryptCreateHash(
                algorithm,
                &mut hash,
                owned.object.as_mut_ptr(),
                len,
                std::ptr::null_mut(),
                0,
                0,
            )
        } < 0
        {
            return Err("OS hash creation failed".into());
        }
        owned.hash = hash;
        Ok(owned)
    }
    pub fn update(&mut self, bytes: &[u8]) -> R<()> {
        for chunk in bytes.chunks(u32::MAX as usize) {
            if unsafe { BCryptHashData(self.hash, chunk.as_ptr(), chunk.len() as u32, 0) } < 0 {
                return Err("OS hash data failed".into());
            }
        }
        Ok(())
    }
    pub fn finish(self) -> R<String> {
        Ok(self
            .finish_bytes()?
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect())
    }
    pub fn finish_bytes(self) -> R<[u8; 32]> {
        let mut digest = [0u8; 32];
        if unsafe { BCryptFinishHash(self.hash, digest.as_mut_ptr(), 32, 0) } < 0 {
            return Err("OS hash finish failed".into());
        }
        Ok(digest)
    }
}
impl Drop for Sha256 {
    fn drop(&mut self) {
        unsafe {
            if !self.hash.is_null() {
                BCryptDestroyHash(self.hash);
            }
            BCryptCloseAlgorithmProvider(self.algorithm, 0);
        }
    }
}
pub fn hash(path: &Path) -> R<String> {
    hash_before(path, None)
}
/// Hash a complete file, refusing between reads once the monotonic deadline is
/// reached. Synchronous open/read time is not preempted by this allowance.
pub fn hash_before(path: &Path, deadline: Option<std::time::Instant>) -> R<String> {
    let mut hash = Sha256::new()?;
    let mut file = fs::File::open(path).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 65536];
    loop {
        if deadline.is_some_and(|end| std::time::Instant::now() >= end) {
            return Err("hash allowance exhausted".into());
        }
        let size = file.read(&mut buf).map_err(|e| e.to_string())?;
        if size == 0 {
            break;
        }
        hash.update(&buf[..size])?;
    }
    hash.finish()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn standard_vectors_and_fragmented_input() {
        assert_eq!(
            Sha256::new().unwrap().finish().unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let mut whole = Sha256::new().unwrap();
        whole.update(b"abc").unwrap();
        let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(whole.finish().unwrap(), expected);
        let mut fragmented = Sha256::new().unwrap();
        for part in [b"a", b"b", b"c"] {
            fragmented.update(part).unwrap();
        }
        assert_eq!(fragmented.finish().unwrap(), expected);
    }
}
