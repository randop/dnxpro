//! CRC-32C (Castagnoli) for segment and manifest integrity (plan section
//! 9, `storage/zone/format.rs` names CRC-32C for the zone path; the
//! overlay segments use the same polynomial so one implementation serves).

/// The CRC-32C reflected polynomial table.
#[must_use]
fn table() -> [u32; 256] {
    let mut table = [0u32; 256];
    for (i, entry) in table.iter_mut().enumerate() {
        let mut crc = i as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82f6_3b78 & mask);
        }
        *entry = crc;
    }
    table
}

/// Computes CRC-32C of `data`.
#[must_use]
pub fn crc32c(data: &[u8]) -> u32 {
    let table = table();
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc = table[((crc ^ u32::from(byte)) & 0xff) as usize] ^ (crc >> 8);
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_known_vectors() {
        // RFC 3720 / Castagnoli test vectors.
        assert_eq!(crc32c(b"123456789"), 0xe306_9283, "standard check value");
        assert_eq!(crc32c(b""), 0, "empty input");
        assert_eq!(crc32c(b"a"), 0xc1d0_4330, "single byte a");
        assert_eq!(crc32c(b"abc"), 0x364b_3fb7, "abc");
    }
}
