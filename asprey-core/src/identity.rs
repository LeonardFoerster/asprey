/// Lowercase hex SHA-256 of `data` (FIPS 180-4).
pub fn sha256_hex(data: &[u8]) -> String {
    fn rotr(x: u32, n: u32) -> u32 {
        x.rotate_right(n)
    }

    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    // Padding makes the length a multiple of 64, so the tail is empty.
    let (blocks, _) = msg.as_chunks::<64>();
    for chunk in blocks {
        let mut w = [0u32; 64];
        let (words, _) = chunk.as_chunks::<4>();
        for (i, word) in words.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            let s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let mut a = h[0];
        let mut b = h[1];
        let mut c = h[2];
        let mut d = h[3];
        let mut e = h[4];
        let mut f = h[5];
        let mut g = h[6];
        let mut hh = h[7];
        for i in 0..64 {
            let s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

/// GNU build-id note from an ELF64 little-endian image, or `None`.
///
/// `PT_NOTE` records are 4-byte padded. A short buffer, a different class
/// or endianness, or a note that runs past the file returns `None`.
pub fn gnu_build_id(elf: &[u8]) -> Option<String> {
    if elf.len() < 64 || elf.get(0..4)? != b"\x7fELF" || elf.get(4)? != &2 || elf.get(5)? != &1 {
        return None;
    }
    let phoff = u64::from_le_bytes(elf.get(32..40)?.try_into().ok()?) as usize;
    let phentsize = u16::from_le_bytes(elf.get(54..56)?.try_into().ok()?) as usize;
    let phnum = u16::from_le_bytes(elf.get(56..58)?.try_into().ok()?) as usize;
    if phentsize < 56 || phnum > 512 {
        return None;
    }
    for i in 0..phnum {
        let off = phoff.checked_add(i.checked_mul(phentsize)?)?;
        let ph = elf.get(off..off.checked_add(56)?)?;
        let p_type = u32::from_le_bytes(ph.get(0..4)?.try_into().ok()?);
        if p_type != 4 {
            continue;
        }
        let p_offset = u64::from_le_bytes(ph.get(8..16)?.try_into().ok()?) as usize;
        let p_filesz = u64::from_le_bytes(ph.get(32..40)?.try_into().ok()?) as usize;
        let notes = elf.get(p_offset..p_offset.checked_add(p_filesz)?)?;
        if let Some(id) = note_build_id(notes) {
            return Some(id);
        }
    }
    None
}

fn note_build_id(mut notes: &[u8]) -> Option<String> {
    while notes.len() >= 12 {
        let namesz = u32::from_le_bytes(notes.get(0..4)?.try_into().ok()?) as usize;
        let descsz = u32::from_le_bytes(notes.get(4..8)?.try_into().ok()?) as usize;
        let ntype = u32::from_le_bytes(notes.get(8..12)?.try_into().ok()?);
        let name_pad = namesz.checked_add(3)? & !3;
        let desc_pad = descsz.checked_add(3)? & !3;
        let total = 12usize.checked_add(name_pad)?.checked_add(desc_pad)?;
        if notes.len() < total {
            return None;
        }
        let name = notes.get(12..12 + namesz)?;
        let desc_off = 12 + name_pad;
        let desc = notes.get(desc_off..desc_off + descsz)?;
        if ntype == 3 && name.starts_with(b"GNU\0") {
            return Some(desc.iter().map(|byte| format!("{byte:02x}")).collect());
        }
        notes = notes.get(total..)?;
    }
    None
}

/// One stderr line. Whitespace in `git` becomes `_`. Other fields are copied.
pub fn format_identity_line(
    build_id: &str,
    git: &str,
    boot_sha256: &str,
    path_rules: usize,
    inode_rules: usize,
) -> String {
    let git = git
        .chars()
        .map(|ch| if ch.is_whitespace() { '_' } else { ch })
        .collect::<String>();
    format!(
        "identity build_id={build_id} git={git} boot_sha256={boot_sha256} path_rules={path_rules} inode_rules={inode_rules}"
    )
}

#[cfg(test)]
mod tests {
    use super::{format_identity_line, gnu_build_id, sha256_hex};

    #[test]
    fn sha256_of_abc_is_the_nist_vector() {
        let hex = sha256_hex(b"abc");
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(hex.len(), 64);
    }

    #[test]
    fn identity_line_flattens_git_and_prints_counts() {
        let line = format_identity_line(
            "05fceeaeee9dc40d639cde577524744f306fe2f8",
            "0.2.0 dirty",
            "none",
            21,
            4,
        );
        assert_eq!(
            line,
            "identity build_id=05fceeaeee9dc40d639cde577524744f306fe2f8 git=0.2.0_dirty boot_sha256=none path_rules=21 inode_rules=4"
        );
        // Five spaces: one between each of the six fields. The space in
        // `0.2.0 dirty` must already be an underscore.
        assert_eq!(line.matches(' ').count(), 5);
    }

    #[test]
    fn gnu_build_id_reads_one_pt_note() {
        let elf = elf_with_note(4, 3, b"GNU\0", &[0x11, 0x22, 0x33, 0x44]);
        assert_eq!(gnu_build_id(&elf).as_deref(), Some("11223344"));
    }

    #[test]
    fn gnu_build_id_rejects_a_short_or_foreign_elf() {
        assert_eq!(gnu_build_id(b""), None);
        assert_eq!(gnu_build_id(b"\x7fELF"), None);
        let mut elf = elf_with_note(4, 3, b"GNU\0", &[0x11]);
        elf[4] = 1; // ELFCLASS32
        assert_eq!(gnu_build_id(&elf), None);
        let foreign = elf_with_note(4, 1, b"GNU\0", &[0x11, 0x22, 0x33, 0x44]);
        assert_eq!(gnu_build_id(&foreign), None);
    }

    fn elf_with_note(namesz: u32, ntype: u32, name: &[u8], desc: &[u8]) -> Vec<u8> {
        fn push_u16(buf: &mut Vec<u8>, v: u16) {
            buf.extend_from_slice(&v.to_le_bytes());
        }
        fn push_u32(buf: &mut Vec<u8>, v: u32) {
            buf.extend_from_slice(&v.to_le_bytes());
        }
        fn push_u64(buf: &mut Vec<u8>, v: u64) {
            buf.extend_from_slice(&v.to_le_bytes());
        }
        let name_pad = (name.len() + 3) & !3;
        let desc_pad = (desc.len() + 3) & !3;
        let note_len = 12 + name_pad + desc_pad;
        let mut buf = Vec::new();
        buf.extend_from_slice(b"\x7fELF");
        buf.extend_from_slice(&[2, 1, 1]);
        buf.extend_from_slice(&[0u8; 9]);
        push_u16(&mut buf, 3);
        push_u16(&mut buf, 62);
        push_u32(&mut buf, 1);
        push_u64(&mut buf, 0);
        push_u64(&mut buf, 64);
        push_u64(&mut buf, 0);
        push_u32(&mut buf, 0);
        push_u16(&mut buf, 64);
        push_u16(&mut buf, 56);
        push_u16(&mut buf, 1);
        push_u16(&mut buf, 0);
        push_u16(&mut buf, 0);
        push_u16(&mut buf, 0);
        assert_eq!(buf.len(), 64);
        push_u32(&mut buf, 4);
        push_u32(&mut buf, 4);
        push_u64(&mut buf, 120);
        push_u64(&mut buf, 0);
        push_u64(&mut buf, 0);
        push_u64(&mut buf, note_len as u64);
        push_u64(&mut buf, note_len as u64);
        push_u64(&mut buf, 4);
        assert_eq!(buf.len(), 120);
        push_u32(&mut buf, namesz);
        push_u32(&mut buf, desc.len() as u32);
        push_u32(&mut buf, ntype);
        buf.extend_from_slice(name);
        buf.extend(std::iter::repeat(0).take(name_pad - name.len()));
        buf.extend_from_slice(desc);
        buf.extend(std::iter::repeat(0).take(desc_pad - desc.len()));
        buf
    }
}
