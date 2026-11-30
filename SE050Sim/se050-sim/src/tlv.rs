/* tlv.rs
 *
 * Copyright (C) 2026 wolfSSL Inc.
 *
 * This file is part of SE050Sim.
 *
 * SE050Sim is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * SE050Sim is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
 */

/// TLV (Tag-Length-Value) encoder/decoder matching the SE050 SimpleTlv format.

#[derive(Debug, Clone)]
pub struct Tlv {
    pub tag: u8,
    pub value: Vec<u8>,
}

impl Tlv {
    pub fn new(tag: u8, value: &[u8]) -> Self {
        Self {
            tag,
            value: value.to_vec(),
        }
    }

    /// Encode for a response: short form below 128 bytes, else 0x82 HH LL.
    /// 0x81 LL is never emitted. SE051 applet 7.2.0 answers GetRandom,
    /// ReadObject and DigestOneShot with 0x82 HH LL at every value size
    /// bench-tested (16..869 bytes, including 128..255), so the real part
    /// does not send 0x81 there either; it uses 0x82 even below 128 bytes,
    /// where this encoder uses the short form. Plug&Trust's response
    /// parser takes the short, 0x81 and 0x82 forms.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(self.tag);
        if self.value.len() < 128 {
            out.push(self.value.len() as u8);
        } else {
            out.push(0x82);
            out.push((self.value.len() >> 8) as u8);
            out.push(self.value.len() as u8);
        }
        out.extend_from_slice(&self.value);
        out
    }
}

/// Decode the length field at the start of `data` (the bytes after the tag).
///
/// Accepts the ISO 7816-4 BER length forms: one byte (0..=127), 0x81 LL
/// and 0x82 HH LL. Plug&Trust's tlvSet_u8buf() picks the shortest form,
/// so a 128..=255 byte command value (such as a 128-byte DigestUpdate
/// chunk) arrives as 0x81 LL. Longer than needed forms (such as 0x81 0x00)
/// are accepted too, as the real applet does.
///
/// Returns the value length and the size of the length field.
fn parse_length(data: &[u8]) -> Result<(usize, usize), TlvError> {
    match *data {
        [] => Err(TlvError::TooShort),
        [len, ..] if len < 0x80 => Ok((len as usize, 1)),
        [0x81, len, ..] => Ok((len as usize, 2)),
        [0x82, hi, lo, ..] => Ok((((hi as usize) << 8) | (lo as usize), 3)),
        [0x81] | [0x82] | [0x82, _] => Err(TlvError::TooShort),
        _ => Err(TlvError::InvalidLength),
    }
}

/// Parse a sequence of TLVs from a byte slice.
pub fn parse_tlvs(data: &[u8]) -> Result<Vec<Tlv>, TlvError> {
    let mut result = Vec::new();
    let mut offset = 0;

    while offset < data.len() {
        let tag = data[offset];
        let (len, len_size) = parse_length(&data[offset + 1..])?;
        let start = offset + 1 + len_size;

        if len > data.len() - start {
            return Err(TlvError::TooShort);
        }
        result.push(Tlv {
            tag,
            value: data[start..start + len].to_vec(),
        });
        offset = start + len;
    }

    Ok(result)
}

/// Encode a slice of TLVs into a byte vector.
pub fn encode_tlvs(tlvs: &[Tlv]) -> Vec<u8> {
    let mut out = Vec::new();
    for tlv in tlvs {
        out.extend_from_slice(&tlv.encode());
    }
    out
}

/// Find the first TLV with the given tag in a list.
pub fn find_tlv(tlvs: &[Tlv], tag: u8) -> Option<&Tlv> {
    tlvs.iter().find(|t| t.tag == tag)
}

/// Find all TLVs with the given tag in a list.
pub fn find_tlvs(tlvs: &[Tlv], tag: u8) -> Vec<&Tlv> {
    tlvs.iter().filter(|t| t.tag == tag).collect()
}

#[derive(Debug)]
pub enum TlvError {
    TooShort,
    InvalidLength,
}

// SE050 TLV tag constants (from AN12413 Table 27)
pub const TAG_SESSION_ID: u8 = 0x10;
pub const TAG_POLICY: u8 = 0x11;
pub const TAG_MAX_ATTEMPTS: u8 = 0x12;
pub const TAG_1: u8 = 0x41;
pub const TAG_2: u8 = 0x42;
pub const TAG_3: u8 = 0x43;
pub const TAG_4: u8 = 0x44;
pub const TAG_5: u8 = 0x45;
pub const TAG_6: u8 = 0x46;
pub const TAG_7: u8 = 0x47;
pub const TAG_8: u8 = 0x48;
pub const TAG_9: u8 = 0x49;
pub const TAG_10: u8 = 0x4a;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encode_short() {
        let tlv = Tlv::new(TAG_1, &[0x01, 0x02, 0x03]);
        assert_eq!(tlv.encode(), vec![0x41, 0x03, 0x01, 0x02, 0x03]);
    }

    #[test]
    fn test_encode_long() {
        let data = vec![0xAA; 200];
        let tlv = Tlv::new(TAG_1, &data);
        let encoded = tlv.encode();
        assert_eq!(encoded[0], 0x41);
        assert_eq!(encoded[1], 0x82);
        assert_eq!(encoded[2], 0x00);
        assert_eq!(encoded[3], 200);
        assert_eq!(&encoded[4..], data.as_slice());
    }

    #[test]
    fn test_encode_length_boundaries() {
        // Short form up to 127 bytes, then 0x82 (never 0x81) as the real
        // applet does; each encoding must parse back to the same value.
        for (len, header) in [
            (127usize, vec![0x41, 0x7F]),
            (128, vec![0x41, 0x82, 0x00, 0x80]),
            (255, vec![0x41, 0x82, 0x00, 0xFF]),
            (256, vec![0x41, 0x82, 0x01, 0x00]),
        ] {
            let data = vec![0x77; len];
            let encoded = Tlv::new(TAG_1, &data).encode();
            assert_eq!(&encoded[..header.len()], header.as_slice());
            assert_eq!(&encoded[header.len()..], data.as_slice());
            let parsed = parse_tlvs(&encoded).unwrap();
            assert_eq!(parsed.len(), 1);
            assert_eq!(parsed[0].value, data);
        }
    }

    #[test]
    fn test_roundtrip() {
        let tlvs = vec![
            Tlv::new(TAG_1, &[0x01, 0x02]),
            Tlv::new(TAG_2, &[0x03]),
        ];
        let encoded = encode_tlvs(&tlvs);
        let parsed = parse_tlvs(&encoded).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].tag, TAG_1);
        assert_eq!(parsed[0].value, vec![0x01, 0x02]);
        assert_eq!(parsed[1].tag, TAG_2);
        assert_eq!(parsed[1].value, vec![0x03]);
    }

    fn tlv_bytes(tag: u8, len_field: &[u8], value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        out.extend_from_slice(len_field);
        out.extend_from_slice(value);
        out
    }

    #[test]
    fn test_parse_short_form() {
        for len in [0usize, 1, 127] {
            let value = vec![0x5A; len];
            let parsed = parse_tlvs(&tlv_bytes(TAG_1, &[len as u8], &value)).unwrap();
            assert_eq!(parsed.len(), 1);
            assert_eq!(parsed[0].tag, TAG_1);
            assert_eq!(parsed[0].value, value);
        }
    }

    #[test]
    fn test_parse_81_form() {
        // Plug&Trust's tlvSet_u8buf() sends 128..255 byte values as 0x81 LL,
        // e.g. a 128-byte DigestUpdate chunk.
        for len in [128usize, 200, 255] {
            let value = vec![0xA5; len];
            let parsed = parse_tlvs(&tlv_bytes(TAG_3, &[0x81, len as u8], &value)).unwrap();
            assert_eq!(parsed.len(), 1);
            assert_eq!(parsed[0].tag, TAG_3);
            assert_eq!(parsed[0].value, value);
        }
    }

    #[test]
    fn test_parse_82_form() {
        for len in [256usize, 300, 1024] {
            let value = vec![0x3C; len];
            let len_field = [0x82, (len >> 8) as u8, len as u8];
            let parsed = parse_tlvs(&tlv_bytes(TAG_2, &len_field, &value)).unwrap();
            assert_eq!(parsed.len(), 1);
            assert_eq!(parsed[0].tag, TAG_2);
            assert_eq!(parsed[0].value, value);
        }
    }

    #[test]
    fn test_parse_non_minimal_lengths() {
        // The real applet accepts a longer than needed length field
        // (EdDSASign with "43 81 00" was bench-verified on SE051 7.2.0).
        let parsed = parse_tlvs(&[TAG_3, 0x81, 0x00]).unwrap();
        assert_eq!(parsed[0].value, Vec::<u8>::new());
        let parsed = parse_tlvs(&tlv_bytes(TAG_3, &[0x81, 0x02], &[1, 2])).unwrap();
        assert_eq!(parsed[0].value, vec![1, 2]);
        let parsed = parse_tlvs(&tlv_bytes(TAG_3, &[0x82, 0x00, 0x02], &[1, 2])).unwrap();
        assert_eq!(parsed[0].value, vec![1, 2]);
    }

    #[test]
    fn test_parse_mixed_forms() {
        // DigestUpdate as Plug&Trust sends it: crypto object ID (short form)
        // followed by a 128-byte chunk (0x81 form), then a 0x82 TLV.
        let mut data = tlv_bytes(TAG_2, &[0x02], &[0x00, 0x01]);
        data.extend(tlv_bytes(TAG_3, &[0x81, 0x80], &[0x11; 128]));
        data.extend(tlv_bytes(TAG_4, &[0x82, 0x01, 0x00], &[0x22; 256]));
        let parsed = parse_tlvs(&data).unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].tag, TAG_2);
        assert_eq!(parsed[0].value, vec![0x00, 0x01]);
        assert_eq!(parsed[1].tag, TAG_3);
        assert_eq!(parsed[1].value, vec![0x11; 128]);
        assert_eq!(parsed[2].tag, TAG_4);
        assert_eq!(parsed[2].value, vec![0x22; 256]);
    }

    #[test]
    fn test_parse_empty() {
        assert!(parse_tlvs(&[]).unwrap().is_empty());
    }

    #[test]
    fn test_parse_truncated() {
        let cases: &[&[u8]] = &[
            // Tag with no length byte.
            &[TAG_1],
            // Short form: value shorter than the length.
            &[TAG_1, 0x03, 0x01, 0x02],
            // 0x81: missing length byte, then value too short.
            &[TAG_1, 0x81],
            &[TAG_1, 0x81, 0x80, 0x00],
            // 0x82: missing one or both length bytes, then value too short.
            &[TAG_1, 0x82],
            &[TAG_1, 0x82, 0x01],
            &[TAG_1, 0x82, 0x01, 0x00, 0x00],
            // A good TLV followed by a truncated one.
            &[TAG_1, 0x01, 0xAA, TAG_2, 0x81],
        ];
        for data in cases {
            assert!(
                matches!(parse_tlvs(data), Err(TlvError::TooShort)),
                "expected TooShort for {:02x?}",
                data
            );
        }
    }

    #[test]
    fn test_parse_invalid_length_form() {
        // 0x80 (indefinite) and 0x83 and up are not used by SE05x.
        for b in [0x80u8, 0x83, 0x84, 0xFF] {
            assert!(
                matches!(
                    parse_tlvs(&[TAG_1, b, 0, 0, 0, 0]),
                    Err(TlvError::InvalidLength)
                ),
                "expected InvalidLength for length byte {:02x}",
                b
            );
        }
    }
}
