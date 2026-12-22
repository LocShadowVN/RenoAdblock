//! Minimal, canonical RFC 5280 ASN.1 DER encoder for X.509v3 certificates.

use chrono::{DateTime, Datelike, Timelike, Utc};

pub const TAG_BOOLEAN: u8 = 0x01;
pub const TAG_INTEGER: u8 = 0x02;
pub const TAG_BIT_STRING: u8 = 0x03;
pub const TAG_OCTET_STRING: u8 = 0x04;
pub const TAG_OID: u8 = 0x06;
pub const TAG_UTF8_STRING: u8 = 0x0C;
pub const TAG_PRINTABLE_STRING: u8 = 0x13;
pub const TAG_UTC_TIME: u8 = 0x17;
pub const TAG_GENERALIZED_TIME: u8 = 0x18;
pub const TAG_SEQUENCE: u8 = 0x30;
pub const TAG_SET: u8 = 0x31;

pub fn encode_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 5 + value.len());
    out.push(tag);
    encode_length(value.len(), &mut out);
    out.extend_from_slice(value);
    out
}

fn encode_length(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else if len <= 0xFF_FFFF {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else {
        out.push(0x84);
        out.push((len >> 24) as u8);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
}

pub fn sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut inner = Vec::with_capacity(total);
    for p in parts {
        inner.extend_from_slice(p);
    }
    encode_tlv(TAG_SEQUENCE, &inner)
}

pub fn set(parts: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut inner = Vec::with_capacity(total);
    for p in parts {
        inner.extend_from_slice(p);
    }
    encode_tlv(TAG_SET, &inner)
}

pub fn explicit_context(tag_num: u8, inner: &[u8]) -> Vec<u8> {
    encode_tlv(0xA0 | tag_num, inner)
}

pub fn implicit_context_primitive(tag_num: u8, data: &[u8]) -> Vec<u8> {
    encode_tlv(0x80 | tag_num, data)
}

pub fn boolean(val: bool) -> Vec<u8> {
    encode_tlv(TAG_BOOLEAN, &[if val { 0xFF } else { 0x00 }])
}

pub fn integer_u64(val: u64) -> Vec<u8> {
    let raw = val.to_be_bytes();
    integer_unsigned_bytes(&raw)
}

pub fn integer_unsigned_bytes(bytes: &[u8]) -> Vec<u8> {
    let first_non_zero = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len() - 1);
    let slice = &bytes[first_non_zero..];
    if slice[0] & 0x80 != 0 {
        let mut padded = Vec::with_capacity(slice.len() + 1);
        padded.push(0x00);
        padded.extend_from_slice(slice);
        encode_tlv(TAG_INTEGER, &padded)
    } else {
        encode_tlv(TAG_INTEGER, slice)
    }
}

pub fn bit_string(unused_bits: u8, bytes: &[u8]) -> Vec<u8> {
    let mut inner = Vec::with_capacity(1 + bytes.len());
    inner.push(unused_bits);
    inner.extend_from_slice(bytes);
    encode_tlv(TAG_BIT_STRING, &inner)
}

pub fn octet_string(bytes: &[u8]) -> Vec<u8> {
    encode_tlv(TAG_OCTET_STRING, bytes)
}

pub fn utf8_string(s: &str) -> Vec<u8> {
    encode_tlv(TAG_UTF8_STRING, s.as_bytes())
}

pub fn printable_string(s: &str) -> Vec<u8> {
    encode_tlv(TAG_PRINTABLE_STRING, s.as_bytes())
}

pub fn oid(arcs: &[u32]) -> Vec<u8> {
    assert!(arcs.len() >= 2);
    let mut out = Vec::new();
    out.push((arcs[0] * 40 + arcs[1]) as u8);
    for &arc in &arcs[2..] {
        encode_base128(arc, &mut out);
    }
    encode_tlv(TAG_OID, &out)
}

fn encode_base128(mut val: u32, out: &mut Vec<u8>) {
    let mut buf = [0u8; 5];
    let mut idx = 4;
    buf[idx] = (val & 0x7F) as u8;
    val >>= 7;
    while val > 0 {
        idx -= 1;
        buf[idx] = ((val & 0x7F) as u8) | 0x80;
        val >>= 7;
    }
    out.extend_from_slice(&buf[idx..]);
}

pub fn x509_time(dt: DateTime<Utc>) -> Vec<u8> {
    let year = dt.year();
    if (1950..=2049).contains(&year) {
        let s = format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            year % 100,
            dt.month(),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second()
        );
        encode_tlv(TAG_UTC_TIME, s.as_bytes())
    } else {
        let s = format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            year,
            dt.month(),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second()
        );
        encode_tlv(TAG_GENERALIZED_TIME, s.as_bytes())
    }
}

pub fn pem_encode(label: &str, der: &[u8]) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

pub fn pem_decode(pem: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let mut b64 = String::new();
    let mut in_body = false;
    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("-----BEGIN ") {
            in_body = true;
            continue;
        }
        if trimmed.starts_with("-----END ") {
            break;
        }
        if in_body {
            b64.push_str(trimmed);
        }
    }
    if b64.is_empty() {
        return None;
    }
    base64::engine::general_purpose::STANDARD.decode(b64).ok()
}
