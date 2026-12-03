//! A throwaway RSA key made when the tests run, so that no private key is committed: the PKCS#1
//! PEM a GitHub App key comes as (`BEGIN RSA PRIVATE KEY`), and the public half's modulus and
//! exponent. Shared by test targets through `#[path]`; it needs only `aws-lc-rs`.

#![allow(dead_code)]

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rsa::{KeyPair, KeySize, PublicKeyComponents};
use aws_lc_rs::signature::KeyPair as _;

pub struct TestRsa {
    /// The private key as PKCS#1 PEM.
    pub pem: String,
    /// The public modulus, big-endian, no leading zero.
    pub n: Vec<u8>,
    /// The public exponent, big-endian, no leading zero.
    pub e: Vec<u8>,
}

/// A new 2048-bit key, for this run only.
pub fn generate() -> TestRsa {
    let kp = KeyPair::generate(KeySize::Rsa2048).expect("generate an RSA key");
    let pkcs8 = kp.as_der().expect("PKCS#8 DER");
    let pkcs1 = pkcs1_from_pkcs8(pkcs8.as_ref());
    let c = PublicKeyComponents::<Vec<u8>>::from(kp.public_key());
    let strip = |v: &[u8]| v.iter().skip_while(|b| **b == 0).copied().collect::<Vec<u8>>();
    TestRsa { pem: pem("RSA PRIVATE KEY", pkcs1), n: strip(&c.n), e: strip(&c.e) }
}

/// One DER element at the start of `der`: (tag, contents, the rest).
fn tlv(der: &[u8]) -> (u8, &[u8], &[u8]) {
    let tag = der[0];
    let (len, head) = match der[1] {
        l if l < 0x80 => (l as usize, 2),
        l => {
            let n = (l & 0x7f) as usize;
            (der[2..2 + n].iter().fold(0usize, |a, b| (a << 8) | *b as usize), 2 + n)
        }
    };
    (tag, &der[head..head + len], &der[head + len..])
}

/// PKCS#8 `PrivateKeyInfo { version, algorithm, privateKey OCTET STRING }`: the octet string
/// holds the PKCS#1 `RSAPrivateKey`.
fn pkcs1_from_pkcs8(der: &[u8]) -> &[u8] {
    let (tag, info, _) = tlv(der);
    assert_eq!(tag, 0x30, "PrivateKeyInfo is a SEQUENCE");
    let (_, _, rest) = tlv(info); // version
    let (_, _, rest) = tlv(rest); // algorithm
    let (tag, key, _) = tlv(rest);
    assert_eq!(tag, 0x04, "privateKey is an OCTET STRING");
    key
}

fn pem(label: &str, der: &[u8]) -> String {
    let b64 = base64(der);
    let lines: Vec<&str> = b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
}

fn base64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        let v = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        for i in 0..4 {
            if i <= c.len() {
                out.push(A[(v >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}
