//! Feeds arbitrary bytes to every parser of the codec and checks its invariants.
//! A panic or a failed assertion is a finding.

#![no_main]

use envelopeq_core::{
    BoundValues, EnvelopeError as E, MAX_ENVELOPE_SIZE, Suite, encode_header, parse_meta,
    parse_request, parse_response, response_aad,
};
use libfuzzer_sys::fuzz_target;

const SUITE: Suite = Suite::XWingSha256Aes256Gcm;

fuzz_target!(|data: &[u8]| {
    match parse_request(data, MAX_ENVELOPE_SIZE) {
        Ok(p) => {
            assert_eq!([p.hdr.as_slice(), p.enc, p.ct].concat(), data);
            assert_eq!(&encode_header(p.key_id, p.suite), p.hdr);
        }
        Err(e) => assert!(matches!(
            e,
            E::TooLarge | E::TooShort | E::UnsupportedVersion | E::UnsupportedSuite
        )),
    }

    if let Some(max) = data.len().checked_sub(1) {
        assert_eq!(parse_request(data, max).err(), Some(E::TooLarge));
    }

    match parse_response(SUITE, data) {
        Ok((nonce, ct)) => assert_eq!([nonce, ct].concat(), data),
        Err(e) => assert_eq!(e, E::ResponseTooShort),
    }

    match parse_meta(data) {
        Ok((meta, body)) => {
            let encoded = meta.encode().unwrap();
            assert_eq!([encoded.as_slice(), body].concat(), data);
        }
        Err(e) => assert_eq!(e, E::MalformedMeta),
    }

    // The first 6 bytes choose the lengths of method, target and content type.
    if let Some((&[m0, t0, t1, c0, c1, s0], rest)) = data.split_first_chunk::<6>() {
        let m = usize::from(m0 % 40);
        let t = usize::from(u16::from_be_bytes([t0, t1]) % 8300);
        let c = usize::from(u16::from_be_bytes([c0, c1]) % 300);
        if rest.len() < m + t + c {
            return;
        }
        let (method, rest) = rest.split_at(m);
        let (target, rest) = rest.split_at(t);
        let content_type = &rest[..c];
        let in_bounds = (1..=32).contains(&m) && (1..=8192).contains(&t) && c <= 256;
        match BoundValues::new(method, target, content_type) {
            Ok(b) => {
                assert!(in_bounds);
                assert_eq!(b.aad().len(), 6 + m + t + c);
            }
            Err(e) => {
                assert!(!in_bounds);
                assert_eq!(e, E::BoundValue);
            }
        }
        match response_aad(u16::from(s0), content_type) {
            Ok(aad) => assert_eq!(aad.len(), 4 + c),
            Err(e) => {
                assert!(c > 256);
                assert_eq!(e, E::BoundValue);
            }
        }
    }
});
