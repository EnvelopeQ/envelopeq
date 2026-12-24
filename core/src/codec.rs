//! Byte layouts of spec chapter 1 and the request header of 3.2. No cryptography.
//!
//! Parsers borrow from their input and never panic. The checks are those of 1.3.5 steps 2
//! to 5, 1.4.4 step 4 and 3.5 step 1; everything else belongs to later layers.

use core::fmt;

use rand::TryCryptoRng;

use crate::error::{EnvelopeError, Result};

/// Envelope format version (1.3.1).
pub const VERSION: u8 = 0x01;
/// Length of `hdr` (1.3.1).
pub const HDR_LEN: usize = 23;
/// Length of a key ID (2.2).
pub const KEY_ID_LEN: usize = 16;
/// Default and upper limit of the server's `max_envelope_size` (1.3.5 step 2).
pub const MAX_ENVELOPE_SIZE: usize = 1_048_576;

/// Length of `meta` of a signed request (3.2).
pub(crate) const SIGNED_META_LEN: usize = 3414;

const MAX_METHOD: usize = 32;
const MAX_TARGET: usize = 8192;
pub(crate) const MAX_CONTENT_TYPE: usize = 256;
const INFO_LABEL: &[u8] = b"envelopeq request";

/// A suite of spec 1.2: KEM, KDF and AEAD.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Suite {
    /// X-Wing (`0x647a`), HKDF-SHA256 (`0x0001`), AES-256-GCM (`0x0002`).
    XWingSha256Aes256Gcm,
}

impl Suite {
    /// The suite named by these IDs, or E105.
    pub fn from_ids(kem_id: u16, kdf_id: u16, aead_id: u16) -> Result<Self> {
        match (kem_id, kdf_id, aead_id) {
            (0x647a, 0x0001, 0x0002) => Ok(Self::XWingSha256Aes256Gcm),
            _ => Err(EnvelopeError::UnsupportedSuite),
        }
    }

    /// KEM ID.
    pub const fn kem_id(self) -> u16 {
        match self {
            Self::XWingSha256Aes256Gcm => 0x647a,
        }
    }

    /// KDF ID.
    pub const fn kdf_id(self) -> u16 {
        match self {
            Self::XWingSha256Aes256Gcm => 0x0001,
        }
    }

    /// AEAD ID.
    pub const fn aead_id(self) -> u16 {
        match self {
            Self::XWingSha256Aes256Gcm => 0x0002,
        }
    }

    /// The 6 suite bytes of `hdr` (1.3.1) and of `key_id` (2.2).
    pub(crate) const fn ids(self) -> [u8; 6] {
        let [k0, k1] = self.kem_id().to_be_bytes();
        let [d0, d1] = self.kdf_id().to_be_bytes();
        let [a0, a1] = self.aead_id().to_be_bytes();
        [k0, k1, d0, d1, a0, a1]
    }

    /// `Npk`: length of the KEM public key.
    pub const fn npk(self) -> usize {
        match self {
            Self::XWingSha256Aes256Gcm => 1216,
        }
    }

    /// `Nsk`: length of the KEM private key. For X-Wing it is the 32-byte seed.
    pub const fn nsk(self) -> usize {
        match self {
            Self::XWingSha256Aes256Gcm => 32,
        }
    }

    /// `Nenc`: length of the encapsulated key.
    pub const fn nenc(self) -> usize {
        match self {
            Self::XWingSha256Aes256Gcm => 1120,
        }
    }

    /// `Nt`: length of the AEAD tag.
    pub const fn nt(self) -> usize {
        match self {
            Self::XWingSha256Aes256Gcm => 16,
        }
    }

    /// `L = max(Nn, Nk)`: length of the response nonce and the exported secret (1.4.2).
    pub const fn l(self) -> usize {
        match self {
            Self::XWingSha256Aes256Gcm => 32,
        }
    }
}

/// `hdr` of 1.3.1 for a key and its suite.
pub fn encode_header(key_id: &[u8; KEY_ID_LEN], suite: Suite) -> [u8; HDR_LEN] {
    let mut h = [0u8; HDR_LEN];
    h[0] = VERSION;
    h[1..17].copy_from_slice(key_id);
    h[17..23].copy_from_slice(&suite.ids());
    h
}

/// A request envelope split into its parts (1.3.1). `Debug` prints only lengths and the suite.
/// No `PartialEq`: `==` over these bytes would not be constant time.
#[derive(Clone, Copy)]
pub struct RequestParts<'a> {
    /// `hdr`, the first 23 bytes.
    pub hdr: &'a [u8; HDR_LEN],
    /// The key ID from `hdr`.
    pub key_id: &'a [u8; KEY_ID_LEN],
    /// The suite named in `hdr`.
    pub suite: Suite,
    /// `enc`, `Nenc` bytes.
    pub enc: &'a [u8],
    /// `ct`, the rest of the body, at least `Nt` bytes.
    pub ct: &'a [u8],
}

impl fmt::Debug for RequestParts<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestParts")
            .field("suite", &self.suite)
            .field("enc_len", &self.enc.len())
            .field("ct_len", &self.ct.len())
            .finish_non_exhaustive()
    }
}

/// Splits a request body into its parts with the checks of 1.3.5 steps 2 to 4, in that
/// order: size (E102), at least 23 bytes (E103), version (E104), suite (E105), at least
/// `23 + Nenc + Nt` bytes (E103). A `max_envelope_size` above [`MAX_ENVELOPE_SIZE`] is
/// capped at it.
///
/// ```
/// use envelopeq_core::{Suite, encode_header, parse_request};
///
/// let mut body = encode_header(&[0; 16], Suite::XWingSha256Aes256Gcm).to_vec();
/// body.resize(1159, 0);
/// let parts = parse_request(&body, 1_048_576).unwrap();
/// assert_eq!(parts.ct.len(), 16);
/// ```
pub fn parse_request(body: &[u8], max_envelope_size: usize) -> Result<RequestParts<'_>> {
    if body.len() > max_envelope_size.min(MAX_ENVELOPE_SIZE) {
        return Err(EnvelopeError::TooLarge);
    }
    let (hdr, rest) = body
        .split_first_chunk::<HDR_LEN>()
        .ok_or(EnvelopeError::TooShort)?;
    let [version, key_id @ .., k0, k1, d0, d1, a0, a1] = hdr;
    if *version != VERSION {
        return Err(EnvelopeError::UnsupportedVersion);
    }
    let suite = Suite::from_ids(
        u16::from_be_bytes([*k0, *k1]),
        u16::from_be_bytes([*d0, *d1]),
        u16::from_be_bytes([*a0, *a1]),
    )?;
    let (enc, ct) = rest
        .split_at_checked(suite.nenc())
        .filter(|(_, ct)| ct.len() >= suite.nt())
        .ok_or(EnvelopeError::TooShort)?;
    Ok(RequestParts {
        hdr,
        key_id,
        suite,
        enc,
        ct,
    })
}

/// `info` of 1.3.3: `"envelopeq request" || 0x00 || hdr`.
pub fn info(hdr: &[u8; HDR_LEN]) -> Vec<u8> {
    [INFO_LABEL, &[0], hdr].concat()
}

/// Method, target and content type of a request, within the bounds of 1.3.3. `Debug` prints
/// only lengths: a target can carry tokens in its query.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BoundValues<'a> {
    method: &'a [u8],
    target: &'a [u8],
    content_type: &'a [u8],
}

impl fmt::Debug for BoundValues<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundValues")
            .field("method_len", &self.method.len())
            .field("target_len", &self.target.len())
            .field("content_type_len", &self.content_type.len())
            .finish()
    }
}

impl<'a> BoundValues<'a> {
    /// Checks the bounds of 1.3.3 (E106): method 1 to 32 bytes, target 1 to 8192 bytes,
    /// content type 0 to 256 bytes. The values are used byte-exact.
    pub fn new(method: &'a [u8], target: &'a [u8], content_type: &'a [u8]) -> Result<Self> {
        if !(1..=MAX_METHOD).contains(&method.len())
            || !(1..=MAX_TARGET).contains(&target.len())
            || content_type.len() > MAX_CONTENT_TYPE
        {
            return Err(EnvelopeError::BoundValue);
        }
        Ok(Self {
            method,
            target,
            content_type,
        })
    }

    /// `aad` of 1.3.3: `lp(method) || lp(target) || lp(content_type)`.
    pub fn aad(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(6 + self.method.len() + self.target.len() + self.content_type.len());
        put_lp(&mut out, self.method);
        put_lp(&mut out, self.target);
        put_lp(&mut out, self.content_type);
        out
    }
}

/// `resp_aad` of 1.4.3: `encode(2, status) || lp(content_type)`. E106 if the content type is
/// over 256 bytes.
pub fn response_aad(status: u16, content_type: &[u8]) -> Result<Vec<u8>> {
    if content_type.len() > MAX_CONTENT_TYPE {
        return Err(EnvelopeError::BoundValue);
    }
    let mut out = Vec::with_capacity(4 + content_type.len());
    out.extend_from_slice(&status.to_be_bytes());
    put_lp(&mut out, content_type);
    Ok(out)
}

/// Splits a response body into `response_nonce` (`L` bytes) and `ct` (1.4.3). E107 if the
/// body is shorter than `L + Nt`.
pub fn parse_response(suite: Suite, body: &[u8]) -> Result<(&[u8], &[u8])> {
    body.split_at_checked(suite.l())
        .filter(|(_, ct)| ct.len() >= suite.nt())
        .ok_or(EnvelopeError::ResponseTooShort)
}

/// The device part of a signed request header (3.2). `Debug` prints nothing of it.
/// No `PartialEq`: `==` over signatures would not be constant time.
#[derive(Clone, Copy)]
pub struct Device<'a> {
    /// `device_id` (3.1).
    pub device_id: &'a [u8; 16],
    /// ECDSA P-256 signature `r || s`.
    pub sig_ecdsa: &'a [u8; 64],
    /// ML-DSA-65 signature.
    pub sig_mldsa: &'a [u8; 3309],
}

/// The request header `meta` of 3.2. `Debug` prints only `kind`.
/// No `PartialEq`: `==` over `request_id` and signatures would not be constant time.
#[derive(Clone, Copy)]
pub struct Meta<'a> {
    /// Client time, Unix seconds, below 2^63.
    pub timestamp: u64,
    /// Random request ID.
    pub request_id: &'a [u8; 16],
    /// Present for a signed request (`kind` `0x01`).
    pub device: Option<Device<'a>>,
}

impl fmt::Debug for Meta<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Meta")
            .field("kind", &self.kind())
            .finish_non_exhaustive()
    }
}

impl Meta<'_> {
    /// `0x00` unsigned, `0x01` signed.
    pub const fn kind(&self) -> u8 {
        if self.device.is_some() { 0x01 } else { 0x00 }
    }

    /// The encoded `meta`: 25 bytes unsigned, 3 414 bytes signed. E401 if `timestamp` is not
    /// below 2^63 (3.2).
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.timestamp >= 1 << 63 {
            return Err(EnvelopeError::MalformedMeta);
        }
        let mut out = Vec::with_capacity(SIGNED_META_LEN);
        out.push(self.kind());
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.extend_from_slice(self.request_id);
        if let Some(d) = &self.device {
            out.extend_from_slice(d.device_id);
            out.extend_from_slice(d.sig_ecdsa);
            out.extend_from_slice(d.sig_mldsa);
        }
        Ok(out)
    }
}

/// A fresh `request_id` for one envelope (3.2): 16 bytes from `rng`, or E204 if it fails.
pub fn fresh_request_id<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<[u8; 16]> {
    let mut id = [0; 16];
    rng.try_fill_bytes(&mut id)
        .map_err(|_| EnvelopeError::RandomnessFailed)?;
    Ok(id)
}

/// Splits a request plaintext into `meta` and the body with the rules of 3.5 step 1 (E401).
pub fn parse_meta(plaintext: &[u8]) -> Result<(Meta<'_>, &[u8])> {
    const BAD: EnvelopeError = EnvelopeError::MalformedMeta;
    let (&[kind], rest) = plaintext.split_first_chunk::<1>().ok_or(BAD)?;
    let (ts, rest) = rest.split_first_chunk::<8>().ok_or(BAD)?;
    let (request_id, rest) = rest.split_first_chunk::<16>().ok_or(BAD)?;
    let timestamp = u64::from_be_bytes(*ts);
    if timestamp >= 1 << 63 {
        return Err(BAD);
    }
    let (device, body) = match kind {
        0x00 => (None, rest),
        0x01 => {
            let (device_id, rest) = rest.split_first_chunk::<16>().ok_or(BAD)?;
            let (sig_ecdsa, rest) = rest.split_first_chunk::<64>().ok_or(BAD)?;
            let (sig_mldsa, rest) = rest.split_first_chunk::<3309>().ok_or(BAD)?;
            let d = Device {
                device_id,
                sig_ecdsa,
                sig_mldsa,
            };
            (Some(d), rest)
        }
        _ => return Err(BAD),
    };
    let meta = Meta {
        timestamp,
        request_id,
        device,
    };
    Ok((meta, body))
}

/// Appends `lp(x)`. Callers check the bounds first, so the length fits in two bytes.
pub(crate) fn put_lp(out: &mut Vec<u8>, x: &[u8]) {
    debug_assert!(u16::try_from(x.len()).is_ok(), "lp over 65535 bytes");
    out.extend_from_slice(&(x.len() as u16).to_be_bytes());
    out.extend_from_slice(x);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EnvelopeError as E;

    const KEY_ID: [u8; 16] = [0x11; 16];
    const ENC_MARK: u8 = 0xa5;
    const CT_MARK: u8 = 0x5a;
    const MAX: usize = 1_048_576;

    fn envelope(ct_len: usize) -> Vec<u8> {
        let mut b = encode_header(&KEY_ID, Suite::XWingSha256Aes256Gcm).to_vec();
        b.extend(std::iter::repeat_n(ENC_MARK, 1120));
        b.extend(std::iter::repeat_n(CT_MARK, ct_len));
        b
    }

    #[test]
    fn request_parses_into_slices() {
        let body = envelope(16);
        assert_eq!(body.len(), 1159);
        let p = parse_request(&body, MAX).unwrap();
        assert_eq!(p.hdr.as_slice(), &body[..23]);
        assert_eq!(p.key_id, &KEY_ID);
        assert_eq!(p.suite, Suite::XWingSha256Aes256Gcm);
        assert_eq!(p.enc, &body[23..1143]);
        assert_eq!(p.ct, &body[1143..]);
        assert_eq!(
            &body[..23],
            [
                0x01, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
                0x11, 0x11, 0x11, 0x64, 0x7a, 0x00, 0x01, 0x00, 0x02
            ]
        );
    }

    #[test]
    fn request_rejects_bad_input_with_its_code() {
        let ok = envelope(16);
        assert_eq!(parse_request(&ok[..22], MAX).unwrap_err(), E::TooShort);
        assert_eq!(parse_request(&ok[..1158], MAX).unwrap_err(), E::TooShort);
        assert_eq!(parse_request(&[], MAX).unwrap_err(), E::TooShort);

        let mut v2 = ok.clone();
        v2[0] = 0x02;
        assert_eq!(parse_request(&v2, MAX).unwrap_err(), E::UnsupportedVersion);
        // The version is checked before the length of the rest.
        assert_eq!(
            parse_request(&v2[..23], MAX).unwrap_err(),
            E::UnsupportedVersion
        );

        // Wrong KEM (DHKEM P-256), wrong KDF, wrong AEAD.
        for ids in [[0x0010u16, 1, 2], [0x647a, 2, 2], [0x647a, 1, 1]] {
            let mut s = ok.clone();
            for (j, id) in ids.iter().enumerate() {
                s[17 + 2 * j..19 + 2 * j].copy_from_slice(&id.to_be_bytes());
            }
            assert_eq!(parse_request(&s, MAX).unwrap_err(), E::UnsupportedSuite);
            // The suite is checked before the length of the rest.
            assert_eq!(
                parse_request(&s[..23], MAX).unwrap_err(),
                E::UnsupportedSuite
            );
        }
    }

    #[test]
    fn size_limit_wins_over_every_later_check() {
        let ok = envelope(16);
        assert!(parse_request(&ok, ok.len()).is_ok());
        assert_eq!(parse_request(&ok, ok.len() - 1).unwrap_err(), E::TooLarge);
        let junk = vec![0xffu8; 30];
        assert_eq!(parse_request(&junk, 29).unwrap_err(), E::TooLarge);
        assert_eq!(parse_request(&junk[..5], 4).unwrap_err(), E::TooLarge);
    }

    #[test]
    fn header_round_trips() {
        let body = envelope(40);
        let p = parse_request(&body, MAX).unwrap();
        assert_eq!(encode_header(p.key_id, p.suite), *p.hdr);
        assert_eq!([p.hdr.as_slice(), p.enc, p.ct].concat(), body);
    }

    #[test]
    fn bound_values_bounds() {
        let m32 = [b'M'; 32];
        let t8192 = [b'/'; 8192];
        let c256 = [b'c'; 256];
        assert!(BoundValues::new(b"P", b"/", b"").is_ok());
        assert!(BoundValues::new(&m32, &t8192, &c256).is_ok());
        for (m, t, c) in [
            (&b""[..], &b"/"[..], &b""[..]),
            (&[b'M'; 33][..], &b"/"[..], &b""[..]),
            (&b"POST"[..], &b""[..], &b""[..]),
            (&b"POST"[..], &[b'/'; 8193][..], &b""[..]),
            (&b"POST"[..], &b"/"[..], &[b'c'; 257][..]),
        ] {
            assert_eq!(BoundValues::new(m, t, c).unwrap_err(), E::BoundValue);
        }
    }

    #[test]
    fn aad_and_info_bytes() {
        let b = BoundValues::new(b"POST", b"/pay?x=1", b"application/json").unwrap();
        let mut want = vec![0x00, 0x04];
        want.extend_from_slice(b"POST");
        want.extend_from_slice(&[0x00, 0x08]);
        want.extend_from_slice(b"/pay?x=1");
        want.extend_from_slice(&[0x00, 0x10]);
        want.extend_from_slice(b"application/json");
        assert_eq!(b.aad(), want);

        let hdr = encode_header(&KEY_ID, Suite::XWingSha256Aes256Gcm);
        let mut want = b"envelopeq request".to_vec();
        want.push(0x00);
        want.extend_from_slice(&hdr);
        assert_eq!(info(&hdr), want);
    }

    #[test]
    fn response_parse_and_aad() {
        let s = Suite::XWingSha256Aes256Gcm;
        assert_eq!(
            parse_response(s, &[0u8; 47]).unwrap_err(),
            E::ResponseTooShort
        );
        let mut body = vec![1u8; 32];
        body.extend_from_slice(&[2u8; 16]);
        let (nonce, ct) = parse_response(s, &body).unwrap();
        assert_eq!(nonce, &[1u8; 32][..]);
        assert_eq!(ct, &[2u8; 16][..]);

        assert_eq!(response_aad(200, b"").unwrap(), [0x00, 0xc8, 0x00, 0x00]);
        assert_eq!(response_aad(200, &[b'c'; 256]).unwrap().len(), 2 + 2 + 256);
        assert_eq!(response_aad(200, &[b'c'; 257]).unwrap_err(), E::BoundValue);
    }

    fn signed_meta() -> Vec<u8> {
        Meta {
            timestamp: 1_800_000_000,
            request_id: &[7; 16],
            device: Some(Device {
                device_id: &[8; 16],
                sig_ecdsa: &[9; 64],
                sig_mldsa: &[10; 3309],
            }),
        }
        .encode()
        .unwrap()
    }

    #[test]
    fn meta_rejects_malformed() {
        let unsigned = Meta {
            timestamp: 1,
            request_id: &[7; 16],
            device: None,
        }
        .encode()
        .unwrap();
        assert_eq!(unsigned.len(), 25);
        assert_eq!(parse_meta(&unsigned[..24]).unwrap_err(), E::MalformedMeta);

        let mut k2 = unsigned.clone();
        k2[0] = 0x02;
        assert_eq!(parse_meta(&k2).unwrap_err(), E::MalformedMeta);

        let signed = signed_meta();
        assert_eq!(signed.len(), 3414);
        assert_eq!(parse_meta(&signed[..3413]).unwrap_err(), E::MalformedMeta);

        let mut ts = unsigned.clone();
        ts[1..9].copy_from_slice(&(1u64 << 63).to_be_bytes());
        assert_eq!(parse_meta(&ts).unwrap_err(), E::MalformedMeta);
        ts[1..9].copy_from_slice(&((1u64 << 63) - 1).to_be_bytes());
        assert_eq!(parse_meta(&ts).unwrap().0.timestamp, (1u64 << 63) - 1);
    }

    #[test]
    fn meta_round_trips_and_body_is_the_rest() {
        for meta in [
            Meta {
                timestamp: 42,
                request_id: &[3; 16],
                device: None,
            }
            .encode()
            .unwrap(),
            signed_meta(),
        ] {
            let mut pt = meta.clone();
            pt.extend_from_slice(b"{\"a\":1}");
            let (m, body) = parse_meta(&pt).unwrap();
            assert_eq!(m.encode().unwrap(), meta);
            assert_eq!(body, b"{\"a\":1}");
            assert_eq!(m.kind(), meta[0]);
        }
    }

    /// Hands out 0, 1, 2, ... and fails after `left` bytes.
    struct Counting {
        next: u8,
        left: usize,
    }

    impl rand::TryRng for Counting {
        type Error = EnvelopeError;
        fn try_next_u32(&mut self) -> Result<u32> {
            unreachable!("only bytes are drawn")
        }
        fn try_next_u64(&mut self) -> Result<u64> {
            unreachable!("only bytes are drawn")
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<()> {
            self.left = self.left.checked_sub(dst.len()).ok_or(E::OpenFailed)?;
            for b in dst {
                *b = self.next;
                self.next += 1;
            }
            Ok(())
        }
    }
    impl TryCryptoRng for Counting {}

    #[test]
    fn fresh_request_id_draws_16_new_bytes_or_is_e204() {
        let mut rng = Counting { next: 0, left: 32 };
        let first: [u8; 16] = core::array::from_fn(|i| i as u8);
        assert!(fresh_request_id(&mut rng).unwrap() == first);
        assert!(fresh_request_id(&mut rng).unwrap() == first.map(|b| b + 16));
        assert_eq!(fresh_request_id(&mut rng).unwrap_err(), E::RandomnessFailed);
    }

    #[test]
    fn suite_ids_round_trip() {
        // Every variant: the methods match on `self`, so a new variant must be listed here.
        const SUITES: &[Suite] = &[Suite::XWingSha256Aes256Gcm];
        for &s in SUITES {
            assert_eq!(Suite::from_ids(s.kem_id(), s.kdf_id(), s.aead_id()), Ok(s));
        }
    }

    #[test]
    fn debug_and_errors_print_no_input_bytes() {
        let body = envelope(64);
        let p = parse_request(&body, MAX).unwrap();
        assert_eq!(
            format!("{p:?}"),
            "RequestParts { suite: XWingSha256Aes256Gcm, enc_len: 1120, ct_len: 64, .. }"
        );

        let signed = signed_meta();
        let (m, _) = parse_meta(&signed).unwrap();
        assert_eq!(format!("{m:?}"), "Meta { kind: 1, .. }");

        for e in E::ALL {
            let shown = format!("{e} {e:?}");
            assert!(!shown.contains("165") && !shown.contains("a5"), "{shown}");
        }
    }

    #[test]
    fn error_codes_match_the_spec_tables() {
        let want = [
            (E::WrongContentType, "E101"),
            (E::TooLarge, "E102"),
            (E::TooShort, "E103"),
            (E::UnsupportedVersion, "E104"),
            (E::UnsupportedSuite, "E105"),
            (E::BoundValue, "E106"),
            (E::ResponseTooShort, "E107"),
            (E::WrongResponseContentType, "E108"),
            (E::ResponseTooLarge, "E109"),
            (E::ResponseContentEncoding, "E110"),
            (E::OpenFailed, "E201"),
            (E::ResponseOpenFailed, "E202"),
            (E::InvalidPublicKey, "E203"),
            (E::RandomnessFailed, "E204"),
            (E::MalformedManifest, "E301"),
            (E::UnknownSigner, "E302"),
            (E::ManifestSignature, "E303"),
            (E::ManifestNotValidNow, "E304"),
            (E::ManifestRollback, "E305"),
            (E::ManifestLifetime, "E306"),
            (E::KeyIdMismatch, "E307"),
            (E::NoUsableKey, "E308"),
            (E::WrongService, "E309"),
            (E::UnknownKeyId, "E310"),
            (E::SuiteKeyMismatch, "E311"),
            (E::SuiteNotAllowed, "E312"),
            (E::UnencryptedErrorResponse, "E313"),
            (E::MalformedMeta, "E401"),
            (E::ClockSkew, "E402"),
            (E::Replay, "E403"),
            (E::UnknownDevice, "E404"),
            (E::DeviceSignature, "E405"),
            (E::SignatureRequired, "E406"),
            (E::ReplayGuardUnavailable, "E407"),
            (E::SigningFailed, "E408"),
        ];
        assert_eq!(want.len(), E::ALL.len());
        for (e, code) in want {
            assert_eq!(e.code(), code);
            assert!(E::ALL.contains(&e));
        }
    }

    #[test]
    fn size_limit_is_capped_at_the_spec_maximum() {
        let big = vec![0u8; MAX_ENVELOPE_SIZE + 1];
        assert_eq!(parse_request(&big, usize::MAX).unwrap_err(), E::TooLarge);
        assert_eq!(
            parse_request(&big[..MAX_ENVELOPE_SIZE], usize::MAX).unwrap_err(),
            E::UnsupportedVersion
        );
    }

    #[test]
    fn bound_values_debug_prints_only_lengths() {
        let b = BoundValues::new(b"POST", b"/pay?token=SECRET", b"application/json").unwrap();
        assert_eq!(
            format!("{b:?}"),
            "BoundValues { method_len: 4, target_len: 17, content_type_len: 16 }"
        );
    }

    #[test]
    fn meta_encode_rejects_timestamp_out_of_range() {
        let m = Meta {
            timestamp: 1 << 63,
            request_id: &[7; 16],
            device: None,
        };
        assert_eq!(m.encode().unwrap_err(), E::MalformedMeta);
    }
}
