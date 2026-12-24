//! RFC 8259 client data. Decode strings once, including object keys. Unknown
//! members still have to satisfy the entire grammar and the same limits.
use super::challenge::Binding;
use std::borrow::Cow;

pub const MAX_BYTES: usize = 4096;
pub const MAX_DEPTH: usize = 4;
/// Includes the root, every object member value and every array element.
pub const MAX_VALUES: usize = 64;

pub struct Verified<'a>(&'a [u8]);

impl<'a> Verified<'a> {
    pub fn raw(&self) -> &'a [u8] {
        self.0
    }
}

pub fn parse<'a>(raw: &'a [u8], binding: Binding<'_>, expected: &[u8; 32]) -> Option<Verified<'a>> {
    if raw.len() > MAX_BYTES || !binding.consistent() {
        return None;
    }
    let mut json = Json {
        rest: raw,
        remaining: MAX_VALUES - 1,
    };
    let mut fields = Fields::default();
    json.ws();
    json.object(1, Some(&mut fields))?;
    json.ws();
    if !json.rest.is_empty()
        || fields.kind.as_deref()? != binding.purpose.client_data_type().as_bytes()
        || fields.origin.as_deref()? != binding.origin.as_bytes()
        || !super::equal32(&fields.challenge?, expected)
    {
        return None;
    }
    Some(Verified(raw))
}

#[derive(Default)]
struct Fields<'a> {
    kind: Option<Cow<'a, [u8]>>,
    origin: Option<Cow<'a, [u8]>>,
    challenge: Option<[u8; 32]>,
}

fn digit(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Exactly 256 bits with two zero padding bits, without an '=' suffix.
pub fn decode_challenge(encoded: &[u8]) -> Option<[u8; 32]> {
    let input: &[u8; 43] = encoded.try_into().ok()?;
    let mut bytes = [0; 32];
    let mut bits = 0u16;
    let mut available = 0;
    let mut out = bytes.iter_mut();
    for &b in input {
        bits = (bits << 6) | u16::from(digit(b)?);
        available += 6;
        if available >= 8 {
            available -= 8;
            *out.next()? = (bits >> available) as u8;
        }
    }
    (bits & 3 == 0).then_some(bytes)
}

/// Validate each raw span between JSON escapes. A multibyte sequence
/// cannot cross an escape boundary.
pub fn valid_utf8_span(bytes: &[u8]) -> bool {
    bytes.iter().all(u8::is_ascii) || std::str::from_utf8(bytes).is_ok()
}

struct Json<'a> {
    rest: &'a [u8],
    remaining: usize,
}

impl<'a> Json<'a> {
    fn ws(&mut self) {
        while matches!(self.rest.first(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.rest = &self.rest[1..];
        }
    }
    fn byte(&mut self) -> Option<u8> {
        let (&b, rest) = self.rest.split_first()?;
        self.rest = rest;
        Some(b)
    }
    fn eat(&mut self, b: u8) -> bool {
        if self.rest.first() != Some(&b) {
            return false;
        }
        self.rest = &self.rest[1..];
        true
    }
    fn literal(&mut self, token: &[u8]) -> Option<()> {
        for &b in token {
            if !self.eat(b) {
                return None;
            }
        }
        Some(())
    }
    fn hex(&mut self) -> Option<u16> {
        let mut n = 0;
        for _ in 0..4 {
            n = (n << 4) | char::from(self.byte()?).to_digit(16)? as u16;
        }
        Some(n)
    }
    fn escape(&mut self) -> Option<char> {
        Some(match self.byte()? {
            b @ (b'"' | b'\\' | b'/') => char::from(b),
            b'b' => '\x08',
            b'f' => '\x0c',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let hi = u32::from(self.hex()?);
                let value = if (0xd800..=0xdbff).contains(&hi) {
                    self.literal(b"\\u")?;
                    let lo = u32::from(self.hex()?);
                    if !(0xdc00..=0xdfff).contains(&lo) {
                        return None;
                    }
                    0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00)
                } else {
                    hi
                };
                char::from_u32(value)?
            }
            _ => return None,
        })
    }
    fn string(&mut self) -> Option<Cow<'a, [u8]>> {
        self.literal(b"\"")?;
        let mut decoded = Vec::new();
        loop {
            let start = self.rest;
            while let Some(b) = self.rest.first() {
                if matches!(b, b'"' | b'\\' | 0..=31) {
                    break;
                }
                self.rest = &self.rest[1..];
            }
            let n = start.len().checked_sub(self.rest.len())?;
            let part = start.get(..n)?;
            if !valid_utf8_span(part) {
                return None;
            }
            match self.byte()? {
                b'"' if decoded.is_empty() => return Some(Cow::Borrowed(part)),
                b'"' => {
                    decoded.extend_from_slice(part);
                    return Some(Cow::Owned(decoded));
                }
                b'\\' => {
                    decoded.extend_from_slice(part);
                    decoded.extend_from_slice(self.escape()?.encode_utf8(&mut [0; 4]).as_bytes());
                }
                _ => return None,
            }
        }
    }
    fn digits(&mut self) -> Option<()> {
        let start = self.rest.len();
        while matches!(self.rest.first(), Some(b'0'..=b'9')) {
            self.rest = &self.rest[1..];
        }
        (self.rest.len() != start).then_some(())
    }
    fn number(&mut self) -> Option<()> {
        self.eat(b'-');
        if !self.eat(b'0') {
            self.digits()?;
        }
        if self.eat(b'.') {
            self.digits()?;
        }
        if self.eat(b'e') || self.eat(b'E') {
            if !self.eat(b'+') {
                self.eat(b'-');
            }
            self.digits()?;
        }
        Some(())
    }
    fn object(&mut self, depth: usize, mut fields: Option<&mut Fields<'a>>) -> Option<()> {
        self.literal(b"{")?;
        self.ws();
        if self.eat(b'}') {
            return Some(());
        }
        let mut keys = Vec::new();
        loop {
            self.remaining = self.remaining.checked_sub(1)?;
            self.ws();
            let key = self.string()?;
            if keys.contains(&key) {
                return None;
            }
            self.ws();
            self.literal(b":")?;
            self.ws();
            match (fields.as_deref_mut(), key.as_ref()) {
                (Some(f), b"type") => f.kind = Some(self.string()?),
                (Some(f), b"origin") => f.origin = Some(self.string()?),
                (Some(f), b"challenge") => f.challenge = Some(decode_challenge(&self.string()?)?),
                (Some(_), b"crossOrigin") => self.literal(b"false")?,
                (Some(_), b"topOrigin") => return None,
                _ => self.value(depth)?,
            }
            keys.push(key);
            self.ws();
            if self.eat(b'}') {
                return Some(());
            }
            self.literal(b",")?;
        }
    }
    fn value(&mut self, depth: usize) -> Option<()> {
        match self.rest.first()? {
            b'{' if depth < MAX_DEPTH => self.object(depth + 1, None),
            b'[' if depth < MAX_DEPTH => {
                self.byte()?;
                self.ws();
                if self.eat(b']') {
                    return Some(());
                }
                loop {
                    self.remaining = self.remaining.checked_sub(1)?;
                    self.ws();
                    self.value(depth + 1)?;
                    self.ws();
                    if self.eat(b']') {
                        return Some(());
                    }
                    self.literal(b",")?;
                }
            }
            b'"' => self.string().map(|_| ()),
            b't' => self.literal(b"true"),
            b'f' => self.literal(b"false"),
            b'n' => self.literal(b"null"),
            b'-' | b'0'..=b'9' => self.number(),
            _ => None,
        }
    }
}
