//! RFC 8259 client data. Decode strings once, including object keys. Unknown
//! members still have to satisfy the entire grammar and the same limits.
use super::challenge::Binding;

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

/// Streaming parser. No member is trusted until verification completes.
#[must_use = "consume the document and verify its ceremony binding"]
pub struct Unverified<'a> {
    raw: &'a [u8],
    scanner: Json,
    position: usize,
}

/// Start a single bounded scan. The verifier consumes the tokens as they
/// arrive, without retaining an event list or parsing a second time.
pub fn parse(raw: &[u8]) -> Option<Unverified<'_>> {
    if raw.len() > MAX_BYTES {
        return None;
    }
    Some(Unverified {
        raw,
        scanner: Json::new(),
        position: 0,
    })
}

impl<'a> Unverified<'a> {
    fn next(&mut self) -> Option<Event> {
        let b = *self.raw.get(self.position)?;
        self.position += 1;
        self.scanner.step(b, &self.raw[self.position..])
    }

    fn complete(&self) -> bool {
        self.position == self.raw.len() && matches!(self.scanner.phase, Phase::Done)
    }

    /// Consume the grammar only. This does not check UTF-8, duplicate
    /// decoded keys or ceremony data and cannot produce verified bytes.
    pub fn check_structure(mut self) -> bool {
        while self.position < self.raw.len() {
            if self.next().is_none() {
                return false;
            }
        }
        self.complete()
    }

    pub fn verify(mut self, binding: Binding<'_>, expected: &[u8; 32]) -> Option<Verified<'a>> {
        if !binding.consistent() || !valid_utf8_span(self.raw) {
            return None;
        }
        let fields = Fields::collect(&mut self)?;
        if !self.complete() {
            return None;
        }
        fields.verify(binding, expected)?;
        Some(Verified(self.raw))
    }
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

/// Escapes and delimiters consist exclusively of ASCII. A valid raw UTF-8
/// scalar cannot cross either. Escapes produce scalars via char::from_u32.
pub fn valid_utf8_span(bytes: &[u8]) -> bool {
    bytes.is_ascii() || std::str::from_utf8(bytes).is_ok()
}

#[derive(Clone, Copy)]
enum Number {
    Sign,
    Zero,
    Integer,
    Dot,
    Fraction,
    Exponent,
    ExponentSign,
    Power,
}

impl Number {
    fn advance(self, b: u8) -> Option<Option<Self>> {
        use Number::*;
        Some(Some(match (self, b) {
            (Sign, b'0') => Zero,
            (Sign, b'1'..=b'9') | (Integer, b'0'..=b'9') => Integer,
            (Integer | Zero, b'.') => Dot,
            (Dot | Fraction, b'0'..=b'9') => Fraction,
            (Integer | Zero | Fraction, b'e' | b'E') => Exponent,
            (Exponent, b'+' | b'-') => ExponentSign,
            (Exponent | ExponentSign | Power, b'0'..=b'9') => Power,
            (Integer | Zero | Fraction | Power, _) => return Some(None),
            _ => return None,
        }))
    }
}

#[derive(Clone, Copy)]
enum Phase {
    Root,
    Object,
    Key,
    KeyText,
    Colon,
    Array,
    Value,
    Text,
    After,
    Done,
}

#[derive(Clone, Copy)]
enum Value {
    String(usize, usize),
    False,
    Other,
}

#[derive(Clone, Copy)]
struct Member {
    object: usize,
    start: usize,
    end: usize,
    value: Value,
}

/// The scanner resolves all syntax and escapes once. Each event belongs
/// to one wire byte, with continuation bytes of a literal or escape skipped.
#[derive(Clone, Copy)]
enum Event {
    Skip,
    Byte(u8),
    Escape(char),
    Key(u8),
    Text { root: bool },
    False,
}

struct Json {
    // Bytes already checked while reading a literal or escape.
    skip: usize,
    phase: Phase,
    // Zero denotes an array. Each object has a unique positive value index.
    stack: [usize; MAX_DEPTH],
    depth: usize,
    values: usize,
    number: Option<Number>,
}

impl Json {
    fn new() -> Self {
        Self {
            skip: 0,
            phase: Phase::Root,
            stack: [0; MAX_DEPTH],
            depth: 0,
            values: 0,
            number: None,
        }
    }

    fn hex(input: &[u8]) -> Option<u32> {
        let [a, b, c, d, ..] = input else {
            return None;
        };
        let digit = |b: &u8| char::from(*b).to_digit(16);
        Some((digit(a)? << 12) | (digit(b)? << 8) | (digit(c)? << 4) | digit(d)?)
    }

    fn escape(&mut self, input: &[u8]) -> Option<char> {
        self.skip = 1;
        Some(match *input.first()? {
            b @ (b'"' | b'\\' | b'/') => char::from(b),
            b'b' => '\x08',
            b'f' => '\x0c',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                self.skip = 5;
                let hi = Self::hex(input.get(1..)?)?;
                let value = if (0xd800..=0xdbff).contains(&hi) {
                    self.skip = 11;
                    let [b'\\', b'u', rest @ ..] = input.get(5..)? else {
                        return None;
                    };
                    let lo = Self::hex(rest)?;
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

    fn push(&mut self, object: usize) -> Option<()> {
        *self.stack.get_mut(self.depth)? = object;
        self.depth += 1;
        self.phase = if object == 0 {
            Phase::Array
        } else {
            Phase::Object
        };
        Some(())
    }

    fn close(&mut self) -> Option<()> {
        self.depth = self.depth.checked_sub(1)?;
        self.phase = if self.depth == 0 {
            Phase::Done
        } else {
            Phase::After
        };
        Some(())
    }

    fn string(&mut self, b: u8, object: usize, rest: &[u8]) -> Option<Event> {
        Some(match b {
            b'"' if matches!(self.phase, Phase::KeyText) => {
                self.phase = Phase::Colon;
                Event::Key(u8::try_from(object).ok()?)
            }
            b'"' => {
                self.phase = Phase::After;
                Event::Text { root: object == 1 }
            }
            b'\\' => Event::Escape(self.escape(rest)?),
            0..=31 => return None,
            _ => Event::Byte(b),
        })
    }

    fn value(&mut self, b: u8, object: usize, rest: &[u8]) -> Option<Event> {
        if self.values == MAX_VALUES {
            return None;
        }
        self.values += 1;
        self.phase = Phase::After;
        match b {
            b'{' => self.push(self.values)?,
            b'[' => self.push(0)?,
            b'"' => {
                self.phase = Phase::Text;
            }
            b'f' if matches!(rest, [b'a', b'l', b's', b'e', ..]) => {
                self.skip = 4;
                if object == 1 {
                    return Some(Event::False);
                }
            }
            b't' if matches!(rest, [b'r', b'u', b'e', ..]) => self.skip = 3,
            b'n' if matches!(rest, [b'u', b'l', b'l', ..]) => self.skip = 3,
            b'-' => self.number = Some(Number::Sign),
            b'0' => self.number = Some(Number::Zero),
            b'1'..=b'9' => self.number = Some(Number::Integer),
            _ => return None,
        }
        Some(Event::Skip)
    }

    fn step(&mut self, b: u8, rest: &[u8]) -> Option<Event> {
        use Phase::*;
        if self.skip > 0 {
            self.skip -= 1;
            return Some(Event::Skip);
        }
        let object = self.stack[self.depth.saturating_sub(1)];
        if let Some(number) = self.number.take() {
            self.number = number.advance(b)?;
            if self.number.is_some() {
                return Some(Event::Skip);
            }
        }
        match (self.phase, b) {
            (Text | KeyText, _) => return self.string(b, object, rest),
            (_, b' ' | b'\t' | b'\r' | b'\n') => (),
            (Root, b'{') => {
                self.values = 1;
                self.push(1)?;
            }
            (Object, b'}') | (Array, b']') => self.close()?,
            (Object | Key, b'"') => {
                self.phase = KeyText;
            }
            (Colon, b':') => self.phase = Value,
            (Array | Value, _) => return self.value(b, object, rest),
            (After, b',') => self.phase = if object == 0 { Value } else { Key },
            (After, b']') if object == 0 => self.close()?,
            (After, b'}') if object != 0 => self.close()?,
            _ => return None,
        }
        Some(Event::Skip)
    }
}

struct Fields {
    // Decoded strings cannot outgrow the wire representation. Member
    // offsets keep escaped names comparable without reparsing or per-key allocation.
    text: [u8; MAX_BYTES],
    start: usize,
    written: usize,
    members: [Member; MAX_VALUES],
    count: usize,
}

impl Fields {
    fn collect(parser: &mut Unverified<'_>) -> Option<Self> {
        let mut fields = Self {
            text: [0; MAX_BYTES],
            start: 0,
            written: 0,
            members: [Member {
                object: 0,
                start: 0,
                end: 0,
                value: Value::Other,
            }; MAX_VALUES],
            count: 0,
        };
        while parser.position < parser.raw.len() {
            match parser.next()? {
                Event::Skip => (),
                Event::Byte(b) => {
                    *fields.text.get_mut(fields.written)? = b;
                    fields.written += 1;
                }
                Event::Escape(c) => {
                    let mut buf = [0; 4];
                    let encoded = c.encode_utf8(&mut buf).as_bytes();
                    let end = fields.written.checked_add(encoded.len())?;
                    fields
                        .text
                        .get_mut(fields.written..end)?
                        .copy_from_slice(encoded);
                    fields.written = end;
                }
                Event::Key(object) => {
                    *fields.members.get_mut(fields.count)? = Member {
                        object: usize::from(object),
                        start: fields.start,
                        end: fields.written,
                        value: Value::Other,
                    };
                    fields.count += 1;
                    fields.start = fields.written;
                }
                Event::Text { root } => {
                    if root {
                        fields.members.get_mut(fields.count.checked_sub(1)?)?.value =
                            Value::String(fields.start, fields.written);
                    }
                    fields.start = fields.written;
                }
                Event::False => {
                    fields.members.get_mut(fields.count.checked_sub(1)?)?.value = Value::False
                }
            }
        }
        Some(fields)
    }

    fn verify(&self, binding: Binding<'_>, expected: &[u8; 32]) -> Option<()> {
        let (mut kind, mut origin, mut challenge) = (None, None, None);
        for (i, field) in self.members.get(..self.count)?.iter().enumerate() {
            let key = self.text.get(field.start..field.end)?;
            for earlier in &self.members[..i] {
                if earlier.object == field.object
                    && self.text.get(earlier.start..earlier.end)? == key
                {
                    return None;
                }
            }
            if field.object != 1 {
                continue;
            }
            let value = match field.value {
                Value::String(a, b) => self.text.get(a..b),
                _ => None,
            };
            match key {
                b"type" => kind = Some(value?),
                b"origin" => origin = Some(value?),
                b"challenge" => challenge = Some(decode_challenge(value?)?),
                b"crossOrigin" if !matches!(field.value, Value::False) => return None,
                b"topOrigin" => return None,
                _ => (),
            }
        }
        (kind? == binding.purpose.client_data_type().as_bytes()
            && origin? == binding.origin.as_bytes()
            && super::equal32(&challenge?, expected))
        .then_some(())
    }
}
