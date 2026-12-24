//! CTAP canonical COSE_Key. Exact wire prefixes also bind kty, alg and crv.
use super::cbor::Cursor;

pub const MAX_BYTES: usize = 110;
pub const MAX_DEPTH: usize = 1;
pub const MAX_PAIRS: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Es256,
    Es384,
    Ed25519,
}

impl Algorithm {
    pub(super) fn read(c: &mut Cursor<'_>) -> Option<Self> {
        match c.byte()? {
            0x26 => Some(Self::Es256),
            0x38 if c.byte()? == 34 => Some(Self::Es384),
            0x27 => Some(Self::Ed25519),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
pub struct Key<'a> {
    raw: &'a [u8],
    algorithm: Algorithm,
    x: &'a [u8],
    y: Option<&'a [u8]>,
}

impl<'a> Key<'a> {
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }

    /// SEC1 uncompressed EC point or the 32 raw Ed25519 bytes.
    pub fn verification_key(&self) -> Vec<u8> {
        match self.y {
            Some(y) => [&[4][..], self.x, y].concat(),
            None => self.x.to_vec(),
        }
    }
}

pub(super) fn read<'a>(cursor: &mut Cursor<'a>) -> Option<Key<'a>> {
    let raw = cursor.0;
    let count = cursor.byte()?;
    cursor.literal(&[1])?;
    let kind = cursor.byte()?;
    cursor.literal(&[3])?;
    let algorithm = Algorithm::read(cursor)?;
    cursor.literal(&[0x20])?;
    let size = match (count, kind, algorithm, cursor.byte()?) {
        (0xa5, 2, Algorithm::Es256, 1) => 32,
        (0xa5, 2, Algorithm::Es384, 2) => 48,
        (0xa4, 1, Algorithm::Ed25519, 6) => 32,
        _ => return None,
    };
    cursor.literal(&[0x21, 0x58, size])?;
    let x = cursor.take(size.into())?;
    let y = if algorithm == Algorithm::Ed25519 {
        None
    } else {
        cursor.literal(&[0x22, 0x58, size])?;
        Some(cursor.take(size.into())?)
    };
    let raw = raw.get(..raw.len().checked_sub(cursor.0.len())?)?;
    (raw.len() <= MAX_BYTES).then_some(Key {
        raw,
        algorithm,
        x,
        y,
    })
}

pub fn parse(raw: &[u8]) -> Option<Key<'_>> {
    if raw.len() > MAX_BYTES {
        return None;
    }
    let mut cursor = Cursor(raw);
    let key = read(&mut cursor)?;
    cursor.0.is_empty().then_some(key)
}
