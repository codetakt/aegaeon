//! Canonical registration envelope. Certificate and signature bytes are
//! untrusted until the separate verification adapter accepts them.
use super::{auth_data, cbor::Cursor, cose::Algorithm};
pub const MAX_BYTES: usize = 65535;
pub const MAX_DEPTH: usize = 3;
pub const MAX_PAIRS: usize = 3;
pub const MAX_CERTS: usize = 6;
pub const MAX_CERT_BYTES: usize = 16384;
pub const MAX_SIGNATURE: usize = 104;

pub struct Chain<'a> {
    certs: [&'a [u8]; MAX_CERTS],
    len: usize,
}

impl<'a> Chain<'a> {
    pub fn certificates(&self) -> &[&'a [u8]] {
        &self.certs[..self.len]
    }
}

pub enum Statement<'a> {
    None,
    SelfSigned {
        algorithm: Algorithm,
        signature: &'a [u8],
    },
    Full {
        algorithm: Algorithm,
        signature: &'a [u8],
        chain: Chain<'a>,
    },
}
pub struct Object<'a> {
    pub data: auth_data::Data<'a>,
    pub statement: Statement<'a>,
}

fn packed<'a>(c: &mut Cursor<'a>) -> Option<Statement<'a>> {
    let map = c.byte()?;
    if !matches!(map, 0xa2 | 0xa3) {
        return None;
    }
    c.literal(b"\x63alg")?;
    let algorithm = Algorithm::read(c)?;
    c.literal(b"\x63sig")?;
    let signature = c.bytes(MAX_SIGNATURE)?;
    if map == 0xa2 {
        return Some(Statement::SelfSigned {
            algorithm,
            signature,
        });
    }
    c.literal(b"\x63x5c")?;
    let n = usize::from(c.byte()?.checked_sub(0x80)?);
    if !(1..=MAX_CERTS).contains(&n) {
        return None;
    }
    let mut chain = Chain {
        certs: [&[]; MAX_CERTS],
        len: n,
    };
    for slot in &mut chain.certs[..n] {
        *slot = c.bytes(MAX_CERT_BYTES)?;
    }
    Some(Statement::Full {
        algorithm,
        signature,
        chain,
    })
}

pub fn parse<'a>(raw: &'a [u8], rp_hash: &[u8; 32], require_uv: bool) -> Option<Object<'a>> {
    if raw.len() > MAX_BYTES {
        return None;
    }
    let mut c = Cursor(raw);
    c.literal(b"\xa3\x63fmt")?;
    let statement = match c.byte()? {
        0x64 => {
            c.literal(b"none\x67attStmt\xa0")?;
            Statement::None
        }
        0x66 => {
            c.literal(b"packed\x67attStmt")?;
            packed(&mut c)?
        }
        _ => return None,
    };
    c.literal(b"\x68authData")?;
    let bytes = c.bytes(auth_data::MAX_BYTES)?;
    if !c.0.is_empty() {
        return None;
    }
    let data = auth_data::parse(bytes, rp_hash, require_uv, auth_data::Ceremony::Create).ok()?;
    if let Statement::SelfSigned { algorithm, .. } = &statement {
        if *algorithm != data.credential?.key.algorithm() {
            return None;
        }
    }
    Some(Object { data, statement })
}
