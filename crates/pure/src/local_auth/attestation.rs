//! Bounded registration envelope with unordered maps. Certificate and signature bytes are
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

fn certificates<'a>(c: &mut Cursor<'a>) -> Option<Chain<'a>> {
    let n = usize::from(c.byte()?.checked_sub(0x80)?);
    if !(1..=MAX_CERTS).contains(&n) {
        return None;
    }
    let mut chain = Chain {
        certs: [&[]; MAX_CERTS],
        len: n,
    };
    for (i, slot) in chain.certs.iter_mut().enumerate() {
        if i == n {
            break;
        }
        *slot = c.bytes(MAX_CERT_BYTES)?;
    }
    Some(chain)
}

fn statement<'a>(c: &mut Cursor<'a>) -> Option<Statement<'a>> {
    let full = match c.byte()? {
        0xa0 => return Some(Statement::None),
        0xa2 => false,
        0xa3 => true,
        _ => return None,
    };
    // There are exactly two scalar fields. In a full statement, x5c can
    // precede, separate or follow them. Decode the chain only once.
    let (mut algorithm, mut signature) = (None, None);
    let mut scalar = |c: &mut Cursor<'a>| {
        match c.take(4)? {
            b"\x63alg" if algorithm.is_none() => algorithm = Some(Algorithm::read(c)?),
            b"\x63sig" if signature.is_none() => signature = Some(c.bytes(MAX_SIGNATURE)?),
            _ => return None,
        }
        Some(())
    };
    let mut read = 0;
    for _ in 0..2 {
        if full && matches!(c.0, [0x63, b'x', b'5', b'c', ..]) {
            break;
        }
        scalar(c)?;
        read += 1;
    }
    let chain = if full {
        c.literal(b"\x63x5c")?;
        let chain = certificates(c)?;
        for i in 0..2 {
            if i < read {
                continue;
            }
            scalar(c)?;
        }
        Some(chain)
    } else {
        None
    };
    let (algorithm, signature) = (algorithm?, signature?);
    Some(match chain {
        Some(chain) => Statement::Full {
            algorithm,
            signature,
            chain,
        },
        None => Statement::SelfSigned {
            algorithm,
            signature,
        },
    })
}

pub fn parse<'a>(raw: &'a [u8], rp_hash: &[u8; 32], require_uv: bool) -> Option<Object<'a>> {
    if raw.len() > MAX_BYTES {
        return None;
    }
    let mut c = Cursor(raw);
    c.literal(b"\xa3")?;
    let (mut packed, mut stmt, mut auth) = (None, None, None);
    // The three keys have distinct lengths. Require minimal text headers and
    // the exact key bytes, but defer fmt / attStmt agreement until both exist.
    for _ in 0..MAX_PAIRS {
        match c.byte()? {
            0x63 if packed.is_none() => {
                c.literal(b"fmt")?;
                packed = Some(match c.byte()? {
                    0x64 => {
                        c.literal(b"none")?;
                        false
                    }
                    0x66 => {
                        c.literal(b"packed")?;
                        true
                    }
                    _ => return None,
                });
            }
            0x67 if stmt.is_none() => {
                c.literal(b"attStmt")?;
                stmt = Some(statement(&mut c)?);
            }
            0x68 if auth.is_none() => {
                c.literal(b"authData")?;
                auth = Some(c.bytes(auth_data::MAX_BYTES)?);
            }
            _ => return None,
        }
    }
    let statement = stmt?;
    let is_packed = !matches!(statement, Statement::None);
    if !c.0.is_empty() || packed? != is_packed {
        return None;
    }
    let bytes = auth?;
    let data = auth_data::parse(bytes, rp_hash, require_uv, auth_data::Ceremony::Create).ok()?;
    if let Statement::SelfSigned { algorithm, .. } = &statement {
        if *algorithm != data.credential?.key.algorithm() {
            return None;
        }
    }
    Some(Object { data, statement })
}
