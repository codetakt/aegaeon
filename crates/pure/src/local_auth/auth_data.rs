//! Authenticator data for one registration or assertion. Signature checking
//! must precede any use of the parsed counter or backup state.
use super::{
    cbor::Cursor,
    cose, counter,
    flags::{self, BackupState},
    LocalAuthError,
};
pub const MAX_ID: usize = 1023;
pub const MAX_BYTES: usize = 37 + 18 + MAX_ID + cose::MAX_BYTES + 14;
pub const MAX_DEPTH: usize = cose::MAX_DEPTH;
pub const MAX_EXTENSION_PAIRS: usize = 1;

#[derive(Clone, Copy)]
pub struct Credential<'a> {
    pub aaguid: &'a [u8; 16],
    pub id: &'a [u8],
    pub key: cose::Key<'a>,
}

pub struct Data<'a> {
    pub raw: &'a [u8],
    pub flags: u8,
    pub backup: BackupState,
    pub counter: u32,
    pub credential: Option<Credential<'a>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Encoding,
    Policy(LocalAuthError),
}

#[derive(Clone, Copy)]
pub enum Ceremony {
    Create,
    Get { eligible: bool, stored: u32 },
}

fn credential<'a>(c: &mut Cursor<'a>) -> Option<Credential<'a>> {
    let aaguid = c.take(16)?.try_into().ok()?;
    let len = usize::from(u16::from_be_bytes(c.take(2)?.try_into().ok()?));
    if !(1..=MAX_ID).contains(&len) {
        return None;
    }
    Some(Credential {
        aaguid,
        id: c.take(len)?,
        key: cose::read(c)?,
    })
}

pub fn parse<'a>(
    raw: &'a [u8],
    rp_hash: &[u8; 32],
    require_uv: bool,
    ceremony: Ceremony,
) -> Result<Data<'a>, Error> {
    use Error::{Encoding, Policy};
    if raw.len() > MAX_BYTES {
        return Err(Encoding);
    }
    let mut c = Cursor(raw);
    let hash = c.take(32).ok_or(Encoding)?;
    if !super::equal32(hash, rp_hash) {
        return Err(Encoding);
    }
    let flags = c.byte().ok_or(Encoding)?;
    let initial = matches!(ceremony, Ceremony::Create);
    if (flags & 0x40 != 0) != initial {
        return Err(Encoding);
    }
    let counter = u32::from_be_bytes(
        c.take(4)
            .ok_or(Encoding)?
            .try_into()
            .map_err(|_| Encoding)?,
    );
    let credential = if initial {
        Some(credential(&mut c).ok_or(Encoding)?)
    } else {
        None
    };
    // Ignore credProtect only in its canonical, single-pair encoding.
    // Neither this output nor the empty map changes the RP or UV policy.
    if flags & 0x80 != 0 {
        match c.byte() {
            Some(0xa0) => (),
            Some(0xa1) => {
                c.literal(b"\x6bcredProtect").ok_or(Encoding)?;
                if !matches!(c.byte(), Some(1..=3)) {
                    return Err(Encoding);
                }
            }
            _ => return Err(Encoding),
        }
    }
    if !c.0.is_empty() {
        return Err(Encoding);
    }
    let previous = match ceremony {
        Ceremony::Create => None,
        Ceremony::Get { eligible, .. } => Some(eligible),
    };
    let backup = flags::check_flags(flags, require_uv, previous).map_err(Policy)?;
    match ceremony {
        Ceremony::Create => {
            counter::validate_registration_counter(counter).map_err(Policy)?;
        }
        Ceremony::Get { stored, .. } => {
            counter::evaluate_counter_transition(stored, counter).map_err(Policy)?;
        }
    }
    Ok(Data {
        raw,
        flags,
        backup,
        counter,
        credential,
    })
}
