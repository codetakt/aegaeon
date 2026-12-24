//! The v1 grammar only needs fixed maps, short arrays, byte strings and
//! literal tokens. Never skip an unknown CBOR item or allocate from a length.
#[derive(Clone, Copy)]
pub(super) struct Cursor<'a>(pub &'a [u8]);

impl<'a> Cursor<'a> {
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }

    pub fn literal(&mut self, token: &[u8]) -> Option<()> {
        for &byte in token {
            if self.byte()? != byte {
                return None;
            }
        }
        Some(())
    }

    pub fn byte(&mut self) -> Option<u8> {
        let (&byte, tail) = self.0.split_first()?;
        self.0 = tail;
        Some(byte)
    }

    pub fn bytes(&mut self, limit: usize) -> Option<&'a [u8]> {
        let len = match self.byte()? {
            b @ 0x41..=0x57 => usize::from(b - 0x40),
            0x58 => {
                let n = self.byte()?;
                if n < 24 {
                    return None;
                }
                usize::from(n)
            }
            0x59 => {
                let n = u16::from_be_bytes(self.take(2)?.try_into().ok()?);
                if n < 256 {
                    return None;
                }
                usize::from(n)
            }
            _ => return None,
        };
        if len > limit {
            return None;
        }
        self.take(len)
    }
}
