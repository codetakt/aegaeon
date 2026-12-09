use super::InvalidPng;
use flate2::{Decompress, FlushDecompress, Status};

pub(super) fn image_data(input: &[u8]) -> Result<Vec<u8>, InvalidPng> {
    let mut chunks = input.strip_prefix(b"\x89PNG\r\n\x1a\n").ok_or(InvalidPng)?;
    let mut data = Vec::with_capacity(input.len());
    let mut first = true;
    let mut image_ended = false;
    let mut palette_or_data = false;
    let mut colors = ColorDescription::default();
    while !chunks.is_empty() {
        let (header, rest) = chunks.split_at_checked(8).ok_or(InvalidPng)?;
        let size = u32::from_be_bytes(header[..4].try_into().map_err(|_| InvalidPng)?) as usize;
        let kind = &header[4..];
        let (payload, rest) = rest.split_at_checked(size).ok_or(InvalidPng)?;
        let (checksum, rest) = rest.split_at_checked(4).ok_or(InvalidPng)?;
        let mut crc = crc32fast::Hasher::new();
        crc.update(kind);
        crc.update(payload);
        if checksum != crc.finalize().to_be_bytes()
            || !kind.iter().all(u8::is_ascii_alphabetic)
            || !kind[2].is_ascii_uppercase()
            || first != (kind == b"IHDR")
        {
            return Err(InvalidPng);
        }
        colors.observe(kind, payload, palette_or_data)?;
        palette_or_data |= matches!(kind, b"PLTE" | b"IDAT");
        match kind {
            b"acTL" | b"fcTL" | b"fdAT" => return Err(InvalidPng),
            b"IDAT" if !image_ended => data.extend_from_slice(payload),
            b"IEND" if rest.is_empty() && size == 0 && !data.is_empty() => {
                if (colors.gamma || colors.primaries) && !colors.srgb {
                    return Err(InvalidPng);
                }
                return Ok(data);
            }
            b"IHDR" | b"PLTE" => {}
            _ if kind[0].is_ascii_lowercase() => {}
            _ => return Err(InvalidPng),
        }
        image_ended |= kind != b"IDAT" && !data.is_empty();
        first = false;
        chunks = rest;
    }
    Err(InvalidPng)
}

// The encoder emits sRGB samples. Accept untagged images as sRGB and check
// explicit profiles before the decoder can ignore or discard their metadata.
#[derive(Default)]
struct ColorDescription {
    srgb: bool,
    gamma: bool,
    primaries: bool,
}

impl ColorDescription {
    fn observe(&mut self, kind: &[u8], data: &[u8], after_palette: bool) -> Result<(), InvalidPng> {
        // PNG 3, table 17: compatibility values accompanying an sRGB declaration.
        const SRGB_PRIMARIES: [u32; 8] =
            [31_270, 32_900, 64_000, 33_000, 30_000, 60_000, 15_000, 6000];
        let seen = match kind {
            b"sRGB" if matches!(data, [0..=3]) => &mut self.srgb,
            b"gAMA" if data == 45_455_u32.to_be_bytes() => &mut self.gamma,
            b"cHRM"
                if data.len() == 32
                    && data
                        .chunks_exact(4)
                        .zip(SRGB_PRIMARIES)
                        .all(|(chunk, expected)| chunk == expected.to_be_bytes()) =>
            {
                &mut self.primaries
            }
            b"sRGB" | b"gAMA" | b"cHRM" | b"iCCP" | b"cICP" | b"mDCV" | b"cLLI" => {
                return Err(InvalidPng)
            }
            _ => return Ok(()),
        };
        if after_palette || *seen {
            return Err(InvalidPng);
        }
        *seen = true;
        Ok(())
    }
}

// Some image readers discard excess samples once the bitmap is full. Validate
// the compressed stream length with a fixed scratch buffer before pixel decode.
pub(super) fn check_stream(compressed: &[u8], info: &png::Info<'_>) -> Result<(), InvalidPng> {
    let samples = info.color_type.samples();
    let bits = info.bit_depth as usize * samples;
    let mut expected = 0;
    let mut pass = |x, y, dx, dy| {
        let width = info.width.saturating_sub(x).div_ceil(dx) as usize;
        let height = info.height.saturating_sub(y).div_ceil(dy) as usize;
        if width != 0 {
            expected += ((width * bits).div_ceil(8) + 1) * height;
        }
    };
    if info.interlaced {
        for (x, y, dx, dy) in [
            (0, 0, 8, 8),
            (4, 0, 8, 8),
            (0, 4, 4, 8),
            (2, 0, 4, 4),
            (0, 2, 2, 4),
            (1, 0, 2, 2),
            (0, 1, 1, 2),
        ] {
            pass(x, y, dx, dy);
        }
    } else {
        pass(0, 0, 1, 1);
    }
    let mut inflater = Decompress::new(true);
    let mut scratch = [0; 8192];
    loop {
        let previous = (inflater.total_in(), inflater.total_out());
        let window = scratch
            .len()
            .min(expected + 1 - inflater.total_out() as usize);
        let status = inflater
            .decompress(
                &compressed[inflater.total_in() as usize..],
                &mut scratch[..window],
                FlushDecompress::None,
            )
            .map_err(|_| InvalidPng)?;
        if inflater.total_out() > expected as u64 {
            return Err(InvalidPng);
        }
        if status == Status::StreamEnd {
            return if inflater.total_in() == compressed.len() as u64
                && inflater.total_out() == expected as u64
            {
                Ok(())
            } else {
                Err(InvalidPng)
            };
        }
        if previous == (inflater.total_in(), inflater.total_out()) {
            return Err(InvalidPng);
        }
    }
}
