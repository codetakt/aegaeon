//! Canonical single-frame PNG images for Environment-owned presentation assets.

use base64::{engine::general_purpose::STANDARD, Engine};
use png::{BitDepth, ColorType, DecodeOptions, Decoder, Encoder, Limits, SrgbRenderingIntent};
use std::io::{Cursor, Write};

mod validation;

pub const MAX_PNG_BYTES: usize = 256 * 1024;
const MAX_AXIS: u32 = 1024;

#[derive(Debug, thiserror::Error)]
#[error("Expected one PNG within the hosted asset limits")]
pub struct InvalidPng;

/// Check the encoded length before allocating an upload buffer. STANDARD also
/// checks padding and the unused bits in the last base64 quantum.
pub fn canonicalize_upload(encoded: &str) -> Result<Vec<u8>, InvalidPng> {
    if encoded.is_empty() || encoded.len() > MAX_PNG_BYTES.div_ceil(3) * 4 {
        return Err(InvalidPng);
    }
    let mut input = vec![0; (encoded.len() / 4 * 3).min(MAX_PNG_BYTES)];
    let size = STANDARD
        .decode_slice(encoded, &mut input)
        .map_err(|_| InvalidPng)?;
    canonicalize_png(&input[..size])
}

pub fn canonicalize_png(input: &[u8]) -> Result<Vec<u8>, InvalidPng> {
    if input.len() > MAX_PNG_BYTES {
        return Err(InvalidPng);
    }
    let compressed = validation::image_data(input)?;
    let mut options = DecodeOptions::default();
    options.set_ignore_checksums(false);
    options.set_skip_ancillary_crc_failures(false);
    options.set_ignore_text_chunk(true);
    options.set_ignore_iccp_chunk(true);
    let mut decoder = Decoder::new_with_options(Cursor::new(input), options);
    // External RGBA8 output is at most 4 MiB. Leave headroom in the 16 MiB
    // budget for the input, inflate state, row buffers and small codec tables.
    decoder.set_limits(Limits {
        bytes: 2 * 1024 * 1024,
    });
    decoder.set_transformations(png::Transformations::normalize_to_color8());
    let header = decoder.read_header_info().map_err(|_| InvalidPng)?;
    if !(1..=MAX_AXIS).contains(&header.width) || !(1..=MAX_AXIS).contains(&header.height) {
        return Err(InvalidPng);
    }
    validation::check_stream(&compressed, header)?;
    drop(compressed);
    let mut reader = decoder.read_info().map_err(|_| InvalidPng)?;
    let size = reader
        .output_buffer_size()
        .filter(|s| *s <= 4 * 1024 * 1024)
        .ok_or(InvalidPng)?;
    let mut pixels = vec![0; size];
    let frame = reader.next_frame(&mut pixels).map_err(|_| InvalidPng)?;
    reader.finish().map_err(|_| InvalidPng)?;
    drop(reader);
    encode(&frame, &pixels)
}

fn encode(frame: &png::OutputInfo, pixels: &[u8]) -> Result<Vec<u8>, InvalidPng> {
    let mut output = vec![0; MAX_PNG_BYTES];
    let mut destination = Cursor::new(output.as_mut_slice());
    let mut encoder = Encoder::new(&mut destination, frame.width, frame.height);
    encoder.set_color(ColorType::Rgba);
    encoder.set_depth(BitDepth::Eight);
    encoder.set_source_srgb(SrgbRenderingIntent::Perceptual);
    let mut writer = encoder.write_header().map_err(|_| InvalidPng)?;
    let mut stream = writer.stream_writer().map_err(|_| InvalidPng)?;
    let mut row = Vec::with_capacity(frame.width as usize * 4);
    for source in pixels.chunks_exact(frame.line_size) {
        if frame.color_type == ColorType::Rgba {
            stream.write_all(source).map_err(|_| InvalidPng)?;
            continue;
        }
        row.clear();
        for sample in source.chunks_exact(frame.color_type.samples()) {
            let rgba = match *sample {
                [g] => [g, g, g, 255],
                [g, a] => [g, g, g, a],
                [r, g, b] => [r, g, b, 255],
                _ => return Err(InvalidPng),
            };
            row.extend_from_slice(&rgba);
        }
        stream.write_all(&row).map_err(|_| InvalidPng)?;
    }
    stream.finish().map_err(|_| InvalidPng)?;
    writer.finish().map_err(|_| InvalidPng)?;
    let used = usize::try_from(destination.position()).map_err(|_| InvalidPng)?;
    output.truncate(used);
    Ok(output)
}

#[cfg(test)]
mod tests;
