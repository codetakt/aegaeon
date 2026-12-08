use super::*;

fn grayscale(width: u32, height: u32, comment: bool) -> Vec<u8> {
    let mut input = Vec::new();
    let mut encoder = Encoder::new(&mut input, width, height);
    encoder.set_color(ColorType::Grayscale);
    encoder.set_depth(BitDepth::Eight);
    if comment {
        encoder
            .add_text_chunk("Comment".into(), "fixture metadata".into())
            .unwrap();
    }
    let mut writer = encoder.write_header().unwrap();
    writer
        .write_image_data(&vec![127; width as usize * height as usize])
        .unwrap();
    writer.finish().unwrap();
    input
}

#[test]
fn canonical_logo_is_single_srgb_rgba_and_metadata_independent() {
    let input = grayscale(16, 8, true);
    let clean = canonicalize_upload(&STANDARD.encode(&input)).unwrap();
    assert_eq!(canonicalize_png(&grayscale(16, 8, false)).unwrap(), clean);
    assert_eq!(canonicalize_png(&clean).unwrap(), clean);
    assert!(!clean.windows(4).any(|s| s == b"tEXt"));
    let mut reader = Decoder::new(Cursor::new(clean)).read_info().unwrap();
    assert!(reader.info().srgb.is_some());
    assert_eq!(reader.info().color_type, ColorType::Rgba);
    let mut pixels = vec![0; reader.output_buffer_size().unwrap()];
    reader.next_frame(&mut pixels).unwrap();
    assert!(pixels.chunks_exact(4).all(|p| p == [127, 127, 127, 255]));
}

#[test]
fn upload_accepts_only_standard_canonical_base64_and_a_complete_png() {
    let input = grayscale(3, 1, false);
    let encoded = STANDARD.encode(&input);
    for invalid in [
        format!("{encoded}\n"),
        format!("data:image/png;base64,{encoded}"),
        "_-==".into(),
        " ".repeat(MAX_PNG_BYTES.div_ceil(3) * 4 + 1),
    ] {
        assert!(canonicalize_upload(&invalid).is_err());
    }
    assert!(canonicalize_png(&input[..input.len() - 1]).is_err());
    let mut extra = input;
    extra.push(0);
    assert!(canonicalize_png(&extra).is_err());
}

#[test]
fn axis_and_byte_limits_apply_before_publishing() {
    assert!(canonicalize_png(&grayscale(1024, 1024, false)).is_ok());
    assert!(canonicalize_png(&grayscale(1025, 1, false)).is_err());
    assert!(canonicalize_png(&grayscale(1, 1025, false)).is_err());
    assert!(canonicalize_png(&vec![0; MAX_PNG_BYTES + 1]).is_err());
}

#[test]
fn animated_upload_is_rejected() {
    let mut data = Vec::new();
    let mut encoder = Encoder::new(&mut data, 1, 1);
    encoder.set_animated(1, 1).unwrap();
    let mut writer = encoder.write_header().unwrap();
    writer.write_image_data(&[42]).unwrap();
    writer.finish().unwrap();
    assert!(canonicalize_png(&data).is_err());
}
