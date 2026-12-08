//! Opaque sRGB values emitted by the hosted stylesheet.
mod srgb;

use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub(super) struct Rgb(pub(super) u32);

impl TryFrom<String> for Rgb {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let error = "presentation colors must be # followed by six hexadecimal digits";
        let hex = value.strip_prefix('#').ok_or(error)?;
        if hex.len() != 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(error);
        }
        u32::from_str_radix(hex, 16).map(Self).map_err(|_| error)
    }
}

impl fmt::Display for Rgb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{:06x}", self.0)
    }
}

impl From<Rgb> for String {
    fn from(rgb: Rgb) -> Self {
        rgb.to_string()
    }
}

impl Rgb {
    fn luminance(self) -> f64 {
        let [_, r, g, b] = self.0.to_be_bytes();
        let linear = |byte: u8| f64::from_bits(srgb::LINEAR_SRGB_BITS[usize::from(byte)]);
        0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b)
    }

    pub(super) fn contrast(self, other: Self) -> f64 {
        let a = self.luminance();
        let b = other.luminance();
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }

    pub(super) fn legible_on(self, background: Self, minimum: f64) -> Self {
        if self.contrast(background) >= minimum {
            return self;
        }
        let black = Self(0x000000);
        let white = Self(0xffffff);
        if black.contrast(background) >= white.contrast(background) {
            black
        } else {
            white
        }
    }

    /// Blend the actual 8-bit sRGB channels used by the stylesheet.
    pub(super) fn mix(self, other: Self, percent: u32) -> Self {
        let a = self.0.to_be_bytes();
        let b = other.0.to_be_bytes();
        let channel = |i: usize| {
            ((u32::from(a[i]) * (100 - percent) + u32::from(b[i]) * percent + 50) / 100) as u8
        };
        Self(u32::from_be_bytes([0, channel(1), channel(2), channel(3)]))
    }
}

#[cfg(test)]
mod tests {
    use super::srgb::LINEAR_SRGB_BITS;

    #[test]
    fn pinned_channels_follow_the_srgb_transfer_curve() {
        for byte in 0..=u8::MAX {
            let channel = f64::from(byte) / 255.0;
            let expected = if channel <= 0.04045 {
                channel / 12.92
            } else {
                ((channel + 0.055) / 1.055).powf(2.4)
            };
            let actual = f64::from_bits(LINEAR_SRGB_BITS[usize::from(byte)]);
            assert!((actual - expected).abs() < 1e-14, "sRGB channel {byte}");
        }
    }
}
