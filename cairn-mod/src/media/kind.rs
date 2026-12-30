//! The type allowlist: the type served is
//! decided from the blob's first bytes (magic numbers), never from a
//! declared `mimeType` or a source's `Content-Type`.

/// The length of a blob's head: the bytes the type is detected from.
pub const HEAD_BYTES: usize = 4096;

/// An allowlisted media type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MediaType {
    /// `image/jpeg`.
    Jpeg,
    /// `image/png`.
    Png,
    /// `image/gif`.
    Gif,
    /// `image/webp`.
    Webp,
    /// `image/avif`.
    Avif,
    /// `video/mp4`.
    Mp4,
    /// `video/webm`.
    Webm,
}

/// Every allowlisted type.
pub const ALLOWED: [MediaType; 7] = [
    MediaType::Jpeg,
    MediaType::Png,
    MediaType::Gif,
    MediaType::Webp,
    MediaType::Avif,
    MediaType::Mp4,
    MediaType::Webm,
];

/// ISO-BMFF brands that are AVIF images.
const AVIF_BRANDS: [&[u8; 4]; 2] = [b"avif", b"avis"];
/// ISO-BMFF brands that are not MP4 video (HEIF images, QuickTime).
const NOT_MP4_BRANDS: [&[u8; 4]; 7] = [
    b"heic", b"heix", b"hevc", b"hevx", b"mif1", b"msf1", b"qt  ",
];

impl MediaType {
    /// The MIME type served.
    pub fn mime(self) -> &'static str {
        match self {
            Self::Jpeg => "image/jpeg",
            Self::Png => "image/png",
            Self::Gif => "image/gif",
            Self::Webp => "image/webp",
            Self::Avif => "image/avif",
            Self::Mp4 => "video/mp4",
            Self::Webm => "video/webm",
        }
    }

    /// The file extension of `Content-Disposition`.
    pub fn ext(self) -> &'static str {
        match self {
            Self::Jpeg => "jpg",
            Self::Png => "png",
            Self::Gif => "gif",
            Self::Webp => "webp",
            Self::Avif => "avif",
            Self::Mp4 => "mp4",
            Self::Webm => "webm",
        }
    }

    /// An image (the image path).
    pub fn is_image(self) -> bool {
        !matches!(self, Self::Mp4 | Self::Webm)
    }

    /// The type a stored MIME text names (`subject_blob.detected_type`).
    pub fn from_mime(text: &str) -> Option<Self> {
        ALLOWED.into_iter().find(|t| t.mime() == text)
    }

    /// The type of a blob whose first bytes are `head` (at most
    /// [`HEAD_BYTES`], or the whole blob when shorter), or `None` when it is
    /// outside the allowlist (SVG, HTML, PDF, anything unrecognized).
    pub fn detect(head: &[u8]) -> Option<Self> {
        if head.starts_with(&[0xFF, 0xD8, 0xFF]) {
            return Some(Self::Jpeg);
        }
        if head.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
            return Some(Self::Png);
        }
        if head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a") {
            return Some(Self::Gif);
        }
        if head.len() >= 12 && &head[..4] == b"RIFF" && &head[8..12] == b"WEBP" {
            return Some(Self::Webp);
        }
        if head.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
            // EBML: WebM only when its DocType says so (not Matroska).
            return head.windows(4).any(|w| w == b"webm").then_some(Self::Webm);
        }
        Self::iso_bmff(head)
    }

    /// An ISO-BMFF file (`ftyp` box first): AVIF by its major or a
    /// compatible brand, MP4 for any other brand that is not HEIF or
    /// QuickTime.
    fn iso_bmff(head: &[u8]) -> Option<Self> {
        if head.len() < 12 || &head[4..8] != b"ftyp" {
            return None;
        }
        let size = usize::try_from(u32::from_be_bytes([head[0], head[1], head[2], head[3]]))
            .unwrap_or(0)
            .clamp(12, head.len());
        let major: &[u8] = &head[8..12];
        let compatible = head.get(16..size).unwrap_or(&[]);
        let brands =
            std::iter::once(major).chain(compatible.as_chunks::<4>().0.iter().map(|b| &b[..]));
        let brands: Vec<&[u8]> = brands.collect();
        if brands
            .iter()
            .any(|b| AVIF_BRANDS.iter().any(|a| &a[..] == *b))
        {
            return Some(Self::Avif);
        }
        if NOT_MP4_BRANDS.iter().any(|b| &b[..] == major) {
            return None;
        }
        Some(Self::Mp4)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A minimal PNG head.
    pub(crate) fn png(len: usize) -> Vec<u8> {
        let mut b = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        b.resize(len.max(8), 0x42);
        b
    }

    /// A minimal MP4 head (`ftyp isom`).
    pub(crate) fn mp4(len: usize) -> Vec<u8> {
        let mut b = vec![0, 0, 0, 0x18];
        b.extend_from_slice(b"ftypisom\0\0\x02\0isomiso2");
        b.resize(len.max(24), 0x37);
        b
    }

    fn ftyp(major: &[u8; 4], compatible: &[&[u8; 4]]) -> Vec<u8> {
        let size = 16 + 4 * compatible.len();
        let mut b = u32::try_from(size).unwrap().to_be_bytes().to_vec();
        b.extend_from_slice(b"ftyp");
        b.extend_from_slice(major);
        b.extend_from_slice(&[0, 0, 0, 0]);
        for c in compatible {
            b.extend_from_slice(*c);
        }
        b.extend_from_slice(&[0u8; 32]);
        b
    }

    #[test]
    fn each_allowed_type_is_detected_from_its_magic() {
        assert_eq!(
            MediaType::detect(&[0xFF, 0xD8, 0xFF, 0xE0, 1]),
            Some(MediaType::Jpeg)
        );
        assert_eq!(MediaType::detect(&png(40)), Some(MediaType::Png));
        assert_eq!(MediaType::detect(b"GIF89a.."), Some(MediaType::Gif));
        assert_eq!(
            MediaType::detect(b"RIFF\0\0\0\0WEBPVP8 "),
            Some(MediaType::Webp)
        );
        assert_eq!(
            MediaType::detect(&ftyp(b"avif", &[b"mif1"])),
            Some(MediaType::Avif)
        );
        assert_eq!(
            MediaType::detect(&ftyp(b"mif1", &[b"avif"])),
            Some(MediaType::Avif)
        );
        assert_eq!(MediaType::detect(&mp4(64)), Some(MediaType::Mp4));
        assert_eq!(
            MediaType::detect(&ftyp(b"mp42", &[b"isom"])),
            Some(MediaType::Mp4)
        );
        let mut webm = vec![0x1A, 0x45, 0xDF, 0xA3, 0x9F, 0x42, 0x82, 0x84];
        webm.extend_from_slice(b"webm\x42\x87");
        assert_eq!(MediaType::detect(&webm), Some(MediaType::Webm));
        for t in ALLOWED {
            assert_eq!(MediaType::from_mime(t.mime()), Some(t));
        }
    }

    #[test]
    fn script_carriers_and_lookalikes_are_not_allowed() {
        for head in [
            &b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>"[..],
            b"<?xml version=\"1.0\"?><svg>",
            b"<!DOCTYPE html><html><script>",
            b"%PDF-1.7\n",
            b"",
            b"\x89PN",
            // Matroska, not WebM.
            &[
                0x1A, 0x45, 0xDF, 0xA3, 0x42, 0x82, 0x88, b'm', b'a', b't', b'r', b'o', b's', b'k',
                b'a',
            ],
        ] {
            assert_eq!(MediaType::detect(head), None, "{head:?}");
        }
        assert_eq!(MediaType::detect(&ftyp(b"heic", &[b"mif1"])), None);
        assert_eq!(MediaType::detect(&ftyp(b"qt  ", &[])), None);
        assert_eq!(MediaType::from_mime("image/svg+xml"), None);
        assert_eq!(MediaType::from_mime("text/html"), None);
    }

    #[test]
    fn images_and_videos_are_told_apart() {
        assert!(MediaType::Png.is_image() && MediaType::Avif.is_image());
        assert!(!MediaType::Mp4.is_image() && !MediaType::Webm.is_image());
        assert_eq!(MediaType::Jpeg.ext(), "jpg");
    }
}
