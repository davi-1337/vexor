use std::io::Read;

use anyhow::{bail, ensure, Context, Result};
use encoding_rs::{Encoding, UTF_8};
use vexor_core::model::HttpResponse;

const MAX_HTML: usize = 1 << 20;

pub(super) struct Input {
    body: Vec<u8>,
    encoding: String,
    charset: &'static Encoding,
}

impl Input {
    pub(super) fn capture(response: &HttpResponse) -> Result<Self> {
        ensure!(response.body.len() <= MAX_HTML, "the HTML input exceeds the 1 MiB preview limit");
        let encoding = response.header("content-encoding").unwrap_or("");
        ensure!(encoding.len() <= 100 && encoding.split(',').count() <= 4,
            "too many or unsupported content encodings");
        let charset = response.header("content-type").and_then(|header| {
            header.split(';').skip(1).filter_map(|s| s.split_once('=')).find_map(|(name, label)| {
                if !name.trim().eq_ignore_ascii_case("charset") { return None; }
                Encoding::for_label(label.trim().trim_matches('"').as_bytes())
            })
        }).unwrap_or(UTF_8);
        Ok(Self { body: response.body.clone(), encoding: encoding.to_ascii_lowercase(), charset })
    }

    pub(super) fn decode(self) -> Result<String> {
        let mut bytes = self.body;
        for encoding in self.encoding.split(',').rev().map(str::trim) {
            bytes = match encoding {
                "" | "identity" => continue,
                "gzip" | "x-gzip" => bounded(flate2::read::MultiGzDecoder::new(&bytes[..])),
                "deflate" => {
                    let zlib = bytes.get(..2).is_some_and(|h| h[0] & 15 == 8 &&
                        u16::from_be_bytes([h[0], h[1]]) % 31 == 0);
                    if zlib { bounded(flate2::read::ZlibDecoder::new(&bytes[..])) }
                    else { bounded(flate2::read::DeflateDecoder::new(&bytes[..])) }
                }
                "br" => bounded(brotli::Decompressor::new(&bytes[..], 4096)),
                "zstd" => {
                    let mut decoder = zstd::stream::read::Decoder::new(&bytes[..])?;
                    decoder.window_log_max(23)?;
                    bounded(decoder)
                }
                _ => bail!("unsupported HTML content encoding"),
            }.context("decoding HTML")?;
        }
        if self.charset == UTF_8 && !bytes.starts_with(b"\xef\xbb\xbf") && !bytes.starts_with(b"\xff\xfe") && !bytes.starts_with(b"\xfe\xff") {
            return Ok(String::from_utf8(bytes).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()));
        }
        Ok(self.charset.decode(&bytes).0.into_owned())
    }
}

fn bounded(reader: impl Read) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(MAX_HTML as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= MAX_HTML, "decoded HTML exceeds the 1 MiB preview limit");
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn rejects_compressed_preview_expansion() {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(&vec![b'x'; MAX_HTML + 1]).unwrap();
        let input = Input { body: encoder.finish().unwrap(), encoding: "gzip".into(), charset: UTF_8 };
        assert!(format!("{:#}", input.decode().unwrap_err()).contains("1 MiB"));
    }
}
