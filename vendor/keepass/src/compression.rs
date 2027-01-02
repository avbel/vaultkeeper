use flate2::read::GzDecoder;
#[cfg(feature = "save_kdbx4")]
use flate2::write::GzEncoder;
#[cfg(feature = "save_kdbx4")]
use flate2::Compression as Flate2Compression;
use std::io::Read;
#[cfg(feature = "save_kdbx4")]
use std::io::Write;

/// The most a database, or the attachments inside its XML together, may decompress to.
pub const MAX_DECOMPRESSED: usize = 128 << 20;

pub trait Compression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error>;
    /// Fails with `FileTooLarge` when the result would be longer than `limit`.
    fn decompress(&self, in_buffer: &[u8], limit: usize) -> Result<Vec<u8>, std::io::Error>;
}

pub struct NoCompression;

impl Compression for NoCompression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        Ok(in_buffer.to_vec())
    }
    fn decompress(&self, in_buffer: &[u8], limit: usize) -> Result<Vec<u8>, std::io::Error> {
        if in_buffer.len() > limit {
            return Err(std::io::ErrorKind::FileTooLarge.into());
        }
        Ok(in_buffer.to_vec())
    }
}

pub struct GZipCompression;

impl Compression for GZipCompression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        let mut res = Vec::new();
        let mut encoder = GzEncoder::new(&mut res, Flate2Compression::default());
        encoder.write_all(in_buffer)?;
        encoder.flush()?;
        encoder.finish()?;
        Ok(res)
    }
    fn decompress(&self, in_buffer: &[u8], limit: usize) -> Result<Vec<u8>, std::io::Error> {
        let mut res = Vec::new();
        let decoder = GzDecoder::new(in_buffer);
        decoder.take(limit as u64 + 1).read_to_end(&mut res)?;
        if res.len() > limit {
            return Err(std::io::ErrorKind::FileTooLarge.into());
        }
        Ok(res)
    }
}
