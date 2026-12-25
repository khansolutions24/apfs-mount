//! Transparent komprimierte Dateien (`com.apple.decmpfs`).
//!
//! macOS packt vor allem Programme und Systemdateien so. Der Inhalt steckt
//! entweder direkt im Attribut oder in 64-KiB-Stücken in der Resource Fork.

use std::io::Read;
use std::sync::Arc;

use super::cache::Cache;
use super::volume::{Attribute, Volume};
use super::{Error, Result, bytes, corrupt, le32, le64};

const CHUNK: u64 = 65536;
const MAGIC: &[u8] = b"fpmc";
pub const HEADER: usize = 16;
/// Größter Inhalt, der direkt im Attribut liegen kann (mit Reserve).
const MAX_INLINE: u64 = 1 << 24;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Method {
    /// Ganz ohne Kennbyte.
    Raw,
    /// Unkomprimiert hinter einem Kennbyte.
    Stored,
    Zlib,
    Lzvn,
    Lzfse,
}

pub struct Compressed {
    pub size: u64,
    method: Method,
    source: Attribute,
    /// Lage der Stücke in `source`.
    chunks: Vec<(u64, u64)>,
    chunk_size: u64,
    cache: Cache<usize, Arc<Vec<u8>>>,
}

/// Größe der entpackten Datei laut Kopf des Attributs.
pub fn uncompressed_size(header: &[u8]) -> Result<u64> {
    if bytes(header, 0, 4)? != MAGIC {
        return corrupt("Kompressionskopf ist unbekannt");
    }
    le64(header, 8)
}

impl Compressed {
    /// `fork` liefert die Resource Fork, falls der Inhalt dort liegt.
    pub fn open(
        volume: &Volume,
        attribute: Vec<u8>,
        fork: impl FnOnce() -> Result<Option<Attribute>>,
    ) -> Result<Self> {
        let size = uncompressed_size(&attribute)?;
        let kind = le32(&attribute, 4)?;
        let (method, in_fork) = match kind {
            1 => (Method::Raw, false),
            3 => (Method::Zlib, false),
            4 => (Method::Zlib, true),
            7 => (Method::Lzvn, false),
            8 => (Method::Lzvn, true),
            9 => (Method::Stored, false),
            10 => (Method::Stored, true),
            11 => (Method::Lzfse, false),
            12 => (Method::Lzfse, true),
            _ => {
                return Err(Error::Unsupported(format!("Kompressionsart {kind}")));
            }
        };

        let (source, chunks, chunk_size);
        if in_fork {
            let Some(fork) = fork()? else {
                return corrupt("Komprimierte Datei ohne Resource Fork");
            };
            chunks = if method == Method::Zlib {
                zlib_table(volume, &fork)?
            } else {
                offset_table(volume, &fork)?
            };
            chunk_size = CHUNK;
            source = fork;
        } else {
            if size > MAX_INLINE {
                return corrupt("Komprimierte Datei hat eine unmögliche Größe");
            }
            let len = (attribute.len() - HEADER) as u64;
            chunks = vec![(HEADER as u64, len)];
            chunk_size = size.max(1);
            source = Attribute::Embedded(attribute);
        }
        if (chunks.len() as u64) < size.div_ceil(chunk_size) {
            return corrupt("Komprimierte Datei ist unvollständig");
        }
        Ok(Self {
            size,
            method,
            source,
            chunks,
            chunk_size,
            cache: Cache::new(16),
        })
    }

    /// Füllt `buf`; der Bereich liegt innerhalb der Datei.
    pub fn read(&self, volume: &Volume, mut offset: u64, mut buf: &mut [u8]) -> Result<()> {
        while !buf.is_empty() {
            let chunk = self.chunk(volume, (offset / self.chunk_size) as usize)?;
            let skip = (offset % self.chunk_size) as usize;
            let n = buf.len().min(chunk.len() - skip);
            buf[..n].copy_from_slice(&chunk[skip..skip + n]);
            buf = &mut buf[n..];
            offset += n as u64;
        }
        Ok(())
    }

    fn chunk(&self, volume: &Volume, i: usize) -> Result<Arc<Vec<u8>>> {
        if let Some(chunk) = self.cache.get(&i) {
            return Ok(chunk);
        }
        let (at, len) = self.chunks[i];
        // Ungünstige Daten werden größer, aber nie um mehr als ein paar Bytes.
        if len > self.chunk_size.max(CHUNK) * 2 {
            return corrupt("Komprimiertes Stück ist zu groß");
        }
        let mut packed = vec![0; len as usize];
        self.source.read(volume, at, &mut packed)?;
        let expected = self.chunk_size.min(self.size - i as u64 * self.chunk_size);
        let chunk = Arc::new(unpack(self.method, &packed, expected as usize)?);
        self.cache.insert(i, Arc::clone(&chunk), 1);
        Ok(chunk)
    }
}

/// Tabelle der zlib-Variante: Kopf der Resource Fork (Big Endian), dann
/// Anzahl und je Stück Offset und Länge.
fn zlib_table(volume: &Volume, fork: &Attribute) -> Result<Vec<(u64, u64)>> {
    let mut head = [0; 4];
    fork.read(volume, 0, &mut head)?;
    let base = u64::from(u32::from_be_bytes(head)) + 4;
    fork.read(volume, base, &mut head)?;
    let count = u64::from(u32::from_le_bytes(head));
    if count * 8 > fork.len() {
        return corrupt("Kompressionstabelle ist zu groß");
    }
    let mut table = vec![0; count as usize * 8];
    fork.read(volume, base + 4, &mut table)?;
    table
        .chunks_exact(8)
        .map(|e| Ok((base + u64::from(le32(e, 0)?), u64::from(le32(e, 4)?))))
        .collect()
}

/// Tabelle der übrigen Varianten: aufeinanderfolgende Anfangsoffsets, der
/// erste ist zugleich die Größe der Tabelle.
fn offset_table(volume: &Volume, fork: &Attribute) -> Result<Vec<(u64, u64)>> {
    let mut head = [0; 4];
    fork.read(volume, 0, &mut head)?;
    let len = u32::from_le_bytes(head);
    if u64::from(len) > fork.len() || len < 8 {
        return corrupt("Kompressionstabelle ist zu groß");
    }
    let mut table = vec![0; len as usize / 4 * 4];
    fork.read(volume, 0, &mut table)?;
    let offsets: Vec<u64> = table
        .chunks_exact(4)
        .map(|e| le32(e, 0).map(u64::from))
        .collect::<Result<_>>()?;
    offsets
        .windows(2)
        .map(|w| match w[1].checked_sub(w[0]) {
            Some(len) => Ok((w[0], len)),
            None => corrupt("Kompressionstabelle ist unsortiert"),
        })
        .collect()
}

fn unpack(method: Method, packed: &[u8], expected: usize) -> Result<Vec<u8>> {
    if expected == 0 {
        return Ok(Vec::new());
    }
    let Some((&first, rest)) = packed.split_first() else {
        return corrupt("Komprimiertes Stück ist leer");
    };
    // Lohnt sich das Packen nicht, legt macOS das Stück hinter einem Kennbyte
    // ab, mit dem der jeweilige Datenstrom nie beginnen könnte.
    let stored = match method {
        Method::Raw => Some(packed),
        Method::Stored => Some(rest),
        Method::Zlib => (first & 0x0F == 0x0F).then_some(rest),
        Method::Lzvn => (first == 0x06).then_some(rest),
        Method::Lzfse => (first == 0xFF).then_some(rest),
    };
    if let Some(data) = stored {
        return Ok(bytes(data, 0, expected)?.to_vec());
    }
    let mut out = vec![0; expected];
    let done = match method {
        Method::Zlib => flate2::read::ZlibDecoder::new(packed)
            .read_exact(&mut out)
            .is_ok(),
        Method::Lzvn => ferrosys_lzfse::decompress_lzvn(packed, &mut out)
            .is_ok_and(|d| d.produced == expected),
        _ => ferrosys_lzfse::decompress_lzfse(packed, &mut out)
            .is_ok_and(|d| d.produced == expected),
    };
    if !done {
        return corrupt("Komprimiertes Stück lässt sich nicht entpacken");
    }
    Ok(out)
}
