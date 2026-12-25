//! Lesender Zugriff auf Festplatten, Partitionen und Image-Dateien.
//!
//! Hier gibt es absichtlich keine Schreibfunktion, und alle Dateien werden nur
//! mit Leserecht geöffnet. Das Tool kann eine Mac-Platte also nicht verändern.

use std::fs::File;
use std::io;
use std::sync::Arc;

/// Etwas, aus dem sich an beliebiger Stelle lesen lässt.
pub trait BlockRead: Send + Sync {
    /// Füllt `buf` vollständig ab Byte `offset`.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()>;

    fn len(&self) -> u64;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl BlockRead for Vec<u8> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let start = usize::try_from(offset).map_err(|_| eof())?;
        let end = start.checked_add(buf.len()).ok_or_else(eof)?;
        buf.copy_from_slice(self.get(start..end).ok_or_else(eof)?);
        Ok(())
    }

    fn len(&self) -> u64 {
        self.as_slice().len() as u64
    }
}

fn eof() -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "Lesezugriff hinter dem Ende des Datenträgers",
    )
}

/// Eine geöffnete Datei oder physische Festplatte.
pub struct FileDevice {
    file: File,
    len: u64,
    /// 1 bei Image-Dateien, bei echten Platten die Sektorgröße. Windows nimmt
    /// dort nur Zugriffe an, die auf ganze Sektoren fallen.
    sector: usize,
}

/// Größter Einzelzugriff beim Umkopieren über den ausgerichteten Puffer.
const BOUNCE_PAGES: usize = 256;

#[derive(Clone)]
#[repr(C, align(4096))]
struct Page([u8; 4096]);

impl FileDevice {
    /// Öffnet eine Image-Datei (Rohabbild einer Platte oder eines Containers).
    pub fn open_image(path: &std::path::Path) -> io::Result<Self> {
        let file = File::open(path)?;
        let len = file.metadata()?.len();
        Ok(Self {
            file,
            len,
            sector: 1,
        })
    }

    /// Verpackt eine bereits geöffnete Festplatte.
    pub fn from_disk(file: File, len: u64, sector: usize) -> Self {
        Self {
            file,
            len,
            sector: sector.clamp(512, 4096),
        }
    }

    pub fn file(&self) -> &File {
        &self.file
    }

    fn read_exact_at(&self, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
        while !buf.is_empty() {
            match read_some(&self.file, offset, buf) {
                Ok(0) => return Err(eof()),
                Ok(n) => {
                    buf = &mut buf[n..];
                    offset += n as u64;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

#[cfg(windows)]
fn read_some(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    std::os::windows::fs::FileExt::seek_read(file, buf, offset)
}

#[cfg(unix)]
fn read_some(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    std::os::unix::fs::FileExt::read_at(file, buf, offset)
}

impl BlockRead for FileDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let end = offset.checked_add(buf.len() as u64).ok_or_else(eof)?;
        if end > self.len {
            return Err(eof());
        }
        let sector = self.sector as u64;
        let aligned = offset.is_multiple_of(sector)
            && (buf.len() as u64).is_multiple_of(sector)
            && (buf.as_ptr() as usize).is_multiple_of(self.sector);
        if self.sector == 1 || aligned {
            return self.read_exact_at(offset, buf);
        }

        let mut bounce = vec![Page([0; 4096]); BOUNCE_PAGES.min(buf.len() / 4096 + 2)];
        // SAFETY: `Page` ist ein lückenloses Bytefeld, der Bereich gehört `bounce`.
        let bounce = unsafe {
            std::slice::from_raw_parts_mut(bounce.as_mut_ptr().cast::<u8>(), bounce.len() * 4096)
        };
        let mut done = 0;
        while done < buf.len() {
            let pos = offset + done as u64;
            let skip = (pos % sector) as usize;
            let want = (buf.len() - done).min(bounce.len() - skip);
            let span = (skip + want).next_multiple_of(self.sector);
            self.read_exact_at(pos - skip as u64, &mut bounce[..span])?;
            buf[done..done + want].copy_from_slice(&bounce[skip..skip + want]);
            done += want;
        }
        Ok(())
    }

    fn len(&self) -> u64 {
        self.len
    }
}

/// Ausschnitt eines Datenträgers, also eine Partition.
pub struct Window {
    inner: Arc<dyn BlockRead>,
    start: u64,
    len: u64,
}

impl Window {
    pub fn new(inner: Arc<dyn BlockRead>, start: u64, len: u64) -> Self {
        let len = len.min(inner.len().saturating_sub(start));
        Self { inner, start, len }
    }
}

impl BlockRead for Window {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        match offset.checked_add(buf.len() as u64) {
            Some(end) if end <= self.len => self.inner.read_at(self.start + offset, buf),
            _ => Err(eof()),
        }
    }

    fn len(&self) -> u64 {
        self.len
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Unausgerichtete Zugriffe müssen über den Puffer dieselben Bytes liefern.
    #[test]
    fn unaligned_reads_match_the_file() {
        let data: Vec<u8> = (0..3_000_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let len = data.len() / 4096 * 4096;
        let path = std::env::temp_dir().join(format!("apfs-mount-dev-{}", std::process::id()));
        std::fs::write(&path, &data[..len]).unwrap();
        let dev = FileDevice::from_disk(File::open(&path).unwrap(), len as u64, 512);
        for (offset, size) in [(0, 512), (1, 1), (511, 2), (513, 1_500_000), (4096, 8192), (len - 3, 3)] {
            let mut buf = vec![0; size];
            dev.read_at(offset as u64, &mut buf).unwrap();
            assert!(buf == data[offset..offset + size], "{offset}+{size}");
        }
        assert!(dev.read_at(len as u64 - 1, &mut [0; 2]).is_err());
        drop(dev);
        std::fs::remove_file(path).unwrap();
    }
}
