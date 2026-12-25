//! Lesender APFS-Treiber nach Apples „Apple File System Reference“.

mod btree;
mod cache;
mod compress;
mod container;
mod crypto;
mod names;
mod volume;

use std::fmt;
use std::io;

pub use container::{Container, VolumeInfo};
pub use names::{fold, to_windows};
pub use volume::{Dir, DirEntry, FileKind, Inode, OpenFile, ROOT_DIR, Volume};

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug)]
pub enum Error {
    /// Der Datenträger selbst meldet einen Fehler.
    Io(io::Error),
    /// Die Daten ergeben kein gültiges APFS.
    Corrupt(String),
    /// Gültiges APFS, das dieses Tool nicht lesen kann.
    Unsupported(String),
    WrongPassword,
    /// Das Volume ist verschlüsselt und noch nicht entsperrt.
    Locked,
    NotFound,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "Lesefehler: {e}"),
            Self::Corrupt(what) => write!(f, "Beschädigte APFS-Daten: {what}"),
            Self::Unsupported(what) => write!(f, "Nicht unterstützt: {what}"),
            Self::WrongPassword => f.write_str("Falsches Passwort"),
            Self::Locked => f.write_str("Das Volume ist verschlüsselt"),
            Self::NotFound => f.write_str("Nicht gefunden"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

pub(crate) fn corrupt<T>(what: impl Into<String>) -> Result<T> {
    Err(Error::Corrupt(what.into()))
}

// Alle Längen und Offsets stammen von der Platte. Diese Helfer prüfen die
// Grenzen, damit kaputte Daten einen Fehler ergeben und keinen Absturz.

pub(crate) fn bytes(b: &[u8], at: usize, len: usize) -> Result<&[u8]> {
    at.checked_add(len)
        .and_then(|end| b.get(at..end))
        .ok_or_else(|| Error::Corrupt("Struktur ist zu kurz".into()))
}

pub(crate) fn le16(b: &[u8], at: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(bytes(b, at, 2)?.try_into().unwrap()))
}

pub(crate) fn le32(b: &[u8], at: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(bytes(b, at, 4)?.try_into().unwrap()))
}

pub(crate) fn le64(b: &[u8], at: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(bytes(b, at, 8)?.try_into().unwrap()))
}

pub(crate) fn uuid(b: &[u8], at: usize) -> Result<[u8; 16]> {
    Ok(bytes(b, at, 16)?.try_into().unwrap())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::btree::{checksum, checksum_ok};
    use super::*;

    /// Läuft ein Volume ab und liest von jeder Datei den Anfang. Fehler sind
    /// erlaubt, Abstürze und Endlosschleifen nicht.
    fn walk(image: Vec<u8>) -> Result<usize> {
        let container = Container::open(Arc::new(image))?;
        let mut seen = 0;
        for info in container.volumes() {
            let volume = container.open_volume(info)?;
            let mut todo = vec![ROOT_DIR];
            while let Some(id) = todo.pop() {
                let Ok(dir) = volume.read_dir(id) else {
                    continue;
                };
                for entry in &dir.entries {
                    seen += 1;
                    if seen > 200 {
                        return Ok(seen);
                    }
                    if entry.kind == FileKind::Dir {
                        todo.push(entry.id);
                    }
                    if let Ok(target) = volume.read_link(entry.id) {
                        volume.follow_link(id, &target);
                    }
                    let Ok(inode) = volume.inode(entry.id) else {
                        continue;
                    };
                    if let Ok(file) = volume.open_file(&inode) {
                        for at in [0, 4000, file.size() / 2] {
                            let _ = volume.read(&file, at, &mut [0; 9000]);
                        }
                    }
                }
            }
        }
        Ok(seen)
    }

    /// Verfälscht einzelne Bytes und berichtigt danach die Prüfsumme, damit der
    /// Fehler nicht schon dort auffällt.
    #[test]
    fn damaged_metadata_never_panics() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/dfvfs/apfs.raw");
        let image = std::fs::read(path).unwrap();
        assert!(walk(image.clone()).unwrap() > 5);
        let objects: Vec<usize> = (0..image.len() / 4096)
            .map(|i| i * 4096)
            .filter(|at| checksum_ok(&image[*at..at + 4096]) && image[at + 24..at + 28] != [0; 4])
            .collect();
        assert!(objects.len() > 10);

        let mut state = 0x2545_F491_4F6C_DD1Du64;
        let mut random = |below: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 16) as usize % below
        };
        let (mut readable, mut rejected) = (0, 0);
        for _ in 0..2500 {
            let mut damaged = image.clone();
            let at = objects[random(objects.len())];
            for _ in 0..=random(4) {
                // Die Felder am Anfang und Ende eines Blocks sind am ergiebigsten.
                let offset = match random(3) {
                    0 => 8 + random(200),
                    1 => 4095 - random(300),
                    _ => 8 + random(4088),
                };
                damaged[at + offset] = [0, 1, 0x7F, 0xFF, random(256) as u8][random(5)];
            }
            let sum = checksum(&damaged[at + 8..at + 4096]);
            damaged[at..at + 8].copy_from_slice(&sum.to_le_bytes());
            match walk(damaged) {
                Ok(_) => readable += 1,
                Err(_) => rejected += 1,
            }
        }
        assert!(readable > 0 && rejected > 0, "{readable} / {rejected}");
    }
}