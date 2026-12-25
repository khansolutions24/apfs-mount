//! Findet APFS-Container auf einer Platte oder in einem Image.

use std::io;
use std::sync::Arc;

use crate::device::{BlockRead, Window};

/// GPT-Typ `7C3457EF-0000-11AA-AA11-00306543ECAC` (Apple APFS), wie er auf der
/// Platte steht.
pub const GPT_TYPE_APFS: [u8; 16] = [
    0xEF, 0x57, 0x34, 0x7C, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC,
];

/// Lage eines APFS-Containers auf dem Datenträger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extent {
    pub start: u64,
    pub len: u64,
}

impl Extent {
    pub fn window(self, device: &Arc<dyn BlockRead>) -> Arc<dyn BlockRead> {
        Arc::new(Window::new(Arc::clone(device), self.start, self.len))
    }
}

/// Ob an `offset` ein APFS-Container beginnt (Kennung `NXSB`).
pub fn is_container(device: &dyn BlockRead, offset: u64) -> bool {
    let mut head = [0; 512];
    device.read_at(offset, &mut head).is_ok() && &head[32..36] == b"NXSB"
}

/// Alle APFS-Container des Datenträgers in der Reihenfolge ihrer Lage.
pub fn find_containers(device: &dyn BlockRead) -> io::Result<Vec<Extent>> {
    if is_container(device, 0) {
        return Ok(vec![Extent {
            start: 0,
            len: device.len(),
        }]);
    }
    // Manche USB-Gehäuse melden eine andere Sektorgröße als der Mac beim
    // Partitionieren gesehen hat, deshalb werden beide probiert.
    let mut found = Vec::new();
    for sector in [512, 4096] {
        if let Some(partitions) = read_gpt(device, sector) {
            found = partitions;
            break;
        }
    }
    if found.is_empty() {
        found = read_mbr(device)?;
    }
    found.retain(|p| is_container(device, p.start));
    found.sort_by_key(|p| p.start);
    Ok(found)
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn le64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

fn read_gpt(device: &dyn BlockRead, sector: u64) -> Option<Vec<Extent>> {
    let mut header = [0; 512];
    device.read_at(sector, &mut header).ok()?;
    if &header[..8] != b"EFI PART" {
        return None;
    }
    let table = le64(&header, 72).checked_mul(sector)?;
    let count = le32(&header, 80).min(1024) as usize;
    let size = le32(&header, 84) as usize;
    if !(128..=4096).contains(&size) {
        return None;
    }
    let mut entries = vec![0; count * size];
    device.read_at(table, &mut entries).ok()?;
    Some(
        entries
            .chunks_exact(size)
            .filter(|e| e[..16] != [0; 16])
            .filter_map(|e| {
                let (first, last) = (le64(e, 32), le64(e, 40));
                let sectors = last.checked_sub(first)?.checked_add(1)?;
                Some(Extent {
                    start: first.checked_mul(sector)?,
                    len: sectors.checked_mul(sector)?,
                })
            })
            .collect(),
    )
}

fn read_mbr(device: &dyn BlockRead) -> io::Result<Vec<Extent>> {
    let mut mbr = [0; 512];
    device.read_at(0, &mut mbr)?;
    if mbr[510..] != [0x55, 0xAA] {
        return Ok(Vec::new());
    }
    Ok(mbr[446..510]
        .chunks_exact(16)
        .filter(|e| e[4] != 0 && e[4] != 0xEE)
        .map(|e| Extent {
            start: u64::from(le32(e, 8)) * 512,
            len: u64::from(le32(e, 12)) * 512,
        })
        .collect())
}
