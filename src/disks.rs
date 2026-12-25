//! Angeschlossene Festplatten auflisten und öffnen.

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::ptr;

use windows_sys::Win32::Storage::FileSystem::{
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{
    IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, IOCTL_DISK_GET_DRIVE_LAYOUT_EX,
    IOCTL_STORAGE_GET_DEVICE_NUMBER, IOCTL_STORAGE_QUERY_PROPERTY,
};

use crate::device::FileDevice;
use crate::partition::GPT_TYPE_APFS;

/// So viele Plattennummern werden abgeklappert.
const MAX_DISKS: u32 = 64;
/// Partitionstyp von HFS+ und APFS auf Platten mit MBR.
const MBR_TYPE_APPLE: u8 = 0xAF;
/// Platzhalter vor einer GPT. Windows meldet ihn nur, wenn es die GPT selbst
/// nicht findet, weil das USB-Gehäuse eine andere Sektorgröße vorgibt.
const MBR_TYPE_PROTECTIVE: u8 = 0xEE;

#[derive(Clone, PartialEq, Eq)]
pub struct Disk {
    pub number: u32,
    pub model: String,
    pub size: u64,
    sector: usize,
    /// Partitionstabelle, wie Windows sie meldet. Dient auch als
    /// Erkennungsmerkmal, ob noch dieselbe Platte steckt.
    layout: Vec<u8>,
}

impl Disk {
    /// Alle Platten. Braucht keine Adminrechte und liest nichts von der Platte.
    pub fn list() -> Vec<Self> {
        (0..MAX_DISKS).filter_map(Self::query).collect()
    }

    fn query(number: u32) -> Option<Self> {
        let file = open(number, 0).ok()?;
        let geometry = control(&file, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, &[], 256).ok()?;
        let sector = le32(&geometry, 20)? as usize;
        let size = u64::from_le_bytes(geometry.get(24..32)?.try_into().ok()?);
        Some(Self {
            number,
            model: model(&file).unwrap_or_else(|| "Festplatte".into()),
            size,
            sector,
            layout: control(&file, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, &[], 64 * 1024)
                .unwrap_or_default(),
        })
    }

    /// Ob auf der Platte laut Partitionstabelle APFS liegen kann. Alle anderen
    /// Platten, also auch die von Windows, fasst das Tool gar nicht erst an.
    pub fn may_have_apfs(&self) -> bool {
        const MBR: u32 = 0;
        const GPT: u32 = 1;
        const HEAD: usize = 48;
        const ENTRY: usize = 144;
        let Some(style) = le32(&self.layout, 0) else {
            return false;
        };
        let count = le32(&self.layout, 4).unwrap_or(0) as usize;
        let entries = self.layout.get(HEAD..).unwrap_or_default();
        let mut entries = entries.chunks_exact(ENTRY).take(count);
        match style {
            GPT => entries.any(|e| e[32..48] == GPT_TYPE_APFS),
            MBR => entries.any(|e| [MBR_TYPE_APPLE, MBR_TYPE_PROTECTIVE].contains(&e[32])),
            // Ohne Partitionstabelle kann der Container bei Block 0 beginnen.
            _ => true,
        }
    }

    /// Öffnet die Platte zum Lesen. Dafür verlangt Windows Adminrechte.
    pub fn open(&self) -> io::Result<FileDevice> {
        const GENERIC_READ: u32 = 0x8000_0000;
        let file = open(self.number, GENERIC_READ)?;
        Ok(FileDevice::from_disk(file, self.size, self.sector))
    }
}

impl Disk {
    /// Ob die geöffnete Platte noch angeschlossen ist. Greift nicht auf den
    /// Datenträger zu, weckt also keine schlafende Festplatte.
    pub fn responds(device: &FileDevice) -> bool {
        control(device.file(), IOCTL_STORAGE_GET_DEVICE_NUMBER, &[], 16).is_ok()
    }
}

fn open(number: u32, access: u32) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(access)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .open(format!("\\\\.\\PhysicalDrive{number}"))
}

fn control(file: &File, code: u32, input: &[u8], room: usize) -> io::Result<Vec<u8>> {
    // u64 statt u8, weil Windows die Strukturen ausgerichtet erwartet.
    let mut out = vec![0u64; room.div_ceil(8)];
    let mut len = 0;
    // SAFETY: Beide Puffer sind so groß wie angegeben und leben über den Aufruf.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            code,
            input.as_ptr().cast::<c_void>(),
            input.len() as u32,
            out.as_mut_ptr().cast(),
            (out.len() * 8) as u32,
            &mut len,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut bytes: Vec<u8> = out.iter().flat_map(|w| w.to_le_bytes()).collect();
    bytes.truncate(len as usize);
    Ok(bytes)
}

fn model(file: &File) -> Option<String> {
    // STORAGE_PROPERTY_QUERY für StorageDeviceProperty, alles null.
    let descriptor = control(file, IOCTL_STORAGE_QUERY_PROPERTY, &[0; 12], 4096).ok()?;
    let text = |at: usize| {
        let start = le32(&descriptor, at)? as usize;
        let bytes = descriptor.get(start..).filter(|_| start > 0)?;
        let end = bytes.iter().position(|c| *c == 0).unwrap_or(bytes.len());
        Some(String::from_utf8_lossy(&bytes[..end]).trim().to_owned())
    };
    let name = [text(12), text(16)]
        .into_iter()
        .flatten()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    (!name.is_empty()).then_some(name)
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Baut `DRIVE_LAYOUT_INFORMATION_EX` mit je einer Partition pro Typ.
    fn disk(style: u32, types: &[&[u8]]) -> Disk {
        let mut layout = vec![0; 48];
        layout[..4].copy_from_slice(&style.to_le_bytes());
        layout[4..8].copy_from_slice(&(types.len() as u32).to_le_bytes());
        for kind in types {
            let mut entry = [0; 144];
            entry[32..32 + kind.len()].copy_from_slice(kind);
            layout.extend_from_slice(&entry);
        }
        Disk {
            number: 0,
            model: String::new(),
            size: 0,
            sector: 512,
            layout,
        }
    }

    #[test]
    fn only_possible_apfs_disks_are_opened() {
        const NTFS: &[u8] = &[7];
        let windows_data = [0xA2; 16];
        assert!(disk(1, &[&windows_data, &GPT_TYPE_APFS]).may_have_apfs());
        assert!(!disk(1, &[&windows_data]).may_have_apfs());
        assert!(disk(0, &[NTFS, &[0xAF]]).may_have_apfs());
        assert!(disk(0, &[&[0xEE]]).may_have_apfs());
        assert!(!disk(0, &[NTFS]).may_have_apfs());
        assert!(disk(2, &[]).may_have_apfs());
    }
}
