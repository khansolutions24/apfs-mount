//! Schmale Anbindung an WinFsp, den Treiber hinter dem Laufwerk.
//!
//! Die DLL wird erst zur Laufzeit geladen. So lässt sich das Tool ohne WinFsp
//! bauen, und fehlt der Treiber, gibt es einen verständlichen Hinweis statt
//! eines Ladefehlers. Aufbau und Reihenfolge der Felder folgen `winfsp.h` und
//! `fsctl.h` aus WinFsp 2.x.

use std::ffi::c_void;
use std::ptr;

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};

pub type NtStatus = i32;

pub mod status {
    use super::NtStatus;

    const fn code(value: u32) -> NtStatus {
        value as NtStatus
    }

    pub const SUCCESS: NtStatus = 0;
    pub const REPARSE: NtStatus = 0x104;
    pub const BUFFER_OVERFLOW: NtStatus = code(0x8000_0005);
    pub const INVALID_DEVICE_REQUEST: NtStatus = code(0xC000_0010);
    pub const END_OF_FILE: NtStatus = code(0xC000_0011);
    pub const BUFFER_TOO_SMALL: NtStatus = code(0xC000_0023);
    pub const OBJECT_NAME_NOT_FOUND: NtStatus = code(0xC000_0034);
    pub const OBJECT_PATH_NOT_FOUND: NtStatus = code(0xC000_003A);
    pub const MEDIA_WRITE_PROTECTED: NtStatus = code(0xC000_00A2);
    pub const NOT_SUPPORTED: NtStatus = code(0xC000_00BB);
    pub const INTERNAL_ERROR: NtStatus = code(0xC000_00E5);
    pub const FILE_CORRUPT: NtStatus = code(0xC000_0102);
    pub const IO_DEVICE_ERROR: NtStatus = code(0xC000_0185);
    pub const NOT_A_REPARSE_POINT: NtStatus = code(0xC000_0275);
}

/// Einzelbits aus dem ersten Flag-Feld von `FSP_FSCTL_VOLUME_PARAMS`.
pub mod volume_flags {
    pub const CASE_SENSITIVE_SEARCH: u32 = 1 << 0;
    pub const CASE_PRESERVED_NAMES: u32 = 1 << 1;
    pub const UNICODE_ON_DISK: u32 = 1 << 2;
    pub const REPARSE_POINTS: u32 = 1 << 4;
    pub const READ_ONLY_VOLUME: u32 = 1 << 9;
    pub const POST_CLEANUP_WHEN_MODIFIED_ONLY: u32 = 1 << 10;
    pub const PASS_QUERY_DIRECTORY_FILE_NAME: u32 = 1 << 13;
    /// Jeder geöffnete Handle bekommt seinen eigenen Kontext.
    pub const CONTEXT_PER_HANDLE: u32 = 1 << 16;
}

#[repr(C)]
pub struct VolumeParams {
    pub version: u16,
    pub sector_size: u16,
    pub sectors_per_allocation_unit: u16,
    pub max_component_length: u16,
    pub creation_time: u64,
    pub serial_number: u32,
    pub transact_timeout: u32,
    pub irp_timeout: u32,
    pub irp_capacity: u32,
    /// Wie lange der Kernel Metadaten behält (ms), `u32::MAX` heißt für immer.
    pub file_info_timeout: u32,
    pub flags: u32,
    pub prefix: [u16; 192],
    pub file_system_name: [u16; 16],
    pub additional: [u32; 8],
    pub reserved: [u64; 2],
}

#[repr(C)]
pub struct VolumeInfo {
    pub total_size: u64,
    pub free_size: u64,
    /// In Bytes.
    pub label_length: u16,
    pub label: [u16; 32],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FileInfo {
    pub attributes: u32,
    pub reparse_tag: u32,
    pub allocation_size: u64,
    pub file_size: u64,
    pub creation_time: u64,
    pub last_access_time: u64,
    pub last_write_time: u64,
    pub change_time: u64,
    pub index_number: u64,
    pub hard_links: u32,
    pub ea_size: u32,
}

/// Was hinter dem `FileInfo`-Zeiger von `Open` tatsächlich liegt.
#[repr(C)]
pub struct OpenFileInfo {
    pub info: FileInfo,
    pub normalized_name: *mut u16,
    /// In Bytes. Eingang: Platz im Puffer, Ausgang: Länge des Namens.
    pub normalized_name_size: u16,
}

pub const MAX_NAME: usize = 255;

#[repr(C)]
pub struct DirInfo {
    /// Belegte Bytes einschließlich Name.
    pub size: u16,
    pub info: FileInfo,
    pub padding: [u64; 3],
    pub name: [u16; MAX_NAME],
}

/// Größe von `DirInfo` ohne den Namen.
pub const DIR_INFO_HEAD: usize = std::mem::offset_of!(DirInfo, name);

const _: () = {
    assert!(size_of::<VolumeParams>() == 504);
    assert!(size_of::<VolumeInfo>() == 88);
    assert!(size_of::<FileInfo>() == 72);
    assert!(DIR_INFO_HEAD == 104);
    assert!(size_of::<Interface>() == 512);
};

/// `FSP_FILE_SYSTEM`; nur die vorderen, öffentlichen Felder.
#[repr(C)]
pub struct FileSystem {
    pub version: u16,
    pub user_context: *mut c_void,
}

type Unused = Option<unsafe extern "C" fn()>;

/// `FSP_FILE_SYSTEM_INTERFACE`. Nicht genutzte Funktionen stehen nur als
/// Platzhalter da, damit die Reihenfolge stimmt.
#[repr(C)]
pub struct Interface {
    pub get_volume_info: Option<unsafe extern "C" fn(*mut FileSystem, *mut VolumeInfo) -> NtStatus>,
    pub set_volume_label: Unused,
    pub get_security_by_name: Option<
        unsafe extern "C" fn(
            *mut FileSystem,
            *const u16,
            *mut u32,
            *mut c_void,
            *mut usize,
        ) -> NtStatus,
    >,
    pub create: Option<
        unsafe extern "C" fn(
            *mut FileSystem,
            *const u16,
            u32,
            u32,
            u32,
            *mut c_void,
            u64,
            *mut *mut c_void,
            *mut FileInfo,
        ) -> NtStatus,
    >,
    pub open: Option<
        unsafe extern "C" fn(
            *mut FileSystem,
            *const u16,
            u32,
            u32,
            *mut *mut c_void,
            *mut FileInfo,
        ) -> NtStatus,
    >,
    pub overwrite: Option<
        unsafe extern "C" fn(
            *mut FileSystem,
            *mut c_void,
            u32,
            u8,
            u64,
            *mut FileInfo,
        ) -> NtStatus,
    >,
    pub cleanup: Unused,
    pub close: Option<unsafe extern "C" fn(*mut FileSystem, *mut c_void)>,
    pub read: Option<
        unsafe extern "C" fn(
            *mut FileSystem,
            *mut c_void,
            *mut c_void,
            u64,
            u32,
            *mut u32,
        ) -> NtStatus,
    >,
    pub write: Unused,
    pub flush: Unused,
    pub get_file_info:
        Option<unsafe extern "C" fn(*mut FileSystem, *mut c_void, *mut FileInfo) -> NtStatus>,
    pub set_basic_info: Unused,
    pub set_file_size: Unused,
    pub can_delete: Unused,
    pub rename: Unused,
    pub get_security: Option<
        unsafe extern "C" fn(*mut FileSystem, *mut c_void, *mut c_void, *mut usize) -> NtStatus,
    >,
    pub set_security: Unused,
    pub read_directory: Option<
        unsafe extern "C" fn(
            *mut FileSystem,
            *mut c_void,
            *const u16,
            *const u16,
            *mut c_void,
            u32,
            *mut u32,
        ) -> NtStatus,
    >,
    pub resolve_reparse_points: Option<
        unsafe extern "C" fn(
            *mut FileSystem,
            *const u16,
            u32,
            u8,
            *mut c_void,
            *mut c_void,
            *mut usize,
        ) -> NtStatus,
    >,
    pub get_reparse_point: Option<
        unsafe extern "C" fn(
            *mut FileSystem,
            *mut c_void,
            *const u16,
            *mut c_void,
            *mut usize,
        ) -> NtStatus,
    >,
    pub set_reparse_point: Unused,
    pub delete_reparse_point: Unused,
    pub get_stream_info: Unused,
    pub get_dir_info_by_name: Option<
        unsafe extern "C" fn(*mut FileSystem, *mut c_void, *const u16, *mut DirInfo) -> NtStatus,
    >,
    pub control: Unused,
    pub set_delete: Unused,
    pub create_ex: Unused,
    pub overwrite_ex: Unused,
    pub get_ea: Unused,
    pub set_ea: Unused,
    pub obsolete: Unused,
    pub dispatcher_stopped: Unused,
    pub reserved: [Unused; 31],
}

/// Liefert die Reparse-Daten zu einem Pfad.
pub type ReparseByName = unsafe extern "C" fn(
    *mut FileSystem,
    *mut c_void,
    *const u16,
    u8,
    *mut c_void,
    *mut usize,
) -> NtStatus;

macro_rules! api {
    ($($field:ident = $symbol:literal: fn($($arg:ty),*) $(-> $ret:ty)?;)*) => {
        /// Die geladenen Funktionen der WinFsp-DLL.
        pub struct WinFsp {
            $(pub $field: unsafe extern "C" fn($($arg),*) $(-> $ret)?,)*
        }

        impl WinFsp {
            /// # Safety
            /// `module` muss die geladene WinFsp-DLL sein.
            unsafe fn bind(module: *mut c_void) -> Result<Self, String> {
                Ok(Self {
                    $($field: {
                        let symbol = concat!($symbol, "\0").as_ptr();
                        // SAFETY: Name ist nullterminiert, die Signatur steht so in `winfsp.h`.
                        match unsafe { GetProcAddress(module, symbol) } {
                            Some(f) => unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, unsafe extern "C" fn($($arg),*) $(-> $ret)?>(f) },
                            None => return Err(format!("WinFsp ist zu alt ({} fehlt). Bitte aktualisieren.", $symbol)),
                        }
                    },)*
                })
            }
        }
    };
}

api! {
    create = "FspFileSystemCreate":
        fn(*const u16, *const VolumeParams, *const Interface, *mut *mut FileSystem) -> NtStatus;
    delete = "FspFileSystemDelete": fn(*mut FileSystem);
    set_mount_point = "FspFileSystemSetMountPoint": fn(*mut FileSystem, *const u16) -> NtStatus;
    start_dispatcher = "FspFileSystemStartDispatcher": fn(*mut FileSystem, u32) -> NtStatus;
    stop_dispatcher = "FspFileSystemStopDispatcher": fn(*mut FileSystem);
    add_dir_info = "FspFileSystemAddDirInfo":
        fn(*const DirInfo, *mut c_void, u32, *mut u32) -> u8;
    find_reparse_point = "FspFileSystemFindReparsePoint":
        fn(*mut FileSystem, ReparseByName, *mut c_void, *const u16, *mut u32) -> u8;
    resolve_reparse_points = "FspFileSystemResolveReparsePoints":
        fn(*mut FileSystem, ReparseByName, *mut c_void, *const u16, u32, u8, *mut c_void,
           *mut c_void, *mut usize) -> NtStatus;
}

impl WinFsp {
    pub fn load() -> Result<Self, String> {
        const DLL: &str = if cfg!(target_arch = "aarch64") {
            "winfsp-a64.dll"
        } else if cfg!(target_arch = "x86") {
            "winfsp-x86.dll"
        } else {
            "winfsp-x64.dll"
        };
        let missing = || {
            "Der Treiber WinFsp fehlt. Installation in der Eingabeaufforderung:\n  \
             winget install WinFsp.WinFsp\noder von https://winfsp.dev/rel/"
                .to_owned()
        };
        let dir = install_dir().ok_or_else(missing)?;
        let path = wide(&format!("{dir}bin\\{DLL}"));
        // SAFETY: Nullterminierter Pfad aus dem Installationsordner.
        let module = unsafe { LoadLibraryW(path.as_ptr()) };
        if module.is_null() {
            return Err(missing());
        }
        // SAFETY: Die DLL bleibt bis zum Programmende geladen.
        unsafe { Self::bind(module) }
    }
}

fn install_dir() -> Option<String> {
    let value = wide("InstallDir");
    ["SOFTWARE\\WOW6432Node\\WinFsp", "SOFTWARE\\WinFsp"]
        .into_iter()
        .find_map(|key| {
            let key = wide(key);
            let mut buf = [0u16; 512];
            let mut size = size_of_val(&buf) as u32;
            // SAFETY: Alle Zeiger zeigen auf lokale Puffer der angegebenen Größe.
            let result = unsafe {
                RegGetValueW(
                    HKEY_LOCAL_MACHINE,
                    key.as_ptr(),
                    value.as_ptr(),
                    RRF_RT_REG_SZ,
                    ptr::null_mut(),
                    buf.as_mut_ptr().cast(),
                    &mut size,
                )
            };
            (result == ERROR_SUCCESS).then(|| {
                let len = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
                String::from_utf16_lossy(&buf[..len])
            })
        })
}

/// Nullterminierter UTF-16-Text für Windows-Funktionen.
pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}
