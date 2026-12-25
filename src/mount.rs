//! Macht aus einem APFS-Volume ein Windows-Laufwerk.

use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::{Arc, OnceLock};

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_APPEND_DATA, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN,
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES,
    FILE_WRITE_DATA, FILE_WRITE_EA, GetLogicalDrives,
};
use windows_sys::Win32::System::Registry::{
    HKEY_USERS, KEY_READ, RegCloseKey, RegEnumKeyExW, RegOpenKeyExW,
};

use crate::apfs::{Dir, Error, FileKind, Inode, OpenFile, ROOT_DIR, Volume, to_windows};
use crate::winfsp::{
    DIR_INFO_HEAD, DirInfo, FileInfo, FileSystem, Interface, MAX_NAME, NtStatus, OpenFileInfo,
    VolumeInfo, VolumeParams, WinFsp, status, volume_flags, wide,
};

const REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;

/// Jeder darf lesen und ausführen, auch Administratoren nicht mehr als das.
const SECURITY: &str = "O:BAG:BAD:P(A;;0x1200a9;;;WD)";

/// Zugriffsrechte, mit denen sich etwas ändern ließe: Daten, Attribute und
/// Einträge schreiben sowie löschen. Wer sie trotz [`SECURITY`] bekommt (etwa
/// Sicherungsprogramme), wird beim Öffnen abgewiesen. Sonst landeten Änderungen
/// im Cache von Windows und gingen dort unbemerkt verloren.
const CHANGING_ACCESS: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_DELETE_CHILD
    | FILE_WRITE_ATTRIBUTES
    | DELETE;

const DOT: &[u16] = &[b'.' as u16];
const DOTDOT: &[u16] = &[b'.' as u16; 2];
const BACKSLASH: u16 = b'\\' as u16;

/// Ein eingebundenes Laufwerk. Beim Verwerfen wird es ausgehängt.
pub struct Mount {
    pub letter: char,
    fs: *mut FileSystem,
    context: Box<Context>,
}

// SAFETY: WinFsp bindet ein Dateisystem an keinen bestimmten Thread, und der
// Kontext ist selbst `Send`.
unsafe impl Send for Mount {}

struct Context {
    api: Arc<WinFsp>,
    volume: Volume,
    total: u64,
    free: u64,
    security: Vec<u8>,
}

/// Der erste freie Laufwerksbuchstabe ab D.
pub fn free_letter() -> Option<char> {
    ('D'..='Z').find(|c| is_free(*c) && !is_network_drive(*c))
}

/// Ob ein angemeldeter Benutzer den Buchstaben dauerhaft mit einem Netzlaufwerk
/// belegt hat. Mit Adminrechten und im Dienst zeigt `GetLogicalDrives` solche
/// Laufwerke nicht an, im Explorer verdeckten sie das neue Laufwerk aber.
fn is_network_drive(letter: char) -> bool {
    let users = (0..).map_while(|i| {
        let mut name = [0; 256];
        let mut len = name.len() as u32;
        // SAFETY: Puffer und Länge gehören zusammen, Null heißt „nicht gefragt“.
        let result = unsafe {
            RegEnumKeyExW(
                HKEY_USERS,
                i,
                name.as_mut_ptr(),
                &mut len,
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        (result == 0).then(|| String::from_utf16_lossy(&name[..len as usize]))
    });
    for user in users {
        let path = wide(&format!("{user}\\Network\\{letter}"));
        let mut key = ptr::null_mut();
        // SAFETY: Der Text ist nullterminiert, der Schlüssel wird geschlossen.
        unsafe {
            if RegOpenKeyExW(HKEY_USERS, path.as_ptr(), 0, KEY_READ, &mut key) == 0 {
                RegCloseKey(key);
                return true;
            }
        }
    }
    false
}

pub fn is_free(letter: char) -> bool {
    // SAFETY: Funktion ohne Parameter.
    let used = unsafe { GetLogicalDrives() };
    used & (1 << (letter as u32 - 'A' as u32)) == 0
}

impl Mount {
    /// `everyone`: Das Laufwerk über den Mount Manager anlegen. Das braucht
    /// Adminrechte, ist dann aber nötig: Sonst gehörte es zur Admin-Sitzung und
    /// der normale Explorer sähe es nicht.
    pub fn new(
        api: Arc<WinFsp>,
        volume: Volume,
        (total, free): (u64, u64),
        letter: char,
        everyone: bool,
    ) -> Result<Self, String> {
        let mut flags = volume_flags::CASE_PRESERVED_NAMES
            | volume_flags::UNICODE_ON_DISK
            | volume_flags::REPARSE_POINTS
            | volume_flags::READ_ONLY_VOLUME
            | volume_flags::POST_CLEANUP_WHEN_MODIFIED_ONLY
            | volume_flags::PASS_QUERY_DIRECTORY_FILE_NAME
            | volume_flags::CONTEXT_PER_HANDLE;
        if volume.case_sensitive {
            flags |= volume_flags::CASE_SENSITIVE_SEARCH;
        }
        let mut params = VolumeParams {
            version: size_of::<VolumeParams>() as u16,
            sector_size: 512,
            sectors_per_allocation_unit: 8,
            max_component_length: MAX_NAME as u16,
            creation_time: file_time(volume.created),
            serial_number: u32::from_le_bytes(volume.uuid[..4].try_into().unwrap()),
            transact_timeout: 0,
            irp_timeout: 0,
            irp_capacity: 0,
            // Nichts ändert sich, also darf Windows alles im Cache behalten.
            file_info_timeout: u32::MAX,
            flags,
            prefix: [0; 192],
            file_system_name: [0; 16],
            additional: [0; 8],
            reserved: [0; 2],
        };
        for (to, from) in params.file_system_name.iter_mut().zip("APFS".encode_utf16()) {
            *to = from;
        }

        let context = Box::new(Context {
            api: Arc::clone(&api),
            volume,
            total,
            free,
            security: security_descriptor(SECURITY)?,
        });
        let device = wide("WinFsp.Disk");
        let mut fs = ptr::null_mut();
        // SAFETY: Alle Zeiger sind gültig, `INTERFACE` lebt für immer.
        let result = unsafe { (api.create)(device.as_ptr(), &params, &INTERFACE, &mut fs) };
        check(result, "WinFsp kann kein Laufwerk anlegen")?;
        // Ab hier räumt `Drop` auf, auch wenn ein weiterer Schritt scheitert.
        let mount = Self {
            letter,
            fs,
            context,
        };
        let point = if everyone {
            wide(&format!("\\\\.\\{letter}:"))
        } else {
            wide(&format!("{letter}:"))
        };
        // SAFETY: `fs` kommt aus `create`. Der Kontext liegt in einer Box, seine
        // Adresse bleibt gültig, bis `Drop` den Dispatcher angehalten hat.
        unsafe {
            (*fs).user_context = ptr::from_ref::<Context>(&mount.context).cast_mut().cast();
            check(
                (api.set_mount_point)(fs, point.as_ptr()),
                &format!("Laufwerk {letter}: lässt sich nicht belegen"),
            )?;
            check((api.start_dispatcher)(fs, 0), "WinFsp startet nicht")?;
        }
        Ok(mount)
    }

    pub fn name(&self) -> &str {
        &self.context.volume.name
    }

    /// Größe und freier Platz in Bytes.
    pub fn space(&self) -> (u64, u64) {
        (self.context.total, self.context.free)
    }
}

impl Drop for Mount {
    fn drop(&mut self) {
        // SAFETY: `fs` ist gültig und wird danach nicht mehr benutzt.
        // `stop_dispatcher` wartet, bis kein Aufruf mehr läuft.
        unsafe {
            (self.context.api.stop_dispatcher)(self.fs);
            (self.context.api.delete)(self.fs);
        }
    }
}

fn check(result: NtStatus, what: &str) -> Result<(), String> {
    if result == status::SUCCESS {
        Ok(())
    } else {
        Err(format!("{what} (Status {:#010X})", result as u32))
    }
}

/// Übersetzt Zugriffsrechte aus der Textform SDDL.
pub(crate) fn security_descriptor(sddl: &str) -> Result<Vec<u8>, String> {
    let text = wide(sddl);
    let (mut descriptor, mut size) = (ptr::null_mut(), 0);
    // SAFETY: Windows legt den Puffer an, er wird kopiert und freigegeben.
    unsafe {
        let ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            &mut size,
        );
        if ok == 0 {
            return Err("Zugriffsrechte lassen sich nicht anlegen".into());
        }
        let copy = std::slice::from_raw_parts(descriptor.cast::<u8>(), size as usize).to_vec();
        LocalFree(descriptor);
        Ok(copy)
    }
}

/// Nanosekunden seit 1970 → 100-ns-Schritte seit 1601.
fn file_time(ns: u64) -> u64 {
    ns / 100 + 116_444_736_000_000_000
}

impl From<Error> for Status {
    fn from(e: Error) -> Self {
        Self(match e {
            Error::Io(_) => status::IO_DEVICE_ERROR,
            Error::Corrupt(_) => status::FILE_CORRUPT,
            Error::NotFound => status::OBJECT_NAME_NOT_FOUND,
            Error::Unsupported(_) | Error::WrongPassword | Error::Locked => status::NOT_SUPPORTED,
        })
    }
}

/// Fehlercode, den ein Rückruf an Windows meldet.
struct Status(NtStatus);

type Reply<T = ()> = Result<T, Status>;

/// Ergebnis der Pfadsuche.
struct Found {
    /// Ordner, in dem der Eintrag steht.
    dir: u64,
    id: u64,
    kind: FileKind,
    hidden: bool,
}

const ROOT: Found = Found {
    dir: ROOT_DIR,
    id: ROOT_DIR,
    kind: FileKind::Dir,
    hidden: false,
};

/// Kontext eines geöffneten Handles.
struct Handle {
    found: Found,
    inode: Arc<Inode>,
    /// Wird erst beim ersten Lesen gefüllt. Der Explorer öffnet viele Dateien
    /// nur wegen ihrer Eigenschaften.
    file: OnceLock<Result<OpenFile, NtStatus>>,
}

fn is_hidden_name(name: &[u16]) -> bool {
    name.first() == Some(&(b'.' as u16)) && name != DOT && name != DOTDOT
}

impl Context {
    /// Sucht einen Pfad, ohne Symlinks zu folgen. `real` bekommt den Pfad in
    /// der Schreibweise, die auf der Platte steht.
    fn find(&self, path: &[u16], real: &mut Vec<u16>) -> Reply<Found> {
        let mut at = ROOT;
        let mut parts = path
            .split(|c| *c == BACKSLASH)
            .filter(|p| !p.is_empty())
            .peekable();
        while let Some(part) = parts.next() {
            if at.kind != FileKind::Dir {
                return Err(Status(status::OBJECT_PATH_NOT_FOUND));
            }
            let dir = self.volume.read_dir(at.id)?;
            let Some(entry) = dir.find(part) else {
                return Err(Status(if parts.peek().is_some() {
                    status::OBJECT_PATH_NOT_FOUND
                } else {
                    status::OBJECT_NAME_NOT_FOUND
                }));
            };
            real.push(BACKSLASH);
            real.extend_from_slice(&entry.name);
            at = Found {
                dir: dir.id,
                id: entry.id,
                kind: entry.kind,
                hidden: is_hidden_name(&entry.name),
            };
        }
        if real.is_empty() {
            real.push(BACKSLASH);
        }
        Ok(at)
    }

    fn info(&self, found: &Found, inode: &Inode) -> FileInfo {
        let mut info = FileInfo {
            attributes: if found.hidden || inode.is_hidden() {
                FILE_ATTRIBUTE_HIDDEN
            } else {
                0
            },
            creation_time: file_time(inode.created),
            last_access_time: file_time(inode.accessed),
            last_write_time: file_time(inode.modified),
            change_time: file_time(inode.changed),
            index_number: inode.id,
            ..FileInfo::default()
        };
        match found.kind {
            FileKind::Dir => info.attributes |= FILE_ATTRIBUTE_DIRECTORY,
            FileKind::Symlink => {
                info.attributes |= FILE_ATTRIBUTE_REPARSE_POINT;
                info.reparse_tag = REPARSE_TAG_SYMLINK;
                // Windows unterscheidet Links auf Ordner und auf Dateien.
                let target = self.volume.read_link(found.id).ok();
                let target = target.and_then(|t| self.volume.follow_link(found.dir, &t));
                if let Some((_, FileKind::Dir)) = target {
                    info.attributes |= FILE_ATTRIBUTE_DIRECTORY;
                }
            }
            FileKind::File | FileKind::Special => {
                info.file_size = inode.size;
                info.allocation_size = inode.size.next_multiple_of(4096);
            }
        }
        if info.attributes == 0 {
            info.attributes = FILE_ATTRIBUTE_NORMAL;
        }
        info
    }

    /// Füllt einen Verzeichniseintrag. Ist die Datei selbst beschädigt, steht
    /// sie trotzdem in der Liste, nur ohne Größe und Datum.
    fn dir_info(&self, name: &[u16], found: &Found) -> DirInfo {
        let info = match self.volume.inode(found.id) {
            Ok(inode) => self.info(found, &inode),
            Err(_) => FileInfo {
                attributes: match found.kind {
                    FileKind::Dir => FILE_ATTRIBUTE_DIRECTORY,
                    _ => FILE_ATTRIBUTE_NORMAL,
                },
                index_number: found.id,
                ..FileInfo::default()
            },
        };
        let mut entry = DirInfo {
            size: (DIR_INFO_HEAD + name.len() * 2) as u16,
            info,
            padding: [0; 3],
            name: [0; MAX_NAME],
        };
        entry.name[..name.len()].copy_from_slice(name);
        entry
    }

    /// Der Eintrag Nummer `i` eines Ordners. Nummer 0 und 1 sind `.` und `..`.
    fn dir_entry<'a>(&self, dir: &'a Dir, own: &Inode, i: usize) -> Option<(&'a [u16], Found)> {
        let folder = |id| Found {
            id,
            ..ROOT
        };
        match i {
            0 => Some((DOT, folder(dir.id))),
            1 => Some((DOTDOT, folder(own.parent))),
            _ => dir.entries.get(i - 2).map(|e| {
                let found = Found {
                    dir: dir.id,
                    id: e.id,
                    kind: e.kind,
                    hidden: is_hidden_name(&e.name),
                };
                (e.name.as_slice(), found)
            }),
        }
    }

    /// Der Inhalt eines Symlinks als `REPARSE_DATA_BUFFER`.
    fn reparse_data(&self, found: &Found) -> Reply<Vec<u8>> {
        /// Ziel ist relativ zum Link oder zur Laufwerkswurzel.
        const SYMLINK_FLAG_RELATIVE: u32 = 1;
        if found.kind != FileKind::Symlink {
            return Err(Status(status::NOT_A_REPARSE_POINT));
        }
        let target = self.volume.read_link(found.id)?;
        let (absolute, path) = self.volume.split_link(&target);
        let mut text = Vec::new();
        if absolute {
            text.push(BACKSLASH);
        }
        for (i, part) in path.split('/').filter(|p| !p.is_empty()).enumerate() {
            if i > 0 {
                text.push(BACKSLASH);
            }
            match part {
                "." | ".." => text.extend(part.encode_utf16()),
                _ => text.extend(to_windows(part)),
            }
        }
        if text.is_empty() {
            text.extend_from_slice(DOT);
        }

        // Ersatzname und Anzeigename sind gleich und teilen sich den Text.
        let len = (text.len() * 2) as u16;
        let mut out = Vec::with_capacity(20 + text.len() * 2);
        out.extend_from_slice(&REPARSE_TAG_SYMLINK.to_le_bytes());
        for field in [12 + len, 0, 0, len, 0, len] {
            out.extend_from_slice(&field.to_le_bytes());
        }
        out.extend_from_slice(&SYMLINK_FLAG_RELATIVE.to_le_bytes());
        out.extend(text.iter().flat_map(|c| c.to_le_bytes()));
        Ok(out)
    }
}

// Ab hier folgen die Rückrufe, die WinFsp aus eigenen Threads aufruft.

/// Führt einen Rückruf aus und hält Panics von der C-Seite fern.
fn reply(run: impl FnOnce() -> Reply) -> NtStatus {
    match catch_unwind(AssertUnwindSafe(run)) {
        Ok(Ok(())) => status::SUCCESS,
        Ok(Err(Status(code))) => code,
        Err(_) => status::INTERNAL_ERROR,
    }
}

/// # Safety
/// `fs` muss von [`Mount::new`] stammen und noch eingebunden sein.
unsafe fn context<'a>(fs: *mut FileSystem) -> &'a Context {
    unsafe { &*(*fs).user_context.cast::<Context>() }
}

/// # Safety
/// `text` muss nullterminiert sein.
unsafe fn text<'a>(text: *const u16) -> &'a [u16] {
    unsafe {
        let len = (0..).take_while(|i| *text.add(*i) != 0).count();
        std::slice::from_raw_parts(text, len)
    }
}

/// Kopiert `data` in einen Puffer, dessen Größe `size` angibt und annimmt.
///
/// # Safety
/// `buffer` ist null oder hat Platz für `*size` Bytes.
unsafe fn copy_out(data: &[u8], buffer: *mut c_void, size: *mut usize, full: NtStatus) -> Reply {
    unsafe {
        if size.is_null() {
            return Ok(());
        }
        let room = size.replace(data.len());
        if data.len() > room {
            return Err(Status(full));
        }
        if !buffer.is_null() {
            ptr::copy_nonoverlapping(data.as_ptr(), buffer.cast(), data.len());
        }
        Ok(())
    }
}

unsafe extern "C" fn get_volume_info(fs: *mut FileSystem, out: *mut VolumeInfo) -> NtStatus {
    reply(|| {
        let (ctx, out) = unsafe { (context(fs), &mut *out) };
        out.total_size = ctx.total;
        out.free_size = ctx.free;
        let mut len = 0;
        for (to, from) in out.label.iter_mut().zip(ctx.volume.name.encode_utf16()) {
            *to = from;
            len += 2;
        }
        out.label_length = len;
        Ok(())
    })
}

unsafe extern "C" fn get_security_by_name(
    fs: *mut FileSystem,
    name: *const u16,
    attributes: *mut u32,
    security: *mut c_void,
    size: *mut usize,
) -> NtStatus {
    reply(|| {
        let ctx = unsafe { context(fs) };
        let found = match ctx.find(unsafe { text(name) }, &mut Vec::new()) {
            Ok(found) => found,
            Err(e) => {
                // Vielleicht führt der Pfad durch einen Symlink.
                let through_link = unsafe {
                    (ctx.api.find_reparse_point)(
                        fs,
                        reparse_by_name,
                        ptr::null_mut(),
                        name,
                        attributes,
                    )
                };
                return Err(if through_link != 0 {
                    Status(status::REPARSE)
                } else {
                    e
                });
            }
        };
        if !attributes.is_null() {
            let inode = ctx.volume.inode(found.id)?;
            unsafe { *attributes = ctx.info(&found, &inode).attributes };
        }
        unsafe { copy_out(&ctx.security, security, size, status::BUFFER_OVERFLOW) }
    })
}

unsafe extern "C" fn create(
    _: *mut FileSystem,
    _: *const u16,
    _: u32,
    _: u32,
    _: u32,
    _: *mut c_void,
    _: u64,
    _: *mut *mut c_void,
    _: *mut FileInfo,
) -> NtStatus {
    status::MEDIA_WRITE_PROTECTED
}

unsafe extern "C" fn overwrite(
    _: *mut FileSystem,
    _: *mut c_void,
    _: u32,
    _: u8,
    _: u64,
    _: *mut FileInfo,
) -> NtStatus {
    status::MEDIA_WRITE_PROTECTED
}

unsafe extern "C" fn open(
    fs: *mut FileSystem,
    name: *const u16,
    _options: u32,
    access: u32,
    handle: *mut *mut c_void,
    info: *mut FileInfo,
) -> NtStatus {
    reply(|| {
        if access & CHANGING_ACCESS != 0 {
            return Err(Status(status::MEDIA_WRITE_PROTECTED));
        }
        let ctx = unsafe { context(fs) };
        let asked = unsafe { text(name) };
        let mut real = Vec::new();
        let found = ctx.find(asked, &mut real)?;
        let inode = ctx.volume.inode(found.id)?;
        // SAFETY: Hinter `info` liegt bei `Open` immer ein `OpenFileInfo`.
        unsafe {
            *info = ctx.info(&found, &inode);
            let open = &mut *info.cast::<OpenFileInfo>();
            if !ctx.volume.case_sensitive
                && real.len() * 2 <= open.normalized_name_size as usize
                && differs_only_in_case(&real, asked)
            {
                ptr::copy_nonoverlapping(real.as_ptr(), open.normalized_name, real.len());
                open.normalized_name_size = (real.len() * 2) as u16;
            }
            *handle = Box::into_raw(Box::new(Handle {
                found,
                inode,
                file: OnceLock::new(),
            }))
            .cast();
        }
        Ok(())
    })
}

/// WinFsp erlaubt beim gemeldeten Namen nur Abweichungen in der
/// Groß-/Kleinschreibung, keine zwischen „ä“ und „a“ + Punkte.
fn differs_only_in_case(a: &[u16], b: &[u16]) -> bool {
    let upper = |c: u16| {
        let mut upper = char::from_u32(c.into())?.to_uppercase();
        upper.next().filter(|_| upper.next().is_none())
    };
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|(a, b)| a == b || upper(*a).is_some_and(|a| Some(a) == upper(*b)))
}

unsafe extern "C" fn close(_: *mut FileSystem, handle: *mut c_void) {
    // SAFETY: Der Zeiger stammt aus `open`, `Close` kommt je Handle genau einmal.
    drop(unsafe { Box::from_raw(handle.cast::<Handle>()) });
}

unsafe extern "C" fn read(
    fs: *mut FileSystem,
    handle: *mut c_void,
    buffer: *mut c_void,
    offset: u64,
    length: u32,
    transferred: *mut u32,
) -> NtStatus {
    reply(|| {
        let (ctx, handle) = unsafe { (context(fs), &*handle.cast::<Handle>()) };
        let file = handle.file.get_or_init(|| {
            ctx.volume
                .open_file(&handle.inode)
                .map_err(|e| Status::from(e).0)
        });
        let file = file.as_ref().map_err(|code| Status(*code))?;
        if offset >= file.size() {
            return Err(Status(status::END_OF_FILE));
        }
        // SAFETY: WinFsp stellt `length` beschreibbare Bytes bereit.
        let n = unsafe {
            let buffer = std::slice::from_raw_parts_mut(buffer.cast::<u8>(), length as usize);
            ctx.volume.read(file, offset, buffer)?
        };
        unsafe { *transferred = n as u32 };
        Ok(())
    })
}

unsafe extern "C" fn get_file_info(
    fs: *mut FileSystem,
    handle: *mut c_void,
    info: *mut FileInfo,
) -> NtStatus {
    reply(|| {
        let (ctx, handle) = unsafe { (context(fs), &*handle.cast::<Handle>()) };
        unsafe { *info = ctx.info(&handle.found, &handle.inode) };
        Ok(())
    })
}

unsafe extern "C" fn get_security(
    fs: *mut FileSystem,
    _: *mut c_void,
    security: *mut c_void,
    size: *mut usize,
) -> NtStatus {
    reply(|| unsafe { copy_out(&context(fs).security, security, size, status::BUFFER_OVERFLOW) })
}

unsafe extern "C" fn read_directory(
    fs: *mut FileSystem,
    handle: *mut c_void,
    _pattern: *const u16,
    marker: *const u16,
    buffer: *mut c_void,
    length: u32,
    transferred: *mut u32,
) -> NtStatus {
    reply(|| {
        let (ctx, handle) = unsafe { (context(fs), &*handle.cast::<Handle>()) };
        if handle.found.kind != FileKind::Dir {
            return Err(Status(status::INVALID_DEVICE_REQUEST));
        }
        let dir = ctx.volume.read_dir(handle.found.id)?;
        // Windows liest große Ordner in Etappen und nennt den letzten Namen.
        let mut i = if marker.is_null() {
            // Die Wurzel eines Laufwerks hat weder `.` noch `..`.
            if dir.id == ROOT_DIR { 2 } else { 0 }
        } else {
            match unsafe { text(marker) } {
                DOT => 1,
                DOTDOT => 2,
                last => 2 + dir.entries.partition_point(|e| e.name.as_slice() <= last),
            }
        };
        while let Some((name, found)) = ctx.dir_entry(&dir, &handle.inode, i) {
            i += 1;
            // Längere Namen erlaubt Windows nicht.
            if name.len() > MAX_NAME {
                continue;
            }
            let entry = ctx.dir_info(name, &found);
            let added = unsafe { (ctx.api.add_dir_info)(&entry, buffer, length, transferred) };
            if added == 0 {
                return Ok(());
            }
        }
        unsafe { (ctx.api.add_dir_info)(ptr::null(), buffer, length, transferred) };
        Ok(())
    })
}

unsafe extern "C" fn get_dir_info_by_name(
    fs: *mut FileSystem,
    handle: *mut c_void,
    name: *const u16,
    out: *mut DirInfo,
) -> NtStatus {
    reply(|| {
        let (ctx, handle) = unsafe { (context(fs), &*handle.cast::<Handle>()) };
        let dir = ctx.volume.read_dir(handle.found.id)?;
        let entry = dir
            .find(unsafe { text(name) })
            .filter(|e| e.name.len() <= MAX_NAME)
            .ok_or(Status(status::OBJECT_NAME_NOT_FOUND))?;
        let found = Found {
            dir: dir.id,
            id: entry.id,
            kind: entry.kind,
            hidden: is_hidden_name(&entry.name),
        };
        let info = ctx.dir_info(&entry.name, &found);
        // SAFETY: Der Puffer von WinFsp fasst den Kopf und 255 Zeichen.
        unsafe {
            ptr::copy_nonoverlapping(
                ptr::from_ref(&info).cast::<u8>(),
                out.cast::<u8>(),
                info.size as usize,
            );
        }
        Ok(())
    })
}

unsafe extern "C" fn reparse_by_name(
    fs: *mut FileSystem,
    _context: *mut c_void,
    name: *const u16,
    _is_directory: u8,
    buffer: *mut c_void,
    size: *mut usize,
) -> NtStatus {
    reply(|| {
        let ctx = unsafe { context(fs) };
        let found = ctx.find(unsafe { text(name) }, &mut Vec::new())?;
        let data = ctx.reparse_data(&found)?;
        unsafe { copy_out(&data, buffer, size, status::BUFFER_TOO_SMALL) }
    })
}

unsafe extern "C" fn resolve_reparse_points(
    fs: *mut FileSystem,
    name: *const u16,
    index: u32,
    resolve_last: u8,
    io_status: *mut c_void,
    buffer: *mut c_void,
    size: *mut usize,
) -> NtStatus {
    unsafe {
        (context(fs).api.resolve_reparse_points)(
            fs,
            reparse_by_name,
            ptr::null_mut(),
            name,
            index,
            resolve_last,
            io_status,
            buffer,
            size,
        )
    }
}

unsafe extern "C" fn get_reparse_point(
    fs: *mut FileSystem,
    handle: *mut c_void,
    _name: *const u16,
    buffer: *mut c_void,
    size: *mut usize,
) -> NtStatus {
    reply(|| {
        let (ctx, handle) = unsafe { (context(fs), &*handle.cast::<Handle>()) };
        let data = ctx.reparse_data(&handle.found)?;
        unsafe { copy_out(&data, buffer, size, status::BUFFER_TOO_SMALL) }
    })
}

static INTERFACE: Interface = Interface {
    get_volume_info: Some(get_volume_info),
    set_volume_label: None,
    get_security_by_name: Some(get_security_by_name),
    create: Some(create),
    open: Some(open),
    overwrite: Some(overwrite),
    cleanup: None,
    close: Some(close),
    read: Some(read),
    write: None,
    flush: None,
    get_file_info: Some(get_file_info),
    set_basic_info: None,
    set_file_size: None,
    can_delete: None,
    rename: None,
    get_security: Some(get_security),
    set_security: None,
    read_directory: Some(read_directory),
    resolve_reparse_points: Some(resolve_reparse_points),
    get_reparse_point: Some(get_reparse_point),
    set_reparse_point: None,
    delete_reparse_point: None,
    get_stream_info: None,
    get_dir_info_by_name: Some(get_dir_info_by_name),
    control: None,
    set_delete: None,
    create_ex: None,
    overwrite_ex: None,
    get_ea: None,
    set_ea: None,
    obsolete: None,
    dispatcher_stopped: None,
    reserved: [None; 31],
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_converted() {
        // 2001-09-09 01:46:40 UTC
        assert_eq!(file_time(1_000_000_000_000_000_000), 126_444_736_000_000_000);
    }

    #[test]
    fn only_case_may_differ() {
        let w = |s: &str| s.encode_utf16().collect::<Vec<_>>();
        assert!(differs_only_in_case(&w("\\Übung"), &w("\\übung")));
        assert!(!differs_only_in_case(&w("\\U\u{308}bung"), &w("\\Übung")));
        assert!(!differs_only_in_case(&w("\\ab"), &w("\\ac")));
    }
}
