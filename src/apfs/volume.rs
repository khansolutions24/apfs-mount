//! Ein Volume: Ordner, Dateien, Attribute und Links.

use std::cmp::Ordering;
use std::sync::Arc;

use super::btree::{BTree, BlockIo, Compare, Omap, Record};
use super::cache::Cache;
use super::compress::{self, Compressed};
use super::container::{Container, VolumeInfo};
use super::crypto::Cipher;
use super::names::{fold, to_windows};
use super::{Error, Result, bytes, corrupt, le16, le32, le64, uuid};

/// Inode-Nummer des Wurzelordners.
pub const ROOT_DIR: u64 = 2;

const FS_UNENCRYPTED: u64 = 0x1;
const FS_ONEKEY: u64 = 0x8;

const INCOMPAT_CASE_INSENSITIVE: u64 = 0x1;
const INCOMPAT_NORMALIZATION_INSENSITIVE: u64 = 0x8;
const INCOMPAT_SEALED: u64 = 0x20;

const OBJ_PHYSICAL: u32 = 0x4000_0000;

// Datensatzarten im Dateisystembaum
const REC_INODE: u64 = 3;
const REC_XATTR: u64 = 4;
const REC_FILE_EXTENT: u64 = 8;
const REC_DIR: u64 = 9;

const XATTR_STREAM: u16 = 0x1;
const XF_DSTREAM: u8 = 8;
const INODE_HAS_UNCOMPRESSED_SIZE: u64 = 0x4_0000;

/// BSD-Flag: transparent komprimiert.
const UF_COMPRESSED: u32 = 0x20;
/// BSD-Flag: im Finder versteckt.
const UF_HIDDEN: u32 = 0x8000;

/// Mehr Symlinks folgt auch macOS nicht.
const MAX_LINKS: u32 = 32;

const EXTENT_LENGTH: u64 = 0x00FF_FFFF_FFFF_FFFF;

/// Die benötigten Felder von `apfs_superblock_t`.
#[derive(Clone)]
pub struct Superblock {
    pub name: String,
    pub uuid: [u8; 16],
    pub role: u16,
    incompatible: u64,
    flags: u64,
    omap: u64,
    root_tree: u64,
    root_tree_type: u32,
    extent_tree: u64,
    created: u64,
    /// Läuft gerade eine Ver- oder Entschlüsselung?
    encryption_rolling: u64,
}

impl Superblock {
    pub fn parse(b: &[u8]) -> Result<Self> {
        if bytes(b, 32, 4)? != b"APSB" {
            return corrupt("Volume-Superblock hat die falsche Kennung");
        }
        let name = bytes(b, 704, 256)?;
        let end = name.iter().position(|c| *c == 0).unwrap_or(name.len());
        Ok(Self {
            name: String::from_utf8_lossy(&name[..end]).into_owned(),
            uuid: uuid(b, 240)?,
            role: le16(b, 964)?,
            incompatible: le64(b, 56)?,
            flags: le64(b, 264)?,
            omap: le64(b, 128)?,
            root_tree: le64(b, 136)?,
            root_tree_type: le32(b, 116)?,
            extent_tree: le64(b, 1032)?,
            created: le64(b, 272 + 32)?,
            encryption_rolling: le64(b, 976)?,
        })
    }

    pub fn is_encrypted(&self) -> bool {
        self.flags & FS_UNENCRYPTED == 0
    }

    pub fn has_software_key(&self) -> bool {
        self.flags & FS_ONEKEY != 0
    }

    fn has(&self, feature: u64) -> bool {
        self.incompatible & feature != 0
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FileKind {
    File,
    Dir,
    Symlink,
    /// Geräte, Pipes und Sockets. Haben keinen Inhalt.
    Special,
}

impl FileKind {
    /// Aus den Typbits von `d_type` bzw. den oberen vier Bits von `st_mode`.
    fn from_bits(bits: u16) -> Self {
        match bits {
            4 => Self::Dir,
            8 => Self::File,
            10 => Self::Symlink,
            _ => Self::Special,
        }
    }
}

/// Metadaten einer Datei. Zeiten sind Nanosekunden seit 1970.
#[derive(Clone, Debug)]
pub struct Inode {
    pub id: u64,
    pub parent: u64,
    pub kind: FileKind,
    pub size: u64,
    pub allocated: u64,
    pub created: u64,
    pub modified: u64,
    pub changed: u64,
    pub accessed: u64,
    bsd_flags: u32,
    /// Unter dieser Nummer liegen die Datenbereiche.
    stream: u64,
}

impl Inode {
    pub fn is_hidden(&self) -> bool {
        self.bsd_flags & UF_HIDDEN != 0
    }

    fn is_compressed(&self) -> bool {
        self.bsd_flags & UF_COMPRESSED != 0
    }
}

#[derive(Clone, Debug)]
pub struct DirEntry {
    /// Name, wie ihn Windows sieht.
    pub name: Vec<u16>,
    pub id: u64,
    pub kind: FileKind,
    fold: String,
}

/// Ein eingelesener Ordner.
pub struct Dir {
    pub id: u64,
    /// Nach UTF-16-Namen sortiert.
    pub entries: Vec<DirEntry>,
    /// Positionen in `entries`, nach Vergleichsform sortiert.
    by_fold: Vec<u32>,
}

impl Dir {
    /// Sucht zuerst den genauen Namen, dann ohne Rücksicht auf
    /// Groß-/Kleinschreibung, sofern das eindeutig ist.
    pub fn find(&self, name: &[u16]) -> Option<&DirEntry> {
        if let Ok(i) = self.entries.binary_search_by(|e| e.name.as_slice().cmp(name)) {
            return Some(&self.entries[i]);
        }
        let wanted = fold(&String::from_utf16_lossy(name));
        let folded = |i: &u32| self.entries[*i as usize].fold.as_str();
        let start = self.by_fold.partition_point(|i| folded(i) < wanted.as_str());
        let mut hits = self.by_fold[start..]
            .iter()
            .take_while(|i| folded(i) == wanted);
        match (hits.next(), hits.next()) {
            (Some(i), None) => Some(&self.entries[*i as usize]),
            _ => None,
        }
    }
}

/// Zusammenhängender Teil einer Datei.
struct Extent {
    start: u64,
    len: u64,
    /// 0 bei Löchern.
    block: u64,
    /// Erste Blocknummer für die Entschlüsselung.
    crypto: u64,
}

/// Dateninhalt, der in Blöcken auf der Platte liegt.
pub struct Stream {
    size: u64,
    extents: Vec<Extent>,
}

/// Wert eines erweiterten Attributs.
pub enum Attribute {
    Embedded(Vec<u8>),
    Stream(Stream),
}

impl Attribute {
    pub fn len(&self) -> u64 {
        match self {
            Self::Embedded(data) => data.len() as u64,
            Self::Stream(stream) => stream.size,
        }
    }

    pub fn read(&self, volume: &Volume, offset: u64, buf: &mut [u8]) -> Result<()> {
        match offset.checked_add(buf.len() as u64) {
            Some(end) if end <= self.len() => {}
            _ => return corrupt("Attribut ist zu kurz"),
        }
        match self {
            Self::Embedded(data) => {
                let start = offset as usize;
                buf.copy_from_slice(&data[start..start + buf.len()]);
                Ok(())
            }
            Self::Stream(stream) => volume.read_stream(stream, offset, buf),
        }
    }

    fn into_vec(self, volume: &Volume, limit: u64) -> Result<Vec<u8>> {
        if self.len() > limit {
            return corrupt("Attribut ist zu groß");
        }
        if let Self::Embedded(data) = self {
            return Ok(data);
        }
        let mut data = vec![0; self.len() as usize];
        self.read(volume, 0, &mut data)?;
        Ok(data)
    }
}

/// Eine zum Lesen geöffnete Datei.
pub struct OpenFile {
    body: Body,
}

enum Body {
    Plain(Stream),
    Compressed(Compressed),
}

impl OpenFile {
    pub fn size(&self) -> u64 {
        match &self.body {
            Body::Plain(stream) => stream.size,
            Body::Compressed(file) => file.size,
        }
    }
}

pub struct Volume {
    pub name: String,
    pub uuid: [u8; 16],
    pub created: u64,
    pub case_sensitive: bool,
    /// Ordnereinträge haben einen Hash vor dem Namen.
    hashed_names: bool,
    io: Arc<BlockIo>,
    tree: BTree,
    /// Versiegelte Systemvolumes führen Datenbereiche in einem eigenen Baum.
    extent_tree: Option<BTree>,
    cipher: Option<Arc<Cipher>>,
    inodes: Cache<u64, Arc<Inode>>,
    dirs: Cache<u64, Arc<Dir>>,
}

/// Vergleich mit `(Nummer, Art)`; alle passenden Datensätze gelten als größer,
/// damit die Suche vor dem ersten davon landet.
fn before_all(id: u64, kind: u64) -> impl Fn(&[u8]) -> Result<Ordering> {
    move |key| {
        let (key_id, key_kind) = record_id(key)?;
        Ok((key_id, key_kind).cmp(&(id, kind)).then(Ordering::Greater))
    }
}

fn record_id(key: &[u8]) -> Result<(u64, u64)> {
    let head = le64(key, 0)?;
    Ok((head & (u64::MAX >> 4), head >> 60))
}

impl Volume {
    pub(super) fn open(
        container: &Container,
        info: &VolumeInfo,
        cipher: Option<Arc<Cipher>>,
    ) -> Result<Self> {
        /// Knoten im Speicher, bei 4 KiB je Knoten höchstens 2 × 32 MiB.
        const CACHED_NODES: usize = 8192;

        let sb = &info.superblock;
        if sb.encryption_rolling != 0 {
            return Err(Error::Unsupported(
                "Die Verschlüsselung wird gerade umgestellt. Bitte am Mac abschließen lassen"
                    .into(),
            ));
        }
        let io = &container.io;
        let omap = match sb.root_tree_type & OBJ_PHYSICAL {
            0 => Some(Arc::new(Omap::open(io, sb.omap)?)),
            _ => None,
        };
        let tree = BTree::open(
            Arc::clone(io),
            sb.root_tree,
            omap,
            container.xid,
            cipher.clone(),
            CACHED_NODES,
        )?;
        let extent_tree = if sb.has(INCOMPAT_SEALED) && sb.extent_tree != 0 {
            Some(BTree::open(
                Arc::clone(io),
                sb.extent_tree,
                None,
                0,
                None,
                CACHED_NODES / 4,
            )?)
        } else {
            None
        };
        let volume = Self {
            name: sb.name.clone(),
            uuid: sb.uuid,
            created: sb.created,
            case_sensitive: !sb.has(INCOMPAT_CASE_INSENSITIVE),
            hashed_names: sb.has(INCOMPAT_CASE_INSENSITIVE | INCOMPAT_NORMALIZATION_INSENSITIVE),
            io: Arc::clone(io),
            tree,
            extent_tree,
            cipher,
            inodes: Cache::new(65536),
            dirs: Cache::new(200_000),
        };
        volume.inode(ROOT_DIR)?;
        Ok(volume)
    }

    pub fn inode(&self, id: u64) -> Result<Arc<Inode>> {
        if let Some(inode) = self.inodes.get(&id) {
            return Ok(inode);
        }
        let compare = |key: &[u8]| Ok(record_id(key)?.cmp(&(id, REC_INODE)));
        let record = match self.tree.last_at_or_before(&compare)? {
            Some(r) if record_id(r.key())? == (id, REC_INODE) => r,
            _ => return Err(Error::NotFound),
        };
        let inode = Arc::new(self.parse_inode(id, record.value())?);
        self.inodes.insert(id, Arc::clone(&inode), 1);
        Ok(inode)
    }

    fn parse_inode(&self, id: u64, b: &[u8]) -> Result<Inode> {
        let internal_flags = le64(b, 48)?;
        let mut inode = Inode {
            id,
            parent: le64(b, 0)?,
            stream: le64(b, 8)?,
            created: le64(b, 16)?,
            modified: le64(b, 24)?,
            changed: le64(b, 32)?,
            accessed: le64(b, 40)?,
            bsd_flags: le32(b, 68)?,
            kind: FileKind::from_bits(le16(b, 80)? >> 12),
            size: 0,
            allocated: 0,
        };
        if let Some(dstream) = extended_field(b, 92, XF_DSTREAM)? {
            inode.size = le64(dstream, 0)?;
            inode.allocated = le64(dstream, 8)?;
        }
        if inode.is_compressed() && inode.kind == FileKind::File {
            if internal_flags & INODE_HAS_UNCOMPRESSED_SIZE != 0 {
                inode.size = le64(b, 84)?;
            } else if let Some(header) = self.attribute(id, "com.apple.decmpfs")? {
                let mut head = [0; compress::HEADER];
                header.read(self, 0, &mut head)?;
                inode.size = compress::uncompressed_size(&head)?;
            }
        }
        Ok(inode)
    }

    pub fn read_dir(&self, id: u64) -> Result<Arc<Dir>> {
        if let Some(dir) = self.dirs.get(&id) {
            return Ok(dir);
        }
        let mut entries = Vec::new();
        self.each_record(&self.tree, id, REC_DIR, |record| {
            let (key, value) = (record.key(), record.value());
            let name = if self.hashed_names {
                bytes(key, 12, (le32(key, 8)? & 0x3FF) as usize)?
            } else {
                bytes(key, 10, le16(key, 8)? as usize)?
            };
            let name = String::from_utf8_lossy(name.strip_suffix(b"\0").unwrap_or(name));
            let name = to_windows(&name);
            entries.push(DirEntry {
                // Aus dem Windows-Namen, denn mit dem wird auch gesucht.
                fold: fold(&String::from_utf16_lossy(&name)),
                name,
                id: le64(value, 0)?,
                kind: FileKind::from_bits(le16(value, 16)? & 0xF),
            });
            Ok(true)
        })?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        let mut by_fold: Vec<u32> = (0..entries.len() as u32).collect();
        by_fold.sort_by(|a, b| entries[*a as usize].fold.cmp(&entries[*b as usize].fold));
        let dir = Arc::new(Dir {
            id,
            entries,
            by_fold,
        });
        self.dirs
            .insert(id, Arc::clone(&dir), dir.entries.len() + 1);
        Ok(dir)
    }

    /// Ruft `visit` für alle Datensätze einer Nummer und Art auf, bis es
    /// `false` liefert.
    fn each_record(
        &self,
        tree: &BTree,
        id: u64,
        kind: u64,
        mut visit: impl FnMut(&Record) -> Result<bool>,
    ) -> Result<()> {
        let mut cursor = tree.seek(&before_all(id, kind) as Compare)?;
        while let Some(record) = cursor.next()? {
            if record_id(record.key())? != (id, kind) || !visit(&record)? {
                break;
            }
        }
        Ok(())
    }

    fn attribute(&self, id: u64, name: &str) -> Result<Option<Attribute>> {
        let mut found = None;
        self.each_record(&self.tree, id, REC_XATTR, |record| {
            let (key, value) = (record.key(), record.value());
            let key = bytes(key, 10, le16(key, 8)? as usize)?;
            if key.strip_suffix(b"\0").unwrap_or(key) != name.as_bytes() {
                return Ok(true);
            }
            let data = bytes(value, 4, le16(value, 2)? as usize)?;
            found = Some(if le16(value, 0)? & XATTR_STREAM != 0 {
                (Some((le64(data, 0)?, le64(data, 8)?)), Vec::new())
            } else {
                (None, data.to_vec())
            });
            Ok(false)
        })?;
        Ok(match found {
            Some((Some((stream, size)), _)) => {
                Some(Attribute::Stream(self.open_stream(stream, size)?))
            }
            Some((None, data)) => Some(Attribute::Embedded(data)),
            None => None,
        })
    }

    pub fn read_link(&self, id: u64) -> Result<String> {
        let Some(target) = self.attribute(id, "com.apple.fs.symlink")? else {
            return corrupt("Symlink ohne Ziel");
        };
        let target = target.into_vec(self, 4096)?;
        let end = target.iter().position(|c| *c == 0).unwrap_or(target.len());
        Ok(String::from_utf8_lossy(&target[..end]).into_owned())
    }

    /// Zerlegt ein Linkziel in Startpunkt (`true`: ab Volume-Wurzel) und Pfad.
    /// Absolute Ziele gelten als Pfade dieses Volumes, so wie auf dem Mac,
    /// wenn es dort das Startvolume ist.
    pub fn split_link<'a>(&self, target: &'a str) -> (bool, &'a str) {
        let own = target
            .strip_prefix("/Volumes/")
            .and_then(|rest| rest.strip_prefix(self.name.as_str()))
            .filter(|rest| rest.is_empty() || rest.starts_with('/'));
        match own {
            Some(rest) => (true, rest.trim_start_matches('/')),
            None => (target.starts_with('/'), target.trim_start_matches('/')),
        }
    }

    /// Worauf ein Symlink aus dem Ordner `dir` letztlich zeigt. `None`, wenn
    /// das Ziel fehlt oder außerhalb dieses Volumes liegt.
    pub fn follow_link(&self, dir: u64, target: &str) -> Option<(u64, FileKind)> {
        self.follow(dir, target, &mut 0)
    }

    fn follow(&self, dir: u64, target: &str, links: &mut u32) -> Option<(u64, FileKind)> {
        *links += 1;
        if *links > MAX_LINKS {
            return None;
        }
        let (absolute, path) = self.split_link(target);
        let mut at = (if absolute { ROOT_DIR } else { dir }, FileKind::Dir);
        for part in path.split('/').filter(|p| !p.is_empty() && *p != ".") {
            if at.1 != FileKind::Dir {
                return None;
            }
            if part == ".." {
                if at.0 != ROOT_DIR {
                    at.0 = self.inode(at.0).ok()?.parent;
                }
                continue;
            }
            let dir = self.read_dir(at.0).ok()?;
            let entry = dir.find(&to_windows(part))?;
            at = match entry.kind {
                FileKind::Symlink => {
                    self.follow(dir.id, &self.read_link(entry.id).ok()?, links)?
                }
                kind => (entry.id, kind),
            };
        }
        Some(at)
    }

    pub fn open_file(&self, inode: &Inode) -> Result<OpenFile> {
        if inode.is_compressed()
            && let Some(attribute) = self.attribute(inode.id, "com.apple.decmpfs")?
        {
            let attribute = attribute.into_vec(self, 1 << 24)?;
            let fork = || self.attribute(inode.id, "com.apple.ResourceFork");
            return Ok(OpenFile {
                body: Body::Compressed(Compressed::open(self, attribute, fork)?),
            });
        }
        Ok(OpenFile {
            body: Body::Plain(self.open_stream(inode.stream, inode.size)?),
        })
    }

    /// Liest ab `offset` und liefert die Anzahl der Bytes, 0 am Dateiende.
    pub fn read(&self, file: &OpenFile, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let left = file.size().saturating_sub(offset);
        let n = (buf.len() as u64).min(left) as usize;
        let buf = &mut buf[..n];
        match &file.body {
            Body::Plain(stream) => self.read_stream(stream, offset, buf)?,
            Body::Compressed(file) => file.read(self, offset, buf)?,
        }
        Ok(n)
    }

    fn open_stream(&self, id: u64, size: u64) -> Result<Stream> {
        let mut extents: Vec<Extent> = Vec::new();
        if size == 0 {
            return Ok(Stream { size, extents });
        }
        let block_size = self.io.block_size as u64;
        let mut add = |start: u64, value: &[u8]| {
            let extent = Extent {
                start,
                len: le64(value, 0)? & EXTENT_LENGTH,
                block: le64(value, 8)?,
                crypto: if value.len() >= 24 { le64(value, 16)? } else { 0 },
            };
            let Some(end) = start.checked_add(extent.len) else {
                return corrupt("Datenbereich ist zu lang");
            };
            if extent.block != 0 {
                let last = extent.block.checked_add(extent.len.div_ceil(block_size));
                if last.is_none_or(|last| last > self.io.block_count) {
                    return corrupt("Datenbereich liegt außerhalb des Containers");
                }
            }
            if let Some(prev) = extents.last_mut() {
                if prev.start + prev.len > start {
                    return corrupt("Datenbereiche überlappen sich");
                }
                // Lückenlos anschließende Bereiche werden in einem Zug gelesen.
                let blocks = prev.len / block_size;
                if prev.start + prev.len == start
                    && prev.block != 0
                    && prev.len % block_size == 0
                    && prev.block + blocks == extent.block
                    && (self.cipher.is_none() || prev.crypto.wrapping_add(blocks) == extent.crypto)
                {
                    prev.len = end - prev.start;
                    return Ok(());
                }
            }
            extents.push(extent);
            Ok(())
        };

        match &self.extent_tree {
            Some(tree) => {
                let compare = |key: &[u8]| Ok((le64(key, 0)?, le64(key, 8)?).cmp(&(id, 0)));
                let mut cursor = tree.seek(&compare)?;
                while let Some(record) = cursor.next()? {
                    if le64(record.key(), 0)? != id {
                        break;
                    }
                    add(le64(record.key(), 8)?, record.value())?;
                }
            }
            None => self.each_record(&self.tree, id, REC_FILE_EXTENT, |record| {
                add(le64(record.key(), 8)?, record.value())?;
                Ok(true)
            })?,
        }
        Ok(Stream { size, extents })
    }

    /// Füllt `buf`. Bereiche ohne Zuordnung sind Löcher und bestehen aus Nullen.
    fn read_stream(&self, stream: &Stream, mut offset: u64, mut buf: &mut [u8]) -> Result<()> {
        let mut i = stream
            .extents
            .partition_point(|e| e.start + e.len <= offset);
        while !buf.is_empty() {
            let left = buf.len() as u64;
            let n;
            match stream.extents.get(i) {
                Some(e) if e.start <= offset => {
                    n = left.min(e.start + e.len - offset) as usize;
                    if e.block == 0 {
                        buf[..n].fill(0);
                    } else {
                        self.read_extent(e, offset - e.start, &mut buf[..n])?;
                    }
                    i += 1;
                }
                next => {
                    n = next.map_or(left, |e| left.min(e.start - offset)) as usize;
                    buf[..n].fill(0);
                }
            }
            buf = &mut buf[n..];
            offset += n as u64;
        }
        Ok(())
    }

    fn read_extent(&self, extent: &Extent, skip: u64, buf: &mut [u8]) -> Result<()> {
        const UNIT: u64 = 512;
        let base = self.io.offset(extent.block)?;
        let Some(cipher) = &self.cipher else {
            self.io.device.read_at(base + skip, buf)?;
            return Ok(());
        };
        let first = skip / UNIT;
        let per_block = self.io.block_size as u64 / UNIT;
        let unit = extent.crypto.wrapping_mul(per_block).wrapping_add(first);
        let lead = (skip % UNIT) as usize;
        if lead == 0 && (buf.len() as u64).is_multiple_of(UNIT) {
            self.io.device.read_at(base + skip, buf)?;
            cipher.decrypt(buf, unit);
        } else {
            let mut whole = vec![0; (lead + buf.len()).next_multiple_of(UNIT as usize)];
            self.io.device.read_at(base + first * UNIT, &mut whole)?;
            cipher.decrypt(&mut whole, unit);
            buf.copy_from_slice(&whole[lead..lead + buf.len()]);
        }
        Ok(())
    }
}

/// Sucht ein Zusatzfeld (`xf_blob_t`) ab `at`.
fn extended_field(b: &[u8], at: usize, wanted: u8) -> Result<Option<&[u8]>> {
    if b.len() < at + 4 {
        return Ok(None);
    }
    let count = le16(b, at)? as usize;
    let mut data = at + 4 + count * 4;
    for i in 0..count {
        let head = bytes(b, at + 4 + i * 4, 4)?;
        let len = le16(head, 2)? as usize;
        if head[0] == wanted {
            return bytes(b, data, len).map(Some);
        }
        data += len.next_multiple_of(8);
    }
    Ok(None)
}
