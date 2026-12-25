//! B-Bäume und Object Maps, die Grundstrukturen von APFS.

use std::cmp::Ordering;
use std::ops::Range;
use std::sync::Arc;

use super::cache::Cache;
use super::crypto::Cipher;
use super::{Result, corrupt, le16, le32, le64};
use crate::device::BlockRead;

/// Größe von `obj_phys_t`, mit dem jedes Objekt beginnt.
pub const OBJ_HEADER: usize = 32;
/// Größe von `btree_info_t` am Ende eines Wurzelknotens.
const INFO: usize = 40;
const NODE_HEADER: usize = 56;

const NODE_ROOT: u16 = 0x1;
const NODE_LEAF: u16 = 0x2;
const NODE_FIXED: u16 = 0x4;
const NODE_HASHED: u16 = 0x8;
const NODE_NOHEADER: u16 = 0x10;

const OMAP_DELETED: u32 = 0x1;
const OMAP_ENCRYPTED: u32 = 0x4;
const OMAP_NOHEADER: u32 = 0x8;

/// Größter Knoten bzw. größtes Objekt, das gelesen wird.
const MAX_OBJECT: usize = 1 << 20;

/// Blockweiser Zugriff auf einen Container.
pub struct BlockIo {
    pub device: Arc<dyn BlockRead>,
    pub block_size: usize,
    pub block_count: u64,
}

impl BlockIo {
    pub fn offset(&self, block: u64) -> Result<u64> {
        if block >= self.block_count {
            return corrupt(format!("Block {block} liegt außerhalb des Containers"));
        }
        Ok(block * self.block_size as u64)
    }

    pub fn read(&self, block: u64, len: usize) -> Result<Vec<u8>> {
        let mut data = vec![0; len];
        self.device.read_at(self.offset(block)?, &mut data)?;
        Ok(data)
    }

    /// Liest ein Objekt und prüft seine Prüfsumme.
    pub fn read_object(&self, block: u64) -> Result<Vec<u8>> {
        let data = self.read(block, self.block_size)?;
        if !checksum_ok(&data) {
            return corrupt(format!("Prüfsumme von Block {block} stimmt nicht"));
        }
        Ok(data)
    }
}

pub fn checksum_ok(object: &[u8]) -> bool {
    match object.split_first_chunk::<8>() {
        Some((stored, body)) => u64::from_le_bytes(*stored) == checksum(body),
        None => false,
    }
}

/// Fletcher-64 in der APFS-Variante über alles nach dem Prüfsummenfeld.
pub fn checksum(body: &[u8]) -> u64 {
    const M: u64 = 0xFFFF_FFFF;
    let (mut a, mut b) = (0u64, 0u64);
    // 1024 Wörter passen ohne Überlauf in 64 Bit, erst danach kommt der Rest.
    for chunk in body.chunks(4096) {
        for word in chunk.chunks_exact(4) {
            a += u64::from(u32::from_le_bytes(word.try_into().unwrap()));
            b += a;
        }
        a %= M;
        b %= M;
    }
    let low = M - (a + b) % M;
    let high = M - (a + low) % M;
    high << 32 | low
}

/// Ein Knoten im Speicher. Beim Einlesen werden nur die Bereiche geprüft, jeder
/// Eintrag dann beim Zugriff.
pub struct Node {
    data: Vec<u8>,
    flags: u16,
    level: u16,
    count: usize,
    toc: usize,
    keys: usize,
    values_end: usize,
}

impl Node {
    fn parse(data: Vec<u8>) -> Result<Self> {
        let flags = le16(&data, 32)?;
        let level = le16(&data, 34)?;
        let count = le32(&data, 36)? as usize;
        let toc = NODE_HEADER + le16(&data, 40)? as usize;
        let keys = toc + le16(&data, 42)? as usize;
        let info = if flags & NODE_ROOT != 0 { INFO } else { 0 };
        let entry = if flags & NODE_FIXED != 0 { 4 } else { 8 };
        let values_end = data.len().saturating_sub(info);
        if keys > values_end || count * entry > keys - toc {
            return corrupt("B-Baum-Knoten hat unmögliche Grenzen");
        }
        if (flags & NODE_LEAF != 0) != (level == 0) || level > 16 {
            return corrupt("B-Baum-Knoten hat eine unmögliche Ebene");
        }
        Ok(Self {
            data,
            flags,
            level,
            count,
            toc,
            keys,
            values_end,
        })
    }

    /// Lage von Schlüssel und Wert des Eintrags `i`. `fixed` sind die festen
    /// Größen aus dem Wurzelknoten.
    fn entry(&self, i: usize, fixed: (usize, usize)) -> Result<(Range<usize>, Range<usize>)> {
        const GHOST: usize = 0xFFFF;
        if i >= self.count {
            return corrupt("B-Baum-Eintrag existiert nicht");
        }
        let (key_off, key_len, val_off, val_len);
        if self.flags & NODE_FIXED != 0 {
            let at = self.toc + i * 4;
            key_off = le16(&self.data, at)? as usize;
            val_off = le16(&self.data, at + 2)? as usize;
            key_len = fixed.0;
            val_len = if self.level == 0 { fixed.1 } else { 8 };
        } else {
            let at = self.toc + i * 8;
            key_off = le16(&self.data, at)? as usize;
            key_len = le16(&self.data, at + 2)? as usize;
            val_off = le16(&self.data, at + 4)? as usize;
            val_len = le16(&self.data, at + 6)? as usize;
        }
        let key = self.keys + key_off..self.keys + key_off + key_len;
        let value = if val_off == GHOST {
            0..0
        } else {
            match self.values_end.checked_sub(val_off) {
                Some(start) => start..start + val_len,
                None => return corrupt("B-Baum-Wert liegt außerhalb des Knotens"),
            }
        };
        if key.end > self.values_end || value.end > self.values_end {
            return corrupt("B-Baum-Eintrag liegt außerhalb des Knotens");
        }
        Ok((key, value))
    }
}

/// Ein gefundener Datensatz. Hält seinen Knoten am Leben.
pub struct Record {
    node: Arc<Node>,
    key: Range<usize>,
    value: Range<usize>,
}

impl Record {
    pub fn key(&self) -> &[u8] {
        &self.node.data[self.key.clone()]
    }

    pub fn value(&self) -> &[u8] {
        &self.node.data[self.value.clone()]
    }
}

/// Vergleicht den Schlüssel eines Datensatzes mit dem gesuchten.
pub type Compare<'a> = &'a dyn Fn(&[u8]) -> Result<Ordering>;

pub struct BTree {
    io: Arc<BlockIo>,
    /// Übersetzt virtuelle Objektnummern. `None`: Nummern sind Blockadressen.
    omap: Option<Arc<Omap>>,
    xid: u64,
    cipher: Option<Arc<Cipher>>,
    root_oid: u64,
    root: Arc<Node>,
    fixed: (usize, usize),
    cache: Cache<u64, Arc<Node>>,
}

impl BTree {
    pub fn open(
        io: Arc<BlockIo>,
        root_oid: u64,
        omap: Option<Arc<Omap>>,
        xid: u64,
        cipher: Option<Arc<Cipher>>,
        cached_nodes: usize,
    ) -> Result<Self> {
        let root = Arc::new(load(&io, omap.as_deref(), xid, cipher.as_deref(), root_oid)?);
        if root.flags & NODE_ROOT == 0 {
            return corrupt("Wurzel des B-Baums fehlt");
        }
        let info = root.values_end;
        let fixed = (
            le32(&root.data, info + 8)? as usize,
            le32(&root.data, info + 12)? as usize,
        );
        Ok(Self {
            io,
            omap,
            xid,
            cipher,
            root_oid,
            root,
            fixed,
            cache: Cache::new(cached_nodes),
        })
    }

    fn child(&self, node: &Node, i: usize) -> Result<Arc<Node>> {
        let (_, value) = node.entry(i, self.fixed)?;
        let mut oid = le64(&node.data[value], 0)?;
        // In versiegelten Systemvolumes zählen Kindnummern ab der Wurzel.
        if node.flags & NODE_HASHED != 0 {
            oid = oid.wrapping_add(self.root_oid);
        }
        let child = match self.cache.get(&oid) {
            Some(child) => child,
            None => {
                let child = Arc::new(load(
                    &self.io,
                    self.omap.as_deref(),
                    self.xid,
                    self.cipher.as_deref(),
                    oid,
                )?);
                self.cache.insert(oid, Arc::clone(&child), 1);
                child
            }
        };
        // Jede Stufe führt genau eine Ebene tiefer, ein Kreis ist unmöglich.
        if child.level + 1 != node.level || child.count == 0 {
            return corrupt("B-Baum ist falsch verkettet");
        }
        Ok(child)
    }

    /// Anzahl der Einträge am Knotenanfang, deren Schlüssel `<=` (`inclusive`)
    /// bzw. `<` dem gesuchten ist.
    fn count_below(&self, node: &Node, compare: Compare, inclusive: bool) -> Result<usize> {
        let (mut low, mut high) = (0, node.count);
        while low < high {
            let mid = (low + high) / 2;
            let (key, _) = node.entry(mid, self.fixed)?;
            let order = compare(&node.data[key])?;
            if order == Ordering::Less || (inclusive && order == Ordering::Equal) {
                low = mid + 1;
            } else {
                high = mid;
            }
        }
        Ok(low)
    }

    fn descend(&self, compare: Compare) -> Result<Vec<(Arc<Node>, usize)>> {
        let mut path = Vec::new();
        let mut node = Arc::clone(&self.root);
        while node.level > 0 {
            let i = self.count_below(&node, compare, true)?.saturating_sub(1);
            let child = self.child(&node, i)?;
            path.push((node, i));
            node = child;
        }
        path.push((node, 0));
        Ok(path)
    }

    /// Läuft ab dem ersten Datensatz, der nicht kleiner als der gesuchte ist.
    pub fn seek(&self, compare: Compare) -> Result<Cursor<'_>> {
        let mut path = self.descend(compare)?;
        if let Some((leaf, i)) = path.last_mut() {
            *i = self.count_below(leaf, compare, false)?;
        }
        Ok(Cursor { tree: self, path })
    }

    /// Der letzte Datensatz, der nicht größer als der gesuchte ist.
    pub fn last_at_or_before(&self, compare: Compare) -> Result<Option<Record>> {
        let mut path = self.descend(compare)?;
        let Some((leaf, _)) = path.pop() else {
            return Ok(None);
        };
        let n = self.count_below(&leaf, compare, true)?;
        if n > 0 {
            return self.record(leaf, n - 1).map(Some);
        }
        // Alles im Blatt ist größer, also steht der Datensatz im Blatt davor.
        while let Some((node, i)) = path.pop() {
            if i == 0 {
                continue;
            }
            let mut node = self.child(&node, i - 1)?;
            while node.level > 0 {
                node = self.child(&node, node.count - 1)?;
            }
            let last = node.count - 1;
            return self.record(node, last).map(Some);
        }
        Ok(None)
    }

    fn record(&self, node: Arc<Node>, i: usize) -> Result<Record> {
        let (key, value) = node.entry(i, self.fixed)?;
        Ok(Record { node, key, value })
    }
}

fn load(
    io: &BlockIo,
    omap: Option<&Omap>,
    xid: u64,
    cipher: Option<&Cipher>,
    oid: u64,
) -> Result<Node> {
    let (block, size, flags) = match omap {
        Some(omap) => match omap.lookup(oid, xid)? {
            Some(m) => (m.block, m.size, m.flags),
            None => return corrupt(format!("Objekt {oid} fehlt in der Object Map")),
        },
        None => (oid, io.block_size, 0),
    };
    if size < io.block_size || size > MAX_OBJECT {
        return corrupt(format!("Objekt {oid} hat eine unmögliche Größe"));
    }
    let mut data = io.read(block, size)?;
    if flags & OMAP_ENCRYPTED != 0 {
        match cipher {
            Some(cipher) => cipher.decrypt(&mut data, block * (io.block_size / 512) as u64),
            None => return Err(super::Error::Locked),
        }
    }
    let headerless = flags & OMAP_NOHEADER != 0 || le16(&data, 32)? & NODE_NOHEADER != 0;
    if !headerless && !checksum_ok(&data) {
        return corrupt(format!("Prüfsumme von Block {block} stimmt nicht"));
    }
    Node::parse(data)
}

/// Läuft Datensätze in Schlüsselreihenfolge ab.
pub struct Cursor<'t> {
    tree: &'t BTree,
    path: Vec<(Arc<Node>, usize)>,
}

impl Cursor<'_> {
    pub fn next(&mut self) -> Result<Option<Record>> {
        loop {
            let Some((node, i)) = self.path.last_mut() else {
                return Ok(None);
            };
            if *i >= node.count {
                self.path.pop();
                if let Some((_, parent)) = self.path.last_mut() {
                    *parent += 1;
                }
                continue;
            }
            if node.level > 0 {
                let child = self.tree.child(node, *i)?;
                self.path.push((child, 0));
                continue;
            }
            let (node, at) = (Arc::clone(node), *i);
            *i += 1;
            return self.tree.record(node, at).map(Some);
        }
    }
}

/// Wo ein virtuelles Objekt liegt.
pub struct Mapping {
    pub block: u64,
    size: usize,
    flags: u32,
}

/// Object Map: virtuelle Objektnummer und Transaktion → Blockadresse.
pub struct Omap {
    tree: BTree,
}

impl Omap {
    pub fn open(io: &Arc<BlockIo>, block: u64) -> Result<Self> {
        let object = io.read_object(block)?;
        let tree_block = le64(&object, 48)?;
        Ok(Self {
            tree: BTree::open(Arc::clone(io), tree_block, None, 0, None, 2048)?,
        })
    }

    /// Die neueste Fassung von `oid`, die Transaktion `xid` schon kannte.
    pub fn lookup(&self, oid: u64, xid: u64) -> Result<Option<Mapping>> {
        let compare =
            |key: &[u8]| Ok((le64(key, 0)?, le64(key, 8)?).cmp(&(oid, xid)));
        let Some(record) = self.tree.last_at_or_before(&compare)? else {
            return Ok(None);
        };
        let value = record.value();
        let flags = le32(value, 0)?;
        if le64(record.key(), 0)? != oid || flags & OMAP_DELETED != 0 {
            return Ok(None);
        }
        Ok(Some(Mapping {
            block: le64(value, 8)?,
            size: le32(value, 4)? as usize,
            flags,
        }))
    }
}
