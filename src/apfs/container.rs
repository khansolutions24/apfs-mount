//! Der Container: Superblock, Checkpoints und die Liste der Volumes.

use std::sync::Arc;

use super::btree::{BlockIo, Omap, checksum_ok};
use super::crypto::Lock;
use super::volume::{Superblock, Volume};
use super::{Error, Result, bytes, corrupt, le32, le64, uuid};
use crate::device::BlockRead;

const NX_MAGIC: &[u8] = b"NXSB";
const NX_INCOMPAT_FUSION: u64 = 0x100;

const TYPE_SUPERBLOCK: u32 = 0x1;
const TYPE_SPACEMAN: u32 = 0x5;
const TYPE_CHECKPOINT_MAP: u32 = 0xC;

const MAX_VOLUMES: usize = 100;

/// Die benötigten Felder von `nx_superblock_t`.
struct ContainerSuperblock {
    xid: u64,
    block_count: u64,
    uuid: [u8; 16],
    descriptors: (u64, u32),
    /// Ring-Ausschnitt mit den Blöcken des aktuellen Checkpoints.
    current: (u32, u32),
    spaceman: u64,
    omap: u64,
    volumes: Vec<u64>,
    keylocker: (u64, u64),
}

impl ContainerSuperblock {
    fn parse(b: &[u8]) -> Result<Self> {
        if bytes(b, 32, 4)? != NX_MAGIC {
            return corrupt("Kein APFS-Container");
        }
        if le64(b, 64)? & NX_INCOMPAT_FUSION != 0 {
            return Err(Error::Unsupported("Fusion Drive (SSD und HDD im Verbund)".into()));
        }
        let slots = (le32(b, 180)? as usize).min(MAX_VOLUMES);
        let volumes = (0..slots)
            .map(|i| le64(b, 184 + i * 8))
            .filter(|oid| !matches!(oid, Ok(0)))
            .collect::<Result<_>>()?;
        Ok(Self {
            xid: le64(b, 16)?,
            block_count: le64(b, 40)?,
            uuid: uuid(b, 72)?,
            descriptors: (le64(b, 112)?, le32(b, 104)?),
            current: (le32(b, 136)?, le32(b, 140)?),
            spaceman: le64(b, 152)?,
            omap: le64(b, 160)?,
            volumes,
            keylocker: (le64(b, 1296)?, le64(b, 1304)?),
        })
    }
}

pub struct Container {
    pub(super) io: Arc<BlockIo>,
    pub(super) xid: u64,
    uuid: [u8; 16],
    keylocker: (u64, u64),
    volumes: Vec<VolumeInfo>,
    /// Belegungsinfo für die Kapazitätsanzeige, fehlt bei unlesbarem Space Manager.
    free_blocks: Option<u64>,
}

/// Ein Volume im Container, noch nicht geöffnet.
#[derive(Clone)]
pub struct VolumeInfo {
    pub index: usize,
    pub name: String,
    pub encrypted: bool,
    pub(super) superblock: Superblock,
}

impl VolumeInfo {
    /// Hilfsvolumes, die auch der Finder nicht zeigt (Preboot, Recovery, …).
    pub fn is_auxiliary(&self) -> bool {
        !matches!(self.superblock.role, 0x0 | 0x1 | 0x2 | 0x40 | 0x180)
    }

    pub fn role(&self) -> &'static str {
        match self.superblock.role {
            0x0 => "",
            0x1 => "System",
            0x2 => "Benutzer",
            0x4 => "Recovery",
            0x8 => "VM",
            0x10 => "Preboot",
            0x20 => "Installer",
            0x40 => "Daten",
            0xC0 => "Update",
            0x180 => "Backup",
            _ => "Hilfsvolume",
        }
    }
}

impl Container {
    pub fn open(device: Arc<dyn BlockRead>) -> Result<Self> {
        let mut head = [0; 4096];
        device.read_at(0, &mut head)?;
        if &head[32..36] != NX_MAGIC {
            return corrupt("Kein APFS-Container");
        }
        let block_size = le32(&head, 36)? as usize;
        if !(4096..=65536).contains(&block_size) || !block_size.is_power_of_two() {
            return corrupt("Unmögliche Blockgröße");
        }
        let first = ContainerSuperblock::parse(&head)?;
        let io = Arc::new(BlockIo {
            block_count: first.block_count.min(device.len() / block_size as u64),
            device,
            block_size,
        });

        // Block 0 kann veraltet sein. Gültig ist der neueste Superblock im
        // Checkpoint-Bereich; ist der unbrauchbar (Kabel zu früh gezogen),
        // tut es der davor.
        let mut candidates = checkpoints(&io, &first)?;
        candidates.push(first);
        let mut failure = None;
        for candidate in candidates {
            match Self::at_checkpoint(&io, &candidate) {
                Ok(container) => return Ok(container),
                Err(e) => failure = failure.or(Some(e)),
            }
        }
        Err(failure.unwrap_or(Error::NotFound))
    }

    fn at_checkpoint(io: &Arc<BlockIo>, sb: &ContainerSuperblock) -> Result<Self> {
        let omap = Arc::new(Omap::open(io, sb.omap)?);
        let mut volumes = Vec::new();
        for (index, &oid) in sb.volumes.iter().enumerate() {
            let Some(mapping) = omap.lookup(oid, sb.xid)? else {
                return corrupt(format!("Volume {index} fehlt in der Object Map"));
            };
            let superblock = Superblock::parse(&io.read_object(mapping.block)?)?;
            volumes.push(VolumeInfo {
                index,
                name: superblock.name.clone(),
                encrypted: superblock.is_encrypted(),
                superblock,
            });
        }
        Ok(Self {
            io: Arc::clone(io),
            xid: sb.xid,
            uuid: sb.uuid,
            keylocker: sb.keylocker,
            volumes,
            free_blocks: free_blocks(io, sb).ok(),
        })
    }

    pub fn volumes(&self) -> &[VolumeInfo] {
        &self.volumes
    }

    pub fn uuid(&self) -> &[u8; 16] {
        &self.uuid
    }

    /// Ob auf der Platte noch derselbe Stand liegt wie beim Öffnen. Der Mac
    /// zählt bei jedem Schreibvorgang die Transaktionsnummer hoch.
    pub fn is_unchanged(&self) -> Result<bool> {
        let now = Self::open(Arc::clone(&self.io.device))?;
        Ok((now.uuid, now.xid) == (self.uuid, self.xid))
    }

    pub fn total_bytes(&self) -> u64 {
        self.io.block_count * self.io.block_size as u64
    }

    pub fn free_bytes(&self) -> u64 {
        self.free_blocks.unwrap_or(0) * self.io.block_size as u64
    }

    /// Öffnet ein unverschlüsseltes Volume.
    pub fn open_volume(&self, info: &VolumeInfo) -> Result<Volume> {
        if info.encrypted {
            return Err(Error::Locked);
        }
        Volume::open(self, info, None)
    }

    /// Der Passworthinweis eines verschlüsselten Volumes. Ein Fehler heißt,
    /// dass auch das richtige Passwort nicht weiterhilft.
    pub fn password_hint(&self, info: &VolumeInfo) -> Result<Option<String>> {
        Ok(self.lock(info)?.hint)
    }

    /// Öffnet ein verschlüsseltes Volume mit Passwort oder
    /// Wiederherstellungsschlüssel.
    pub fn unlock_volume(&self, info: &VolumeInfo, password: &str) -> Result<Volume> {
        let cipher = self.lock(info)?.unlock(password)?;
        Volume::open(self, info, Some(Arc::new(cipher)))
    }

    fn lock(&self, info: &VolumeInfo) -> Result<Lock> {
        if !info.superblock.has_software_key() {
            return Err(Error::Unsupported(
                "Der Schlüssel steckt im Sicherheitschip des Macs, \
                 nur dieser Mac kann das Volume öffnen"
                    .into(),
            ));
        }
        Lock::read(&self.io, &self.uuid, self.keylocker, &info.superblock.uuid)
    }
}

/// Alle intakten Superblöcke im Checkpoint-Bereich, der neueste zuerst.
fn checkpoints(io: &BlockIo, first: &ContainerSuperblock) -> Result<Vec<ContainerSuperblock>> {
    /// Der Bereich ist zerstückelt und selbst ein B-Baum (nur nach
    /// Größenänderungen); dann bleibt Block 0.
    const FRAGMENTED: u32 = 1 << 31;
    let (base, count) = first.descriptors;
    let mut found = Vec::new();
    if count & FRAGMENTED == 0 {
        for i in 0..u64::from(count.min(65536)) {
            let block = io.read(base.saturating_add(i), io.block_size)?;
            if le32(&block, 24)? & 0xFFFF == TYPE_SUPERBLOCK && checksum_ok(&block) {
                found.extend(ContainerSuperblock::parse(&block).ok());
            }
        }
    }
    found.sort_by_key(|sb| std::cmp::Reverse(sb.xid));
    Ok(found)
}

/// Freie Blöcke laut Space Manager. Der ist ein flüchtiges Objekt, seine Lage
/// steht in den Checkpoint-Maps.
fn free_blocks(io: &BlockIo, sb: &ContainerSuperblock) -> Result<u64> {
    let (base, count) = sb.descriptors;
    let (index, len) = sb.current;
    if count == 0 || len > count {
        return corrupt("Checkpoint-Bereich");
    }
    for i in 0..len {
        let map = io.read_object(base.saturating_add((u64::from(index) + u64::from(i)) % u64::from(count)))?;
        if le32(&map, 24)? & 0xFFFF != TYPE_CHECKPOINT_MAP {
            continue;
        }
        for m in 0..le32(&map, 36)? as usize {
            let at = 40 + m * 40;
            if le32(&map, at)? & 0xFFFF == TYPE_SPACEMAN && le64(&map, at + 24)? == sb.spaceman {
                let spaceman = io.read(le64(&map, at + 32)?, io.block_size)?;
                return le64(&spaceman, 72);
            }
        }
    }
    Err(Error::NotFound)
}
