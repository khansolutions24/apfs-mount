//! Entsperren von Volumes mit Software-Verschlüsselung.
//!
//! Die Kette: Passwort → (PBKDF2) → Passwortschlüssel → (AES-KW) → KEK →
//! (AES-KW) → Volume-Schlüssel. Die verpackten Schlüssel liegen in zwei
//! „Keybags“, die selbst nur mit der UUID von Container bzw. Volume
//! verschleiert sind.

use aes::Aes128;
use aes::cipher::KeyInit;
use sha2::{Digest, Sha256};
use xts_mode::{Xts128, get_tweak_default};

use super::btree::{BlockIo, OBJ_HEADER, checksum_ok};
use super::{Error, Result, bytes, corrupt, le16, le32, le64, uuid};

const TAG_VOLUME_KEY: u16 = 2;
const TAG_UNLOCK_RECORDS: u16 = 3;
const TAG_HINT: u16 = 4;

const TYPE_CONTAINER_KEYBAG: u32 = u32::from_be_bytes(*b"keys");
const TYPE_VOLUME_KEYBAG: u32 = u32::from_be_bytes(*b"recs");

const MAX_KEYBAG: u64 = 1 << 20;
/// Mehr Runden verlangt kein Mac, eine kaputte Platte soll nichts aufhalten.
const MAX_ITERATIONS: u64 = 20_000_000;

/// AES-XTS-128 in 512-Byte-Einheiten, wie APFS Metadaten und Dateien ablegt.
pub struct Cipher {
    xts: Xts128<Aes128>,
}

impl Cipher {
    fn new(key: &[u8; 32]) -> Self {
        let (data, tweak) = key.split_at(16);
        Self {
            xts: Xts128::new(
                Aes128::new_from_slice(data).expect("16 Byte"),
                Aes128::new_from_slice(tweak).expect("16 Byte"),
            ),
        }
    }

    /// `unit` ist die Nummer der ersten 512-Byte-Einheit von `data`.
    pub fn decrypt(&self, data: &mut [u8], unit: u64) {
        self.xts
            .decrypt_area(data, 512, u128::from(unit), get_tweak_default);
    }
}

struct Entry {
    uuid: [u8; 16],
    tag: u16,
    data: Vec<u8>,
}

fn read_keybag(io: &BlockIo, range: (u64, u64), id: &[u8; 16], kind: u32) -> Result<Vec<Entry>> {
    let (block, count) = range;
    let len = count.saturating_mul(io.block_size as u64);
    if block == 0 || len == 0 || len > MAX_KEYBAG {
        return corrupt("Schlüsselbund fehlt");
    }
    let mut data = io.read(block, len as usize)?;
    let mut key = [0; 32];
    key[..16].copy_from_slice(id);
    key[16..].copy_from_slice(id);
    Cipher::new(&key).decrypt(&mut data, block * (io.block_size / 512) as u64);
    if !checksum_ok(&data) || le32(&data, 24)? != kind {
        return corrupt("Schlüsselbund ist beschädigt");
    }

    let entries = le16(&data, OBJ_HEADER + 2)?;
    let mut at = OBJ_HEADER + 16;
    let mut out = Vec::new();
    for _ in 0..entries {
        let len = le16(&data, at + 18)? as usize;
        out.push(Entry {
            uuid: uuid(&data, at)?,
            tag: le16(&data, at + 16)?,
            data: bytes(&data, at + 24, len)?.to_vec(),
        });
        at = (at + 24 + len).next_multiple_of(16);
    }
    Ok(out)
}

/// Zerlegt eine DER-Folge in ihre Felder (Kennung, Inhalt).
fn der_fields(mut data: &[u8]) -> Result<Vec<(u8, &[u8])>> {
    let mut out = Vec::new();
    while data.len() >= 2 {
        let tag = data[0];
        let (len, head) = match data[1] {
            n @ 0..=0x7F => (n as usize, 2),
            0x81 => (bytes(data, 2, 1)?[0] as usize, 3),
            0x82 => {
                let b = bytes(data, 2, 2)?;
                (usize::from(b[0]) << 8 | usize::from(b[1]), 4)
            }
            _ => return corrupt("Schlüssel hat eine unmögliche Länge"),
        };
        out.push((tag, bytes(data, head, len)?));
        data = &data[head + len..];
    }
    Ok(out)
}

/// Ein verpackter Schlüssel: die Felder des inneren DER-Blocks.
struct Wrapped<'a>(Vec<(u8, &'a [u8])>);

impl<'a> Wrapped<'a> {
    fn parse(data: &'a [u8]) -> Result<Self> {
        let outer = der_fields(data)?;
        let Some(&(0x30, body)) = outer.first() else {
            return corrupt("Schlüssel hat ein unbekanntes Format");
        };
        Ok(Self(der_fields(Wrapped(der_fields(body)?).field(0xA3)?)?))
    }

    fn field(&self, tag: u8) -> Result<&'a [u8]> {
        match self.0.iter().find(|(t, _)| *t == tag) {
            Some((_, value)) => Ok(value),
            None => corrupt("Schlüssel ist unvollständig"),
        }
    }

    fn number(&self, tag: u8) -> Result<u64> {
        let value = self.field(tag)?;
        if value.len() > 9 {
            return corrupt("Zahl im Schlüssel ist zu lang");
        }
        Ok(value.iter().fold(0, |n, b| n << 8 | u64::from(*b)))
    }

    fn key(&self) -> Result<&'a [u8]> {
        self.field(0x83)
    }
}

/// Entpackt nach RFC 3394. `None`, wenn `kek` nicht der richtige Schlüssel ist.
fn unwrap_key(kek: &[u8], wrapped: &[u8]) -> Option<Vec<u8>> {
    let mut out = [0; 64];
    let key = match kek.len() {
        16 => aes_kw::KwAes128::new_from_slice(kek)
            .ok()?
            .unwrap_key(wrapped, &mut out)
            .ok()?,
        32 => aes_kw::KwAes256::new_from_slice(kek)
            .ok()?
            .unwrap_key(wrapped, &mut out)
            .ok()?,
        _ => return None,
    };
    Some(key.to_vec())
}

/// Alles, was zum Entsperren eines Volumes nötig ist.
pub struct Lock {
    volume: [u8; 16],
    vek: Vec<u8>,
    keks: Vec<Vec<u8>>,
    pub hint: Option<String>,
}

impl Lock {
    pub fn read(
        io: &BlockIo,
        container: &[u8; 16],
        keylocker: (u64, u64),
        volume: &[u8; 16],
    ) -> Result<Self> {
        let outer = read_keybag(io, keylocker, container, TYPE_CONTAINER_KEYBAG)?;
        let find = |tag| {
            outer
                .iter()
                .find(|e| e.uuid == *volume && e.tag == tag)
                .ok_or_else(|| Error::Corrupt("Im Schlüsselbund fehlt das Volume".into()))
        };
        let vek = find(TAG_VOLUME_KEY)?.data.clone();
        let place = &find(TAG_UNLOCK_RECORDS)?.data;
        let range = (le64(place, 0)?, le64(place, 8)?);
        let inner = read_keybag(io, range, volume, TYPE_VOLUME_KEYBAG)?;
        let hint = inner.iter().find(|e| e.tag == TAG_HINT).map(|e| {
            String::from_utf8_lossy(&e.data)
                .trim_matches(|c: char| c == '\0' || c.is_whitespace())
                .chars()
                .filter(|c| !c.is_control())
                .collect::<String>()
        });
        Ok(Self {
            volume: *volume,
            vek,
            keks: inner
                .into_iter()
                .filter(|e| e.tag == TAG_UNLOCK_RECORDS)
                .map(|e| e.data)
                .collect(),
            hint: hint.filter(|h| !h.is_empty()),
        })
    }

    /// Probiert das Passwort an allen hinterlegten Benutzern. Ein
    /// Wiederherstellungsschlüssel darf auch klein und ohne Striche kommen.
    pub fn unlock(&self, password: &str) -> Result<Cipher> {
        let recovery = recovery_key(password);
        for data in &self.keks {
            let Ok(record) = Wrapped::parse(data) else {
                continue;
            };
            for secret in [Some(password), recovery.as_deref()].into_iter().flatten() {
                if let Some(kek) = open_kek(&record, secret)? {
                    return self.volume_key(&kek);
                }
            }
        }
        Err(Error::WrongPassword)
    }

    fn volume_key(&self, kek: &[u8]) -> Result<Cipher> {
        let record = Wrapped::parse(&self.vek)?;
        let wrapped = record.key()?;
        // Bei Volumes, die von HFS+ umgewandelt wurden, ist der Schlüssel nur
        // 128 Bit lang; die zweite Hälfte ergibt sich aus der Volume-UUID.
        let short = wrapped.len() == 24;
        let kek = if short { bytes(kek, 0, 16)? } else { kek };
        let Some(key) = unwrap_key(kek, wrapped) else {
            return corrupt("Volume-Schlüssel lässt sich nicht entpacken");
        };
        let mut full = [0; 32];
        if short {
            full[..16].copy_from_slice(bytes(&key, 0, 16)?);
            let digest = Sha256::new()
                .chain_update(&full[..16])
                .chain_update(self.volume)
                .finalize();
            full[16..].copy_from_slice(&digest[..16]);
        } else {
            full.copy_from_slice(bytes(&key, 0, 32)?);
        }
        Ok(Cipher::new(&full))
    }
}

fn open_kek(record: &Wrapped, secret: &str) -> Result<Option<Vec<u8>>> {
    /// Schlüssel stammt aus CoreStorage: Passwortschlüssel hat nur 128 Bit.
    const CORESTORAGE: u64 = 1 << 48;
    let rounds = record.number(0x84)?;
    if rounds == 0 || rounds > MAX_ITERATIONS {
        return corrupt("Unmögliche Rundenzahl im Schlüsselbund");
    }
    let mut derived = [0; 32];
    let len = if record.number(0x82)? & CORESTORAGE != 0 { 16 } else { 32 };
    pbkdf2::pbkdf2_hmac::<Sha256>(
        secret.as_bytes(),
        record.field(0x85)?,
        rounds as u32,
        &mut derived[..len],
    );
    Ok(unwrap_key(&derived[..len], record.key()?))
}

/// Bringt einen Wiederherstellungsschlüssel in die Form `XXXX-XXXX-…`.
fn recovery_key(text: &str) -> Option<String> {
    let plain: Vec<char> = text
        .chars()
        .filter(|c| *c != '-' && !c.is_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if plain.len() != 24 || !plain.iter().all(char::is_ascii_alphanumeric) {
        return None;
    }
    let groups: Vec<String> = plain.chunks(4).map(|g| g.iter().collect()).collect();
    Some(groups.join("-"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_keys_are_normalised() {
        assert_eq!(
            recovery_key("abcd efgh ijkl mnop qrst 1234").as_deref(),
            Some("ABCD-EFGH-IJKL-MNOP-QRST-1234")
        );
        assert_eq!(recovery_key("ein normales passwort"), None);
    }

    /// Testvektor aus RFC 3394, Abschnitt 4.6.
    #[test]
    fn key_unwrap_matches_the_rfc() {
        let kek: Vec<u8> = (0..32).collect();
        let wrapped = [
            0x28, 0xC9, 0xF4, 0x04, 0xC4, 0xB8, 0x10, 0xF4, 0xCB, 0xCC, 0xB3, 0x5C, 0xFB, 0x87,
            0xF8, 0x26, 0x3F, 0x57, 0x86, 0xE2, 0xD8, 0x0E, 0xD3, 0x26, 0xCB, 0xC7, 0xF0, 0xE7,
            0x1A, 0x99, 0xF4, 0x3B, 0xFB, 0x98, 0x8B, 0x9B, 0x7A, 0x02, 0xDD, 0x21,
        ];
        let key = unwrap_key(&kek, &wrapped).unwrap();
        assert_eq!(key[..4], [0x00, 0x11, 0x22, 0x33]);
        assert_eq!(key[28..], [0x0C, 0x0D, 0x0E, 0x0F]);
        assert!(unwrap_key(&[1; 32], &wrapped).is_none());
    }
}
