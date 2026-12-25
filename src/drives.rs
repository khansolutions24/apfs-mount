//! Hält die Laufwerke passend zu den angesteckten Platten. Konsole und Dienst
//! benutzen dieselbe Logik.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::apfs::{Container, Error, Volume, VolumeInfo};
use crate::device::{BlockRead, FileDevice};
use crate::disks::Disk;
use crate::mount::{Mount, free_letter};
use crate::partition::find_containers;
use crate::winfsp::WinFsp;

/// Welche Volumes eingebunden werden.
#[derive(Clone, Default)]
pub struct Selection {
    pub name: Option<String>,
    /// Auch Hilfsvolumes wie Preboot und Recovery.
    pub all: bool,
}

impl Selection {
    fn wants(&self, info: &VolumeInfo) -> bool {
        match &self.name {
            Some(name) => info.name == *name,
            None => self.all || !info.is_auxiliary(),
        }
    }
}

/// Ein Volume, das auf sein Passwort wartet.
pub struct Locked {
    /// Im ganzen Programm eindeutig.
    pub id: u32,
    pub name: String,
    pub hint: Option<String>,
    container: Arc<Container>,
    index: usize,
}

/// Warum ein Volume nicht entsperrt wurde.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    WrongPassword,
    Other(String),
}

/// Alles, was von einem Datenträger eingebunden ist oder noch sein könnte.
pub struct Drives {
    api: Arc<WinFsp>,
    everyone: bool,
    /// Wunschbuchstabe für das erste Volume.
    letter: Option<char>,
    containers: Vec<Arc<Container>>,
    pub mounts: Vec<Mount>,
    pub locked: Vec<Locked>,
    pub problems: Vec<String>,
}

impl Drives {
    /// Bindet alle gewünschten Volumes ein. Verschlüsselte landen in `locked`.
    pub fn attach(
        api: &Arc<WinFsp>,
        everyone: bool,
        device: &Arc<dyn BlockRead>,
        selection: &Selection,
        letter: Option<char>,
    ) -> Result<Self, String> {
        static NEXT_ID: AtomicU32 = AtomicU32::new(1);
        let (containers, problems) = open_containers(device)?;
        let mut drives = Self {
            api: Arc::clone(api),
            everyone,
            letter,
            containers: containers.into_iter().map(Arc::new).collect(),
            mounts: Vec::new(),
            locked: Vec::new(),
            problems,
        };
        for container in drives.containers.clone() {
            for info in container.volumes().iter().filter(|v| selection.wants(v)) {
                let result = if info.encrypted {
                    container.password_hint(info).map(|hint| {
                        drives.locked.push(Locked {
                            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
                            name: info.name.clone(),
                            hint,
                            container: Arc::clone(&container),
                            index: info.index,
                        });
                    })
                    .map_err(|e| e.to_string())
                } else {
                    container
                        .open_volume(info)
                        .map_err(|e| e.to_string())
                        .and_then(|volume| drives.mount(&container, volume))
                };
                if let Err(e) = result {
                    drives.problems.push(format!("{}: {e}", info.name));
                }
            }
        }
        Ok(drives)
    }

    fn mount(&mut self, container: &Container, volume: Volume) -> Result<(), String> {
        let space = (container.total_bytes(), container.free_bytes());
        let letter = self
            .letter
            .take()
            .or_else(free_letter)
            .ok_or("Es ist kein Laufwerksbuchstabe mehr frei")?;
        let mount = Mount::new(Arc::clone(&self.api), volume, space, letter, self.everyone)?;
        self.mounts.push(mount);
        Ok(())
    }

    /// Entsperrt ein Volume mit Passwort oder Wiederherstellungsschlüssel und
    /// liefert das neue Laufwerk. `None`, wenn es die Nummer hier nicht gibt.
    pub fn unlock(&mut self, id: u32, password: &str) -> Option<Result<&Mount, Refused>> {
        let at = self.locked.iter().position(|l| l.id == id)?;
        let container = Arc::clone(&self.locked[at].container);
        let result = container
            .unlock_volume(&container.volumes()[self.locked[at].index], password)
            .map_err(|e| match e {
                Error::WrongPassword => Refused::WrongPassword,
                e => Refused::Other(e.to_string()),
            })
            .and_then(|volume| self.mount(&container, volume).map_err(Refused::Other));
        Some(result.map(|()| {
            self.locked.remove(at);
            self.mounts.last().expect("gerade eingebunden")
        }))
    }

    /// Ob der Inhalt noch derselbe ist wie beim Einbinden.
    fn is_unchanged(&self) -> bool {
        self.containers
            .iter()
            .all(|c| c.is_unchanged().unwrap_or(false))
    }
}

/// Öffnet alle APFS-Container. Der zweite Wert nennt die unlesbaren.
pub fn open_containers(
    device: &Arc<dyn BlockRead>,
) -> Result<(Vec<Container>, Vec<String>), String> {
    let places = find_containers(device.as_ref()).map_err(|e| e.to_string())?;
    if places.is_empty() {
        return Err("Kein APFS gefunden".into());
    }
    let (mut containers, mut problems) = (Vec::new(), Vec::new());
    for place in places {
        match Container::open(place.window(device)) {
            Ok(container) => containers.push(container),
            Err(e) => problems.push(format!("APFS-Container bei Byte {}: {e}", place.start)),
        }
    }
    Ok((containers, problems))
}

/// Eine angesteckte Platte, um die sich der [`Watcher`] schon gekümmert hat.
struct Plugged {
    disk: Disk,
    /// Fehlt nach dem Auswerfen und wenn sich die Platte nicht lesen ließ.
    open: Option<(Arc<FileDevice>, Drives)>,
    /// So oft wird das Öffnen noch versucht. Direkt nach dem Anstecken sind
    /// manche Platten noch nicht bereit.
    retries: u32,
}

/// Was sich bei einem Durchlauf geändert hat, als fertige Textzeilen.
#[derive(Default)]
pub struct Changes {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub problems: Vec<String>,
    /// Es kam mindestens ein Volume dazu, das ein Passwort braucht.
    pub locked: bool,
}

/// Bindet angesteckte Platten ein und entfernt abgezogene.
pub struct Watcher {
    api: Arc<WinFsp>,
    everyone: bool,
    selection: Selection,
    plugged: Vec<Plugged>,
}

impl Watcher {
    pub fn new(api: Arc<WinFsp>, everyone: bool, selection: Selection) -> Self {
        Self {
            api,
            everyone,
            selection,
            plugged: Vec::new(),
        }
    }

    /// Gleicht die Laufwerke mit den Platten ab. `recheck` prüft auch, ob sich
    /// der Inhalt geändert hat: Im Ruhezustand kann die Platte am Mac gewesen
    /// sein, ohne dass Windows das Abziehen bemerkt.
    pub fn scan(&mut self, recheck: bool) -> Changes {
        const RETRIES: u32 = 2;
        let mut changes = Changes::default();
        let disks = Disk::list();
        self.plugged.retain(|p| {
            let keep = disks.contains(&p.disk)
                && p.open.as_ref().is_none_or(|(device, drives)| {
                    Disk::responds(device) && (!recheck || drives.is_unchanged())
                });
            if !keep {
                let mounts = p.open.iter().flat_map(|(_, d)| &d.mounts);
                changes.removed.extend(
                    mounts.map(|m| format!("{}:  {} wurde entfernt", m.letter, clean(m.name()))),
                );
            }
            keep
        });

        for disk in disks.into_iter().filter(Disk::may_have_apfs) {
            let known = self.plugged.iter().position(|p| p.disk == disk);
            let retries = match known {
                Some(i) if self.plugged[i].open.is_some() || self.plugged[i].retries == 0 => {
                    continue;
                }
                Some(i) => self.plugged.swap_remove(i).retries - 1,
                None => RETRIES,
            };
            let open = disk.open().map_err(|e| e.to_string()).and_then(|device| {
                let device = Arc::new(device);
                let blocks: Arc<dyn BlockRead> = Arc::clone(&device) as _;
                Drives::attach(&self.api, self.everyone, &blocks, &self.selection, None)
                    .map(|drives| (device, drives))
            });
            match &open {
                Ok((_, drives)) => {
                    changes.added.extend(drives.mounts.iter().map(describe));
                    changes.problems.extend(drives.problems.iter().cloned());
                    changes.locked |= !drives.locked.is_empty();
                }
                Err(e) if retries == 0 => changes.problems.push(format!(
                    "Platte {} ({}): {e}",
                    disk.number, disk.model
                )),
                Err(_) => {}
            }
            self.plugged.push(Plugged {
                disk,
                open: open.ok(),
                retries,
            });
        }
        changes
    }

    /// Ob ein Volume auf sein Passwort wartet.
    pub fn has_locked(&self) -> bool {
        self.locked().next().is_some()
    }

    pub fn locked(&self) -> impl Iterator<Item = &Locked> {
        self.drives().flat_map(|d| &d.locked)
    }

    pub fn mounts(&self) -> impl Iterator<Item = &Mount> {
        self.drives().flat_map(|d| &d.mounts)
    }

    fn drives(&self) -> impl Iterator<Item = &Drives> {
        self.plugged.iter().filter_map(|p| Some(&p.open.as_ref()?.1))
    }

    /// Entsperrt ein Volume und beschreibt das neue Laufwerk.
    pub fn unlock(&mut self, id: u32, password: &str) -> Result<String, Refused> {
        self.plugged
            .iter_mut()
            .filter_map(|p| Some(&mut p.open.as_mut()?.1))
            .find_map(|drives| Some(drives.unlock(id, password)?.map(describe)))
            .unwrap_or_else(|| Err(Refused::Other("Die Platte wurde entfernt".into())))
    }

    /// Behandelt ausgeworfene und unlesbare Platten beim nächsten Durchlauf wie
    /// neu angesteckte.
    pub fn retry_closed(&mut self) {
        self.plugged.retain(|p| p.open.is_some());
    }

    /// Hängt alle Laufwerke aus und gibt die Platten frei. Sie kommen erst nach
    /// erneutem Anstecken oder [`Self::retry_closed`] wieder.
    pub fn eject(&mut self) -> Vec<String> {
        let mut ejected = Vec::new();
        for plugged in &mut self.plugged {
            if let Some((_, drives)) = plugged.open.take() {
                let mounts = drives.mounts.iter();
                ejected.extend(mounts.map(|m| format!("{}:  {}", m.letter, clean(m.name()))));
            }
            plugged.retries = 0;
        }
        ejected
    }
}

/// Zeile für ein Laufwerk, z. B. „E:  Daten  (931 GB, 400 GB frei)“.
pub fn describe(mount: &Mount) -> String {
    let (total, free) = mount.space();
    format!(
        "{}:  {}  ({}, {} frei)",
        mount.letter,
        clean(mount.name()),
        size(total),
        size(free)
    )
}

/// Namen von fremden Platten dürfen die Konsole nicht steuern.
pub fn clean(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// Größe wie im Explorer, z. B. „931,5 GB“.
pub fn size(bytes: u64) -> String {
    let mut value = bytes as f64;
    let mut unit = "Byte";
    for next in ["KB", "MB", "GB", "TB"] {
        if value < 1000.0 {
            break;
        }
        value /= 1024.0;
        unit = next;
    }
    let digits = usize::from(value < 100.0 && unit != "Byte" || unit == "TB");
    format!("{value:.digits$} {unit}").replace('.', ",")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_and_names_are_readable() {
        assert_eq!(size(0), "0 Byte");
        assert_eq!(size(4_153_344), "4,0 MB");
        assert_eq!(size(500_107_862_016), "466 GB");
        assert_eq!(size(2_000_398_934_016), "1,8 TB");
        assert_eq!(clean("a\x1b[2Jb\n"), "a [2Jb ");
    }
}
