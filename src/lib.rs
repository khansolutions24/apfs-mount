//! APFS-Festplatten unter Windows als Laufwerk einbinden (nur lesend).
//!
//! * [`apfs`] liest das Dateisystem und kennt weder Windows noch WinFsp.
//! * [`device`] und [`partition`] liefern den Blockzugriff und finden Container.
//! * `disks`, `winfsp`, `mount` und `console` sind die Windows-Seite.
//! * `drives` verbindet beides, `service` und `pipe` machen daraus einen Dienst.

pub mod apfs;
pub mod device;
pub mod partition;

#[cfg(windows)]
pub mod console;
#[cfg(windows)]
pub mod disks;
#[cfg(windows)]
pub mod drives;
#[cfg(windows)]
pub mod mount;
#[cfg(windows)]
pub mod pipe;
#[cfg(windows)]
pub mod service;
#[cfg(windows)]
pub mod winfsp;
