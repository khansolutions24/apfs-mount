use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use apfs_mount::device::{BlockRead, FileDevice};
use apfs_mount::disks::Disk;
use apfs_mount::drives::{
    Drives, Locked, Refused, Selection, Watcher, clean, describe, open_containers, size,
};
use apfs_mount::mount::is_free;
use apfs_mount::partition::find_containers;
use apfs_mount::winfsp::WinFsp;
use apfs_mount::{console, service};
use clap::{Args, Parser, Subcommand};

/// Diesen Hinweis verlangt die Lizenz von WinFsp.
const CREDITS: &str = "Benutzt WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos\n\
                       https://github.com/winfsp/winfsp";

/// Zeigt APFS-Festplatten vom Mac unter Windows als Laufwerk an (nur lesend).
///
/// Ist der Dienst eingerichtet, geschieht das von selbst, und ohne Befehl zeigt
/// das Programm den Stand an. Sonst wartet es ohne Befehl selbst auf
/// APFS-Platten und bindet jede angeschlossene ein.
#[derive(Parser)]
#[command(version, after_help = CREDITS)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Eingebundene und gesperrte Volumes des Dienstes anzeigen
    Status,
    /// Verschlüsselte Volumes mit dem Passwort öffnen
    Unlock,
    /// Alle Laufwerke des Dienstes auswerfen
    Eject,
    /// Ausgeworfene Platten wieder einbinden, ohne sie neu anzustecken
    Connect,
    /// Ohne Dienst: APFS-Platten automatisch einbinden, solange das Fenster offen ist
    Auto {
        /// Auch Hilfsvolumes wie Preboot und Recovery einbinden
        #[arg(long)]
        all: bool,
    },
    /// Angeschlossene APFS-Platten und ihre Volumes anzeigen
    List {
        /// Statt der Platten eine Image-Datei untersuchen
        #[arg(long, value_name = "DATEI")]
        image: Option<PathBuf>,
    },
    /// Eine bestimmte Platte oder Image-Datei einbinden
    Mount(MountArgs),
    /// Einsprung für die Windows-Dienstverwaltung
    #[command(hide = true)]
    Service,
    /// Dienst einrichten (macht das Setup)
    #[command(hide = true)]
    Install,
    /// Dienst entfernen (macht die Deinstallation)
    #[command(hide = true)]
    Uninstall,
}

#[derive(Args)]
struct MountArgs {
    /// Nummer der Platte, siehe "list"
    #[arg(long, value_name = "NR", required_unless_present = "image")]
    disk: Option<u32>,
    /// Image-Datei (Rohabbild einer Platte oder eines APFS-Containers)
    #[arg(long, value_name = "DATEI", conflicts_with = "disk")]
    image: Option<PathBuf>,
    /// Nur das Volume mit diesem Namen
    #[arg(long, value_name = "NAME")]
    volume: Option<String>,
    /// Laufwerksbuchstabe für das erste Volume
    #[arg(long, value_name = "X", value_parser = parse_letter)]
    letter: Option<char>,
    /// Auch Hilfsvolumes wie Preboot und Recovery einbinden
    #[arg(long)]
    all: bool,
}

fn parse_letter(text: &str) -> Result<char, String> {
    let text = text.strip_suffix(':').unwrap_or(text);
    match text.parse::<char>().map(|c| c.to_ascii_uppercase()) {
        Ok(c @ 'A'..='Z') => Ok(c),
        _ => Err("ein Buchstabe von A bis Z wird erwartet".into()),
    }
}

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        None if service::running().is_some() => status(),
        None => auto(false),
        Some(Command::Auto { all }) => auto(all),
        Some(Command::Status) => status(),
        Some(Command::Unlock) => unlock(),
        Some(Command::Eject) => eject(),
        Some(Command::Connect) => connect(),
        Some(Command::List { image }) => list(image.as_deref()),
        Some(Command::Mount(args)) => mount(&args),
        Some(Command::Service) => service::run(),
        Some(Command::Install) => service::install(),
        Some(Command::Uninstall) => service::uninstall(),
    };
    console::finished();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Fehler: {e}");
            console::hold_own_window();
            ExitCode::FAILURE
        }
    }
}

// Befehle an den Dienst

fn status() -> Result<(), String> {
    let status = service::status()?;
    if status.mounted.is_empty() && status.locked.is_empty() {
        println!("Der Dienst läuft. Es ist keine APFS-Platte eingebunden.");
    }
    for line in &status.mounted {
        println!("{line}");
    }
    for locked in &status.locked {
        println!("„{}“ ist gesperrt, öffnen mit: apfs-mount unlock", locked.name);
    }
    if !status.problems.is_empty() {
        println!("\nLetzte Meldungen:");
        for line in &status.problems {
            println!("  {line}");
        }
    }
    console::hold_own_window();
    Ok(())
}

fn unlock() -> Result<(), String> {
    console::handle_stop();
    let mut skipped = Vec::new();
    let mut unlocked = false;
    // Während der Eingabe kann eine weitere Platte dazukommen.
    loop {
        let locked = service::status()?.locked;
        let Some(volume) = locked.into_iter().find(|l| !skipped.contains(&l.id)) else {
            break;
        };
        let line = ask_password(&volume.name, &volume.hint, |password| {
            service::unlock(volume.id, password)
        });
        match line {
            Some(line) => {
                println!("{line}");
                unlocked = true;
            }
            None => skipped.push(volume.id),
        }
    }
    if skipped.is_empty() && !unlocked {
        println!("Es ist kein gesperrtes Volume angeschlossen.");
    }
    if !console::stop_requested(Duration::ZERO) && console::owns_window() {
        // Kurz stehen lassen, damit sich das Ergebnis lesen lässt.
        console::stop_requested(Duration::from_secs(3));
    }
    Ok(())
}

fn connect() -> Result<(), String> {
    service::connect()?;
    if service::status()?.locked.is_empty() {
        status()
    } else {
        unlock()
    }
}

fn eject() -> Result<(), String> {
    let ejected = service::eject()?;
    if ejected.is_empty() {
        println!("Es ist kein APFS-Laufwerk eingebunden.");
    } else {
        println!("Ausgeworfen, die Platte kann abgezogen werden:");
        for line in ejected {
            println!("{line}");
        }
    }
    if console::owns_window() {
        std::thread::sleep(Duration::from_secs(3));
    }
    Ok(())
}

/// Nummer, Name und Merkhilfe für die Passwortfrage.
fn question(volume: &Locked) -> (u32, String, String) {
    let hint = volume.hint.clone().unwrap_or_default();
    (volume.id, volume.name.clone(), hint)
}

/// Fragt bis zu dreimal nach dem Passwort. `None`, wenn das Volume zu bleibt.
fn ask_password<T>(
    name: &str,
    hint: &str,
    mut unlock: impl FnMut(&str) -> Result<T, Refused>,
) -> Option<T> {
    println!("„{}“ ist verschlüsselt.", clean(name));
    if !hint.is_empty() {
        println!("Merkhilfe: {}", clean(hint));
    }
    for _ in 0..3 {
        let password = console::read_password(
            "Passwort oder Wiederherstellungsschlüssel (leer = überspringen): ",
        )?;
        match unlock(&password) {
            Ok(result) => return Some(result),
            Err(Refused::WrongPassword) => println!("Das Passwort stimmt nicht."),
            Err(Refused::Other(e)) => {
                eprintln!("{}: {e}", clean(name));
                return None;
            }
        }
    }
    None
}

// Befehle ohne Dienst

struct Session {
    api: Arc<WinFsp>,
    elevated: bool,
}

/// Prüft den Treiber und holt bei Bedarf Adminrechte. `None`: Eine neue Instanz
/// mit Adminrechten übernimmt.
fn start(needs_admin: bool) -> Result<Option<Session>, String> {
    let api = Arc::new(WinFsp::load()?);
    let elevated = console::is_elevated();
    if needs_admin && !elevated {
        println!("Zum Lesen der Platte sind Adminrechte nötig, Windows fragt gleich danach.");
        console::relaunch_elevated()?;
        return Ok(None);
    }
    console::handle_stop();
    Ok(Some(Session { api, elevated }))
}

fn auto(all: bool) -> Result<(), String> {
    const INTERVAL: Duration = Duration::from_secs(2);

    if service::running().is_some() {
        return Err("Der Dienst läuft und bindet Platten schon von selbst ein".into());
    }
    let Some(session) = start(true)? else {
        return Ok(());
    };
    println!("Warte auf APFS-Platten. Strg+C beendet und wirft alle Laufwerke aus.\n");
    let selection = Selection { name: None, all };
    let mut watcher = Watcher::new(session.api, session.elevated, selection);
    let mut asked = Vec::new();
    loop {
        let changes = watcher.scan(false);
        for line in changes.removed.iter().chain(&changes.added) {
            println!("{line}");
        }
        for line in &changes.problems {
            eprintln!("{line}");
        }
        let next = |watcher: &Watcher, asked: &[u32]| {
            let mut locked = watcher.locked();
            locked.find(|l| !asked.contains(&l.id)).map(question)
        };
        while let Some((id, name, hint)) = next(&watcher, &asked) {
            asked.push(id);
            if let Some(line) = ask_password(&name, &hint, |p| watcher.unlock(id, p)) {
                println!("{line}");
            }
        }
        if console::stop_requested(INTERVAL) {
            println!("Laufwerke werden ausgeworfen …");
            return Ok(());
        }
    }
}

fn mount(args: &MountArgs) -> Result<(), String> {
    let Some(session) = start(args.image.is_none())? else {
        return Ok(());
    };
    let device = match (&args.image, args.disk) {
        (Some(path), _) => open_image(path)?,
        (None, number) => {
            let disk = Disk::list()
                .into_iter()
                .find(|d| Some(d.number) == number)
                .ok_or("Diese Platte gibt es nicht, siehe \"apfs-mount list\"")?;
            disk.open().map_err(|e| e.to_string())?
        }
    };
    if let Some(letter) = args.letter.filter(|c| !is_free(*c)) {
        return Err(format!("Laufwerk {letter}: ist schon belegt"));
    }
    let selection = Selection {
        name: args.volume.clone(),
        all: args.all,
    };
    let device: Arc<dyn BlockRead> = Arc::new(device);
    let mut drives = Drives::attach(
        &session.api,
        session.elevated,
        &device,
        &selection,
        args.letter,
    )?;
    for line in drives.mounts.iter().map(describe) {
        println!("{line}");
    }
    for line in &drives.problems {
        eprintln!("{line}");
    }
    let locked: Vec<_> = drives.locked.iter().map(question).collect();
    for (id, name, hint) in locked {
        let line = ask_password(&name, &hint, |password| {
            let gone = || Err(Refused::Other("nicht mehr da".into()));
            drives.unlock(id, password).unwrap_or_else(gone).map(describe)
        });
        if let Some(line) = line {
            println!("{line}");
        }
    }
    if console::stop_requested(Duration::ZERO) {
        return Ok(());
    }
    if drives.mounts.is_empty() {
        return Err("Es wurde kein Volume eingebunden".into());
    }
    println!("\nStrg+C beendet und wirft die Laufwerke aus.");
    while !console::stop_requested(Duration::from_secs(3600)) {}
    println!("Laufwerke werden ausgeworfen …");
    Ok(())
}

fn open_image(path: &Path) -> Result<FileDevice, String> {
    let device =
        FileDevice::open_image(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // Gepackte DMGs haben am Ende einen 512 Byte großen „koly“-Block.
    let mut trailer = [0; 4];
    if device.len() >= 512
        && device.read_at(device.len() - 512, &mut trailer).is_ok()
        && &trailer == b"koly"
        && find_containers(&device).is_ok_and(|c| c.is_empty())
    {
        return Err(
            "Das ist ein gepacktes DMG. Am Mac lässt es sich umwandeln:\n  \
             hdiutil convert datei.dmg -format UDRW -o datei-roh.dmg"
                .into(),
        );
    }
    Ok(device)
}

fn list(image: Option<&Path>) -> Result<(), String> {
    if let Some(path) = image {
        return list_device(Arc::new(open_image(path)?));
    }
    let disks: Vec<Disk> = Disk::list()
        .into_iter()
        .filter(Disk::may_have_apfs)
        .collect();
    if disks.is_empty() {
        println!("Es ist keine APFS-Platte angeschlossen.");
        return Ok(());
    }
    for disk in disks {
        println!("Platte {}: {} ({})", disk.number, disk.model, size(disk.size));
        match disk.open() {
            Ok(device) => {
                if let Err(e) = list_device(Arc::new(device)) {
                    println!("  {e}");
                }
            }
            Err(_) if !console::is_elevated() => {
                println!("  Die Volumes sind nur mit Adminrechten sichtbar.");
            }
            Err(e) => println!("  {e}"),
        }
    }
    Ok(())
}

fn list_device(device: Arc<dyn BlockRead>) -> Result<(), String> {
    let (containers, problems) = open_containers(&device)?;
    for line in problems {
        eprintln!("{line}");
    }
    for container in containers {
        println!(
            "  Container: {}, {} frei",
            size(container.total_bytes()),
            size(container.free_bytes())
        );
        for info in container.volumes() {
            let mut notes = vec![info.role()];
            if info.encrypted {
                notes.push("verschlüsselt");
            }
            notes.retain(|n| !n.is_empty());
            let notes = match notes.as_slice() {
                [] => String::new(),
                notes => format!("  [{}]", notes.join(", ")),
            };
            println!("    {}{notes}", clean(&info.name));
        }
    }
    Ok(())
}
