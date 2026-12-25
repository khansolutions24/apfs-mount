//! Bindet Images als Laufwerk ein und benutzt sie über die normalen
//! Windows-Dateifunktionen. Ohne installiertes WinFsp wird nichts geprüft.
#![cfg(windows)]

mod common;

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::os::windows::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, UNIX_EPOCH};

use apfs_mount::apfs::Container;
use apfs_mount::mount::{Mount, free_letter, is_free};
use apfs_mount::winfsp::WinFsp;
use atlas_apfs::test_container::{ContainerBuilder, TIMES, VolumeSpec};
use common::{Node, Tree, container, hadris_image, noise};

const HIDDEN: u32 = 0x2;

/// Die Tests laufen nacheinander, sonst griffen zwei nach demselben
/// Laufwerksbuchstaben.
static LETTERS: Mutex<()> = Mutex::new(());

struct Drive {
    mount: Option<Mount>,
    root: PathBuf,
    _turn: MutexGuard<'static, ()>,
}

fn mount(container: &Container, password: Option<&str>) -> Option<Drive> {
    let Ok(api) = WinFsp::load() else {
        eprintln!("WinFsp fehlt, Test übersprungen");
        return None;
    };
    let turn = LETTERS.lock().unwrap_or_else(PoisonError::into_inner);
    let info = &container.volumes()[0];
    let volume = match password {
        Some(password) => container.unlock_volume(info, password).unwrap(),
        None => container.open_volume(info).unwrap(),
    };
    let space = (container.total_bytes(), container.free_bytes());
    let letter = free_letter().unwrap();
    let mount = Mount::new(Arc::new(api), volume, space, letter, false).unwrap();
    Some(Drive {
        mount: Some(mount),
        root: PathBuf::from(format!("{letter}:\\")),
        _turn: turn,
    })
}

fn mount_spec(spec: VolumeSpec) -> Option<Drive> {
    let built = ContainerBuilder::new().volumes(vec![spec]).build();
    mount(&container(built.image), None)
}

fn names(dir: &Path) -> BTreeSet<String> {
    fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect()
}

fn set<const N: usize>(names: [&str; N]) -> BTreeSet<String> {
    names.map(String::from).into()
}

#[test]
fn files_folders_and_metadata() {
    let big = noise(1, 2_000_000);
    let mut spec = VolumeSpec::new("Meine Platte");
    spec.incompatible = 0x1;
    let docs = spec.fs.folder(2, "Dokumente");
    let file = spec.fs.file(docs, "Groß.bin", &big);
    spec.fs.item(file).fragments = 9;
    spec.fs.file(docs, "leer.txt", b"");
    spec.fs.file(2, ".DS_Store", b"x");
    spec.fs.file(2, "U\u{308}bung 10:30.txt", b"mac");
    let Some(drive) = mount_spec(spec) else {
        return;
    };
    let root = &drive.root;

    assert_eq!(
        names(root),
        set([".DS_Store", "Dokumente", "U\u{308}bung 10\u{F03A}30.txt"])
    );
    assert_eq!(names(&root.join("Dokumente")), set(["Groß.bin", "leer.txt"]));

    let path = root.join("Dokumente\\Groß.bin");
    assert!(fs::read(&path).unwrap() == big);
    let mut file = File::open(&path).unwrap();
    let mut part = [0; 1000];
    file.seek(SeekFrom::Start(1_123_457)).unwrap();
    file.read_exact(&mut part).unwrap();
    assert!(part == big[1_123_457..1_124_457]);
    assert_eq!(fs::read(root.join("Dokumente\\leer.txt")).unwrap(), b"");

    // Andere Groß-/Kleinschreibung und Umlaute in der Form, die Windows tippt
    assert!(fs::metadata(root.join("DOKUMENTE\\groß.BIN")).is_ok());
    assert_eq!(fs::read(root.join("Übung 10\u{F03A}30.txt")).unwrap(), b"mac");

    let meta = fs::metadata(&path).unwrap();
    assert_eq!(meta.len(), big.len() as u64);
    let time = |ns| UNIX_EPOCH + Duration::from_nanos(ns);
    assert_eq!(meta.created().unwrap(), time(TIMES[0]));
    assert_eq!(meta.modified().unwrap(), time(TIMES[1]));
    assert_eq!(meta.file_attributes() & HIDDEN, 0);
    let hidden = fs::metadata(root.join(".DS_Store")).unwrap();
    assert_eq!(hidden.file_attributes() & HIDDEN, HIDDEN);

    let missing = |path: &str| File::open(root.join(path)).unwrap_err().kind();
    assert_eq!(missing("fehlt"), ErrorKind::NotFound);
    assert_eq!(missing("fehlt\\auch"), ErrorKind::NotFound);

    // Herunterkopierte Dateien sollen nicht schreibgeschützt sein.
    let copy = std::env::temp_dir().join(format!("apfs-mount-copy-{}", std::process::id()));
    fs::copy(&path, &copy).unwrap();
    assert!(fs::read(&copy).unwrap() == big);
    assert!(!fs::metadata(&copy).unwrap().permissions().readonly());
    fs::remove_file(copy).unwrap();
}

#[test]
fn nothing_can_be_written() {
    let mut spec = VolumeSpec::new("Fest");
    spec.incompatible = 0x1;
    spec.fs.file(2, "datei", b"alt");
    spec.fs.folder(2, "ordner");
    let Some(drive) = mount_spec(spec) else {
        return;
    };
    let file = drive.root.join("datei");
    assert!(File::create(drive.root.join("neu")).is_err());
    assert!(File::create(&file).is_err());
    assert!(OpenOptions::new().append(true).open(&file).is_err());
    assert!(OpenOptions::new().write(true).open(&file).is_err());
    assert!(OpenOptions::new().read(true).write(true).open(&file).is_err());
    assert!(fs::remove_file(&file).is_err());
    assert!(fs::rename(&file, drive.root.join("anders")).is_err());
    assert!(fs::create_dir(drive.root.join("neu")).is_err());
    assert!(fs::remove_dir(drive.root.join("ordner")).is_err());
    assert_eq!(fs::read(&file).unwrap(), b"alt");
    assert_eq!(names(&drive.root), set(["datei", "ordner"]));
}

#[test]
fn symlinks() {
    let mut spec = VolumeSpec::new("Links");
    let a = spec.fs.folder(2, "a");
    let b = spec.fs.folder(a, "b");
    spec.fs.file(b, "datei", b"Ziel");
    spec.fs.symlink(2, "ordner", "a/b");
    spec.fs.symlink(b, "hoch", "../../a/b/datei");
    spec.fs.symlink(b, "absolut", "/a/b/datei");
    spec.fs.symlink(b, "volume", "/Volumes/Links/a");
    spec.fs.symlink(2, "tot", "gibt/es/nicht");
    spec.fs.symlink(2, "kreis", "kreis");
    let Some(drive) = mount_spec(spec) else {
        return;
    };
    let root = &drive.root;
    for path in [
        "a\\b\\datei",
        "ordner\\datei",
        "a\\b\\hoch",
        "a\\b\\absolut",
        "ordner\\volume\\b\\hoch",
    ] {
        let data = fs::read(root.join(path)).unwrap_or_else(|e| panic!("{path}: {e}"));
        assert_eq!(data, b"Ziel");
    }
    let link = fs::symlink_metadata(root.join("ordner")).unwrap();
    assert!(link.file_type().is_symlink_dir());
    let link = fs::symlink_metadata(root.join("a\\b\\hoch")).unwrap();
    assert!(link.file_type().is_symlink_file());
    assert_eq!(
        fs::read_link(root.join("ordner")).unwrap(),
        PathBuf::from("a\\b")
    );
    assert!(names(&root.join("ordner")).contains("datei"));
    assert!(fs::read(root.join("tot")).is_err());
    assert!(fs::read(root.join("kreis")).is_err());
    assert_eq!(names(root), set(["a", "kreis", "ordner", "tot"]));
}

/// Große Ordner holt Windows in vielen Etappen ab.
#[test]
fn large_directory_from_many_threads() {
    let name = |i: usize| format!("{i} - ein etwas längerer Dateiname.dat");
    let big = noise(2, 10_000_000);
    let mut tree = Tree::new();
    tree.insert("/groß.bin".into(), Node::File(big.clone()));
    tree.insert("/voll".into(), Node::Dir);
    for i in 0..4000 {
        let content = format!("{i}").into_bytes();
        tree.insert(format!("/voll/{}", name(i)), Node::File(content));
    }
    let container = container(hadris_image(&tree, 64 << 20, true));
    let Some(drive) = mount(&container, None) else {
        return;
    };
    let dir = drive.root.join("voll");
    std::thread::scope(|scope| {
        for start in 0..8 {
            let (dir, big, root) = (&dir, &big, &drive.root);
            scope.spawn(move || {
                assert_eq!(names(dir).len(), 4000);
                assert!(fs::read(root.join("groß.bin")).unwrap() == *big);
                for i in (start..4000).step_by(8) {
                    let data = fs::read(dir.join(name(i))).unwrap();
                    assert_eq!(data, format!("{i}").as_bytes());
                }
            });
        }
    });
}

#[test]
fn encrypted_mac_volume() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/dfvfs/apfs_encrypted.dmg"
    );
    let container = container(fs::read(path).unwrap());
    let Some(drive) = mount(&container, Some("apfs-TEST")) else {
        return;
    };
    let text = fs::read_to_string(drive.root.join("a_link")).unwrap();
    assert!(text.starts_with("This is a text file."));
}

#[test]
fn letter_is_released() {
    let Some(mut drive) = mount_spec(VolumeSpec::new("Kurz")) else {
        return;
    };
    let letter = drive.mount.as_ref().unwrap().letter;
    assert!(!is_free(letter));
    drive.mount = None;
    assert!(is_free(letter));
    assert!(fs::read_dir(&drive.root).is_err());
}
