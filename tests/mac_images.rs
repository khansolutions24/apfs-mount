//! Images, die ein echter Mac erzeugt hat (aus dem Projekt dfVFS, Apache-2.0).
//! Inhalt und Passwort stehen dort in `utils/generate_test_data_macos.sh`.

mod common;

use apfs_mount::apfs::{Container, Error};
use common::{Node, container, read_tree};

fn image(name: &str) -> Container {
    let path = format!("{}/testdata/dfvfs/{name}", env!("CARGO_MANIFEST_DIR"));
    container(std::fs::read(path).unwrap())
}

const PASSWORDS: &str = "place,user,password\n\
    bank,joesmith,superrich\n\
    alarm system,-,1234\n\
    treasure chest,-,1111\n\
    uber secret laire,admin,admin\n";

fn check_contents(tree: &common::Tree, link: &str) {
    let file = |text: &str| Some(Node::File(text.into()));
    assert_eq!(tree.get("/a_directory").cloned(), Some(Node::Dir));
    assert_eq!(
        tree.get("/a_directory/a_file").cloned(),
        file("This is a text file.\n\nWe should be able to parse it.\n")
    );
    assert_eq!(
        tree.get("/a_directory/another_file").cloned(),
        file("This is another file.\n")
    );
    assert_eq!(tree.get("/passwords.txt").cloned(), file(PASSWORDS));
    assert_eq!(
        tree.get("/a_link").cloned(),
        Some(Node::Link(link.into()))
    );
}

#[test]
fn plain_volume() {
    let container = image("apfs.raw");
    let info = &container.volumes()[0];
    assert_eq!(info.name, "apfs_test");
    assert!(!info.encrypted);
    let volume = container.open_volume(info).unwrap();
    check_contents(&read_tree(&volume), "a_directory/another_file");

    let root = volume.read_dir(2).unwrap();
    let name: Vec<u16> = "PASSWORDS.TXT".encode_utf16().collect();
    let entry = root.find(&name).unwrap();
    assert_eq!(String::from_utf16(&entry.name).unwrap(), "passwords.txt");
    assert!(container.free_bytes() > 0 && container.free_bytes() < container.total_bytes());
}

#[test]
fn encrypted_volume() {
    let container = image("apfs_encrypted.dmg");
    let info = &container.volumes()[0];
    assert!(info.encrypted);
    assert!(matches!(container.open_volume(info), Err(Error::Locked)));
    assert!(matches!(
        container.unlock_volume(info, "falsch"),
        Err(Error::WrongPassword)
    ));
    let volume = container.unlock_volume(info, "apfs-TEST").unwrap();
    check_contents(&read_tree(&volume), "a_directory/a_file");
}
