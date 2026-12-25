#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use apfs_mount::apfs::{Container, FileKind, ROOT_DIR, Volume};
use apfs_mount::device::BlockRead;
use apfs_mount::partition::find_containers;
use hadris_apfs::{ApfsNode, ApfsOptions};
use hadris_storage::{BlockSize, MemDevice};

#[derive(Debug, PartialEq, Eq, Clone)]
pub enum Node {
    Dir,
    File(Vec<u8>),
    Link(String),
}

/// Pfad mit `/` → Inhalt.
pub type Tree = BTreeMap<String, Node>;

/// Öffnet den ersten Container eines Abbilds.
pub fn container(image: Vec<u8>) -> Container {
    let device: Arc<dyn BlockRead> = Arc::new(image);
    let places = find_containers(device.as_ref()).unwrap();
    Container::open(places[0].window(&device)).unwrap()
}

/// Liest ein ganzes Volume.
pub fn read_tree(volume: &Volume) -> Tree {
    let mut tree = Tree::new();
    let mut todo = vec![(ROOT_DIR, String::new())];
    while let Some((id, path)) = todo.pop() {
        for entry in &volume.read_dir(id).unwrap().entries {
            let path = format!("{path}/{}", String::from_utf16(&entry.name).unwrap());
            let inode = volume.inode(entry.id).unwrap();
            assert_eq!(inode.kind, entry.kind, "{path}");
            let node = match entry.kind {
                FileKind::Dir => {
                    todo.push((entry.id, path.clone()));
                    Node::Dir
                }
                FileKind::Symlink => Node::Link(volume.read_link(entry.id).unwrap()),
                _ => Node::File(read_file(volume, entry.id)),
            };
            tree.insert(path, node);
        }
    }
    tree
}

/// Liest eine Datei einmal am Stück und einmal in krummen Häppchen.
pub fn read_file(volume: &Volume, id: u64) -> Vec<u8> {
    let inode = volume.inode(id).unwrap();
    let file = volume.open_file(&inode).unwrap();
    assert_eq!(file.size(), inode.size);

    let mut whole = vec![0; inode.size as usize + 10];
    let n = volume.read(&file, 0, &mut whole).unwrap();
    whole.truncate(n);
    assert_eq!(n as u64, inode.size);

    let mut pieces = Vec::new();
    let mut buf = [0; 7919];
    loop {
        let n = volume.read(&file, pieces.len() as u64, &mut buf).unwrap();
        if n == 0 {
            break;
        }
        pieces.extend_from_slice(&buf[..n]);
    }
    assert!(pieces == whole, "Häppchen und Ganzes unterscheiden sich");
    whole
}

/// Reproduzierbare, schlecht wiederholende Bytes.
pub fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 32) as u8
        })
        .collect()
}

/// Rechnet den erwarteten Baum in ein Image von hadris-apfs um.
pub fn hadris_image(tree: &Tree, size: usize, normalization_insensitive: bool) -> Vec<u8> {
    fn build(tree: &Tree, prefix: &str) -> ApfsNode {
        let mut dir = ApfsNode::directory();
        for (path, node) in tree.range(prefix.to_owned()..) {
            let Some(name) = path.strip_prefix(prefix) else {
                break;
            };
            if name.contains('/') {
                continue;
            }
            let child = match node {
                Node::Dir => build(tree, &format!("{path}/")),
                Node::File(data) => ApfsNode::file(data.clone()),
                Node::Link(target) => ApfsNode::symlink(target),
            };
            dir.add(name, child).unwrap();
        }
        dir
    }
    let mut device = MemDevice::new(vec![0; size], BlockSize::new(4096).unwrap());
    let options = ApfsOptions::new()
        .with_label("Größe & Co")
        .with_normalization_insensitive(normalization_insensitive)
        .with_root(build(tree, "/"));
    hadris_apfs::sync::format(&mut device, &options).unwrap();
    device.into_inner()
}
