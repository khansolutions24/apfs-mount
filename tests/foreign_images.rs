//! Images aus zwei fremden APFS-Implementierungen. Sie decken ab, was in den
//! kleinen Mac-Images fehlt: tiefe Bäume, Löcher, Kompression, versiegelte
//! Volumes und abgebrochene Schreibvorgänge.

mod common;

use atlas_apfs::test_container::{ContainerBuilder, FsSpec, VolumeSpec, sealed_with_snapshot};
use common::{Node, Tree, container, hadris_image, noise, read_tree};

#[test]
fn deep_and_wide_trees() {
    let mut tree = Tree::new();
    tree.insert("/viele".into(), Node::Dir);
    for i in 0..6000 {
        let path = format!("/viele/Datei mit längerem Namen {i:05}.txt");
        tree.insert(path, Node::File(format!("Inhalt {i}").into_bytes()));
    }
    let mut path = String::new();
    for i in 0..40 {
        path = format!("{path}/ebene{i}");
        tree.insert(path.clone(), Node::Dir);
    }
    for (i, len) in [0, 1, 4095, 4096, 4097, 65536, 3_000_001].into_iter().enumerate() {
        tree.insert(format!("{path}/{len}.bin"), Node::File(noise(i as u64 + 1, len)));
    }
    tree.insert("/link".into(), Node::Link("viele/../ebene0".into()));

    for insensitive in [false, true] {
        let container = container(hadris_image(&tree, 64 << 20, insensitive));
        let info = &container.volumes()[0];
        assert_eq!(info.name, "Größe & Co");
        let volume = container.open_volume(info).unwrap();
        let read = read_tree(&volume);
        assert_eq!(read.len(), tree.len());
        assert!(read == tree);
    }
}

fn atlas_image(volume: VolumeSpec) -> Vec<u8> {
    ContainerBuilder::new().volumes(vec![volume]).build().image
}

/// Attribut `com.apple.decmpfs` mit Kopf.
fn decmpfs(kind: u32, size: usize, data: &[u8]) -> Vec<u8> {
    let mut out = b"fpmc".to_vec();
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&(size as u64).to_le_bytes());
    out.extend_from_slice(data);
    out
}

/// Resource Fork der zlib-Variante.
fn zlib_fork(chunks: &[Vec<u8>]) -> Vec<u8> {
    let body: usize = chunks.iter().map(Vec::len).sum();
    let table = 4 + chunks.len() * 8;
    let mut out = Vec::new();
    for n in [256, 256 + 4 + table + body, 4 + table + body, 50] {
        out.extend_from_slice(&(n as u32).to_be_bytes());
    }
    out.resize(256, 0);
    out.extend_from_slice(&((table + body) as u32).to_be_bytes());
    out.extend_from_slice(&(chunks.len() as u32).to_le_bytes());
    let mut at = table;
    for chunk in chunks {
        out.extend_from_slice(&(at as u32).to_le_bytes());
        out.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
        at += chunk.len();
    }
    out.extend(chunks.concat());
    out.extend_from_slice(&[0; 50]);
    out
}

/// Resource Fork der übrigen Varianten.
fn offset_fork(chunks: &[Vec<u8>]) -> Vec<u8> {
    let mut at = (chunks.len() + 1) * 4;
    let mut out = (at as u32).to_le_bytes().to_vec();
    for chunk in chunks {
        at += chunk.len();
        out.extend_from_slice(&(at as u32).to_le_bytes());
    }
    out.extend(chunks.concat());
    out
}

fn zlib(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn lzfse(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    lzfse_rust::encode_bytes(data, &mut out).unwrap();
    out
}

/// Reiner LZVN-Strom: Kurze Eingaben verpackt der LZFSE-Kodierer als
/// `bvxn`-Block, dessen Nutzlast genau das ist.
fn lzvn(data: &[u8]) -> Vec<u8> {
    let framed = lzfse(data);
    assert_eq!(&framed[..4], b"bvxn");
    let len = u32::from_le_bytes(framed[8..12].try_into().unwrap()) as usize;
    framed[12..12 + len].to_vec()
}

fn marked(mark: u8, data: &[u8]) -> Vec<u8> {
    let mut out = vec![mark];
    out.extend_from_slice(data);
    out
}

#[test]
fn compressed_files() {
    let prose = "Die Katze tritt die Treppe krumm. ".repeat(6000).into_bytes();
    let short = &prose[..3000];
    // Mittleres Stück unpackbar, damit auch die Kennbytes vorkommen.
    let mut mixed = prose[..65536].to_vec();
    mixed.extend(noise(7, 65536));
    mixed.extend_from_slice(short);
    let pieces: Vec<&[u8]> = mixed.chunks(65536).collect();
    let (middle, tail) = (pieces[1], pieces[2]);

    let mut fs = FsSpec::new();
    let mut expected = Tree::new();
    let mut add = |name: &str, content: &[u8], attribute: Vec<u8>, fork: Option<Vec<u8>>| {
        fs.compressed(2, name, attribute, fork);
        expected.insert(format!("/{name}"), Node::File(content.to_vec()));
    };
    let n = short.len();
    add("01", short, decmpfs(1, n, short), None);
    add("03", short, decmpfs(3, n, &zlib(short)), None);
    add("03 roh", short, decmpfs(3, n, &marked(0xFF, short)), None);
    add("07", short, decmpfs(7, n, &lzvn(short)), None);
    add("07 roh", short, decmpfs(7, n, &marked(0x06, short)), None);
    add("09", short, decmpfs(9, n, &marked(0xCC, short)), None);
    add("11", short, decmpfs(11, n, &lzfse(short)), None);
    add("leer", b"", decmpfs(3, 0, b""), None);

    let n = mixed.len();
    let fork = [zlib(pieces[0]), marked(0xFF, middle), zlib(tail)];
    add("04", &mixed, decmpfs(4, n, b""), Some(zlib_fork(&fork)));
    let fork = [marked(0x06, pieces[0]), marked(0x06, middle), lzvn(tail)];
    add("08", &mixed, decmpfs(8, n, b""), Some(offset_fork(&fork)));
    let fork: Vec<_> = pieces.iter().map(|p| marked(0xCC, p)).collect();
    add("10", &mixed, decmpfs(10, n, b""), Some(offset_fork(&fork)));
    let fork = [lzfse(pieces[0]), marked(0xFF, middle), lzfse(tail)];
    add("12", &mixed, decmpfs(12, n, b""), Some(offset_fork(&fork)));

    let mut spec = VolumeSpec::new("Gepackt");
    spec.fs = fs;
    let container = container(atlas_image(spec));
    let volume = container.open_volume(&container.volumes()[0]).unwrap();
    assert!(read_tree(&volume) == expected);
}

#[test]
fn fragments_and_holes() {
    let data = noise(3, 200_000);
    let mut spec = VolumeSpec::new("Löcher");
    let split = spec.fs.file(2, "zerstückelt", &data);
    spec.fs.item(split).fragments = 13;
    // Die Datei ist länger als ihre Daten, der Rest ist ein Loch.
    let sparse = spec.fs.file(2, "loch", &data[..8192]);
    spec.fs.item(sparse).size_override = Some(100_000);
    let container = container(atlas_image(spec));
    let volume = container.open_volume(&container.volumes()[0]).unwrap();
    let tree = read_tree(&volume);
    assert!(tree["/zerstückelt"] == Node::File(data.clone()));
    let mut expected = data[..8192].to_vec();
    expected.resize(100_000, 0);
    assert!(tree["/loch"] == Node::File(expected));
}

/// Alle vier Arten, Namen im Baum abzulegen, und die Suche darin.
#[test]
fn case_and_normalization() {
    for incompatible in [0x0, 0x1, 0x8, 0x9] {
        let mut spec = VolumeSpec::new("Namen");
        spec.incompatible = incompatible;
        for name in ["Übung.txt", "a:b", "zuletzt"] {
            spec.fs.file(2, name, name.as_bytes());
        }
        let container = container(atlas_image(spec));
        let volume = container.open_volume(&container.volumes()[0]).unwrap();
        assert_eq!(volume.case_sensitive, incompatible & 1 == 0);
        let root = volume.read_dir(2).unwrap();
        assert_eq!(root.entries.len(), 3);
        for name in ["Übung.txt", "u\u{308}bung.TXT", "a\u{F03A}b", "ZULETZT"] {
            let name: Vec<u16> = name.encode_utf16().collect();
            assert!(root.find(&name).is_some());
        }
        assert!(root.find(&[b'x' as u16]).is_none());
    }
}

#[test]
fn sealed_system_volume() {
    let mut spec = sealed_with_snapshot();
    // Viele kleine Dateien erzwingen Zwischenknoten im versiegelten Baum.
    for i in 0..300 {
        spec.fs.file(2, &format!("datei {i}"), format!("{i}").as_bytes());
    }
    let container = container(atlas_image(spec));
    let info = &container.volumes()[0];
    assert_eq!(info.role(), "System");
    let volume = container.open_volume(info).unwrap();
    let tree = read_tree(&volume);
    let big: Vec<u8> = (0..20_000u32).map(|i| (i * 7 % 253) as u8).collect();
    assert!(tree["/Documents/big.bin"] == Node::File(big.clone()));
    assert!(tree["/Documents/forked.bin"] == Node::File(big));
    assert!(tree["/link"] == Node::Link("Documents/big.bin".into()));
    assert!(tree["/Documents/Nested/note 11.txt"] == Node::File(b"note 11".to_vec()));
    assert!(tree["/datei 299"] == Node::File(b"299".to_vec()));
}

/// Der neueste Checkpoint zählt. Ist er halb geschrieben, gilt der davor.
#[test]
fn falls_back_to_an_older_checkpoint() {
    let mut spec = VolumeSpec::new("Stand");
    spec.fs.file(2, "da", b"!");
    let built = ContainerBuilder::new()
        .checkpoints(&[10, 11, 12])
        .block_zero_xid(10)
        .volumes(vec![spec])
        .build();
    let mut image = built.image;
    for damaged in [None, Some(2), Some(1)] {
        if let Some(i) = damaged {
            image[built.checkpoint_superblocks[i] as usize * 4096 + 200] ^= 0xFF;
        }
        let container = container(image.clone());
        let volume = container.open_volume(&container.volumes()[0]).unwrap();
        assert_eq!(read_tree(&volume).len(), 1);
    }
}

#[test]
fn links_are_followed_within_the_volume() {
    let mut spec = VolumeSpec::new("Ziel");
    let a = spec.fs.folder(2, "a");
    let b = spec.fs.folder(a, "b");
    let file = spec.fs.file(b, "datei", b"!");
    spec.fs.symlink(2, "kurz", "a/b");
    spec.fs.symlink(2, "kreis1", "kreis2");
    spec.fs.symlink(2, "kreis2", "kreis1");
    let container = container(atlas_image(spec));
    let volume = container.open_volume(&container.volumes()[0]).unwrap();
    let follow = |dir, target| volume.follow_link(dir, target).map(|(id, _)| id);
    assert_eq!(follow(b, "datei"), Some(file));
    assert_eq!(follow(b, "../../kurz/./datei"), Some(file));
    assert_eq!(follow(b, "/a/b/datei"), Some(file));
    assert_eq!(follow(b, "/Volumes/Ziel/a/b"), Some(b));
    assert_eq!(follow(b, "/Volumes/Zielscheibe/a/b"), None);
    assert_eq!(follow(b, "../../../../.."), Some(2));
    assert_eq!(follow(2, "kreis1"), None);
    assert_eq!(follow(2, "fehlt"), None);
}
