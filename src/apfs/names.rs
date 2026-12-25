//! Dateinamen: Mac-Schreibweise auf Windows abbilden und vergleichen.

use unicode_normalization::UnicodeNormalization;

/// Der Name, unter dem Windows eine Datei sieht (UTF-16).
///
/// Zeichen, die Windows in Namen verbietet, wandern in den privaten
/// Unicode-Bereich ab U+F000. So machen es auch WSL und Cygwin. Betroffen sind
/// vor allem `:` (im Finder ein `/`) sowie Punkte und Leerzeichen am Ende.
pub fn to_windows(name: &str) -> Vec<u16> {
    let last = name.chars().count().saturating_sub(1);
    let mut out = Vec::with_capacity(name.len());
    for (i, c) in name.chars().enumerate() {
        let forbidden = matches!(c, '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\0'..='\x1f')
            || (i == last && matches!(c, '.' | ' '));
        if forbidden {
            out.push(0xF000 + c as u16);
        } else {
            out.extend_from_slice(c.encode_utf16(&mut [0; 2]));
        }
    }
    out
}

/// Vergleichsform ohne Rücksicht auf Groß-/Kleinschreibung und darauf, ob ein
/// „ä“ als ein Zeichen (Windows) oder als „a“ + Punkte (Mac) gespeichert ist.
pub fn fold(name: &str) -> String {
    if name.is_ascii() {
        return name.to_ascii_lowercase();
    }
    name.nfd().flat_map(char::to_lowercase).nfd().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forbidden_characters_are_mapped() {
        assert_eq!(to_windows("a:b"), [0x61, 0xF03A, 0x62]);
        assert_eq!(to_windows("Ende."), {
            let mut v: Vec<u16> = "Ende".encode_utf16().collect();
            v.push(0xF02E);
            v
        });
        assert_eq!(to_windows(".punkt vorne"), ".punkt vorne".encode_utf16().collect::<Vec<_>>());
        assert_eq!(to_windows("😀"), "😀".encode_utf16().collect::<Vec<_>>());
    }

    #[test]
    fn umlauts_compare_equal_in_both_forms() {
        assert_eq!(fold("U\u{308}bung"), fold("übung"));
        assert_ne!(fold("Ubung"), fold("Übung"));
    }
}
