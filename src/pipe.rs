//! Verbindung zwischen dem Dienst und den Befehlen `status`, `unlock` und
//! `eject`, über eine Named Pipe auf demselben PC.
//!
//! Eine Anfrage besteht aus Zeilen und endet mit einem Nullbyte. Die Antwort
//! sind Zeilen mit Tabulatoren, sie endet mit der Verbindung.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::ptr;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use windows_sys::Win32::Foundation::{ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FlushFileBuffers, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeServerProcessId,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};

use crate::mount::security_descriptor;
use crate::winfsp::wide;

pub const SERVICE_PIPE: &str = r"\\.\pipe\apfs-mount";

/// Angemeldete Benutzer dürfen lesen und schreiben. Das Recht, selbst eine
/// Instanz der Pipe anzulegen (0x4), fehlt absichtlich: Sonst könnte ein
/// Programm sich als Dienst ausgeben und Passwörter abfangen.
pub const SERVICE_ACCESS: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;IU)";
/// `FILE_GENERIC_READ | FILE_WRITE_DATA`, passend zu [`SERVICE_ACCESS`].
const CLIENT_ACCESS: u32 = 0x0012_008B;

const MAX_REQUEST: u64 = 4096;
const INSTANCES: u32 = 8;

/// Beantwortet Anfragen, bis das Programm endet. `access` sind die Zugriffsrechte
/// der Pipe als SDDL.
pub fn serve(
    name: &str,
    access: &str,
    answer: impl Fn(&str) -> String + Send + Sync + 'static,
) -> Result<(), String> {
    // Alle Instanzen bestehen, solange das Programm läuft. So ist der Name
    // durchgehend belegt, und niemand kann sich dazwischendrängen.
    let pipes = (0..INSTANCES)
        .map(|i| create(name, access, i == 0))
        .collect::<io::Result<Vec<_>>>()
        .map_err(|e| format!("Pipe {name}: {e}"))?;
    let answer = Arc::new(answer);
    for mut pipe in pipes {
        let answer = Arc::clone(&answer);
        thread::spawn(move || {
            loop {
                if connect(&pipe) {
                    let _ = reply(&mut pipe, answer.as_ref());
                } else {
                    thread::sleep(Duration::from_secs(1));
                }
                // SAFETY: Gültiges Handle. `FlushFileBuffers` wartet, bis die
                // Gegenseite alles gelesen hat.
                unsafe {
                    FlushFileBuffers(pipe.as_raw_handle());
                    DisconnectNamedPipe(pipe.as_raw_handle());
                }
            }
        });
    }
    Ok(())
}
fn create(name: &str, access: &str, first: bool) -> io::Result<File> {
    let security = security_descriptor(access).map_err(io::Error::other)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: security.as_ptr().cast_mut().cast(),
        bInheritHandle: 0,
    };
    let first = if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
    // SAFETY: Name und Attribute leben über den Aufruf, das neue Handle geht an
    // `File` über und wird dort geschlossen.
    unsafe {
        let pipe = CreateNamedPipeW(
            wide(name).as_ptr(),
            PIPE_ACCESS_DUPLEX | first,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            INSTANCES,
            4096,
            4096,
            0,
            &attributes,
        );
        if pipe == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(File::from_raw_handle(pipe))
    }
}

fn connect(pipe: &File) -> bool {
    // SAFETY: Gültiges Handle, synchroner Aufruf.
    let ok = unsafe { ConnectNamedPipe(pipe.as_raw_handle(), ptr::null_mut()) };
    ok != 0 || io::Error::last_os_error().raw_os_error() == Some(ERROR_PIPE_CONNECTED as i32)
}

fn reply(pipe: &mut File, answer: &(impl Fn(&str) -> String + ?Sized)) -> io::Result<()> {
    let mut request = Vec::new();
    let mut byte = [0];
    let mut input = Read::take(&mut *pipe, MAX_REQUEST);
    loop {
        if input.read(&mut byte)? == 0 {
            return Ok(());
        }
        if byte[0] == 0 {
            break;
        }
        request.push(byte[0]);
    }
    if let Ok(request) = std::str::from_utf8(&request) {
        pipe.write_all(answer(request).as_bytes())?;
    }
    Ok(())
}

/// Schickt eine Anfrage. `server` ist die Prozessnummer, die am anderen Ende
/// erwartet wird.
pub fn ask(name: &str, server: u32, request: &str) -> io::Result<String> {
    let mut tries = 0;
    let mut pipe = loop {
        // Mit `SECURITY_IDENTIFICATION` darf die Gegenseite nicht im Namen des
        // Benutzers handeln.
        let pipe = OpenOptions::new()
            .access_mode(CLIENT_ACCESS)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(name);
        match pipe {
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && tries < 40 => {
                tries += 1;
                thread::sleep(Duration::from_millis(50));
            }
            pipe => break pipe?,
        }
    };
    let mut actual = 0;
    // SAFETY: Gültiges Handle und Zeiger auf eine lokale Variable.
    let known = unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut actual) };
    if known == 0 || actual != server {
        return Err(io::Error::other("Am anderen Ende antwortet nicht der Dienst"));
    }
    pipe.write_all(request.as_bytes())?;
    pipe.write_all(&[0])?;
    let mut answer = Vec::new();
    match pipe.read_to_end(&mut answer) {
        // So meldet Windows das Ende einer Pipe-Verbindung.
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe && !is_not_connected(&e) => return Err(e),
        _ => {}
    }
    String::from_utf8(answer).map_err(io::Error::other)
}

fn is_not_connected(e: &io::Error) -> bool {
    const ERROR_PIPE_NOT_CONNECTED: i32 = 233;
    e.raw_os_error() == Some(ERROR_PIPE_NOT_CONNECTED)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_are_answered_in_parallel() {
        let own = std::process::id();
        let name = format!(r"\\.\pipe\apfs-mount-test-{own}");
        // Der Test läuft nicht als Systemdienst, deshalb darf hier auch der
        // Besitzer Instanzen anlegen.
        let access = format!("{SERVICE_ACCESS}(A;;GA;;;OW)");
        serve(&name, &access, |request| format!("Echo: {request}")).unwrap();
        thread::scope(|scope| {
            for i in 0..30 {
                let name = &name;
                scope.spawn(move || {
                    let text = format!("Zeile {i}\nPasswört\t");
                    assert_eq!(ask(name, own, &text).unwrap(), format!("Echo: {text}"));
                });
            }
        });
        // Zu lange Anfragen und ein falscher Dienst werden abgewiesen.
        assert_eq!(ask(&name, own, &"x".repeat(4096)).unwrap_or_default(), "");
        assert!(ask(&name, own + 1, "geheim").is_err());
        assert!(serve(&name, &access, |_| String::new()).is_err());
        assert_eq!(ask(&name, own, "noch da").unwrap(), "Echo: noch da");
    }

    /// Ein normales Programm darf sich nicht neben den Dienst setzen.
    #[test]
    fn users_cannot_pose_as_the_service() {
        if crate::console::is_elevated() {
            return;
        }
        let name = format!(r"\\.\pipe\apfs-mount-test-fremd-{}", std::process::id());
        let _service = create(&name, SERVICE_ACCESS, true).unwrap();
        let denied = create(&name, SERVICE_ACCESS, false).unwrap_err();
        assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);
    }
}
