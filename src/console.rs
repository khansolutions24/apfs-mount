//! Konsole, Beenden und Adminrechte.

use std::io::{self, BufRead, Write};
use std::ptr;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Condvar, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows_sys::Win32::System::Console::{
    CTRL_BREAK_EVENT, CTRL_C_EVENT, ENABLE_ECHO_INPUT, GetConsoleMode, GetConsoleProcessList,
    GetStdHandle, STD_INPUT_HANDLE, SetConsoleCtrlHandler, SetConsoleMode,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

use crate::winfsp::wide;

struct Signal(Mutex<bool>, Condvar);

impl Signal {
    const fn new() -> Self {
        Self(Mutex::new(false), Condvar::new())
    }

    fn set(&self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = true;
        self.1.notify_all();
    }

    fn wait(&self, time: Duration) -> bool {
        let guard = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let (guard, _) = self
            .1
            .wait_timeout_while(guard, time, |set| !*set)
            .unwrap_or_else(PoisonError::into_inner);
        *guard
    }
}

/// Jemand will das Programm beenden.
static STOP: Signal = Signal::new();
/// Alle Laufwerke sind ausgehängt.
static DONE: Signal = Signal::new();

/// Strg+C, Fenster schließen, Abmelden und Herunterfahren führen zum
/// geordneten Aushängen.
pub fn handle_stop() {
    unsafe extern "system" fn handler(event: u32) -> i32 {
        STOP.set();
        if event != CTRL_C_EVENT && event != CTRL_BREAK_EVENT {
            // Windows beendet den Prozess, sobald diese Funktion zurückkehrt,
            // spätestens aber nach fünf Sekunden.
            DONE.wait(Duration::from_millis(4500));
        }
        1
    }
    // SAFETY: `handler` hat die geforderte Signatur und lebt für immer.
    unsafe { SetConsoleCtrlHandler(Some(handler), 1) };
}

/// Wartet höchstens `time`. `true`, wenn das Programm enden soll.
pub fn stop_requested(time: Duration) -> bool {
    STOP.wait(time)
}

pub fn finished() {
    DONE.set();
}

/// Fragt nach einem Passwort, ohne es anzuzeigen. `None` bei leerer Eingabe
/// und wenn das Programm enden soll.
pub fn read_password(prompt: &str) -> Option<String> {
    if stop_requested(Duration::ZERO) {
        return None;
    }
    print!("{prompt}");
    let _ = io::stdout().flush();
    // SAFETY: Fragt nur Handle und Modus der eigenen Konsole ab.
    let echo = unsafe {
        let input = GetStdHandle(STD_INPUT_HANDLE);
        let mut mode = 0;
        (GetConsoleMode(input, &mut mode) != 0).then_some((input, mode))
    };
    if let Some((input, mode)) = echo {
        unsafe { SetConsoleMode(input, mode & !ENABLE_ECHO_INPUT) };
    }
    // Das Lesen lässt sich nicht abbrechen. Deshalb übernimmt es ein eigener
    // Thread, und hier wird zugleich auf Strg+C geachtet.
    let (send, receive) = mpsc::channel();
    thread::spawn(move || {
        let mut line = String::new();
        if io::stdin().lock().read_line(&mut line).is_ok() {
            let _ = send.send(line);
        }
    });
    let line = loop {
        match receive.recv_timeout(Duration::from_millis(100)) {
            Err(RecvTimeoutError::Timeout) if !stop_requested(Duration::ZERO) => {}
            result => break result.unwrap_or_default(),
        }
    };
    if let Some((input, mode)) = echo {
        unsafe { SetConsoleMode(input, mode) };
    }
    println!();
    password_from(&line)
}

/// Eingabezeile ohne Zeilenende. Manche Programme schreiben vor
/// weitergeleiteten Text eine unsichtbare Kennung (BOM), sie zählt nicht mit.
fn password_from(line: &str) -> Option<String> {
    let line = line.strip_prefix('\u{FEFF}').unwrap_or(line);
    let line = line.trim_end_matches(['\r', '\n']);
    (!line.is_empty()).then(|| line.to_owned())
}

/// Gehört das Konsolenfenster nur diesem Programm, wurde es per Doppelklick
/// gestartet und verschwindet am Ende sofort.
pub fn owns_window() -> bool {
    let mut processes = [0; 2];
    // SAFETY: Der Puffer fasst die angegebenen zwei Einträge.
    unsafe { GetConsoleProcessList(processes.as_mut_ptr(), 2) == 1 }
}

/// Hält ein eigenes Fenster offen, bis die Meldung gelesen ist.
pub fn hold_own_window() {
    if owns_window() {
        println!("\nEingabetaste zum Schließen …");
        let _ = io::stdin().lock().read_line(&mut String::new());
    }
}

pub fn is_elevated() -> bool {
    let mut token: HANDLE = ptr::null_mut();
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut size = size_of::<TOKEN_ELEVATION>() as u32;
    // SAFETY: Zeiger auf lokale Variablen, der Token wird wieder geschlossen.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            ptr::from_mut(&mut elevation).cast(),
            size,
            &mut size,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

/// Startet das Programm mit denselben Argumenten als Administrator neu.
pub fn relaunch_elevated() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let args: Vec<String> = std::env::args().skip(1).map(|a| quote(&a)).collect();
    let (verb, exe, args) = (
        wide("runas"),
        wide(&exe.to_string_lossy()),
        wide(&args.join(" ")),
    );
    // SAFETY: Alle Texte sind nullterminiert und leben über den Aufruf.
    let result = unsafe {
        ShellExecuteW(
            ptr::null_mut(),
            verb.as_ptr(),
            exe.as_ptr(),
            args.as_ptr(),
            ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    // Laut Doku bedeuten Werte bis 32 einen Fehler.
    if result as usize > 32 {
        Ok(())
    } else {
        Err("Ohne Adminrechte darf Windows nicht direkt von der Platte lesen".into())
    }
}

/// Setzt ein Argument so in Anführungszeichen, dass Windows es wieder in
/// genau dieses Argument zerlegt.
fn quote(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_owned();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes + 1));
                backslashes = 0;
            }
            _ => backslashes = 0,
        }
        out.push(c);
    }
    out.extend(std::iter::repeat_n('\\', backslashes));
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::{password_from, quote};

    #[test]
    fn password_is_only_the_line() {
        let password = |line| password_from(line);
        assert_eq!(password(" ge heim \r\n").as_deref(), Some(" ge heim "));
        assert_eq!(password("\u{FEFF}geheim\n").as_deref(), Some("geheim"));
        assert_eq!(password("\r\n"), None);
        assert_eq!(password(""), None);
    }

    #[test]
    fn arguments_are_quoted() {
        assert_eq!(quote("list"), "list");
        assert_eq!(quote("Meine Platte"), "\"Meine Platte\"");
        assert_eq!(quote("C:\\a b\\"), "\"C:\\a b\\\\\"");
        assert_eq!(quote("a\"b"), "\"a\\\"b\"");
    }
}
