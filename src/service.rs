//! Der Windows-Dienst: bindet APFS-Platten ein, sobald sie angesteckt werden.
//!
//! Der Dienst fragt nichts ständig ab, sondern lässt sich von Windows wecken.
//! Passwörter kann er nicht selbst erfragen, dafür startet er `unlock` im
//! Fenster des angemeldeten Benutzers.

use std::collections::VecDeque;
use std::ffi::c_void;
use std::io;
use std::ptr;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_ALREADY_RUNNING,
    ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS, HANDLE, NO_ERROR, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::Ioctl::GUID_DEVINTERFACE_DISK;
use windows_sys::Win32::System::RemoteDesktop::{
    WTSGetActiveConsoleSessionId, WTSQueryUserToken, WTSSESSION_NOTIFICATION,
};
use windows_sys::Win32::System::Services::*;
use windows_sys::Win32::System::Threading::{
    CREATE_NEW_CONSOLE, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, PROCESS_INFORMATION,
    STARTUPINFOW, WaitForSingleObject,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DBT_DEVTYP_DEVICEINTERFACE, DEV_BROADCAST_DEVICEINTERFACE_W, DEVICE_NOTIFY_SERVICE_HANDLE,
    PBT_APMRESUMEAUTOMATIC, RegisterDeviceNotificationW, WTS_SESSION_LOGON,
};

use crate::drives::{Refused, Selection, Watcher, clean, describe};
use crate::pipe;
use crate::winfsp::{WinFsp, wide};

const NAME: &str = "apfs-mount";
const DISPLAY_NAME: &str = "APFS-Laufwerke (apfs-mount)";
const DESCRIPTION: &str =
    "Bindet APFS-Festplatten vom Mac beim Anstecken als Laufwerk ein (nur lesend).";

// ---------------------------------------------------------------------------
// Einrichten und abfragen

/// Schließt Handles der Dienstverwaltung.
struct Handle(SC_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: Das Handle gehört diesem Wert.
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn handle(raw: SC_HANDLE) -> io::Result<Handle> {
    if raw.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(Handle(raw))
    }
}

fn done(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn is(e: &io::Error, code: u32) -> bool {
    e.raw_os_error() == Some(code as i32)
}

fn manager(access: u32) -> io::Result<Handle> {
    // SAFETY: Null steht für diesen PC und die Standarddatenbank.
    handle(unsafe { OpenSCManagerW(ptr::null(), ptr::null(), access) })
}

fn open(manager: &Handle, access: u32) -> io::Result<Handle> {
    // SAFETY: Der Name lebt über den Aufruf.
    handle(unsafe { OpenServiceW(manager.0, wide(NAME).as_ptr(), access) })
}

fn query(service: &Handle) -> io::Result<SERVICE_STATUS_PROCESS> {
    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0;
    // SAFETY: Puffer und Größe gehören zusammen.
    done(unsafe {
        QueryServiceStatusEx(
            service.0,
            SC_STATUS_PROCESS_INFO,
            ptr::from_mut(&mut status).cast(),
            size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    })?;
    Ok(status)
}

/// Prozessnummer des Dienstes, falls er läuft.
pub fn running() -> Option<u32> {
    let service = open(&manager(SC_MANAGER_CONNECT).ok()?, SERVICE_QUERY_STATUS).ok()?;
    let status = query(&service).ok()?;
    (status.dwCurrentState == SERVICE_RUNNING).then_some(status.dwProcessId)
}

/// Stellt dem laufenden Dienst eine Frage.
fn ask(request: &str) -> Result<String, String> {
    let server = running().ok_or("Der Dienst läuft nicht")?;
    pipe::ask(pipe::SERVICE_PIPE, server, request)
        .map_err(|e| format!("Der Dienst antwortet nicht: {e}"))
}

/// Richtet den Dienst ein und startet ihn. Braucht Adminrechte.
pub fn install() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    // Der Dienst läuft mit vollen Rechten. Läge das Programm in einem Ordner,
    // in den jeder schreiben darf, könnte jeder es austauschen.
    let programs = std::env::var_os("ProgramFiles").ok_or("Ordner „Programme“ nicht gefunden")?;
    if !exe.starts_with(&programs) {
        return Err(format!(
            "Der Dienst lässt sich nur aus {} einrichten. Bitte das Setup benutzen.",
            programs.to_string_lossy()
        ));
    }
    let command = format!("\"{}\" service", exe.display());
    register(&command).map_err(|e| format!("Der Dienst lässt sich nicht einrichten: {e}"))
}

fn register(command: &str) -> io::Result<()> {
    let manager = manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
    let (name, display, command) = (wide(NAME), wide(DISPLAY_NAME), wide(command));
    // SAFETY: Alle Texte leben über die Aufrufe, Null heißt „Standard“.
    let created = handle(unsafe {
        CreateServiceW(
            manager.0,
            name.as_ptr(),
            display.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            command.as_ptr(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
        )
    });
    let service = match created {
        Err(e) if is(&e, ERROR_SERVICE_EXISTS) => {
            let service = open(&manager, SERVICE_ALL_ACCESS)?;
            done(unsafe {
                ChangeServiceConfigW(
                    service.0,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    command.as_ptr(),
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null(),
                    ptr::null(),
                    ptr::null(),
                    display.as_ptr(),
                )
            })?;
            service
        }
        created => created?,
    };

    let mut description = wide(DESCRIPTION);
    let description = SERVICE_DESCRIPTIONW {
        lpDescription: description.as_mut_ptr(),
    };
    // Nach einem Absturz neu starten.
    let mut actions = [SC_ACTION {
        Type: SC_ACTION_RESTART,
        Delay: 5000,
    }; 3];
    let failure = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 24 * 60 * 60,
        lpRebootMsg: ptr::null_mut(),
        lpCommand: ptr::null_mut(),
        cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(),
    };
    // SAFETY: Beide Strukturen passen zu ihrer Kennung und leben lange genug.
    unsafe {
        done(ChangeServiceConfig2W(
            service.0,
            SERVICE_CONFIG_DESCRIPTION,
            ptr::from_ref(&description).cast(),
        ))?;
        done(ChangeServiceConfig2W(
            service.0,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            ptr::from_ref(&failure).cast(),
        ))?;
        match done(StartServiceW(service.0, 0, ptr::null())) {
            Err(e) if !is(&e, ERROR_SERVICE_ALREADY_RUNNING) => return Err(e),
            _ => {}
        }
    }
    wait_for(&service, SERVICE_RUNNING)
}

/// Hält den Dienst an und entfernt ihn. Braucht Adminrechte.
pub fn uninstall() -> Result<(), String> {
    let remove = || {
        let service = match open(&manager(SC_MANAGER_CONNECT)?, SERVICE_ALL_ACCESS) {
            Err(e) if is(&e, ERROR_SERVICE_DOES_NOT_EXIST) => return Ok(()),
            service => service?,
        };
        if query(&service)?.dwCurrentState != SERVICE_STOPPED {
            let mut status = SERVICE_STATUS::default();
            // SAFETY: Gültiges Handle und Zeiger auf eine lokale Variable. Ein
            // Fehler zeigt sich gleich beim Warten.
            unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) };
            wait_for(&service, SERVICE_STOPPED)?;
        }
        // SAFETY: Gültiges Handle.
        done(unsafe { DeleteService(service.0) })
    };
    remove().map_err(|e: io::Error| format!("Der Dienst lässt sich nicht entfernen: {e}"))
}

fn wait_for(service: &Handle, state: u32) -> io::Result<()> {
    for _ in 0..150 {
        let status = query(service)?;
        if status.dwCurrentState == state {
            return Ok(());
        }
        if status.dwCurrentState == SERVICE_STOPPED {
            return Err(io::Error::other("Der Dienst hat sich gleich wieder beendet"));
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "Der Dienst reagiert nicht",
    ))
}

// ---------------------------------------------------------------------------
// Befehle für den Benutzer

/// Ein gesperrtes Volume, wie es der Dienst meldet.
pub struct LockedVolume {
    pub id: u32,
    pub name: String,
    pub hint: String,
}

/// Was der Dienst gerade tut.
#[derive(Default)]
pub struct Status {
    pub mounted: Vec<String>,
    pub locked: Vec<LockedVolume>,
    pub problems: Vec<String>,
}

impl Status {
    fn encode(&self) -> String {
        let mut out = String::new();
        for line in &self.mounted {
            out += &format!("mounted\t{}\n", clean(line));
        }
        for l in &self.locked {
            out += &format!("locked\t{}\t{}\t{}\n", l.id, clean(&l.name), clean(&l.hint));
        }
        for line in &self.problems {
            out += &format!("problem\t{}\n", clean(line));
        }
        out
    }

    fn decode(text: &str) -> Self {
        let mut status = Self::default();
        for line in text.lines() {
            match line.split('\t').collect::<Vec<_>>()[..] {
                ["mounted", line] => status.mounted.push(line.into()),
                ["problem", line] => status.problems.push(line.into()),
                ["locked", id, name, hint] => status.locked.extend(id.parse().ok().map(|id| {
                    LockedVolume {
                        id,
                        name: name.into(),
                        hint: hint.into(),
                    }
                })),
                _ => {}
            }
        }
        status
    }
}

pub fn status() -> Result<Status, String> {
    ask("status").map(|text| Status::decode(&text))
}

/// Entsperrt ein Volume über den Dienst und beschreibt das neue Laufwerk.
pub fn unlock(id: u32, password: &str) -> Result<String, Refused> {
    let answer = ask(&format!("unlock\n{id}\n{password}")).map_err(Refused::Other)?;
    match answer.split_once('\t') {
        Some(("ok", line)) => Ok(line.to_owned()),
        Some(("wrong", _)) => Err(Refused::WrongPassword),
        Some(("failed", text)) => Err(Refused::Other(text.to_owned())),
        _ => Err(Refused::Other("Der Dienst gab keine Antwort".into())),
    }
}

/// Wirft alle Laufwerke des Dienstes aus und nennt sie.
pub fn eject() -> Result<Vec<String>, String> {
    Ok(ask("eject")?.lines().map(str::to_owned).collect())
}

/// Bindet ausgeworfene Platten wieder ein, ohne sie neu anzustecken.
pub fn connect() -> Result<(), String> {
    ask("connect").map(|_| ())
}

// ---------------------------------------------------------------------------
// Der Dienst selbst

/// Was den Dienst weckt.
enum Signal {
    Stop,
    /// Eine Platte kam dazu oder ging.
    Disks,
    /// Der PC war im Ruhezustand.
    Resumed,
    /// In dieser Sitzung hat sich jemand angemeldet.
    LoggedOn(u32),
}

static SIGNALS: OnceLock<Sender<Signal>> = OnceLock::new();

/// Einsprung für die Dienstverwaltung (`apfs-mount service`).
pub fn run() -> Result<(), String> {
    let mut name = wide(NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SAFETY: Die Tabelle endet mit einem leeren Eintrag und lebt, bis der
    // Dienst beendet ist, denn erst dann kehrt die Funktion zurück.
    done(unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) })
        .map_err(|_| "Diesen Befehl benutzt nur die Windows-Dienstverwaltung".into())
}

unsafe extern "system" fn service_main(_: u32, _: *mut *mut u16) {
    let (send, receive) = mpsc::channel();
    let _ = SIGNALS.set(send);
    // SAFETY: `control` hat die geforderte Signatur und lebt für immer.
    let handle =
        unsafe { RegisterServiceCtrlHandlerExW(wide(NAME).as_ptr(), Some(control), ptr::null()) };
    if handle.is_null() {
        return;
    }
    let report = |state, accepted| {
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: accepted,
            dwWin32ExitCode: NO_ERROR,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: if accepted == 0 { 15_000 } else { 0 },
        };
        // SAFETY: Das Handle gilt bis zum Ende des Dienstes.
        unsafe { SetServiceStatus(handle, &status) };
    };
    report(SERVICE_START_PENDING, 0);
    watch_disks(handle);
    let state = Arc::new(Mutex::new(State::default()));
    let shared = Arc::clone(&state);
    let answer = move |request: &str| lock(&shared).answer(request);
    if let Err(e) = pipe::serve(pipe::SERVICE_PIPE, pipe::SERVICE_ACCESS, answer) {
        lock(&state).problem(e);
    }
    report(
        SERVICE_RUNNING,
        SERVICE_ACCEPT_STOP
            | SERVICE_ACCEPT_SHUTDOWN
            | SERVICE_ACCEPT_POWEREVENT
            | SERVICE_ACCEPT_SESSIONCHANGE,
    );

    work(&state, &receive);

    report(SERVICE_STOP_PENDING, 0);
    lock(&state).watcher = None;
    report(SERVICE_STOPPED, 0);
}

/// Meldet den Dienst für das An- und Abstecken von Platten an.
fn watch_disks(service: SERVICE_STATUS_HANDLE) {
    let filter = DEV_BROADCAST_DEVICEINTERFACE_W {
        dbcc_size: size_of::<DEV_BROADCAST_DEVICEINTERFACE_W>() as u32,
        dbcc_devicetype: DBT_DEVTYP_DEVICEINTERFACE,
        dbcc_reserved: 0,
        dbcc_classguid: GUID_DEVINTERFACE_DISK,
        dbcc_name: [0],
    };
    // SAFETY: Der Filter wird nur während des Aufrufs gelesen. Die Anmeldung
    // gilt, bis der Prozess endet.
    unsafe {
        RegisterDeviceNotificationW(
            service,
            ptr::from_ref(&filter).cast(),
            DEVICE_NOTIFY_SERVICE_HANDLE,
        );
    }
}

unsafe extern "system" fn control(
    code: u32,
    event: u32,
    data: *mut c_void,
    _: *mut c_void,
) -> u32 {
    let signal = match code {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => Some(Signal::Stop),
        SERVICE_CONTROL_DEVICEEVENT => Some(Signal::Disks),
        SERVICE_CONTROL_POWEREVENT => {
            (event == PBT_APMRESUMEAUTOMATIC).then_some(Signal::Resumed)
        }
        SERVICE_CONTROL_SESSIONCHANGE => (event == WTS_SESSION_LOGON && !data.is_null()).then(|| {
            // SAFETY: Bei diesem Ereignis zeigt `data` auf diese Struktur.
            Signal::LoggedOn(unsafe { (*data.cast::<WTSSESSION_NOTIFICATION>()).dwSessionId })
        }),
        SERVICE_CONTROL_INTERROGATE => None,
        _ => return ERROR_CALL_NOT_IMPLEMENTED,
    };
    if let (Some(signal), Some(signals)) = (signal, SIGNALS.get()) {
        let _ = signals.send(signal);
    }
    NO_ERROR
}

fn work(state: &Mutex<State>, signals: &mpsc::Receiver<Signal>) {
    // Nach jedem Ereignis wird mehrmals nachgesehen, weil Partitionen oft erst
    // Sekunden nach der Platte erscheinen.
    let plan = || VecDeque::from([0, 2, 6].map(|s| Instant::now() + Duration::from_secs(s)));
    let mut due = plan();
    let mut recheck = false;
    let mut prompt = Prompt::default();
    loop {
        let signal = match due.front() {
            Some(at) => signals.recv_timeout(at.saturating_duration_since(Instant::now())),
            None => signals.recv().map_err(|_| RecvTimeoutError::Disconnected),
        };
        match signal {
            Ok(Signal::Stop) | Err(RecvTimeoutError::Disconnected) => return,
            Ok(Signal::Disks) => due = plan(),
            Ok(Signal::Resumed) => {
                recheck = true;
                due = plan();
            }
            Ok(Signal::LoggedOn(session)) => {
                if lock(state).has_locked() {
                    prompt.show(session);
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                due.pop_front();
                if lock(state).scan(std::mem::take(&mut recheck)) {
                    // SAFETY: Funktion ohne Parameter.
                    prompt.show(unsafe { WTSGetActiveConsoleSessionId() });
                }
            }
        }
    }
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Default)]
struct State {
    /// Fehlt, solange sich WinFsp nicht laden lässt.
    watcher: Option<Watcher>,
    problems: VecDeque<String>,
}

impl State {
    fn problem(&mut self, text: String) {
        const KEEP: usize = 20;
        if self.problems.back() != Some(&text) {
            self.problems.push_back(text);
        }
        while self.problems.len() > KEEP {
            self.problems.pop_front();
        }
    }

    fn has_locked(&self) -> bool {
        self.watcher.as_ref().is_some_and(Watcher::has_locked)
    }

    /// `true`, wenn ein Volume dazukam, das ein Passwort braucht.
    fn scan(&mut self, recheck: bool) -> bool {
        if self.watcher.is_none() {
            match WinFsp::load() {
                Ok(api) => {
                    self.watcher = Some(Watcher::new(Arc::new(api), true, Selection::default()));
                }
                Err(e) => self.problem(e),
            }
        }
        let Some(watcher) = &mut self.watcher else {
            return false;
        };
        let changes = watcher.scan(recheck);
        for text in changes.problems {
            self.problem(text);
        }
        changes.locked
    }

    fn answer(&mut self, request: &str) -> String {
        let mut lines = request.splitn(3, '\n');
        match (lines.next(), lines.next(), lines.next()) {
            (Some("status"), None, None) => self.status().encode(),
            (Some("eject"), None, None) => {
                let ejected = self.watcher.as_mut().map(Watcher::eject);
                ejected.unwrap_or_default().join("\n")
            }
            (Some("connect"), None, None) => {
                if let Some(watcher) = &mut self.watcher {
                    watcher.retry_closed();
                }
                self.scan(false);
                String::new()
            }
            (Some("unlock"), Some(id), Some(password)) => {
                let result = match (id.parse(), &mut self.watcher) {
                    (Ok(id), Some(watcher)) => watcher.unlock(id, password),
                    _ => Err(Refused::Other("Unbekanntes Volume".into())),
                };
                match result {
                    Ok(line) => format!("ok\t{line}"),
                    Err(Refused::WrongPassword) => "wrong\t".into(),
                    Err(Refused::Other(e)) => format!("failed\t{e}"),
                }
            }
            _ => String::new(),
        }
    }

    fn status(&self) -> Status {
        let watcher = self.watcher.as_ref();
        let locked = watcher.into_iter().flat_map(Watcher::locked);
        Status {
            mounted: watcher
                .into_iter()
                .flat_map(Watcher::mounts)
                .map(describe)
                .collect(),
            locked: locked
                .map(|l| LockedVolume {
                    id: l.id,
                    name: l.name.clone(),
                    hint: l.hint.clone().unwrap_or_default(),
                })
                .collect(),
            problems: self.problems.iter().cloned().collect(),
        }
    }
}

/// Das Passwortfenster beim Benutzer.
#[derive(Default)]
struct Prompt {
    process: Option<HANDLE>,
}

impl Prompt {
    /// Öffnet das Fenster in einer Sitzung, falls noch keines offen ist. Ist
    /// niemand angemeldet, passiert nichts; das holt die Anmeldung nach.
    fn show(&mut self, session: u32) {
        // SAFETY: Das Handle stammt aus `CreateProcessAsUserW` und wird genau
        // einmal geschlossen.
        unsafe {
            if let Some(process) = self.process {
                if WaitForSingleObject(process, 0) == WAIT_TIMEOUT {
                    return;
                }
                CloseHandle(process);
                self.process = None;
            }
        }
        self.process = start_in_session(session, "unlock");
    }
}

/// Startet dieses Programm mit den Rechten des Benutzers einer Sitzung.
fn start_in_session(session: u32, argument: &str) -> Option<HANDLE> {
    let exe = std::env::current_exe().ok()?;
    let mut command = wide(&format!("\"{}\" {argument}", exe.display()));
    let exe = wide(&exe.to_string_lossy());
    let mut desktop = wide("winsta0\\default");
    let startup = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        lpDesktop: desktop.as_mut_ptr(),
        ..Default::default()
    };
    let mut process = PROCESS_INFORMATION::default();
    // SAFETY: Alle Puffer leben über die Aufrufe, Token und Umgebung werden
    // wieder freigegeben.
    unsafe {
        let mut token = ptr::null_mut();
        if WTSQueryUserToken(session, &mut token) == 0 {
            return None;
        }
        let mut environment = ptr::null_mut();
        if CreateEnvironmentBlock(&mut environment, token, 0) == 0 {
            environment = ptr::null_mut();
        }
        let ok = CreateProcessAsUserW(
            token,
            exe.as_ptr(),
            command.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            CREATE_NEW_CONSOLE | CREATE_UNICODE_ENVIRONMENT,
            environment,
            ptr::null(),
            &startup,
            &mut process,
        );
        if !environment.is_null() {
            DestroyEnvironmentBlock(environment);
        }
        CloseHandle(token);
        if ok == 0 {
            return None;
        }
        CloseHandle(process.hThread);
        Some(process.hProcess)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_survives_the_pipe() {
        let status = Status {
            mounted: vec!["E:  Größe\t& Co  (1 GB, 0 Byte frei)".into()],
            locked: vec![LockedVolume {
                id: 7,
                name: "Ge\nheim".into(),
                hint: String::new(),
            }],
            problems: vec!["Platte 3: Fehler".into()],
        };
        let read = Status::decode(&status.encode());
        assert_eq!(read.mounted, ["E:  Größe & Co  (1 GB, 0 Byte frei)"]);
        assert_eq!(read.problems, status.problems);
        let [locked] = &read.locked[..] else { panic!() };
        assert_eq!((locked.id, &*locked.name, &*locked.hint), (7, "Ge heim", ""));
    }

    #[test]
    fn unknown_requests_are_harmless() {
        let mut state = State::default();
        assert_eq!(state.answer("status"), "");
        assert_eq!(state.answer("eject"), "");
        assert_eq!(state.answer("unlock\n1\ngeheim"), "failed\tUnbekanntes Volume");
        for request in ["", "\n", "unlock", "unlock\nx", "status\n", "quatsch\n1\n2\n3"] {
            assert_eq!(state.answer(request), "", "{request:?}");
        }
    }
}
