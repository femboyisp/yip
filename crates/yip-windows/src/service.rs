//! Windows console Ctrl-C handler and Service Control Manager (SCM) integration
//! so `yipd.exe` can run both interactively and as `NT SERVICE\yipd` (#555).

use std::ffi::c_void;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

use windows_sys::Win32::Foundation::{NO_ERROR, TRUE};
use windows_sys::Win32::System::Console::{
    SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT, CTRL_SHUTDOWN_EVENT,
};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};

static STOP: AtomicBool = AtomicBool::new(false);
static STATUS_HANDLE: AtomicUsize = AtomicUsize::new(0);

type ServiceBody = Box<dyn FnOnce() -> io::Result<()> + Send + 'static>;
static SERVICE_BODY: Mutex<Option<ServiceBody>> = Mutex::new(None);
static SERVICE_NAME: Mutex<Option<String>> = Mutex::new(None);
static SERVICE_RESULT: Mutex<Option<io::Result<()>>> = Mutex::new(None);

/// True once Ctrl-C, console close, or SCM `SERVICE_CONTROL_STOP` has been received.
pub fn stop_requested() -> bool {
    STOP.load(Ordering::Acquire)
}

/// Request a graceful shutdown.
pub fn request_stop() {
    STOP.store(true, Ordering::Release);
}

unsafe extern "system" fn console_handler(ctrl_type: u32) -> i32 {
    if matches!(
        ctrl_type,
        CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT | CTRL_SHUTDOWN_EVENT
    ) {
        request_stop();
        return TRUE;
    }
    0
}

/// Register a Windows console Ctrl-C / close handler that flips [`stop_requested`].
pub fn install_ctrl_c_handler() -> io::Result<()> {
    // SAFETY: `console_handler` has the exact `PHANDLER_ROUTINE` ABI and only
    // writes an atomic bool.
    if unsafe { SetConsoleCtrlHandler(Some(console_handler), TRUE) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn set_status(handle: SERVICE_STATUS_HANDLE, state: u32, exit_code: u32) {
    let controls = if state == SERVICE_RUNNING {
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
    } else {
        0
    };
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: controls,
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: if state == SERVICE_STOP_PENDING {
            5_000
        } else {
            0
        },
    };
    // SAFETY: `handle` is a valid `SERVICE_STATUS_HANDLE` from
    // `RegisterServiceCtrlHandlerExW` and `status` is a live `SERVICE_STATUS`.
    let _ = unsafe { SetServiceStatus(handle, &raw const status) };
}

unsafe extern "system" fn service_ctrl_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    let handle = STATUS_HANDLE.load(Ordering::Acquire) as SERVICE_STATUS_HANDLE;
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            if !handle.is_null() {
                set_status(handle, SERVICE_STOP_PENDING, NO_ERROR);
            }
            request_stop();
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => windows_sys::Win32::Foundation::ERROR_CALL_NOT_IMPLEMENTED,
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let svc_name = SERVICE_NAME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
        .unwrap_or_else(|| "yipd".to_owned());
    let name: Vec<u16> = svc_name.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `name` is NUL-terminated UTF-16 and `service_ctrl_handler` has
    // the `LPHANDLER_FUNCTION_EX` ABI.
    let handle = unsafe {
        RegisterServiceCtrlHandlerExW(
            name.as_ptr(),
            Some(service_ctrl_handler),
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() {
        return;
    }
    STATUS_HANDLE.store(handle as usize, Ordering::Release);
    set_status(handle, SERVICE_START_PENDING, NO_ERROR);
    set_status(handle, SERVICE_RUNNING, NO_ERROR);

    let body = SERVICE_BODY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    let res = match body {
        Some(f) => match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
            Ok(r) => r,
            Err(_) => Err(io::Error::other("yipd service panicked")),
        },
        None => Ok(()),
    };
    let exit_code = if res.is_ok() { NO_ERROR } else { 1 };
    *SERVICE_RESULT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(res);
    set_status(handle, SERVICE_STOPPED, exit_code);
}

/// Connect to the Windows Service Control Manager and run `body` as the
/// `service_name` service (`NT SERVICE\yipd`).
pub fn run_as_service(
    service_name: &str,
    body: impl FnOnce() -> io::Result<()> + Send + 'static,
) -> io::Result<()> {
    *SERVICE_NAME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(service_name.to_owned());
    *SERVICE_BODY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(body));
    let mut wide_name: Vec<u16> = service_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: wide_name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: std::ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    // SAFETY: `table` is a valid two-entry null-terminated `SERVICE_TABLE_ENTRYW`
    // array pointing to live `wide_name` and `service_main`.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        let err = io::Error::last_os_error();
        let _ = SERVICE_BODY
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        return Err(err);
    }
    SERVICE_RESULT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
        .unwrap_or(Ok(()))
}
