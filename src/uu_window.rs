use serde::Serialize;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::Mutex;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, SetLastError, ERROR_ACCESS_DENIED, HANDLE, HWND,
    INVALID_HANDLE_VALUE, LPARAM, RECT,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetClassNameW, GetWindowRect, GetWindowTextLengthW, GetWindowTextW,
    GetWindowThreadProcessId, IsIconic, IsWindow, IsWindowVisible, SetForegroundWindow, ShowWindow,
    SW_HIDE, SW_RESTORE, SW_SHOW, SW_SHOWNORMAL,
};

#[derive(Debug, Clone, Serialize)]
pub struct UuWindowInfo {
    pub hwnd: isize,
    pub pid: u32,
    pub title: String,
    pub visible: bool,
    pub hidden_by_us: bool,
    pub is_main_window: bool,
    pub is_portmap_likely: bool,
    pub requires_elevation: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct WindowOpResult {
    pub ok: bool,
    pub elevation_required: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BatchWindowOpResult {
    pub count: usize,
    pub failed_count: usize,
    pub elevation_required: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelaunchUuAction {
    HideHwnd(isize),
    ShowHwnd(isize),
    HidePortmap,
    ShowAll,
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

pub fn is_current_process_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token.is_null() {
            return false;
        }
        let mut elevation: TOKEN_ELEVATION = std::mem::zeroed();
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

pub fn is_process_elevated(pid: u32) -> Option<bool> {
    unsafe {
        SetLastError(0);
        let h_proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h_proc.is_null() {
            return if GetLastError() == ERROR_ACCESS_DENIED {
                Some(true)
            } else {
                None
            };
        }

        let mut token: HANDLE = std::ptr::null_mut();
        SetLastError(0);
        if OpenProcessToken(h_proc, TOKEN_QUERY, &mut token) == 0 || token.is_null() {
            let err = GetLastError();
            CloseHandle(h_proc);
            return if err == ERROR_ACCESS_DENIED {
                Some(true)
            } else {
                None
            };
        }

        let mut elevation: TOKEN_ELEVATION = std::mem::zeroed();
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        CloseHandle(h_proc);
        if ok != 0 {
            Some(elevation.TokenIsElevated != 0)
        } else {
            None
        }
    }
}

fn window_requires_elevation(hwnd: HWND, current_elevated: bool) -> bool {
    if current_elevated {
        return false;
    }
    let mut pid: u32 = 0;
    unsafe {
        GetWindowThreadProcessId(hwnd, &mut pid);
    }
    pid != 0 && is_process_elevated(pid).unwrap_or(false)
}

pub fn is_main_uu_window(title: &str) -> bool {
    let trimmed = title.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.eq_ignore_ascii_case("GameViewer")
        || trimmed == "UU远程"
        || trimmed == "网易UU远程"
    {
        return true;
    }
    trimmed.contains("UU远程") && !trimmed.contains("端口映射")
}

pub fn is_internal_helper_window(title: &str, class_name: &str) -> bool {
    let cls = class_name.trim();
    let t = title.trim();
    matches!(
        cls,
        "IME" | "MSCTFIME UI" | "CicMarshalWndClass" | "GDI+ Hook Window Class" | "tooltips_class32"
    ) || matches!(t, "Default IME" | "MSCTFIME UI" | "GDI+ Window")
        || t.starts_with("QEventDispatcher")
}

static HIDDEN_HWNDS: Mutex<Option<HashSet<isize>>> = Mutex::new(None);

fn with_hidden<F, R>(f: F) -> R
where
    F: FnOnce(&mut HashSet<isize>) -> R,
{
    let mut guard = HIDDEN_HWNDS.lock().unwrap();
    let set = guard.get_or_insert_with(HashSet::new);
    set.retain(|&raw| unsafe { IsWindow(raw as HWND) != 0 });
    f(set)
}

fn find_gameviewer_pids() -> HashSet<u32> {
    let mut pids = HashSet::new();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE {
        return pids;
    }

    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
        loop {
            let end = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..end]);
            if name.eq_ignore_ascii_case("GameViewer.exe") {
                pids.insert(entry.th32ProcessID);
            }
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }

    unsafe { CloseHandle(snap) };
    pids
}

struct EnumCtx {
    pids: HashSet<u32>,
    hidden: HashSet<isize>,
    elevated_pids: HashSet<u32>,
    out: Vec<UuWindowInfo>,
}

unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> i32 {
    let ctx = &mut *(lparam as *mut EnumCtx);
    let mut pid: u32 = 0;
    GetWindowThreadProcessId(hwnd, &mut pid);
    if !ctx.pids.contains(&pid) {
        return 1;
    }

    let raw = hwnd as isize;
    let visible = IsWindowVisible(hwnd) != 0;
    let hidden_by_us = !visible && ctx.hidden.contains(&raw);

    let len = GetWindowTextLengthW(hwnd);
    let title = if len > 0 {
        let mut buf = vec![0u16; (len + 1) as usize];
        let copied = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        String::from_utf16_lossy(&buf[..copied.max(0) as usize])
    } else {
        String::new()
    };

    let mut cls_buf = [0u16; 128];
    let cls_len = GetClassNameW(hwnd, cls_buf.as_mut_ptr(), cls_buf.len() as i32);
    let cls = String::from_utf16_lossy(&cls_buf[..cls_len.max(0) as usize]);

    if is_internal_helper_window(&title, &cls) {
        return 1;
    }

    let mut rect: RECT = std::mem::zeroed();
    let (mut w, mut h) = (0, 0);
    if GetWindowRect(hwnd, &mut rect) != 0 {
        w = rect.right - rect.left;
        h = rect.bottom - rect.top;
    }

    let trimmed_title = title.trim();
    if !hidden_by_us {
        if visible {
            if (trimmed_title.is_empty() && !(w >= 300 && h >= 200)) || (w < 80 || h < 50) {
                return 1;
            }
        } else {
            // Also detect real UU windows that were hidden in a previous session
            let is_minimized = IsIconic(hwnd) != 0;
            if trimmed_title.is_empty() || (!is_minimized && (w < 200 || h < 120)) {
                return 1;
            }
        }
    }

    let lower = title.to_lowercase();
    let is_main_window = is_main_uu_window(&title);
    let is_portmap_likely = !is_main_window
        && (title.contains("端口映射")
            || lower.contains("port")
            || lower.contains("mapping")
            || !trimmed_title.is_empty());

    ctx.out.push(UuWindowInfo {
        hwnd: raw,
        pid,
        title: if trimmed_title.is_empty() {
            if w >= 300 && h >= 200 {
                format!("UU 远程窗口 ({w}×{h})")
            } else {
                format!("GameViewer 窗口 ({raw})")
            }
        } else {
            title
        },
        visible,
        hidden_by_us,
        is_main_window,
        is_portmap_likely,
        requires_elevation: ctx.elevated_pids.contains(&pid),
    });
    1
}

pub fn list_uu_windows() -> Vec<UuWindowInfo> {
    let pids = find_gameviewer_pids();
    if pids.is_empty() {
        return Vec::new();
    }
    let current_elevated = is_current_process_elevated();
    let mut elevated_pids = HashSet::new();
    if !current_elevated {
        for &pid in &pids {
            if is_process_elevated(pid).unwrap_or(false) {
                elevated_pids.insert(pid);
            }
        }
    }
    let hidden = with_hidden(|s| s.clone());
    let mut ctx = EnumCtx {
        pids,
        hidden,
        elevated_pids,
        out: Vec::new(),
    };
    unsafe {
        EnumWindows(Some(enum_cb), (&mut ctx as *mut EnumCtx) as LPARAM);
    }
    ctx.out.sort_by_key(|w| (!w.is_portmap_likely, w.hwnd));
    ctx.out
}

pub fn hide_window(hwnd_raw: isize) -> WindowOpResult {
    let hwnd = hwnd_raw as HWND;
    if unsafe { IsWindow(hwnd) } == 0 {
        with_hidden(|s| {
            s.remove(&hwnd_raw);
        });
        return WindowOpResult {
            ok: false,
            elevation_required: false,
            error: Some("目标窗口已关闭或不存在".to_string()),
        };
    }

    if unsafe { IsWindowVisible(hwnd) } == 0 {
        with_hidden(|s| {
            s.insert(hwnd_raw);
        });
        return WindowOpResult {
            ok: true,
            elevation_required: false,
            error: None,
        };
    }

    let current_elevated = is_current_process_elevated();
    unsafe {
        SetLastError(0);
        ShowWindow(hwnd, SW_HIDE);
    }
    let err = unsafe { GetLastError() };
    let still_visible = unsafe { IsWindowVisible(hwnd) != 0 };

    if !still_visible {
        with_hidden(|s| {
            s.insert(hwnd_raw);
        });
        WindowOpResult {
            ok: true,
            elevation_required: false,
            error: None,
        }
    } else {
        with_hidden(|s| {
            s.remove(&hwnd_raw);
        });
        let elev_req = err == ERROR_ACCESS_DENIED || window_requires_elevation(hwnd, current_elevated);
        let error = if elev_req {
            "网易UU远程以管理员权限运行，普通权限无法隐藏其窗口（Windows UIPI 限制）。请以管理员身份重启 uuTunnels 后重试。".to_string()
        } else {
            format!("隐藏窗口失败 (Win32 error={err})，窗口仍保持可见")
        };
        WindowOpResult {
            ok: false,
            elevation_required: elev_req,
            error: Some(error),
        }
    }
}

pub fn show_window(hwnd_raw: isize) -> WindowOpResult {
    let hwnd = hwnd_raw as HWND;
    if unsafe { IsWindow(hwnd) } == 0 {
        with_hidden(|s| {
            s.remove(&hwnd_raw);
        });
        return WindowOpResult {
            ok: false,
            elevation_required: false,
            error: Some("目标窗口已关闭或不存在".to_string()),
        };
    }

    let current_elevated = is_current_process_elevated();
    let err = unsafe {
        SetLastError(0);
        ShowWindow(hwnd, SW_SHOW);
        let err = GetLastError();
        ShowWindow(hwnd, SW_RESTORE);
        SetForegroundWindow(hwnd);
        err
    };

    let now_visible = unsafe { IsWindowVisible(hwnd) != 0 };
    if now_visible {
        with_hidden(|s| {
            s.remove(&hwnd_raw);
        });
        WindowOpResult {
            ok: true,
            elevation_required: false,
            error: None,
        }
    } else {
        let elev_req = err == ERROR_ACCESS_DENIED || window_requires_elevation(hwnd, current_elevated);
        let error = if elev_req {
            "网易UU远程以管理员权限运行，普通权限无法恢复其窗口（Windows UIPI 限制）。请以管理员身份重启 uuTunnels 后重试。".to_string()
        } else {
            format!("恢复窗口失败 (Win32 error={err})，窗口仍保持隐藏")
        };
        WindowOpResult {
            ok: false,
            elevation_required: elev_req,
            error: Some(error),
        }
    }
}

/// Hides visible UU Remote port-mapping / secondary windows, keeping the main UU window untouched.
pub fn hide_portmap_windows() -> BatchWindowOpResult {
    let wins = list_uu_windows();
    let targets: Vec<isize> = wins
        .iter()
        .filter(|w| w.visible && !w.is_main_window)
        .map(|w| w.hwnd)
        .collect();

    let mut count = 0;
    let mut failed_count = 0;
    let mut elevation_required = false;
    let mut first_error = None;
    for hwnd in targets {
        let res = hide_window(hwnd);
        if res.ok {
            count += 1;
        } else {
            failed_count += 1;
            elevation_required |= res.elevation_required;
            if first_error.is_none() {
                first_error = res.error;
            }
        }
    }
    BatchWindowOpResult {
        count,
        failed_count,
        elevation_required,
        error: first_error,
    }
}

pub fn restore_all_hidden() -> BatchWindowOpResult {
    let mut targets: Vec<isize> = with_hidden(|s| s.iter().copied().collect());
    let mut seen: HashSet<isize> = targets.iter().copied().collect();

    for w in list_uu_windows() {
        if !w.visible && !w.is_main_window && seen.insert(w.hwnd) {
            targets.push(w.hwnd);
        }
    }

    let mut count = 0;
    let mut failed_count = 0;
    let mut elevation_required = false;
    let mut first_error = None;
    for hwnd in targets {
        let res = show_window(hwnd);
        if res.ok {
            count += 1;
        } else {
            failed_count += 1;
            elevation_required |= res.elevation_required;
            if first_error.is_none() {
                first_error = res.error;
            }
        }
    }
    BatchWindowOpResult {
        count,
        failed_count,
        elevation_required,
        error: first_error,
    }
}

fn quote_win_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| matches!(c, ' ' | '\t' | '"')) {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            out.push_str(&"\\".repeat(backslashes * 2 + 1));
            out.push('"');
            backslashes = 0;
        } else {
            if backslashes > 0 {
                out.push_str(&"\\".repeat(backslashes));
                backslashes = 0;
            }
            out.push(ch);
        }
    }
    if backslashes > 0 {
        out.push_str(&"\\".repeat(backslashes * 2));
    }
    out.push('"');
    out
}

pub fn build_relaunch_args(
    config_path: &Path,
    ui_port: u16,
    replace_pid: u32,
    post_action: Option<&RelaunchUuAction>,
) -> String {
    let mut parts = vec![
        "--no-open".to_string(),
        "--config".to_string(),
        quote_win_arg(&config_path.display().to_string()),
        "--ui-port".to_string(),
        ui_port.to_string(),
        "--replace-pid".to_string(),
        replace_pid.to_string(),
    ];
    if let Some(action) = post_action {
        match action {
            RelaunchUuAction::HideHwnd(h) => {
                parts.push("--hide-hwnd".to_string());
                parts.push(h.to_string());
            }
            RelaunchUuAction::ShowHwnd(h) => {
                parts.push("--show-hwnd".to_string());
                parts.push(h.to_string());
            }
            RelaunchUuAction::HidePortmap => {
                parts.push("--hide-portmap".to_string());
            }
            RelaunchUuAction::ShowAll => {
                parts.push("--show-all".to_string());
            }
        }
    }
    parts.join(" ")
}

pub fn relaunch_as_admin(
    config_path: &Path,
    ui_port: u16,
    replace_pid: u32,
    post_action: Option<RelaunchUuAction>,
) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("获取当前程序路径失败: {e}"))?;
    let args = build_relaunch_args(config_path, ui_port, replace_pid, post_action.as_ref());
    let verb_w = to_wide("runas");
    let exe_w = to_wide(&exe.display().to_string());
    let args_w = to_wide(&args);

    let ret = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb_w.as_ptr(),
            exe_w.as_ptr(),
            args_w.as_ptr(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    let code = ret as usize;
    if code > 32 {
        Ok(())
    } else if code == 5 {
        Err("已取消管理员授权（UAC）".to_string())
    } else {
        Err(format!("以管理员身份启动失败 (ShellExecute code={code})"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_main_uu_window_vs_portmap_panel() {
        assert!(is_main_uu_window("网易UU远程"));
        assert!(is_main_uu_window("UU远程"));
        assert!(is_main_uu_window("GameViewer"));
        assert!(!is_main_uu_window("ubuntu-2404"));
        assert!(!is_main_uu_window("linux-host"));
        assert!(!is_main_uu_window("端口映射"));
        assert!(!is_main_uu_window("UU远程 - 端口映射"));
    }

    #[test]
    fn filters_internal_helper_windows() {
        assert!(is_internal_helper_window("Default IME", "IME"));
        assert!(is_internal_helper_window("MSCTFIME UI", "MSCTFIME UI"));
        assert!(is_internal_helper_window(
            "QEventDispatcherWin32_Internal_Widget",
            "Qt5152QWindow"
        ));
        assert!(!is_internal_helper_window("ubuntu-2404", "Qt5152QWindow"));
        assert!(!is_internal_helper_window("linux-host", "Qt5152QWindow"));
        assert!(!is_internal_helper_window("网易UU远程", "Qt5152QWindow"));
    }

    #[test]
    fn build_relaunch_args_quotes_paths_and_encodes_actions() {
        let cfg = Path::new(r"C:\Users\My User\AppData\Roaming\uuTunnels\config.json");
        let args = build_relaunch_args(
            cfg,
            17890,
            4242,
            Some(&RelaunchUuAction::HideHwnd(4791490)),
        );
        assert_eq!(
            args,
            r#"--no-open --config "C:\Users\My User\AppData\Roaming\uuTunnels\config.json" --ui-port 17890 --replace-pid 4242 --hide-hwnd 4791490"#
        );

        let p2 = Path::new(r"D:\uuTunnels\config.json");
        assert_eq!(
            build_relaunch_args(p2, 18000, 99, Some(&RelaunchUuAction::ShowHwnd(123))),
            "--no-open --config D:\\uuTunnels\\config.json --ui-port 18000 --replace-pid 99 --show-hwnd 123"
        );
        assert_eq!(
            build_relaunch_args(p2, 17890, 99, Some(&RelaunchUuAction::HidePortmap)),
            "--no-open --config D:\\uuTunnels\\config.json --ui-port 17890 --replace-pid 99 --hide-portmap"
        );
        assert_eq!(
            build_relaunch_args(p2, 17890, 99, Some(&RelaunchUuAction::ShowAll)),
            "--no-open --config D:\\uuTunnels\\config.json --ui-port 17890 --replace-pid 99 --show-all"
        );
    }

    #[test]
    fn hide_and_show_invalid_hwnd_return_failure() {
        let h = hide_window(0);
        assert!(!h.ok);
        assert!(!h.elevation_required);
        assert!(h.error.is_some());

        let s = show_window(0);
        assert!(!s.ok);
        assert!(!s.elevation_required);
        assert!(s.error.is_some());
    }
}
