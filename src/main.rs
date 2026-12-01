#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod api;
mod autostart;
mod browser_tab;
mod config;
mod forwarder;
mod ssh_engine;
mod ssh_terminal;
mod tray;
mod uu_window;

use crate::api::AppState;
use crate::forwarder::ForwarderManager;
use crate::ssh_engine::SshEngine;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use uuid::Uuid;
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE};

struct CliArgs {
    no_open: bool,
    ui_port: Option<u16>,
    config_path: Option<PathBuf>,
    replace_pid: Option<u32>,
    post_action: Option<uu_window::RelaunchUuAction>,
}

fn parse_args() -> CliArgs {
    parse_args_from(std::env::args().skip(1))
}

fn parse_args_from<I: Iterator<Item = String>>(mut args: I) -> CliArgs {
    let mut out = CliArgs {
        no_open: false,
        ui_port: None,
        config_path: None,
        replace_pid: None,
        post_action: None,
    };
    while let Some(a) = args.next() {
        match a.as_str() {
            "--no-open" => out.no_open = true,
            "--ui-port" => {
                if let Some(v) = args.next() {
                    out.ui_port = v.parse().ok();
                }
            }
            "--config" => {
                if let Some(v) = args.next() {
                    out.config_path = Some(PathBuf::from(v));
                }
            }
            "--replace-pid" => {
                if let Some(v) = args.next() {
                    out.replace_pid = v.parse().ok();
                }
            }
            "--hide-hwnd" => {
                if let Some(v) = args.next() {
                    if let Ok(hwnd) = v.parse::<isize>() {
                        out.post_action = Some(uu_window::RelaunchUuAction::HideHwnd(hwnd));
                    }
                }
            }
            "--show-hwnd" => {
                if let Some(v) = args.next() {
                    if let Ok(hwnd) = v.parse::<isize>() {
                        out.post_action = Some(uu_window::RelaunchUuAction::ShowHwnd(hwnd));
                    }
                }
            }
            "--hide-portmap" => {
                out.post_action = Some(uu_window::RelaunchUuAction::HidePortmap);
            }
            "--show-all" => {
                out.post_action = Some(uu_window::RelaunchUuAction::ShowAll);
            }
            _ => {}
        }
    }
    out
}

fn wait_for_previous_instance(old_pid: u32, ui_port: u16) {
    if old_pid != 0 && old_pid != std::process::id() {
        unsafe {
            let h = OpenProcess(PROCESS_SYNCHRONIZE, 0, old_pid);
            if !h.is_null() {
                WaitForSingleObject(h, 6000);
                CloseHandle(h);
            }
        }
    }
    for _ in 0..30 {
        if !is_already_running(ui_port) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn is_already_running(ui_port: u16) -> bool {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], ui_port));
    let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_millis(300)) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(Duration::from_millis(400)));
    let _ = s.set_write_timeout(Some(Duration::from_millis(400)));
    if s.write_all(b"GET /api/ping HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut buf = String::new();
    let _ = s.read_to_string(&mut buf);
    buf.contains("uuTunnels")
}

fn request_running_instance_open(ui_port: u16) -> bool {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], ui_port));
    let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_millis(300)) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = s.set_write_timeout(Some(Duration::from_millis(400)));
    if s.write_all(b"POST /api/ui/open HTTP/1.0\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut buf = String::new();
    let _ = s.read_to_string(&mut buf);
    buf.contains("200 OK")
}

fn main() {
    if let Some(code) = ssh_terminal::try_run_askpass_mode() {
        std::process::exit(code);
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = parse_args();
    let config_path = cli.config_path.unwrap_or_else(config::default_config_path);
    let mut cfg = config::load_or_create(&config_path).expect("加载配置文件失败");
    if let Some(p) = cli.ui_port {
        cfg.ui_port = p;
    }
    let ui_port = cfg.ui_port;

    if let Some(old_pid) = cli.replace_pid {
        wait_for_previous_instance(old_pid, ui_port);
    }

    if is_already_running(ui_port) {
        if !cli.no_open && !request_running_instance_open(ui_port) {
            browser_tab::focus_or_open_ui(ui_port, || {});
        }
        return;
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("创建 Tokio 运行时失败");

    let rt_handle = rt.handle().clone();
    let root_cancel = CancellationToken::new();
    let (ssh, forwarder, app_state) = {
        let _guard = rt.enter();
        let ssh = Arc::new(SshEngine::new(root_cancel.clone()));
        let forwarder = Arc::new(ForwarderManager::new(ssh.clone(), root_cancel.clone()));
        let app_state = AppState {
            config_path,
            config: Arc::new(RwLock::new(cfg.clone())),
            ssh: ssh.clone(),
            forwarder: forwarder.clone(),
            askpass: Arc::new(ssh_terminal::AskpassStore::new()),
            ui_boot_id: Uuid::new_v4().to_string(),
            ui_reload_seq: Arc::new(AtomicU64::new(0)),
            shutdown: root_cancel.clone(),
            skip_restore_on_exit: Arc::new(AtomicBool::new(false)),
        };
        (ssh, forwarder, app_state)
    };
    let _ = (&ssh, &forwarder);

    let bg_state = app_state.clone();
    let bg_cancel = root_cancel.clone();
    let post_action = cli.post_action;
    let replacing = cli.replace_pid.is_some();

    let bg_thread = std::thread::spawn(move || {
        rt.block_on(async move {
            bg_state.ssh.sync_all(&cfg).await;
            bg_state.forwarder.sync_all(&cfg).await;

            if let Some(action) = post_action {
                let _ = tokio::task::spawn_blocking(move || match action {
                    uu_window::RelaunchUuAction::HideHwnd(h) => {
                        let r = uu_window::hide_window(h);
                        if r.ok {
                            info!("post-relaunch hide_window({h}) succeeded");
                        } else {
                            warn!("post-relaunch hide_window({h}) failed: {:?}", r.error);
                        }
                    }
                    uu_window::RelaunchUuAction::ShowHwnd(h) => {
                        let r = uu_window::show_window(h);
                        if r.ok {
                            info!("post-relaunch show_window({h}) succeeded");
                        } else {
                            warn!("post-relaunch show_window({h}) failed: {:?}", r.error);
                        }
                    }
                    uu_window::RelaunchUuAction::HidePortmap => {
                        let r = uu_window::hide_portmap_windows();
                        info!(
                            "post-relaunch hide_portmap: count={}, failed={}",
                            r.count, r.failed_count
                        );
                    }
                    uu_window::RelaunchUuAction::ShowAll => {
                        let r = uu_window::restore_all_hidden();
                        info!(
                            "post-relaunch show_all: count={}, failed={}",
                            r.count, r.failed_count
                        );
                    }
                })
                .await;
            }

            let router = api::build_router(bg_state);
            let bind_addr = format!("127.0.0.1:{ui_port}");
            let listener = if replacing {
                let mut bound = None;
                let mut last_err = None;
                for _ in 0..25 {
                    match tokio::net::TcpListener::bind(&bind_addr).await {
                        Ok(l) => {
                            bound = Some(l);
                            break;
                        }
                        Err(e) => {
                            last_err = Some(e);
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                    }
                }
                bound.unwrap_or_else(|| {
                    panic!(
                        "绑定管理界面端口 {bind_addr} 失败: {}",
                        last_err.unwrap()
                    )
                })
            } else {
                tokio::net::TcpListener::bind(&bind_addr)
                    .await
                    .unwrap_or_else(|e| panic!("绑定管理界面端口 {bind_addr} 失败: {e}"))
            };
            info!("uuTunnels UI listening on http://{bind_addr}/");

            let shutdown_sig = bg_cancel.clone();
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    shutdown_sig.cancelled().await;
                })
                .await;
        });
    });

    if !cli.no_open {
        let open_port = ui_port;
        let open_reload_seq = app_state.ui_reload_seq.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(250));
            tray::trigger_open_ui(open_port, open_reload_seq);
        });
    }

    tray::run_tray_loop(ui_port, app_state, rt_handle, root_cancel);
    let _ = bg_thread.join();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_args_from_handles_relaunch_and_post_actions() {
        let parsed = parse_args_from(
            [
                "--no-open",
                "--config",
                r"C:\test\cfg.json",
                "--ui-port",
                "18888",
                "--replace-pid",
                "4321",
                "--hide-hwnd",
                "4791490",
            ]
            .into_iter()
            .map(String::from),
        );
        assert!(parsed.no_open);
        assert_eq!(parsed.config_path, Some(PathBuf::from(r"C:\test\cfg.json")));
        assert_eq!(parsed.ui_port, Some(18888));
        assert_eq!(parsed.replace_pid, Some(4321));
        assert_eq!(
            parsed.post_action,
            Some(uu_window::RelaunchUuAction::HideHwnd(4791490))
        );

        let p_show = parse_args_from(["--show-hwnd", "999"].into_iter().map(String::from));
        assert_eq!(
            p_show.post_action,
            Some(uu_window::RelaunchUuAction::ShowHwnd(999))
        );

        let p_hide_pm = parse_args_from(["--hide-portmap"].into_iter().map(String::from));
        assert_eq!(
            p_hide_pm.post_action,
            Some(uu_window::RelaunchUuAction::HidePortmap)
        );

        let p_show_all = parse_args_from(["--show-all"].into_iter().map(String::from));
        assert_eq!(
            p_show_all.post_action,
            Some(uu_window::RelaunchUuAction::ShowAll)
        );
    }
}
