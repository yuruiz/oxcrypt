//! Oxidized Vault - Desktop GUI for Cryptomator vault management
//!
//! A Dioxus-based desktop application for managing Cryptomator vaults with
//! support for multiple filesystem backends (FUSE, WebDAV, NFS, File Provider).

// Allow unsafe code for objc2 interop (SF Symbols on macOS)
#![cfg_attr(not(target_os = "macos"), forbid(unsafe_code))]

mod app;
mod backend;
mod components;
mod dialogs;
mod error;
mod icons;
mod keychain;
mod menu;
mod platform;
mod shutdown;
mod state;
mod tray;
mod windows;

pub use platform::{Platform, current_platform};

use crossbeam_channel::Receiver;
use dioxus::desktop::tao::event::Event;
use std::path::PathBuf;
use std::sync::OnceLock;
#[cfg(feature = "tokio-console")]
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::{EnvFilter, fmt, prelude::*};

use menu::MenuBarEvent;
use oxcrypt_mount::{CleanupAction, CleanupOptions, TrackedMountInfo, cleanup_stale_mounts};
use shutdown::Shutdown;
use tray::TrayEvent;

/// Global tray event receiver for the app to poll
static TRAY_RECEIVER: OnceLock<Receiver<TrayEvent>> = OnceLock::new();

/// Get the global tray event receiver
pub fn tray_receiver() -> Option<&'static Receiver<TrayEvent>> {
    TRAY_RECEIVER.get()
}

/// Get the global menu event receiver
pub fn menu_receiver() -> Option<&'static Receiver<MenuBarEvent>> {
    menu::menu_receiver()
}

fn main() {
    let shutdown = Shutdown::default();
    let signal_shutdown = shutdown.clone();
    if let Err(error) = ctrlc::set_handler(move || signal_shutdown.request()) {
        eprintln!("Failed to set signal handler: {error}");
    }

    // muda and tray-icon create GTK objects before Dioxus starts its event loop.
    #[cfg(target_os = "linux")]
    if let Err(error) = gtk::init() {
        eprintln!("Failed to initialize GTK: {error}");
        std::process::exit(1);
    }

    // Initialize tracing for logging
    #[cfg(feature = "tokio-console")]
    {
        // console_subscriber::spawn() returns a layer with its own built-in filter
        // for tokio instrumentation. We use per-layer filtering so the fmt layer
        // gets our custom filter while console uses its own.
        //
        // Use port 6670 for GUI to avoid conflicts with CLI tools using default 6669.
        use std::net::SocketAddr;
        use tracing_subscriber::Layer;

        let console_port: u16 = std::env::var("TOKIO_CONSOLE_PORT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(6670); // GUI uses 6670 by default, CLI uses 6669

        let console_addr: SocketAddr = ([127, 0, 0, 1], console_port).into();

        // Check if port is available before starting console subscriber
        let port_available = std::net::TcpListener::bind(console_addr).is_ok();

        let fmt_filter =
            EnvFilter::from_default_env().add_directive("oxcrypt_desktop=info".parse().unwrap());

        if port_available {
            let console_layer = console_subscriber::ConsoleLayer::builder()
                .server_addr(console_addr)
                .spawn();
            tracing_subscriber::registry()
                .with(console_layer)
                .with(fmt::layer().with_filter(fmt_filter))
                .init();
            tracing::info!(
                "tokio-console enabled, connect with: tokio-console http://127.0.0.1:{}",
                console_port
            );
        } else {
            // Port in use - start without console subscriber
            tracing_subscriber::registry()
                .with(fmt::layer().with_filter(fmt_filter))
                .init();
            tracing::warn!(
                "tokio-console port {} already in use, running without console instrumentation. \
                 Set TOKIO_CONSOLE_PORT to use a different port.",
                console_port
            );
        }
    }

    #[cfg(not(feature = "tokio-console"))]
    tracing_subscriber::registry()
        .with(fmt::layer())
        .with(EnvFilter::from_default_env().add_directive("oxcrypt_desktop=info".parse().unwrap()))
        .init();

    tracing::info!("Starting Oxidized Vault");

    // Proactive cleanup of stale mounts from previous sessions (non-fatal)
    if let Err(e) = proactive_cleanup() {
        tracing::warn!("Stale mount cleanup failed: {}", e);
    }

    // Initialize FileProvider recovery service for automatic domain monitoring
    backend::init_recovery_service();

    // Initialize the shared handler before constructing the menus.
    let tray_receiver = menu::init_menu_events(shutdown.clone());
    tracing::info!("Menu event handler initialized");

    // Build the custom menu bar
    let custom_menu = menu::build_menu_bar();
    tracing::info!("Custom menu bar built");

    // Initialize the system tray
    match tray::init() {
        Ok(()) => {
            tracing::info!("System tray initialized");
            let _ = TRAY_RECEIVER.set(tray_receiver);
        }
        Err(e) => {
            tracing::warn!("Failed to initialize system tray: {}", e);
        }
    }

    // Load window icon from embedded PNG
    let icon = {
        let icon_bytes = include_bytes!("../assets/icon.png");
        let icon_image = image::load_from_memory(icon_bytes)
            .expect("Failed to load embedded icon")
            .into_rgba8();
        let (width, height) = icon_image.dimensions();
        dioxus::desktop::tao::window::Icon::from_rgba(icon_image.into_raw(), width, height)
            .expect("Failed to create window icon")
    };

    // Build desktop config
    let config = dioxus::desktop::Config::new()
        .with_window(
            dioxus::desktop::WindowBuilder::new()
                .with_title("Oxcrypt")
                .with_window_icon(Some(icon))
                .with_inner_size(dioxus::desktop::LogicalSize::new(900.0, 600.0))
                .with_min_inner_size(dioxus::desktop::LogicalSize::new(600.0, 400.0))
                .with_resizable(true),
        )
        .with_menu(custom_menu)
        .with_close_behaviour(dioxus::desktop::WindowCloseBehaviour::WindowHides)
        .with_custom_event_handler(|event, _| {
            // The desktop launcher exits the process after the event loop ends.
            if matches!(event, Event::LoopDestroyed) {
                backend::cleanup_mounts();
            }
        });

    // Register SF Symbol protocol on macOS
    #[cfg(target_os = "macos")]
    let config = {
        tracing::info!("SF Symbol protocol registered");
        config.with_custom_protocol("sfsymbol", icons::handle_sfsymbol_request)
    };

    // Launch the Dioxus desktop application
    dioxus::LaunchBuilder::new()
        .with_cfg(shutdown.configure_window(config))
        .launch(app::App);
}

/// Proactively clean up stale mounts from previous sessions.
///
/// This runs at GUI startup to detect and clean up mounts that were left behind
/// from crashed processes or killed daemons. It's non-fatal - errors are logged
/// but don't prevent GUI operation.
///
/// # Safety
///
/// This function NEVER unmounts:
/// - Active mounts (process still alive)
/// - Foreign mounts (not created by oxcrypt-core)
/// - Orphaned mounts (ours but not tracked) - only warns about these
fn proactive_cleanup() -> anyhow::Result<()> {
    // Use the shared state file from ~/.config/oxcrypt/mounts.json
    let dirs = directories::ProjectDirs::from("com", "oxcrypt", "oxcrypt")
        .ok_or_else(|| anyhow::anyhow!("Failed to determine config directory"))?;
    let state_path = dirs.config_dir().join("mounts.json");

    // If no state file exists, nothing to clean up
    if !state_path.exists() {
        return Ok(());
    }

    // Load the state file directly (we don't need to modify it here)
    let contents = std::fs::read_to_string(&state_path)?;
    let state: serde_json::Value = serde_json::from_str(&contents)?;

    let mounts = state
        .get("mounts")
        .and_then(|v| v.as_array())
        .map(|arr| arr.to_vec())
        .unwrap_or_default();

    if mounts.is_empty() {
        return Ok(());
    }

    // Convert state entries to TrackedMountInfo for cleanup
    let tracked_mounts: Vec<TrackedMountInfo> = mounts
        .iter()
        .filter_map(|m| {
            let mountpoint = m.get("mountpoint")?.as_str()?;
            let pid = m.get("pid")?.as_u64()? as u32;
            Some(TrackedMountInfo {
                mountpoint: PathBuf::from(mountpoint),
                pid,
            })
        })
        .collect();

    if tracked_mounts.is_empty() {
        return Ok(());
    }

    let options = CleanupOptions {
        cleanup_orphans: true,
        ..CleanupOptions::default()
    };
    let results = cleanup_stale_mounts(&tracked_mounts, &options)?;

    // Collect mountpoints that were cleaned or removed from state
    let mut removed_mountpoints = Vec::new();

    for result in &results {
        match &result.action {
            CleanupAction::Unmounted if result.success => {
                tracing::info!("Cleaned stale mount: {}", result.mountpoint.display());
                removed_mountpoints.push(result.mountpoint.clone());
            }
            CleanupAction::Unmounted => {
                tracing::warn!(
                    "Failed to clean stale mount {}: {}",
                    result.mountpoint.display(),
                    result.error.as_deref().unwrap_or("unknown error")
                );
                // Still remove from state - the mount is likely already gone
                removed_mountpoints.push(result.mountpoint.clone());
            }
            CleanupAction::RemovedFromState => {
                tracing::debug!(
                    "Removed stale state entry for {}",
                    result.mountpoint.display()
                );
                removed_mountpoints.push(result.mountpoint.clone());
            }
            CleanupAction::Warning => {
                // Orphaned mount - warn in logs (no stderr for GUI)
                tracing::warn!(
                    "Orphaned mount detected at {} (use 'diskutil unmount force' to remove)",
                    result.mountpoint.display()
                );
            }
            CleanupAction::Skipped { reason } => {
                tracing::debug!("Skipped {}: {}", result.mountpoint.display(), reason);
            }
        }
    }

    // Remove cleaned mounts from state file (with file locking for safety)
    if !removed_mountpoints.is_empty() {
        remove_from_state_file(&state_path, &removed_mountpoints)?;
    }

    Ok(())
}

/// Remove mountpoints from the state file with file locking.
fn remove_from_state_file(
    state_path: &std::path::Path,
    mountpoints: &[PathBuf],
) -> anyhow::Result<()> {
    use fs2::FileExt;
    use std::fs::OpenOptions;

    let lock_path = state_path.with_extension("lock");
    let lock_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;

    // Acquire exclusive lock with timeout
    let start = std::time::Instant::now();
    let timeout = std::time::Duration::from_secs(5);
    loop {
        match lock_file.try_lock_exclusive() {
            Ok(()) => break,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if start.elapsed() > timeout {
                    anyhow::bail!("Timed out waiting for state file lock");
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => return Err(e.into()),
        }
    }

    // Read current state
    let contents = std::fs::read_to_string(state_path)?;
    let mut state: serde_json::Value = serde_json::from_str(&contents)?;

    // Remove the mountpoints
    if let Some(mounts) = state.get_mut("mounts").and_then(|v| v.as_array_mut()) {
        mounts.retain(|m| {
            m.get("mountpoint")
                .and_then(|v| v.as_str())
                .map(|mp| !mountpoints.iter().any(|p| p == std::path::Path::new(mp)))
                .unwrap_or(true)
        });
    }

    // Write back
    let contents = serde_json::to_string_pretty(&state)?;
    std::fs::write(state_path, contents)?;

    let _ = lock_file.unlock();
    Ok(())
}
