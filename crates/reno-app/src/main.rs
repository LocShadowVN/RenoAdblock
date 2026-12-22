mod chart;
mod i18n;
mod icons;
mod single_instance;
mod state;
mod theme;
mod views;

use iced::{window, Size, Subscription};
use reno_core::{AppPaths, TelemetryHub};
use reno_proxy::ProtectionService;
use reno_tls::CertAuthority;
use state::{build_engine_from_config, Message, RenoApp};
use std::time::Duration;
use tracing_subscriber::EnvFilter;

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                EnvFilter::new("info,iced_winit=warn,sctk_adwaita=error,wgpu_core=warn,wgpu_hal=warn,naga=warn")
            }),
        )
        .init();

    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--headless") {
        return run_headless();
    }

    let paths = AppPaths::discover();
    let _ = paths.ensure_dirs();
    if single_instance::try_activate_existing(&paths) {
        tracing::info!("RenoAdblock is already running — brought existing window to front.");
        return Ok(());
    }

    iced::application(RenoApp::boot, RenoApp::update, views::root_view)
        .title("RenoAdblock — Local Ad & Privacy Shield")
        .theme(RenoApp::theme)
        .subscription(subscription)
        .window(window::Settings {
            size: Size::new(1200.0, 780.0),
            min_size: Some(Size::new(920.0, 620.0)),
            position: window::Position::Centered,
            exit_on_close_request: false,
            icon: build_window_icon(),
            ..window::Settings::default()
        })
        .antialiasing(true)
        .run()
        .map_err(|e| anyhow::anyhow!("UI runtime error: {e}"))?;

    let paths = AppPaths::discover();
    if let Ok(cfg) = paths.load_config()
        && cfg.proxy.auto_system_proxy
    {
        let _ = reno_platform::disable_system_proxy();
    }

    Ok(())
}

fn subscription(_app: &RenoApp) -> Subscription<Message> {
    Subscription::batch([
        iced::time::every(Duration::from_millis(1500)).map(|_| Message::Tick),
        window::close_requests().map(Message::WindowCloseRequested),
    ])
}

fn build_window_icon() -> Option<window::Icon> {
    let size = 64i32;
    let mut rgba = vec![0u8; (size * size * 4) as usize];
    for y in 0..size {
        for x in 0..size {
            let nx = (x as f32 - 31.5) / 26.0;
            let ny = (y as f32 - 8.0) / 48.0;
            let in_outer = if (0.0..=1.0).contains(&ny) {
                let hw = if ny < 0.48 {
                    0.94
                } else {
                    let t = (ny - 0.48) / 0.52;
                    0.94 * (1.0 - t * t)
                };
                nx.abs() <= hw
            } else {
                false
            };
            let in_inner = if (0.11..=0.88).contains(&ny) {
                let hw = if ny < 0.48 {
                    0.70
                } else {
                    let t = (ny - 0.48) / 0.40;
                    (0.70 * (1.0 - t * t)).max(0.0)
                };
                nx.abs() <= hw
            } else {
                false
            };
            let is_check = in_inner
                && (((22..=30).contains(&x) && (y - (28 + (x - 22))).abs() <= 2)
                    || ((30..=42).contains(&x) && (y - (36 - (x - 30))).abs() <= 2));
            let (r, g, b, a) = if is_check {
                (0x22, 0xC5, 0x5E, 0xFF)
            } else if in_inner {
                (0x0F, 0x17, 0x2A, 0xFF)
            } else if in_outer {
                (0x22, 0xC5, 0x5E, 0xFF)
            } else {
                (0, 0, 0, 0)
            };
            let idx = ((y * size + x) * 4) as usize;
            rgba[idx] = r;
            rgba[idx + 1] = g;
            rgba[idx + 2] = b;
            rgba[idx + 3] = a;
        }
    }
    window::icon::from_rgba(rgba, size as u32, size as u32).ok()
}

fn run_headless() -> anyhow::Result<()> {
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async {
        let paths = AppPaths::discover();
        paths.ensure_dirs()?;
        let mut config = paths.load_config().unwrap_or_default();
        let engine = build_engine_from_config(&paths, &mut config);
        let ca = CertAuthority::load_or_create(&paths)?;
        let telemetry = TelemetryHub::new(5_000);
        let service = ProtectionService::new(engine, config.clone(), ca, telemetry);
        service.start_or_restart(&config);

        tracing::info!(
            "RenoAdblock v{} headless running — Proxy http://{}:{} (H1+H2+WS+Streaming, br/zstd/gzip) | DNS udp://{}:{} | Press Ctrl+C to stop",
            env!("CARGO_PKG_VERSION"),
            config.proxy.bind_addr,
            config.proxy.port,
            config.dns.bind_addr,
            config.dns.port
        );

        tokio::signal::ctrl_c().await?;
        service.stop();
        tracing::info!("RenoAdblock stopped cleanly.");
        Ok(())
    })
}
