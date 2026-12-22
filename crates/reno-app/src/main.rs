mod chart;
mod i18n;
mod icons;
mod state;
mod theme;
mod views;

use iced::{Size, Subscription};
use reno_core::{AppPaths, TelemetryHub};
use reno_proxy::ProtectionService;
use reno_tls::CertAuthority;
use state::{build_engine_from_config, Message, RenoApp};
use std::time::Duration;
use tracing_subscriber::EnvFilter;

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--headless") {
        return run_headless();
    }

    iced::application(RenoApp::boot, RenoApp::update, views::root_view)
        .title("RenoAdblock — Local Ad & Privacy Shield")
        .theme(RenoApp::theme)
        .subscription(subscription)
        .window_size(Size::new(1180.0, 760.0))
        .centered()
        .antialiasing(true)
        .run()
        .map_err(|e| anyhow::anyhow!("UI runtime error: {e}"))?;

    // Cleanly restore system proxy if auto-enabled on exit
    let paths = AppPaths::discover();
    if let Ok(cfg) = paths.load_config()
        && cfg.proxy.auto_system_proxy {
            let _ = reno_platform::disable_system_proxy();
        }

    Ok(())
}

fn subscription(_app: &RenoApp) -> Subscription<Message> {
    iced::time::every(Duration::from_millis(800)).map(|_| Message::Tick)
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
            "RenoAdblock headless running — Proxy http://{}:{} | DNS udp://{}:{} | Press Ctrl+C to stop",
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
