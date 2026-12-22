use crate::i18n::tr;
use crate::state::{AppUpdateState, Message, RenoApp};
use crate::theme::{self, PaletteTokens};
use crate::views::page_header;
use iced::widget::{button, column, container, row, rule, space, text, toggler};
use iced::{Alignment, Element, Length};
use reno_core::{Language, ThemeMode};

pub fn view(app: &RenoApp) -> Element<'_, Message> {
    let mode = app.config.ui.theme;
    let lang = app.config.ui.language;
    let t = PaletteTokens::for_mode(mode);

    let header = page_header(
        tr(lang, "Settings & Diagnostics", "Cài đặt & Chẩn đoán"),
        tr(
            lang,
            "Personalize appearance, language, startup integration, and inspect local storage paths.",
            "Tùy chỉnh giao diện, ngôn ngữ, khởi động cùng hệ thống và thư mục dữ liệu."
        ),
        t,
    );

    let appearance_card = container(
        column![
            text(tr(lang, "Appearance & Language", "Giao diện & Ngôn ngữ"))
                .size(16)
                .color(t.fg),
            row![
                text(tr(lang, "Color Theme", "Chế độ màu")).size(13).color(t.fg_muted),
                space::horizontal(),
                button(text(tr(lang, "Shield Dark", "Tối (Shield Dark)")).size(12))
                    .padding([7, 14])
                    .style(theme::ghost_button_style(mode, mode == ThemeMode::Dark))
                    .on_press_maybe((mode != ThemeMode::Dark).then_some(Message::ToggleTheme)),
                button(text(tr(lang, "Trust Light", "Sáng (Trust Light)")).size(12))
                    .padding([7, 14])
                    .style(theme::ghost_button_style(mode, mode == ThemeMode::Light))
                    .on_press_maybe((mode != ThemeMode::Light).then_some(Message::ToggleTheme)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            rule::horizontal(1).style(theme::divider_style(mode)),
            row![
                text(tr(lang, "Interface Language", "Ngôn ngữ hiển thị"))
                    .size(13)
                    .color(t.fg_muted),
                space::horizontal(),
                button(text("English").size(12))
                    .padding([7, 14])
                    .style(theme::ghost_button_style(mode, lang == Language::English))
                    .on_press(Message::SetLanguage(Language::English)),
                button(text("Tiếng Việt").size(12))
                    .padding([7, 14])
                    .style(theme::ghost_button_style(mode, lang == Language::Vietnamese))
                    .on_press(Message::SetLanguage(Language::Vietnamese)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        ]
        .spacing(12),
    )
    .padding(18)
    .width(Length::Fill)
    .style(theme::card_style(mode));

    let system_card = container(
        column![
            text(tr(lang, "System Integration", "Tích hợp hệ điều hành"))
                .size(16)
                .color(t.fg),
            row![
                column![
                    text(tr(lang, "Launch RenoAdblock at OS Startup", "Khởi chạy cùng hệ điều hành"))
                        .size(14)
                        .color(t.fg),
                    text(tr(
                        lang,
                        "Registers autostart entry for Windows, macOS LaunchAgents, or Linux XDG autostart.",
                        "Tự đăng ký khởi động cho Windows, macOS LaunchAgents hoặc Linux XDG autostart."
                    ))
                    .size(12)
                    .color(t.fg_muted),
                ]
                .spacing(2)
                .width(Length::Fill),
                toggler(app.config.ui.launch_at_startup)
                    .size(22.0)
                    .style(theme::toggler_style(mode))
                    .on_toggle(Message::ToggleLaunchAtStartup),
            ]
            .align_y(Alignment::Center),
            rule::horizontal(1).style(theme::divider_style(mode)),
            row![
                column![
                    text(tr(lang, "Auto-Enable System Proxy on Launch", "Tự động bật Proxy hệ thống khi mở app"))
                        .size(14)
                        .color(t.fg),
                    text(tr(
                        lang,
                        "Automatically routes OS browsers through RenoAdblock on launch and restores cleanly on exit.",
                        "Tự động cấu hình proxy hệ thống khi khởi chạy và khôi phục sạch sẽ khi thoát."
                    ))
                    .size(12)
                    .color(t.fg_muted),
                ]
                .spacing(2)
                .width(Length::Fill),
                toggler(app.config.proxy.auto_system_proxy)
                    .size(22.0)
                    .style(theme::toggler_style(mode))
                    .on_toggle(Message::ToggleAutoSystemProxy),
            ]
            .align_y(Alignment::Center),
            rule::horizontal(1).style(theme::divider_style(mode)),
            row![
                column![
                    text(tr(lang, "Run in Background on Close (Dock / Tray)", "Chạy nền khi đóng cửa sổ (Thu gọn xuống Dock / Khay)"))
                        .size(14)
                        .color(t.fg),
                    text(tr(
                        lang,
                        "Keeps ad-blocking & DNS running in the background when you click Close (X). Use 'Quit App' in sidebar to exit.",
                        "Giữ chặn quảng cáo & DNS chạy ngầm khi bấm đóng cửa sổ (X). Dùng nút 'Thoát hẳn' ở thanh bên khi muốn tắt hẳn."
                    ))
                    .size(12)
                    .color(t.fg_muted),
                ]
                .spacing(2)
                .width(Length::Fill),
                toggler(app.config.ui.minimize_to_tray)
                    .size(22.0)
                    .style(theme::toggler_style(mode))
                    .on_toggle(Message::ToggleMinimizeToTray),
            ]
            .align_y(Alignment::Center),
            rule::horizontal(1).style(theme::divider_style(mode)),
            row![
                column![
                    text(tr(lang, "Background Auto-Update Filter Lists", "Tự động cập nhật bộ lọc chạy ngầm"))
                        .size(14)
                        .color(t.fg),
                    text(tr(
                        lang,
                        "Automatically refreshes EasyList, EasyPrivacy, and AdGuard rulesets on schedule.",
                        "Tự tải mới định kỳ các bộ lọc EasyList, EasyPrivacy và AdGuard theo chu kỳ."
                    ))
                    .size(12)
                    .color(t.fg_muted),
                ]
                .spacing(2)
                .width(Length::Fill),
                row![
                    interval_btn("6h", 6, app.config.ui.auto_update_hours, mode),
                    interval_btn("12h", 12, app.config.ui.auto_update_hours, mode),
                    interval_btn("24h", 24, app.config.ui.auto_update_hours, mode),
                    interval_btn("72h", 72, app.config.ui.auto_update_hours, mode),
                ]
                .spacing(4),
                toggler(app.config.ui.auto_update_filters)
                    .size(22.0)
                    .style(theme::toggler_style(mode))
                    .on_toggle(Message::ToggleAutoUpdateFilters),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        ]
        .spacing(12),
    )
    .padding(18)
    .width(Length::Fill)
    .style(theme::card_style(mode));

    let mut update_col = column![
        row![
            column![
                text(tr(lang, "App Self-Updater (1-Click Overwrite & Restart)", "Tự cập nhật ứng dụng (1 bấm cài đè & khởi động lại)"))
                    .size(16)
                    .color(t.fg),
                text(format!(
                    "{} v{} • {}",
                    tr(lang, "Current version:", "Phiên bản hiện tại:"),
                    env!("CARGO_PKG_VERSION"),
                    tr(
                        lang,
                        "Verifies SHA-256 from GitHub Releases before replacing binary/package.",
                        "Tự kiểm tra SHA-256 từ GitHub Releases trước khi cài đè và khởi động lại."
                    )
                ))
                .size(12)
                .color(t.fg_muted),
            ]
            .spacing(3)
            .width(Length::Fill),
            button(
                text(match app.app_update_state {
                    AppUpdateState::Checking => tr(lang, "Checking...", "Đang kiểm tra..."),
                    _ => tr(lang, "Check for Updates", "Kiểm tra cập nhật"),
                })
                .size(13)
            )
            .padding([8, 14])
            .style(theme::primary_button_style(mode))
            .on_press_maybe(
                (!matches!(
                    app.app_update_state,
                    AppUpdateState::Checking | AppUpdateState::Installing(_)
                ))
                .then_some(Message::CheckForAppUpdate)
            ),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
        row![
            text(tr(
                lang,
                "Check for new RenoAdblock releases automatically at startup",
                "Tự động kiểm tra bản phát hành mới khi mở ứng dụng"
            ))
            .size(13)
            .color(t.fg_muted),
            space::horizontal(),
            toggler(app.config.ui.auto_check_app_updates)
                .size(22.0)
                .style(theme::toggler_style(mode))
                .on_toggle(Message::ToggleAutoCheckAppUpdates),
        ]
        .align_y(Alignment::Center),
    ]
    .spacing(12);

    match &app.app_update_state {
        AppUpdateState::Available(info) => {
            update_col = update_col.push(
                container(
                    column![
                        row![
                            text(format!(
                                "v{} -> v{} ({})",
                                info.current_version,
                                info.latest_version,
                                info.install_kind.label()
                            ))
                            .size(13)
                            .color(t.accent),
                            space::horizontal(),
                            button(
                                text(tr(lang, "Download, Install & Restart", "Tải, cài đè & Khởi động lại"))
                                    .size(13)
                            )
                            .padding([8, 14])
                            .style(theme::accent_button_style(mode))
                            .on_press(Message::InstallAppUpdate),
                        ]
                        .align_y(Alignment::Center),
                        text(if info.release_notes.trim().is_empty() {
                            info.release_url.as_str()
                        } else {
                            info.release_notes.as_str()
                        })
                        .size(11)
                        .color(t.fg_muted),
                    ]
                    .spacing(8),
                )
                .padding(12)
                .width(Length::Fill)
                .style(theme::inset_panel_style(mode)),
            );
        }
        AppUpdateState::Installing(ver) => {
            update_col = update_col.push(
                text(format!(
                    "{} v{ver}...",
                    tr(lang, "Installing update", "Đang tải & cài đè bản")
                ))
                .size(12)
                .color(t.info),
            );
        }
        AppUpdateState::UpToDate => {
            update_col = update_col.push(
                text(tr(lang, "You are on the latest version.", "Bạn đang dùng phiên bản mới nhất."))
                    .size(12)
                    .color(t.accent),
            );
        }
        AppUpdateState::Error(err) => {
            update_col = update_col.push(text(err.as_str()).size(12).color(t.danger));
        }
        AppUpdateState::Idle | AppUpdateState::Checking => {}
    }

    let updater_card = container(update_col)
        .padding(18)
        .width(Length::Fill)
        .style(theme::card_style(mode));

    let about_card = container(
        column![
            text(tr(lang, "Storage & About RenoAdblock", "Lưu trữ & Thông tin ứng dụng"))
                .size(16)
                .color(t.fg),
            container(
                column![
                    text(format!("Config: {}", app.paths.config_file().display()))
                        .size(12)
                        .color(t.fg),
                    text(format!("Filters: {}", app.paths.filters_dir.display()))
                        .size(12)
                        .color(t.fg_muted),
                    text(format!("Certs: {}", app.paths.certs_dir.display()))
                        .size(12)
                        .color(t.fg_muted),
                ]
                .spacing(4),
            )
            .padding(12)
            .width(Length::Fill)
            .style(theme::inset_panel_style(mode)),
            row![
                button(text(tr(lang, "Export Config Backup", "Sao lưu cấu hình")).size(13))
                    .padding([8, 14])
                    .style(theme::primary_button_style(mode))
                    .on_press(Message::ExportConfigBackup),
                button(text(tr(lang, "Open Data Folder", "Mở thư mục dữ liệu")).size(13))
                    .padding([8, 14])
                    .style(theme::ghost_button_style(mode, false))
                    .on_press(Message::OpenDataFolder),
                button(text(tr(lang, "Reset Statistics", "Đặt lại thống kê")).size(13))
                    .padding([8, 14])
                    .style(theme::danger_button_style(mode))
                    .on_press(Message::ResetStats),
                space::horizontal(),
                text(format!(
                    "RenoAdblock v{} • Pure Rust • iced 0.14 • {}",
                    env!("CARGO_PKG_VERSION"),
                    reno_platform::platform_name()
                ))
                .size(12)
                .color(t.fg_muted),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        ]
        .spacing(12),
    )
    .padding(18)
    .width(Length::Fill)
    .style(theme::card_style(mode));

    column![header, appearance_card, system_card, updater_card, about_card]
        .spacing(16)
        .width(Length::Fill)
        .into()
}

fn interval_btn<'a>(
    label: &'a str,
    hours: u32,
    current: u32,
    mode: ThemeMode,
) -> Element<'a, Message> {
    button(text(label).size(11))
        .padding([5, 9])
        .style(theme::ghost_button_style(mode, current == hours))
        .on_press(Message::SetAutoUpdateHours(hours))
        .into()
}
