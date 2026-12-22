use crate::i18n::tr;
use crate::state::{Message, RenoApp};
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
        ]
        .spacing(12),
    )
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
                    "RenoAdblock v0.1.0 • Pure Rust • iced 0.14 • {}",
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

    column![header, appearance_card, system_card, about_card]
        .spacing(16)
        .width(Length::Fill)
        .into()
}
