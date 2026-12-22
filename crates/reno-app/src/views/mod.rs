pub mod dashboard;
pub mod filters;
pub mod log;
pub mod network;
pub mod rules;
pub mod settings;
pub mod stealth;

use crate::i18n::tr;
use crate::icons;
use crate::state::{AppUpdateState, Message, Page, RenoApp};
use crate::theme::{self, PaletteTokens};
use iced::widget::{button, column, container, row, rule, scrollable, space, text};
use iced::{Alignment, Element, Length};
use reno_core::{Language, ThemeMode};

pub fn root_view(app: &RenoApp) -> Element<'_, Message> {
    let mode = app.config.ui.theme;
    let lang = app.config.ui.language;
    let t = PaletteTokens::for_mode(mode);

    let sidebar = build_sidebar(app, mode, lang, t);

    let mut content_col = column![].spacing(16).width(Length::Fill);

    if let AppUpdateState::Available(ref info) = app.app_update_state {
        let update_bar = container(
            row![
                text(format!(
                    "{} v{} -> v{} ({})",
                    tr(lang, "Update available:", "Có bản cập nhật mới:"),
                    info.current_version,
                    info.latest_version,
                    info.install_kind.label()
                ))
                .size(13)
                .color(t.accent),
                space::horizontal(),
                button(
                    text(tr(lang, "Update & Restart", "Cập nhật & Khởi động lại")).size(12)
                )
                .padding([6, 12])
                .style(theme::accent_button_style(mode))
                .on_press(Message::InstallAppUpdate),
            ]
            .align_y(Alignment::Center)
            .spacing(12),
        )
        .padding([10, 14])
        .width(Length::Fill)
        .style(move |_| iced::widget::container::Style {
            background: Some(iced::Background::Color(t.accent_soft)),
            border: iced::Border {
                color: t.accent,
                width: 1.0,
                radius: 10.0.into(),
            },
            ..Default::default()
        });
        content_col = content_col.push(update_bar);
    } else if let AppUpdateState::Installing(ref ver) = app.app_update_state {
        let busy_bar = container(
            text(format!(
                "{} v{ver}...",
                tr(
                    lang,
                    "Downloading, verifying SHA-256, and installing",
                    "Đang tải, kiểm tra SHA-256 và tự cài đè phiên bản"
                )
            ))
            .size(13)
            .color(t.info),
        )
        .padding([10, 14])
        .width(Length::Fill)
        .style(theme::inset_panel_style(mode));
        content_col = content_col.push(busy_bar);
    }

    if let Some((is_err, ref banner_msg)) = app.status_banner {
        let (bg, fg) = if is_err {
            (t.danger_soft, t.danger)
        } else {
            (t.accent_soft, t.accent)
        };
        let banner = container(
            row![
                text(banner_msg.as_str()).size(13).color(fg),
                space::horizontal(),
                button(text(tr(lang, "Dismiss", "Đóng")).size(12))
                    .padding([4, 10])
                    .style(theme::ghost_button_style(mode, false))
                    .on_press(Message::DismissBanner),
            ]
            .align_y(Alignment::Center)
            .spacing(12),
        )
        .padding([10, 14])
        .width(Length::Fill)
        .style(move |_| iced::widget::container::Style {
            background: Some(iced::Background::Color(bg)),
            border: iced::Border {
                color: fg,
                width: 1.0,
                radius: 10.0.into(),
            },
            ..Default::default()
        });
        content_col = content_col.push(banner);
    }

    let page_body: Element<'_, Message> = match app.page {
        Page::Dashboard => dashboard::view(app),
        Page::Filters => filters::view(app),
        Page::Stealth => stealth::view(app),
        Page::Log => log::view(app),
        Page::Rules => rules::view(app),
        Page::Network => network::view(app),
        Page::Settings => settings::view(app),
    };

    content_col = content_col.push(page_body);

    let main_area = container(scrollable(container(content_col).padding(24).width(Length::Fill)))
        .width(Length::Fill)
        .height(Length::Fill);

    row![sidebar, main_area]
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

fn build_sidebar(
    app: &RenoApp,
    mode: ThemeMode,
    lang: Language,
    t: PaletteTokens,
) -> Element<'_, Message> {
    let (shield_color, shield_bg, shield_label) = if !app.config.protection_enabled {
        (t.warning, t.warning_soft, tr(lang, "Paused", "Tạm dừng"))
    } else if !app.system_proxy_enabled {
        (t.warning, t.warning_soft, tr(lang, "Setup Needed", "Cần bật Proxy"))
    } else if app.ca_trusted && app.config.proxy.https_filtering {
        (t.accent, t.accent_soft, tr(lang, "Full Shield", "Bảo vệ toàn diện"))
    } else {
        (t.info, t.info_soft, tr(lang, "Domain Mode", "Chế độ tên miền"))
    };

    let brand = row![
        container(icons::icon(
            if app.config.protection_enabled && app.system_proxy_enabled {
                icons::SHIELD_CHECK
            } else {
                icons::SHIELD_OFF
            },
            24.0,
            shield_color
        ))
        .padding(8)
        .style(theme::pill_badge_style(shield_bg, shield_color)),
        column![
            text("RenoAdblock").size(18).color(t.fg),
            text(shield_label).size(12).color(shield_color),
        ]
        .spacing(2),
    ]
    .spacing(12)
    .align_y(Alignment::Center);

    let nav_items = [
        (
            Page::Dashboard,
            icons::DASHBOARD,
            tr(lang, "Dashboard", "Tổng quan"),
        ),
        (
            Page::Filters,
            icons::LAYERS,
            tr(lang, "Filter Lists", "Bộ lọc"),
        ),
        (
            Page::Stealth,
            icons::EYE_OFF,
            tr(lang, "Privacy Shield", "Chống theo dõi"),
        ),
        (
            Page::Log,
            icons::ACTIVITY,
            tr(lang, "Filtering Log", "Nhật ký lọc"),
        ),
        (
            Page::Rules,
            icons::SLIDERS,
            tr(lang, "Rules & Tester", "Luật & Kiểm thử"),
        ),
        (
            Page::Network,
            icons::GLOBE,
            tr(lang, "DNS & HTTPS", "DNS & HTTPS"),
        ),
        (
            Page::Settings,
            icons::SETTINGS,
            tr(lang, "Settings", "Cài đặt"),
        ),
    ];

    let mut nav_col = column![].spacing(6);
    for (p, svg_bytes, label) in nav_items {
        let active = app.page == p;
        let icon_color = if active { t.accent } else { t.fg_muted };
        let btn = button(
            row![
                icons::icon(svg_bytes, 18.0, icon_color),
                text(label).size(14),
            ]
            .spacing(12)
            .align_y(Alignment::Center),
        )
        .padding([10, 14])
        .width(Length::Fill)
        .style(theme::nav_button_style(mode, active))
        .on_press(Message::Navigate(p));
        nav_col = nav_col.push(btn);
    }

    let next_lang = match lang {
        Language::English => Language::Vietnamese,
        Language::Vietnamese => Language::English,
    };

    let footer = column![
        rule::horizontal(1).style(theme::divider_style(mode)),
        row![
            button(
                row![
                    icons::icon(
                        if mode == ThemeMode::Dark {
                            icons::SUN
                        } else {
                            icons::MOON
                        },
                        16.0,
                        t.fg
                    ),
                    text(if mode == ThemeMode::Dark {
                        tr(lang, "Light", "Sáng")
                    } else {
                        tr(lang, "Dark", "Tối")
                    })
                    .size(12),
                ]
                .spacing(6)
                .align_y(Alignment::Center)
            )
            .padding([7, 10])
            .width(Length::FillPortion(1))
            .style(theme::ghost_button_style(mode, false))
            .on_press(Message::ToggleTheme),
            button(
                text(match lang {
                    Language::English => "VI",
                    Language::Vietnamese => "EN",
                })
                .size(12)
            )
            .padding([7, 12])
            .style(theme::ghost_button_style(mode, false))
            .on_press(Message::SetLanguage(next_lang)),
        ]
        .spacing(8),
        button(text(tr(lang, "Quit App", "Thoát hẳn")).size(12))
            .padding([7, 10])
            .width(Length::Fill)
            .style(theme::danger_button_style(mode))
            .on_press(Message::QuitApp),
        text(format!(
            "v{} • {}",
            env!("CARGO_PKG_VERSION"),
            reno_platform::platform_name()
        ))
        .size(11)
        .color(t.fg_muted),
    ]
    .spacing(10);

    container(
        column![
            brand,
            rule::horizontal(1).style(theme::divider_style(mode)),
            nav_col,
            space::vertical(),
            footer,
        ]
        .spacing(16)
        .height(Length::Fill),
    )
    .padding(18)
    .width(Length::Fixed(232.0))
    .height(Length::Fill)
    .style(theme::sidebar_style(mode))
    .into()
}

pub fn page_header<'a>(
    title: &'a str,
    subtitle: &'a str,
    t: PaletteTokens,
) -> Element<'a, Message> {
    column![
        text(title).size(24).color(t.fg),
        text(subtitle).size(13).color(t.fg_muted),
    ]
    .spacing(4)
    .into()
}
