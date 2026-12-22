use crate::chart::traffic_chart_view;
use crate::i18n::{format_bytes, format_count, tr};
use crate::icons;
use crate::state::{Message, Page, RenoApp};
use crate::theme::{self, PaletteTokens};
use iced::widget::{button, column, container, progress_bar, row, space, text, toggler};
use iced::{Alignment, Element, Length};

pub fn view(app: &RenoApp) -> Element<'_, Message> {
    let mode = app.config.ui.theme;
    let lang = app.config.ui.language;
    let t = PaletteTokens::for_mode(mode);
    let protected = app.config.protection_enabled;

    let shield_color = if protected { t.accent } else { t.warning };
    let shield_bg = if protected {
        t.accent_soft
    } else {
        t.warning_soft
    };

    // 1. Hero Protection Shield Banner
    let hero_left = row![
        container(icons::icon(
            if protected {
                icons::SHIELD_CHECK
            } else {
                icons::SHIELD_OFF
            },
            44.0,
            shield_color
        ))
        .padding(14)
        .style(theme::pill_badge_style(shield_bg, shield_color)),
        column![
            row![
                text(if protected {
                    tr(lang, "Protection is Active", "Bảo vệ đang hoạt động")
                } else {
                    tr(lang, "Protection is Paused", "Bảo vệ đang tạm dừng")
                })
                .size(22)
                .color(t.fg),
                container(
                    text(if protected {
                        tr(lang, "LIVE", "TRỰC TIẾP")
                    } else {
                        tr(lang, "PAUSED", "TẠM DỪNG")
                    })
                    .size(11)
                    .color(shield_color)
                )
                .padding([4, 10])
                .style(theme::pill_badge_style(shield_bg, shield_color)),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            text(format!(
                "Proxy: {} ({} • H1/H2 • br/zstd)  •  DNS: {} ({})",
                app.service_status.proxy_addr,
                if app.service_status.proxy_running {
                    tr(lang, "listening", "đang chạy")
                } else {
                    tr(lang, "stopped", "đã dừng")
                },
                app.service_status.dns_addr,
                if app.service_status.dns_running {
                    tr(lang, "active", "hoạt động")
                } else {
                    tr(lang, "off", "tắt")
                }
            ))
            .size(13)
            .color(t.fg_muted),
            text(tr(
                lang,
                "Blocking ads, trackers, telemetry, tracking URLs, and CNAME cloaking locally on your device.",
                "Chặn quảng cáo, trình theo dõi, telemetry, tham số theo dõi URL và CNAME cloaking ngay trên máy."
            ))
            .size(12)
            .color(t.fg_muted),
        ]
        .spacing(5),
    ]
    .spacing(16)
    .align_y(Alignment::Center);

    let hero_controls = column![
        row![
            toggler(protected)
                .label(if protected {
                    tr(lang, "Master Shield ON", "Khiên chính BẬT")
                } else {
                    tr(lang, "Master Shield OFF", "Khiên chính TẮT")
                })
                .size(26.0)
                .style(theme::toggler_style(mode))
                .on_toggle(Message::ToggleProtection),
        ]
        .align_y(Alignment::Center),
        row![
            button(
                text(if app.system_proxy_enabled {
                    tr(lang, "System Proxy: ON", "Proxy hệ thống: BẬT")
                } else {
                    tr(lang, "Enable System Proxy", "Bật Proxy hệ thống")
                })
                .size(13)
            )
            .padding([8, 14])
            .style({
                let enabled = app.system_proxy_enabled;
                move |th, st| {
                    if enabled {
                        theme::accent_button_style(mode)(th, st)
                    } else {
                        theme::primary_button_style(mode)(th, st)
                    }
                }
            })
            .on_press(Message::ToggleSystemProxy(!app.system_proxy_enabled)),
            button(
                row![
                    icons::icon(icons::REFRESH, 15.0, t.fg),
                    text(if app.updating_filters {
                        tr(lang, "Updating...", "Đang cập nhật...")
                    } else {
                        tr(lang, "Update Filters", "Cập nhật bộ lọc")
                    })
                    .size(13),
                ]
                .spacing(6)
                .align_y(Alignment::Center)
            )
            .padding([8, 14])
            .style(theme::ghost_button_style(mode, false))
            .on_press_maybe((!app.updating_filters).then_some(Message::UpdateAllFilters)),
        ]
        .spacing(8),
    ]
    .spacing(12)
    .align_x(Alignment::End);

    let hero_card = container(
        row![hero_left, space::horizontal(), hero_controls]
            .spacing(16)
            .align_y(Alignment::Center),
    )
    .padding(22)
    .width(Length::Fill)
    .style(theme::hero_card_style(mode, protected));

    // 2. KPI Cards Row (4 equal columns)
    let kpis = row![
        kpi_card(
            tr(lang, "Blocked Ads & Trackers", "Quảng cáo & Tracker đã chặn"),
            format_count(app.stats.blocked_requests),
            format!(
                "{} surrogate • {} DNS • {} CNAME",
                app.stats.redirected_requests, app.stats.dns_blocked, app.stats.dns_cname_blocked
            ),
            t.accent,
            mode,
            t
        ),
        kpi_card(
            tr(lang, "Privacy & Cosmetic", "Riêng tư & Cosmetic"),
            format_count(app.stats.privacy_stripped + app.stats.cosmetic_injected),
            format!(
                "{} stealth • {} cosmetic • {} $replace",
                app.stats.privacy_stripped, app.stats.cosmetic_injected, app.stats.body_replaced
            ),
            t.info,
            mode,
            t
        ),
        kpi_card(
            tr(lang, "Estimated Data Saved", "Dữ liệu tiết kiệm"),
            format_bytes(app.stats.estimated_bytes_saved),
            format!(
                "{} {}",
                format_count(app.stats.total_requests),
                tr(lang, "requests inspected", "yêu cầu đã quét")
            ),
            t.warning,
            mode,
            t
        ),
        kpi_card(
            tr(lang, "Active Filter Rules", "Luật lọc đang chạy"),
            format_count(app.stats.active_rules as u64),
            format!(
                "{} {} • {} {}",
                app.config.subscriptions.iter().filter(|s| s.enabled).count(),
                tr(lang, "lists", "bộ lọc"),
                format_count(app.stats.active_cosmetic_rules as u64),
                tr(lang, "cosmetic", "ẩn phần tử")
            ),
            t.fg,
            mode,
            t
        ),
    ]
    .spacing(14)
    .width(Length::Fill);

    // 3. Real-Time Traffic Chart + Top Blocked Domains
    let chart_card = container(
        column![
            row![
                column![
                    text(tr(lang, "Real-Time Protection Activity", "Hoạt động bảo vệ thời gian thực"))
                        .size(16)
                        .color(t.fg),
                    text(tr(
                        lang,
                        "Live 60-second window — Green: Blocked / Shielded  •  Blue: Total Traffic",
                        "Cửa sổ 60 giây trực tiếp — Xanh lá: Đã chặn / Bảo vệ  •  Xanh dương: Tổng lưu lượng"
                    ))
                    .size(12)
                    .color(t.fg_muted),
                ]
                .spacing(2),
                space::horizontal(),
                button(
                    text(if app.chart_paused {
                        tr(lang, "Resume", "Tiếp tục")
                    } else {
                        tr(lang, "Pause", "Tạm dừng")
                    })
                    .size(12)
                )
                .padding([5, 10])
                .style(theme::ghost_button_style(mode, app.chart_paused))
                .on_press(Message::ToggleChartPause),
                button(text(tr(lang, "Reset", "Đặt lại")).size(12))
                    .padding([5, 10])
                    .style(theme::ghost_button_style(mode, false))
                    .on_press(Message::ResetStats),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            traffic_chart_view(&app.stats.timeline, mode),
        ]
        .spacing(12),
    )
    .padding(18)
    .width(Length::FillPortion(62))
    .style(theme::card_style(mode));

    let mut top_col = column![
        text(tr(lang, "Top Blocked Domains", "Tên miền bị chặn nhiều nhất"))
            .size(16)
            .color(t.fg),
        text(tr(
            lang,
            "Most frequent ad & tracker hosts intercepted",
            "Các máy chủ quảng cáo & theo dõi bị chặn nhiều nhất"
        ))
        .size(12)
        .color(t.fg_muted),
    ]
    .spacing(8);

    if app.stats.top_blocked_domains.is_empty() {
        top_col = top_col.push(
            container(
                column![
                    text(tr(lang, "No blocked traffic recorded yet.", "Chưa ghi nhận lượt chặn nào."))
                        .size(13)
                        .color(t.fg),
                    text(format!(
                        "{} {}",
                        tr(
                            lang,
                            "Enable System Proxy above or point your browser HTTP/HTTPS proxy to",
                            "Bật Proxy hệ thống ở trên hoặc trỏ proxy trình duyệt tới"
                        ),
                        app.service_status.proxy_addr
                    ))
                    .size(12)
                    .color(t.fg_muted),
                ]
                .spacing(6),
            )
            .padding(14)
            .width(Length::Fill)
            .style(theme::inset_panel_style(mode)),
        );
    } else {
        let max_hits = app
            .stats
            .top_blocked_domains
            .first()
            .map(|(_, c)| *c)
            .unwrap_or(1)
            .max(1) as f32;
        for (domain, count) in app.stats.top_blocked_domains.iter().take(6) {
            let ratio = *count as f32 / max_hits;
            top_col = top_col.push(
                column![
                    row![
                        text(domain.as_str()).size(12).color(t.fg),
                        space::horizontal(),
                        text(count.to_string()).size(12).color(t.accent),
                    ],
                    progress_bar(0.0..=1.0, ratio).girth(5.0),
                ]
                .spacing(4),
            );
        }
    }

    let top_card = container(top_col)
        .padding(18)
        .width(Length::FillPortion(38))
        .style(theme::card_style(mode));

    let analytics_row = row![chart_card, top_card].spacing(14).width(Length::Fill);

    // 4. Quick-Action Readiness Strip
    let quick_strip = container(
        row![
            quick_pill(
                icons::LOCK,
                tr(lang, "HTTPS Deep Filtering", "Lọc sâu HTTPS"),
                if app.config.proxy.https_filtering {
                    tr(lang, "Enabled • Setup Root CA", "Đang bật • Cài chứng chỉ CA")
                } else {
                    tr(lang, "Domain/SNI Mode Only", "Chỉ lọc theo tên miền/SNI")
                },
                Message::Navigate(Page::Network),
                mode,
                t
            ),
            quick_pill(
                icons::EYE_OFF,
                tr(lang, "Stealth Privacy Mode", "Chế độ Ẩn danh"),
                if app.config.stealth.enabled {
                    tr(lang, "GPC + DNT + Param Cleaner ON", "GPC + DNT + Xóa tham số BẬT")
                } else {
                    tr(lang, "Disabled", "Đang tắt")
                },
                Message::Navigate(Page::Stealth),
                mode,
                t
            ),
            quick_pill(
                icons::ZAP,
                tr(lang, "Rule Tester & Custom Rules", "Kiểm thử URL & Luật riêng"),
                tr(lang, "Verify EasyPrivacy & AdGuard rules", "Kiểm tra luật EasyPrivacy & AdGuard"),
                Message::Navigate(Page::Rules),
                mode,
                t
            ),
        ]
        .spacing(12)
        .width(Length::Fill),
    )
    .width(Length::Fill);

    column![hero_card, kpis, analytics_row, quick_strip]
        .spacing(16)
        .width(Length::Fill)
        .into()
}

fn kpi_card<'a>(
    label: &'a str,
    value: String,
    caption: String,
    accent: iced::Color,
    mode: reno_core::ThemeMode,
    t: PaletteTokens,
) -> Element<'a, Message> {
    container(
        column![
            text(label).size(12).color(t.fg_muted),
            text(value).size(28).color(accent),
            text(caption).size(11).color(t.fg_muted),
        ]
        .spacing(6),
    )
    .padding(16)
    .width(Length::FillPortion(1))
    .style(theme::card_style(mode))
    .into()
}

fn quick_pill<'a>(
    icon_bytes: &'static [u8],
    title: &'a str,
    desc: &'a str,
    msg: Message,
    mode: reno_core::ThemeMode,
    t: PaletteTokens,
) -> Element<'a, Message> {
    button(
        row![
            icons::icon(icon_bytes, 20.0, t.accent),
            column![
                text(title).size(13).color(t.fg),
                text(desc).size(11).color(t.fg_muted),
            ]
            .spacing(2),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .padding([12, 14])
    .width(Length::FillPortion(1))
    .style(theme::ghost_button_style(mode, false))
    .on_press(msg)
    .into()
}
