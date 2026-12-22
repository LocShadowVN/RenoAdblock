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
    let routing_live = protected && app.system_proxy_enabled;
    let full_https = routing_live && app.ca_trusted && app.config.proxy.https_filtering;

    let (shield_color, shield_bg, hero_title, hero_badge, hero_desc) = if !protected {
        (
            t.warning,
            t.warning_soft,
            tr(lang, "Protection is Paused", "Bảo vệ đang tạm dừng"),
            tr(lang, "PAUSED", "TẠM DỪNG"),
            tr(
                lang,
                "All requests pass through unfiltered. Toggle Master Shield ON to resume.",
                "Mọi kết nối đang đi thẳng không lọc. Bật Khiên chính để tiếp tục chặn.",
            ),
        )
    } else if !app.system_proxy_enabled {
        (
            t.warning,
            t.warning_soft,
            tr(
                lang,
                "Not Routing Traffic Yet — Enable System Proxy",
                "Chưa chặn lưu lượng — Hãy bật Proxy hệ thống",
            ),
            tr(lang, "SETUP NEEDED", "CHƯA KÍCH HOẠT"),
            tr(
                lang,
                "Proxy listener is ready on 127.0.0.1:8888, but browsers are not routed to it yet. Complete Step 1 & Step 2 below.",
                "Proxy đã chạy sẵn tại 127.0.0.1:8888, nhưng trình duyệt chưa đi qua proxy. Bấm Bước 1 & Bước 2 bên dưới để kích hoạt thật.",
            ),
        )
    } else if full_https {
        (
            t.accent,
            t.accent_soft,
            tr(
                lang,
                "Full Protection Active (HTTP + HTTPS + DNS)",
                "Bảo vệ toàn diện đang hoạt động (HTTP + HTTPS + DNS)",
            ),
            tr(lang, "FULL SHIELD", "TOÀN DIỆN"),
            tr(
                lang,
                "Blocking ads, trackers, YouTube/SPA ads, $removeparam tracking URLs, and CNAME cloaking.",
                "Đang chặn quảng cáo, tracker, YouTube/SPA, xóa tham số theo dõi và chống CNAME cloaking.",
            ),
        )
    } else {
        (
            t.info,
            t.info_soft,
            tr(
                lang,
                "Active (Domain Mode) — Install Root CA for Deep HTTPS",
                "Đang chặn theo tên miền — Cài Root CA để chặn sâu HTTPS",
            ),
            tr(lang, "DOMAIN MODE", "CƠ BẢN"),
            tr(
                lang,
                "Ad/tracker domains are blocked via SNI. Click 'Install Root CA' to also unlock YouTube, Cosmetic CSS, and Stealth Mode on HTTPS.",
                "Đã chặn tên miền quảng cáo/tracker qua SNI. Bấm 'Cài Root CA' để mở khóa lọc sâu HTTPS, YouTube, ẩn phần tử & Stealth Mode.",
            ),
        )
    };

    // 1. Hero Protection Shield Banner
    let hero_left = row![
        container(icons::icon(
            if routing_live {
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
                text(hero_title).size(20).color(t.fg),
                container(text(hero_badge).size(11).color(shield_color))
                    .padding([4, 10])
                    .style(theme::pill_badge_style(shield_bg, shield_color)),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            text(format!(
                "Proxy: {} ({} • H1/H2 • br/zstd)  •  Root CA: {}  •  DNS: {} ({})",
                app.service_status.proxy_addr,
                if app.service_status.proxy_running {
                    tr(lang, "listening", "sẵn sàng")
                } else {
                    tr(lang, "stopped", "đã dừng")
                },
                if app.ca_trusted {
                    tr(lang, "Trusted", "Đã tin cậy")
                } else {
                    tr(lang, "Not installed", "Chưa cài")
                },
                app.service_status.dns_addr,
                if app.service_status.dns_running {
                    tr(lang, "active", "hoạt động")
                } else {
                    tr(lang, "off", "tắt")
                }
            ))
            .size(12)
            .color(t.fg_muted),
            text(hero_desc).size(12).color(t.fg_muted),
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
                text(if app.ca_trusted {
                    tr(lang, "1. Root CA: Trusted", "1. Root CA: Đã cài")
                } else {
                    tr(lang, "1. Install Root CA", "1. Cài Root CA")
                })
                .size(13)
            )
            .padding([8, 14])
            .style({
                let trusted = app.ca_trusted;
                move |th, st| {
                    if trusted {
                        theme::ghost_button_style(mode, false)(th, st)
                    } else {
                        theme::primary_button_style(mode)(th, st)
                    }
                }
            })
            .on_press(Message::InstallRootCa),
            button(
                text(if app.system_proxy_enabled {
                    tr(lang, "2. System Proxy: ON", "2. Proxy hệ thống: BẬT")
                } else {
                    tr(lang, "2. Enable System Proxy", "2. Bật Proxy hệ thống")
                })
                .size(13)
            )
            .padding([8, 14])
            .style(theme::accent_button_style(mode))
            .on_press(Message::ToggleSystemProxy(!app.system_proxy_enabled)),
            button(
                row![
                    icons::icon(icons::REFRESH, 15.0, t.fg),
                    text(if app.updating_filters {
                        tr(lang, "Updating...", "Đang tải...")
                    } else if app.rebuilding_engine {
                        tr(lang, "Compiling...", "Đang nạp...")
                    } else {
                        tr(lang, "Update Filters", "Cập nhật")
                    })
                    .size(13),
                ]
                .spacing(6)
                .align_y(Alignment::Center)
            )
            .padding([8, 12])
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
    .style(theme::hero_card_style(mode, full_https));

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
    icon_ref: icons::CachedIcon,
    title: &'a str,
    desc: &'a str,
    msg: Message,
    mode: reno_core::ThemeMode,
    t: PaletteTokens,
) -> Element<'a, Message> {
    button(
        row![
            icons::icon(icon_ref, 20.0, t.accent),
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
