use crate::i18n::tr;
use crate::icons;
use crate::state::{Message, RenoApp};
use crate::theme::{self, PaletteTokens};
use crate::views::page_header;
use iced::widget::{column, container, row, space, text, text_input, toggler};
use iced::{Alignment, Element, Length};

pub fn view(app: &RenoApp) -> Element<'_, Message> {
    let mode = app.config.ui.theme;
    let lang = app.config.ui.language;
    let t = PaletteTokens::for_mode(mode);
    let st = &app.config.stealth;

    let header = page_header(
        tr(lang, "Privacy Shield (Stealth Mode)", "Khiên riêng tư (Stealth Mode)"),
        tr(
            lang,
            "AdGuard-grade anti-tracking protections applied automatically to proxied HTTP/HTTPS traffic.",
            "Các lớp chống theo dõi chuẩn AdGuard áp dụng tự động cho lưu lượng HTTP/HTTPS qua proxy."
        ),
        t,
    );

    let master_card = container(
        row![
            icons::icon(
                icons::EYE_OFF,
                28.0,
                if st.enabled { t.accent } else { t.fg_muted }
            ),
            column![
                text(tr(lang, "Stealth Mode Master Switch", "Bật toàn bộ Chế độ Ẩn danh"))
                    .size(16)
                    .color(t.fg),
                text(tr(
                    lang,
                    "Conceals browser fingerprints, strips tracking parameters, and blocks third-party cookies.",
                    "Ẩn dấu vân tay trình duyệt, xóa tham số theo dõi và chặn cookie bên thứ ba."
                ))
                .size(12)
                .color(t.fg_muted),
            ]
            .spacing(3),
            space::horizontal(),
            toggler(st.enabled)
                .size(26.0)
                .style(theme::toggler_style(mode))
                .on_toggle(Message::ToggleStealthMaster),
        ]
        .spacing(14)
        .align_y(Alignment::Center),
    )
    .padding(18)
    .width(Length::Fill)
    .style(theme::hero_card_style(mode, st.enabled));

    type StealthItem<'a> = (&'a str, &'a str, bool, fn(bool) -> Message);
    let items: Vec<StealthItem<'_>> = vec![
        (
            tr(lang, "Strip Tracking URL Parameters", "Xóa tham số theo dõi URL"),
            tr(
                lang,
                "Removes utm_*, fbclid, gclid, msclkid, mc_eid, igshid, and $removeparam query trackers.",
                "Tự động loại bỏ utm_*, fbclid, gclid, msclkid, igshid và các luật $removeparam."
            ),
            st.strip_tracking_params,
            Message::ToggleStealthParams,
        ),
        (
            tr(lang, "Global Privacy Control (Sec-GPC)", "Gửi tín hiệu Sec-GPC: 1"),
            tr(
                lang,
                "Sends Sec-GPC: 1 header telling websites not to sell or share your personal data.",
                "Gửi header Sec-GPC: 1 yêu cầu website không bán hoặc chia sẻ dữ liệu cá nhân."
            ),
            st.send_gpc,
            Message::ToggleStealthGpc,
        ),
        (
            tr(lang, "Send Do-Not-Track (DNT: 1)", "Gửi tín hiệu Do-Not-Track"),
            tr(
                lang,
                "Appends the DNT: 1 header on outgoing HTTP/HTTPS requests.",
                "Đính kèm header DNT: 1 trên các yêu cầu HTTP/HTTPS."
            ),
            st.send_dnt,
            Message::ToggleStealthDnt,
        ),
        (
            tr(lang, "Hide Referrer from Third Parties", "Ẩn Referrer với bên thứ ba"),
            tr(
                lang,
                "Strips the Referer header on cross-domain requests so trackers cannot see which page you came from.",
                "Xóa header Referer khi gửi sang tên miền khác để ngăn theo dõi trang nguồn."
            ),
            st.hide_referrer_third_party,
            Message::ToggleStealthReferer,
        ),
        (
            tr(lang, "Block Third-Party Cookies", "Chặn Cookie bên thứ ba"),
            tr(
                lang,
                "Removes Cookie on third-party requests and strips Set-Cookie on third-party responses.",
                "Gỡ Cookie gửi đi và Set-Cookie trả về từ tên miền bên thứ ba."
            ),
            st.block_third_party_cookies,
            Message::ToggleStealth3pCookies,
        ),
        (
            tr(lang, "Strip Tracking Headers", "Gỡ Header theo dõi"),
            tr(
                lang,
                "Removes X-Client-Data, X-Forwarded-For, Via, Forwarded, and cross-site X-Requested-With.",
                "Loại bỏ X-Client-Data, X-Forwarded-For, Via và X-Requested-With bên thứ ba."
            ),
            st.strip_tracking_headers,
            Message::ToggleStealthHeaders,
        ),
        (
            tr(lang, "Mask Browser Client Hints", "Ẩn Client Hints (Sec-CH-UA)"),
            tr(
                lang,
                "Strips Sec-CH-UA-* headers that leak OS architecture, platform version, and device model.",
                "Xóa các header Sec-CH-UA-* làm lộ hệ điều hành, phiên bản và thiết bị."
            ),
            st.mask_client_hints,
            Message::ToggleStealthClientHints,
        ),
        (
            tr(lang, "Block WebRTC IP Leak", "Chặn rò rỉ IP qua WebRTC"),
            tr(
                lang,
                "Injects a lightweight guard scriptlet to prevent websites from discovering your local IP via WebRTC.",
                "Tiêm scriptlet bảo vệ giúp ngăn website đọc IP nội bộ thông qua WebRTC."
            ),
            st.block_webrtc_leak,
            Message::ToggleStealthWebRtc,
        ),
        (
            tr(lang, "Cosmetic Element Hiding & 30+ Scriptlets", "Ẩn phần tử (Cosmetic) & 30+ Scriptlets"),
            tr(
                lang,
                "Injects EasyList/AdGuard CSS selectors and anti-adblock scriptlets (json-prune, aopr, set-constant) into HTML.",
                "Tiêm CSS ẩn khung quảng cáo và 30+ scriptlet chống anti-adblock (json-prune, aopr, set-constant) vào HTML."
            ),
            st.cosmetic_filtering,
            Message::ToggleStealthCosmetic,
        ),
        (
            tr(lang, "Procedural ExtendedCSS (:has-text, :upward)", "ExtendedCSS động (:has-text, :upward)"),
            tr(
                lang,
                "Runs a lightweight MutationObserver runtime to hide dynamic Sponsored posts on SPAs (YouTube, social feeds).",
                "Chạy bộ lọc DOM động nhẹ giúp ẩn bài tài trợ/quảng cáo tự sinh trên các trang SPA (YouTube, mạng xã hội)."
            ),
            st.extended_css,
            Message::ToggleStealthExtendedCss,
        ),
        (
            tr(lang, "Block Ping & Beacon Telemetry", "Chặn Ping & Beacon"),
            tr(
                lang,
                "Blocks background navigator.sendBeacon and ping reporting requests used by analytics.",
                "Chặn các yêu cầu gửi báo cáo nền navigator.sendBeacon và ping."
            ),
            st.block_beacons,
            Message::ToggleStealthBeacons,
        ),
    ];

    let mut grid = column![].spacing(12).width(Length::Fill);
    for pair in items.chunks(2) {
        let mut r = row![].spacing(12).width(Length::Fill);
        for &(title, desc, val, msg_fn) in pair {
            let card = container(
                row![
                    column![
                        text(title).size(14).color(t.fg),
                        text(desc).size(12).color(t.fg_muted),
                    ]
                    .spacing(4)
                    .width(Length::Fill),
                    toggler(val)
                        .size(22.0)
                        .style(theme::toggler_style(mode))
                        .on_toggle(msg_fn),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
            )
            .padding(16)
            .width(Length::FillPortion(1))
            .style(theme::card_style(mode));
            r = r.push(card);
        }
        grid = grid.push(r);
    }

    // Optional User-Agent Masking card
    let ua_card = container(
        column![
            row![
                column![
                    text(tr(lang, "Mask User-Agent Header (Optional)", "Giả lập User-Agent (Tùy chọn)"))
                        .size(14)
                        .color(t.fg),
                    text(tr(
                        lang,
                        "Replaces your real browser User-Agent with a standardized desktop fingerprint.",
                        "Thay thế User-Agent thật bằng chuỗi chuẩn hóa giảm nguy cơ bị nhận diện."
                    ))
                    .size(12)
                    .color(t.fg_muted),
                ]
                .spacing(4)
                .width(Length::Fill),
                toggler(st.mask_user_agent)
                    .size(22.0)
                    .style(theme::toggler_style(mode))
                    .on_toggle(Message::ToggleStealthUserAgent),
            ]
            .align_y(Alignment::Center),
            text_input("User-Agent", &st.custom_user_agent)
                .on_input(Message::CustomUaChanged)
                .padding(8)
                .style(theme::input_style(mode)),
        ]
        .spacing(10),
    )
    .padding(16)
    .width(Length::Fill)
    .style(theme::card_style(mode));

    // Self-Destructing First-Party Cookies TTL card (AdGuard Stealth Mode feature)
    let cookie_ttl_card = container(
        row![
            column![
                text(tr(lang, "Self-Destructing First-Party Cookies", "Tự hủy Cookie bên thứ nhất (TTL)"))
                    .size(14)
                    .color(t.fg),
                text(tr(
                    lang,
                    "Caps first-party Set-Cookie Max-Age so persistent tracking cookies expire automatically.",
                    "Giới hạn thời gian sống của cookie bên thứ nhất để tự động xóa dấu vết theo dõi lâu dài."
                ))
                .size(12)
                .color(t.fg_muted),
            ]
            .spacing(3)
            .width(Length::Fill),
            row![
                ttl_btn(tr(lang, "Off", "Tắt"), 0, st.cookie_ttl_minutes, mode),
                ttl_btn("30m", 30, st.cookie_ttl_minutes, mode),
                ttl_btn("1h", 60, st.cookie_ttl_minutes, mode),
                ttl_btn("24h", 1440, st.cookie_ttl_minutes, mode),
            ]
            .spacing(6),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .padding(16)
    .width(Length::Fill)
    .style(theme::card_style(mode));

    column![header, master_card, grid, cookie_ttl_card, ua_card]
        .spacing(16)
        .width(Length::Fill)
        .into()
}

fn ttl_btn<'a>(
    label: &'a str,
    mins: u32,
    current: u32,
    mode: reno_core::ThemeMode,
) -> Element<'a, Message> {
    iced::widget::button(text(label).size(12))
        .padding([6, 12])
        .style(theme::ghost_button_style(mode, current == mins))
        .on_press(Message::SetCookieTtl(mins))
        .into()
}
