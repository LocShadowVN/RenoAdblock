use crate::i18n::tr;
use crate::icons;
use crate::state::{DnsUpstreamChoice, Message, RenoApp};
use crate::theme::{self, PaletteTokens};
use crate::views::page_header;
use iced::widget::{
    button, column, container, pick_list, row, rule, space, text, text_input, toggler,
};
use iced::{Alignment, Element, Length};
use reno_core::DnsBlockMode;

pub fn view(app: &RenoApp) -> Element<'_, Message> {
    let mode = app.config.ui.theme;
    let lang = app.config.ui.language;
    let t = PaletteTokens::for_mode(mode);

    let header = page_header(
        tr(lang, "DNS Blocker & HTTPS Filtering", "Chặn DNS & Lọc sâu HTTPS"),
        tr(
            lang,
            "Configure local HTTP/HTTPS MITM proxy, trust your per-device Root CA, and run encrypted DoH DNS filtering.",
            "Cấu hình proxy HTTP/HTTPS cục bộ, cài đặt chứng chỉ Root CA riêng của máy và bật lọc DNS mã hóa DoH."
        ),
        t,
    );

    // 1. Proxy & HTTPS Filtering Card
    let snippet = reno_platform::proxy_env_snippet(
        &app.config.proxy.bind_addr,
        app.config.proxy.port,
    );

    let proxy_card = container(
        column![
            row![
                icons::icon(icons::LOCK, 20.0, t.accent),
                text(tr(lang, "Local HTTP/HTTPS Filtering Proxy", "Proxy lọc HTTP/HTTPS cục bộ"))
                    .size(16)
                    .color(t.fg),
                space::horizontal(),
                container(
                    text(if app.service_status.proxy_running {
                        "RUNNING"
                    } else {
                        "STOPPED"
                    })
                    .size(11)
                    .color(if app.service_status.proxy_running {
                        t.accent
                    } else {
                        t.danger
                    })
                )
                .padding([3, 8])
                .style(theme::pill_badge_style(
                    if app.service_status.proxy_running {
                        t.accent_soft
                    } else {
                        t.danger_soft
                    },
                    if app.service_status.proxy_running {
                        t.accent
                    } else {
                        t.danger
                    }
                )),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            row![
                column![
                    text(tr(lang, "Proxy Port", "Cổng Proxy")).size(12).color(t.fg_muted),
                    text_input("8888", &app.proxy_port_input)
                        .on_input(Message::ProxyPortChanged)
                        .padding(8)
                        .width(Length::Fixed(120.0))
                        .style(theme::input_style(mode)),
                ]
                .spacing(4),
                column![
                    text(tr(lang, "DNS Port", "Cổng DNS")).size(12).color(t.fg_muted),
                    text_input("5353", &app.dns_port_input)
                        .on_input(Message::DnsPortChanged)
                        .padding(8)
                        .width(Length::Fixed(120.0))
                        .style(theme::input_style(mode)),
                ]
                .spacing(4),
                space::horizontal(),
                button(text(tr(lang, "Apply & Restart Listeners", "Áp dụng & Khởi động lại")).size(13))
                    .padding([9, 16])
                    .style(theme::primary_button_style(mode))
                    .on_press(Message::ApplyNetworkSettings),
            ]
            .spacing(12)
            .align_y(Alignment::End),
            rule::horizontal(1).style(theme::divider_style(mode)),
            row![
                column![
                    text(tr(lang, "HTTPS Deep Filtering (MITM + Cosmetic Injection)", "Lọc sâu HTTPS (MITM + Ẩn phần tử Cosmetic)"))
                        .size(14)
                        .color(t.fg),
                    text(tr(
                        lang,
                        "Inspects HTTPS paths, strips $removeparam trackers, applies Stealth Mode, and injects CSS/scriptlets. Requires trusting the local Root CA below.",
                        "Quét sâu đường dẫn HTTPS, xóa tham số theo dõi, bật Stealth Mode và tiêm CSS/scriptlet. Cần tin cậy Root CA bên dưới."
                    ))
                    .size(12)
                    .color(t.fg_muted),
                ]
                .spacing(3)
                .width(Length::Fill),
                toggler(app.config.proxy.https_filtering)
                    .size(22.0)
                    .style(theme::toggler_style(mode))
                    .on_toggle(Message::ToggleHttpsFiltering),
            ]
            .align_y(Alignment::Center),
            container(
                column![
                    text(tr(lang, "CLI / Shell Proxy Snippet", "Lệnh thiết lập Proxy cho Terminal"))
                        .size(11)
                        .color(t.fg_muted),
                    text(snippet).size(12).color(t.info),
                ]
                .spacing(4),
            )
            .padding(10)
            .width(Length::Fill)
            .style(theme::inset_panel_style(mode)),
        ]
        .spacing(14),
    )
    .padding(18)
    .width(Length::Fill)
    .style(theme::card_style(mode));

    // 2. Root CA Certificate Trust Card
    let cert_path_display = app.service.ca().cert_pem_path().display().to_string();
    let mut ca_col = column![
        row![
            column![
                text(tr(lang, "Local Root CA Certificate (ECDSA P-256)", "Chứng chỉ Root CA cục bộ (ECDSA P-256)"))
                    .size(16)
                    .color(t.fg),
                text(tr(
                    lang,
                    "Generated uniquely on your machine and never leaves this device. Install once for seamless HTTPS filtering.",
                    "Được tạo duy nhất trên máy của bạn và không bao giờ gửi ra ngoài. Cài một lần để lọc HTTPS mượt mà."
                ))
                .size(12)
                .color(t.fg_muted),
            ]
            .spacing(3)
            .width(Length::Fill),
            button(text(tr(lang, "Install Root CA", "Cài chứng chỉ CA")).size(13))
                .padding([8, 14])
                .style(theme::accent_button_style(mode))
                .on_press(Message::InstallRootCa),
            button(text(tr(lang, "Open Cert Folder", "Mở thư mục")).size(13))
                .padding([8, 14])
                .style(theme::ghost_button_style(mode, false))
                .on_press(Message::OpenCertFolder),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
        container(
            column![
                text(format!("SHA-256: {}", app.ca_fingerprint))
                    .size(11)
                    .color(t.fg),
                text(format!("PEM: {cert_path_display}"))
                    .size(11)
                    .color(t.fg_muted),
            ]
            .spacing(4),
        )
        .padding(10)
        .width(Length::Fill)
        .style(theme::inset_panel_style(mode)),
    ]
    .spacing(12);

    if let Some(rep) = &app.ca_install_report {
        ca_col = ca_col.push(
            container(
                column![
                    text(rep.summary.as_str()).size(12).color(t.fg),
                    text(rep.manual_steps.as_str()).size(11).color(t.fg_muted),
                ]
                .spacing(6),
            )
            .padding(12)
            .width(Length::Fill)
            .style(theme::inset_panel_style(mode)),
        );
    }

    let ca_card = container(ca_col)
        .padding(18)
        .width(Length::Fill)
        .style(theme::card_style(mode));

    // 3. Local DNS Blocker Card + HTTPS Bypass Domains Card (2 columns)
    let dns_card = container(
        column![
            row![
                icons::icon(icons::GLOBE, 20.0, t.info),
                text(tr(lang, "Local DNS Blocker & DoH", "Bộ chặn DNS & DoH cục bộ"))
                    .size(16)
                    .color(t.fg),
                space::horizontal(),
                toggler(app.config.dns.enabled)
                    .size(22.0)
                    .style(theme::toggler_style(mode))
                    .on_toggle(Message::ToggleDnsEnabled),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            row![
                text(tr(lang, "Encrypted Upstream:", "Máy chủ DNS mã hóa:")).size(13).color(t.fg_muted),
                space::horizontal(),
                pick_list(
                    DnsUpstreamChoice::ALL,
                    Some(DnsUpstreamChoice::from_upstream(&app.config.dns.upstream)),
                    Message::SelectDnsUpstream
                )
                .padding(7),
            ]
            .align_y(Alignment::Center),
            row![
                text(tr(lang, "Block Response Mode:", "Chế độ trả về khi chặn:")).size(13).color(t.fg_muted),
                space::horizontal(),
                button(text("0.0.0.0 / ::").size(12))
                    .padding([6, 12])
                    .style(theme::ghost_button_style(
                        mode,
                        app.config.dns.block_mode == DnsBlockMode::ZeroIp
                    ))
                    .on_press(Message::SetDnsBlockMode(DnsBlockMode::ZeroIp)),
                button(text("NXDOMAIN").size(12))
                    .padding([6, 12])
                    .style(theme::ghost_button_style(
                        mode,
                        app.config.dns.block_mode == DnsBlockMode::NxDomain
                    ))
                    .on_press(Message::SetDnsBlockMode(DnsBlockMode::NxDomain)),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
            row![
                column![
                    text(tr(lang, "CNAME Cloaking Defense", "Chống ngụy trang CNAME (CNAME Cloaking)"))
                        .size(13)
                        .color(t.fg),
                    text(tr(
                        lang,
                        "Inspects upstream CNAME chains and blocks first-party aliases pointing to trackers.",
                        "Kiểm tra chuỗi CNAME và chặn các tên miền phụ trỏ ngầm sang máy chủ theo dõi."
                    ))
                    .size(11)
                    .color(t.fg_muted),
                ]
                .spacing(2)
                .width(Length::Fill),
                toggler(app.config.dns.block_cname_cloaking)
                    .size(22.0)
                    .style(theme::toggler_style(mode))
                    .on_toggle(Message::ToggleDnsCname),
            ]
            .align_y(Alignment::Center),
            rule::horizontal(1).style(theme::divider_style(mode)),
            row![
                text(format!(
                    "{}: {} {}",
                    tr(lang, "DNS Cache", "Bộ nhớ đệm DNS"),
                    app.service.dns_cache_len(),
                    tr(lang, "entries", "mục")
                ))
                .size(12)
                .color(t.fg_muted),
                space::horizontal(),
                button(text(tr(lang, "Flush Cache", "Xóa Cache")).size(12))
                    .padding([6, 12])
                    .style(theme::ghost_button_style(mode, false))
                    .on_press(Message::FlushDnsCache),
            ]
            .align_y(Alignment::Center),
        ]
        .spacing(12),
    )
    .padding(18)
    .width(Length::FillPortion(52))
    .style(theme::card_style(mode));

    let mut bypass_col = column![
        text(tr(lang, "HTTPS Bypass Domains (Pinning / Banking)", "Tên miền bỏ qua giải mã HTTPS"))
            .size(16)
            .color(t.fg),
        text(tr(
            lang,
            "Traffic to these domains tunnels directly without TLS inspection.",
            "Lưu lượng đến các tên miền này sẽ đi thẳng mà không giải mã TLS."
        ))
        .size(12)
        .color(t.fg_muted),
        row![
            text_input("bank.example.com", &app.new_bypass_domain)
                .on_input(Message::NewBypassDomainChanged)
                .on_submit(Message::AddBypassDomain)
                .padding(8)
                .width(Length::Fill)
                .style(theme::input_style(mode)),
            button(text(tr(lang, "Add", "Thêm")).size(12))
                .padding([8, 12])
                .style(theme::primary_button_style(mode))
                .on_press(Message::AddBypassDomain),
        ]
        .spacing(8),
    ]
    .spacing(10);

    for dom in app.config.proxy.https_bypass_domains.iter().take(12) {
        let d_clone = dom.clone();
        bypass_col = bypass_col.push(
            container(
                row![
                    text(dom.as_str()).size(12).color(t.fg),
                    space::horizontal(),
                    button(text(tr(lang, "Remove", "Xóa")).size(11))
                        .padding([3, 8])
                        .style(theme::danger_button_style(mode))
                        .on_press(Message::RemoveBypassDomain(d_clone)),
                ]
                .align_y(Alignment::Center),
            )
            .padding([6, 10])
            .width(Length::Fill)
            .style(theme::inset_panel_style(mode)),
        );
    }

    let bypass_card = container(bypass_col)
        .padding(18)
        .width(Length::FillPortion(48))
        .style(theme::card_style(mode));

    column![
        header,
        proxy_card,
        ca_card,
        row![dns_card, bypass_card].spacing(14).width(Length::Fill),
    ]
    .spacing(16)
    .width(Length::Fill)
    .into()
}
