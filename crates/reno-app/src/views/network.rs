use crate::i18n::tr;
use crate::icons;
use crate::state::{DnsUpstreamChoice, Message, RenoApp};
use crate::theme::{self, PaletteTokens};
use crate::views::page_header;
use iced::widget::{
    button, column, container, pick_list, row, rule, space, text, text_input, toggler,
};
use iced::{Alignment, Element, Length};
use reno_core::{AppFilterMode, DnsBlockMode};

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
                    text(tr(lang, "HTTPS Deep Filtering (MITM + Brotli/Zstd + Cosmetic)", "Lọc sâu HTTPS (MITM + Brotli/Zstd + Cosmetic)"))
                        .size(14)
                        .color(t.fg),
                    text(tr(
                        lang,
                        "Inspects HTTPS paths, serves $redirect surrogates, applies $csp/$replace, Stealth Mode, and injects CSS/scriptlets.",
                        "Quét sâu HTTPS, trả surrogate $redirect, chạy $csp/$replace, Stealth Mode và tiêm CSS/scriptlet (hỗ trợ gzip/br/zstd)."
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
            row![
                column![
                    text(tr(lang, "HTTP/2 Support (ALPN h2)", "Hỗ trợ HTTP/2 (ALPN h2)"))
                        .size(14)
                        .color(t.fg),
                    text(tr(
                        lang,
                        "Negotiates HTTP/2 on both browser-facing MITM and upstream connections for maximum speed.",
                        "Đàm phán HTTP/2 trên cả kết nối trình duyệt và máy chủ đích để tăng tốc tải trang."
                    ))
                    .size(12)
                    .color(t.fg_muted),
                ]
                .spacing(3)
                .width(Length::Fill),
                toggler(app.config.proxy.http2_enabled)
                    .size(22.0)
                    .style(theme::toggler_style(mode))
                    .on_toggle(Message::ToggleHttp2),
            ]
            .align_y(Alignment::Center),
            row![
                column![
                    text(tr(lang, "Auto-Learn Cert-Pinning Bypass", "Tự nhận diện ứng dụng Cert-Pinning"))
                        .size(14)
                        .color(t.fg),
                    text(tr(
                        lang,
                        "Automatically bypasses TLS inspection for apps that reject custom CAs (banking, Discord, Steam, etc.) on retry.",
                        "Tự động bỏ qua giải mã TLS khi ứng dụng từ chối CA riêng (ngân hàng, Discord, Steam...) để không làm lỗi app."
                    ))
                    .size(12)
                    .color(t.fg_muted),
                ]
                .spacing(3)
                .width(Length::Fill),
                toggler(app.config.proxy.auto_pinning_bypass)
                    .size(22.0)
                    .style(theme::toggler_style(mode))
                    .on_toggle(Message::ToggleAutoPinningBypass),
            ]
            .align_y(Alignment::Center),
            row![
                column![
                    text(tr(lang, "HTTP/3 (QUIC) Alt-Svc Downgrade", "Hạ cấp HTTP/3 (QUIC) qua Alt-Svc"))
                        .size(14)
                        .color(t.fg),
                    text(tr(
                        lang,
                        "Strips Alt-Svc h3/quic headers so browsers stay on HTTP/2 through RenoAdblock instead of bypassing via UDP/443.",
                        "Gỡ header Alt-Svc h3/quic để trình duyệt ở lại HTTP/2 qua RenoAdblock thay vì lọt qua UDP/443."
                    ))
                    .size(12)
                    .color(t.fg_muted),
                ]
                .spacing(3)
                .width(Length::Fill),
                toggler(app.config.proxy.strip_alt_svc_http3)
                    .size(22.0)
                    .style(theme::toggler_style(mode))
                    .on_toggle(Message::ToggleStripAltSvcHttp3),
            ]
            .align_y(Alignment::Center),
            row![
                column![
                    text(tr(lang, "OS Firewall QUIC Block (UDP/443)", "Tường lửa OS chặn QUIC (UDP/443)"))
                        .size(14)
                        .color(t.fg),
                    text(tr(
                        lang,
                        "Optional nftables/Windows Firewall rule to drop outbound UDP/443 QUIC bypasses.",
                        "Tùy chọn luật tường lửa nftables/Windows Firewall chặn hẳn gói UDP/443 vượt proxy."
                    ))
                    .size(12)
                    .color(t.fg_muted),
                ]
                .spacing(3)
                .width(Length::Fill),
                toggler(app.config.proxy.block_quic_udp_443)
                    .size(22.0)
                    .style(theme::toggler_style(mode))
                    .on_toggle(Message::ToggleQuicFirewallBlock),
            ]
            .align_y(Alignment::Center),
            container(
                column![
                    text(tr(lang, "CLI / Shell Proxy Snippet & PAC URL", "Lệnh Proxy Terminal & Địa chỉ PAC"))
                        .size(11)
                        .color(t.fg_muted),
                    text(snippet).size(12).color(t.info),
                    text(format!(
                        "PAC: http://{}:{}/proxy.pac  |  Status: http://{}:{}/__reno_status",
                        app.config.proxy.bind_addr,
                        app.config.proxy.port,
                        app.config.proxy.bind_addr,
                        app.config.proxy.port
                    ))
                    .size(11)
                    .color(t.fg_muted),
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
    let current_ca = app.service.ca();
    let cert_path_display = current_ca.cert_pem_path().display().to_string();
    let is_p384 = current_ca.is_p384();
    let ca_curve_label = current_ca.curve().label();
    let mut ca_actions = row![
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
    .align_y(Alignment::Center);

    if !is_p384 {
        ca_actions = row![
            button(text(tr(lang, "Upgrade CA to P-384", "Nâng cấp CA lên P-384")).size(13))
                .padding([8, 14])
                .style(theme::primary_button_style(mode))
                .on_press(Message::UpgradeCaToP384),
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
        .align_y(Alignment::Center);
    }

    let mut ca_col = column![
        row![
            column![
                row![
                    text(format!(
                        "{} ({ca_curve_label})",
                        tr(lang, "Local Root CA Certificate", "Chứng chỉ Root CA cục bộ")
                    ))
                    .size(16)
                    .color(t.fg),
                    container(
                        text(if app.ca_trusted {
                            tr(lang, "TRUSTED", "ĐÃ TIN CẬY")
                        } else {
                            tr(lang, "NOT INSTALLED", "CHƯA CÀI")
                        })
                        .size(11)
                        .color(if app.ca_trusted { t.accent } else { t.warning })
                    )
                    .padding([2, 8])
                    .style(theme::pill_badge_style(
                        if app.ca_trusted { t.accent_soft } else { t.warning_soft },
                        if app.ca_trusted { t.accent } else { t.warning }
                    )),
                    container(
                        text(if is_p384 {
                            "P-384 • 2027+ READY"
                        } else {
                            "LEGACY P-256"
                        })
                        .size(11)
                        .color(if is_p384 { t.info } else { t.danger })
                    )
                    .padding([2, 8])
                    .style(theme::pill_badge_style(
                        if is_p384 { t.info_soft } else { t.danger_soft },
                        if is_p384 { t.info } else { t.danger }
                    )),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
                text(tr(
                    lang,
                    "Generated uniquely on your machine with ECDSA P-384 (SHA-384) & 45-day short-lived leaf certificates. Auto-installs into OS, Chrome/Brave NSS, and Firefox.",
                    "Tạo duy nhất trên máy bạn bằng ECDSA P-384 (SHA-384) & chứng chỉ lá 45 ngày chuẩn 2027+. Tự cài vào OS, Chrome/Brave NSS và Firefox."
                ))
                .size(12)
                .color(t.fg_muted),
            ]
            .spacing(3)
            .width(Length::Fill),
            ca_actions,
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

    if !app.auto_bypassed_domains.is_empty() {
        bypass_col = bypass_col.push(rule::horizontal(1).style(theme::divider_style(mode)));
        bypass_col = bypass_col.push(
            row![
                text(format!(
                    "{} ({})",
                    tr(lang, "Auto-Learned Cert-Pinned Hosts", "Tên miền Cert-Pinning tự nhận diện"),
                    app.auto_bypassed_domains.len()
                ))
                .size(12)
                .color(t.warning),
                space::horizontal(),
                button(text(tr(lang, "Clear", "Xóa")).size(11))
                    .padding([3, 8])
                    .style(theme::ghost_button_style(mode, false))
                    .on_press(Message::ClearAutoBypassed),
            ]
            .align_y(Alignment::Center),
        );
        for dom in app.auto_bypassed_domains.iter().take(6) {
            bypass_col = bypass_col.push(text(format!("• {dom}")).size(11).color(t.fg_muted));
        }
    }

    let bypass_card = container(bypass_col)
        .padding(18)
        .width(Length::FillPortion(48))
        .style(theme::card_style(mode));

    // 4. Per-App Filtering Policy Card (AdGuard-style per-application filtering)
    let active_apps = match app.config.proxy.app_filter_mode {
        AppFilterMode::AllExceptBypassed => &app.config.proxy.app_bypass_list,
        AppFilterMode::OnlyIncluded => &app.config.proxy.app_include_list,
    };
    let mut app_col = column![
        row![
            column![
                text(tr(lang, "Per-App Filtering Policy", "Lọc theo từng ứng dụng (Per-App)"))
                    .size(16)
                    .color(t.fg),
                text(tr(
                    lang,
                    "Identifies local process names automatically without kernel drivers. Exclude banking/dev/gaming apps or restrict filtering to browsers only.",
                    "Tự nhận diện tên ứng dụng cục bộ không cần kernel driver. Bỏ qua app ngân hàng/game/IDE hoặc chỉ lọc riêng trình duyệt."
                ))
                .size(12)
                .color(t.fg_muted),
            ]
            .spacing(3)
            .width(Length::Fill),
            button(text(tr(lang, "All Except Bypassed", "Lọc hết (trừ danh sách)")).size(12))
                .padding([6, 12])
                .style(theme::ghost_button_style(
                    mode,
                    app.config.proxy.app_filter_mode == AppFilterMode::AllExceptBypassed
                ))
                .on_press(Message::SetAppFilterMode(AppFilterMode::AllExceptBypassed)),
            button(text(tr(lang, "Only Selected Apps", "Chỉ lọc app đã chọn")).size(12))
                .padding([6, 12])
                .style(theme::ghost_button_style(
                    mode,
                    app.config.proxy.app_filter_mode == AppFilterMode::OnlyIncluded
                ))
                .on_press(Message::SetAppFilterMode(AppFilterMode::OnlyIncluded)),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
        row![
            text_input(
                match app.config.proxy.app_filter_mode {
                    AppFilterMode::AllExceptBypassed => tr(
                        lang,
                        "App name to bypass (e.g. steam, discord, code, git)...",
                        "Tên app bỏ qua lọc (vd: steam, discord, code, git)..."
                    ),
                    AppFilterMode::OnlyIncluded => tr(
                        lang,
                        "Browser/app to filter (e.g. firefox, chrome, brave)...",
                        "Tên trình duyệt/app cần lọc (vd: firefox, chrome, brave)..."
                    ),
                },
                &app.new_app_entry
            )
            .on_input(Message::NewAppEntryChanged)
            .on_submit(Message::AddAppEntry)
            .padding(8)
            .width(Length::Fill)
            .style(theme::input_style(mode)),
            button(text(tr(lang, "Add App", "Thêm app")).size(12))
                .padding([8, 14])
                .style(theme::primary_button_style(mode))
                .on_press(Message::AddAppEntry),
        ]
        .spacing(8),
    ]
    .spacing(10);

    if active_apps.is_empty() {
        app_col = app_col.push(
            text(tr(
                lang,
                "No apps in list yet. All local apps connecting to the proxy are filtered.",
                "Danh sách đang trống. Mọi ứng dụng đi qua proxy đều được lọc."
            ))
            .size(12)
            .color(t.fg_muted),
        );
    } else {
        for app_name in active_apps.iter().take(16) {
            let clone_name = app_name.clone();
            app_col = app_col.push(
                container(
                    row![
                        text(app_name.as_str()).size(12).color(t.fg),
                        space::horizontal(),
                        button(text(tr(lang, "Remove", "Xóa")).size(11))
                            .padding([3, 8])
                            .style(theme::danger_button_style(mode))
                            .on_press(Message::RemoveAppEntry(clone_name)),
                    ]
                    .align_y(Alignment::Center),
                )
                .padding([6, 10])
                .width(Length::Fill)
                .style(theme::inset_panel_style(mode)),
            );
        }
    }

    if let Some(ref note) = app.quic_firewall_note {
        app_col = app_col.push(
            container(text(note.as_str()).size(11).color(t.fg_muted))
                .padding(10)
                .width(Length::Fill)
                .style(theme::inset_panel_style(mode)),
        );
    }

    let app_filter_card = container(app_col)
        .padding(18)
        .width(Length::Fill)
        .style(theme::card_style(mode));

    column![
        header,
        proxy_card,
        ca_card,
        row![dns_card, bypass_card].spacing(14).width(Length::Fill),
        app_filter_card,
    ]
    .spacing(16)
    .width(Length::Fill)
    .into()
}
