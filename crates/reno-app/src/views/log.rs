use crate::i18n::tr;
use crate::state::{Message, RenoApp};
use crate::theme::{self, PaletteTokens};
use crate::views::page_header;
use iced::widget::{button, column, container, row, rule, space, text, text_input};
use iced::{Alignment, Element, Length};
use reno_core::{FilterAction, LogFilter};

pub fn view(app: &RenoApp) -> Element<'_, Message> {
    let mode = app.config.ui.theme;
    let lang = app.config.ui.language;
    let t = PaletteTokens::for_mode(mode);

    let header = row![
        page_header(
            tr(lang, "Filtering Log", "Nhật ký lọc trực tiếp"),
            tr(
                lang,
                "Inspect every intercepted HTTP, HTTPS, and DNS request in real time. Block or allow any domain in one click.",
                "Theo dõi mọi yêu cầu HTTP, HTTPS và DNS theo thời gian thực. Chặn hoặc cho phép tên miền chỉ bằng một lần bấm."
            ),
            t
        ),
        space::horizontal(),
        button(
            text(if app.log_paused {
                tr(lang, "Resume Stream", "Tiếp tục")
            } else {
                tr(lang, "Pause Stream", "Tạm dừng")
            })
            .size(12)
        )
        .padding([8, 12])
        .style(theme::ghost_button_style(mode, app.log_paused))
        .on_press(Message::ToggleLogPause),
        button(text(tr(lang, "Clear", "Xóa nhật ký")).size(12))
            .padding([8, 12])
            .style(theme::danger_button_style(mode))
            .on_press(Message::ClearLog),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let filter_pills = row![
        pill_btn(tr(lang, "All", "Tất cả"), LogFilter::All, app.log_filter, mode),
        pill_btn(
            tr(lang, "Blocked", "Đã chặn"),
            LogFilter::BlockedOnly,
            app.log_filter,
            mode
        ),
        pill_btn(
            tr(lang, "Privacy / Cosmetic", "Riêng tư / Cosmetic"),
            LogFilter::PrivacyModified,
            app.log_filter,
            mode
        ),
        pill_btn(
            tr(lang, "Allowed", "Cho phép"),
            LogFilter::AllowedOnly,
            app.log_filter,
            mode
        ),
        space::horizontal(),
        text_input(
            tr(lang, "Filter by host, URL, or rule...", "Lọc theo tên miền, URL hoặc luật..."),
            &app.log_search
        )
        .on_input(Message::LogSearchChanged)
        .padding(8)
        .width(Length::Fixed(280.0))
        .style(theme::input_style(mode)),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let mut rows_col = column![
        row![
            text(tr(lang, "TIME", "GIỜ")).size(11).color(t.fg_muted).width(Length::Fixed(64.0)),
            text(tr(lang, "STATUS", "TRẠNG THÁI")).size(11).color(t.fg_muted).width(Length::Fixed(92.0)),
            text(tr(lang, "PROTO", "GIAO THỨC")).size(11).color(t.fg_muted).width(Length::Fixed(64.0)),
            text(tr(lang, "HOST / REQUEST", "TÊN MIỀN / YÊU CẦU")).size(11).color(t.fg_muted).width(Length::FillPortion(5)),
            text(tr(lang, "RULE / DETAILS", "LUẬT / CHI TIẾT")).size(11).color(t.fg_muted).width(Length::FillPortion(3)),
            text(tr(lang, "ACTION", "THAO TÁC")).size(11).color(t.fg_muted).width(Length::Fixed(160.0)),
        ]
        .spacing(10),
        rule::horizontal(1).style(theme::divider_style(mode)),
    ]
    .spacing(8);

    if app.log_entries.is_empty() {
        rows_col = rows_col.push(
            container(
                text(tr(
                    lang,
                    "No requests captured yet. Browse with proxy enabled or test a rule to inspect live traffic.",
                    "Chưa có lưu lượng nào. Hãy duyệt web qua proxy hoặc chạy kiểm thử để xem nhật ký trực tiếp."
                ))
                .size(13)
                .color(t.fg_muted),
            )
            .padding(20)
            .width(Length::Fill),
        );
    } else {
        for entry in app.log_entries.iter().take(80) {
            let (badge_bg, badge_fg) = match entry.action {
                FilterAction::Blocked | FilterAction::DnsBlocked => (t.danger_soft, t.danger),
                FilterAction::Redirected => (t.warning_soft, t.warning),
                FilterAction::Modified | FilterAction::CspInjected => (t.warning_soft, t.warning),
                FilterAction::CosmeticInjected
                | FilterAction::BodyReplaced
                | FilterAction::HtmlFiltered => (t.info_soft, t.info),
                FilterAction::PinningBypassed | FilterAction::AppBypassed => {
                    (t.warning_soft, t.warning)
                }
                FilterAction::Allowed | FilterAction::DnsAllowed | FilterAction::Bypassed => {
                    (t.accent_soft, t.accent)
                }
            };

            let detail_text = if let Some(rule) = &entry.matched_rule {
                let list = entry.filter_list.as_deref().unwrap_or("");
                if list.is_empty() {
                    truncate_str(rule, 42)
                } else {
                    truncate_str(&format!("{list}: {rule}"), 44)
                }
            } else if !entry.stealth_actions.is_empty() {
                truncate_str(&entry.stealth_actions.join(", "), 42)
            } else {
                entry.resource_type.clone()
            };

            let host_block = entry.host.clone();
            let host_allow = entry.host.clone();
            let host_title = match &entry.app_name {
                Some(app_n) if !app_n.is_empty() => {
                    format!("[{app_n}] {}", truncate_str(&entry.host, 38))
                }
                _ => truncate_str(&entry.host, 48),
            };

            let mut action_row = row![
                button(text(tr(lang, "Block", "Chặn")).size(11))
                    .padding([4, 7])
                    .style(theme::danger_button_style(mode))
                    .on_press(Message::QuickBlockDomain(host_block)),
                button(text(tr(lang, "Allow", "Cho")).size(11))
                    .padding([4, 7])
                    .style(theme::ghost_button_style(mode, false))
                    .on_press(Message::QuickAllowDomain(host_allow)),
            ]
            .spacing(4);

            if let Some(app_n) = &entry.app_name
                && !app_n.is_empty()
            {
                action_row = action_row.push(
                    button(text(tr(lang, "App", "App")).size(10))
                        .padding([4, 6])
                        .style(theme::ghost_button_style(mode, false))
                        .on_press(Message::QuickBypassApp(app_n.clone())),
                );
            }

            let r = row![
                text(entry.timestamp.format("%H:%M:%S").to_string())
                    .size(12)
                    .color(t.fg_muted)
                    .width(Length::Fixed(64.0)),
                container(text(entry.action.badge()).size(10).color(badge_fg))
                    .padding([3, 7])
                    .width(Length::Fixed(92.0))
                    .style(theme::pill_badge_style(badge_bg, badge_fg)),
                text(format!("{} {}", entry.protocol.label(), entry.method))
                    .size(11)
                    .color(t.fg_muted)
                    .width(Length::Fixed(64.0)),
                column![
                    text(host_title).size(12).color(t.fg),
                    text(truncate_str(&entry.url, 64)).size(11).color(t.fg_muted),
                ]
                .spacing(1)
                .width(Length::FillPortion(5)),
                text(detail_text)
                    .size(11)
                    .color(t.fg_muted)
                    .width(Length::FillPortion(3)),
                action_row.width(Length::Fixed(160.0)),
            ]
            .spacing(10)
            .align_y(Alignment::Center);

            rows_col = rows_col.push(r);
            rows_col = rows_col.push(rule::horizontal(1).style(theme::divider_style(mode)));
        }
    }

    let table_card = container(rows_col)
        .padding(16)
        .width(Length::Fill)
        .style(theme::card_style(mode));

    column![header, filter_pills, table_card]
        .spacing(16)
        .width(Length::Fill)
        .into()
}

fn pill_btn<'a>(
    label: &'a str,
    target: LogFilter,
    current: LogFilter,
    mode: reno_core::ThemeMode,
) -> Element<'a, Message> {
    button(text(label).size(12))
        .padding([6, 12])
        .style(theme::ghost_button_style(mode, current == target))
        .on_press(Message::LogFilterChanged(target))
        .into()
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}
