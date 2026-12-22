use crate::i18n::tr;
use crate::state::{Message, RenoApp, TesterResourceChoice};
use crate::theme::{self, PaletteTokens};
use crate::views::page_header;
use iced::widget::{
    button, column, container, pick_list, row, rule, space, text, text_editor, text_input,
};
use iced::{Alignment, Element, Font, Length};
use reno_engine::NetworkDecision;

pub fn view(app: &RenoApp) -> Element<'_, Message> {
    let mode = app.config.ui.theme;
    let lang = app.config.ui.language;
    let t = PaletteTokens::for_mode(mode);

    let header = page_header(
        tr(lang, "User Rules, Allowlist & Rule Tester", "Luật tùy chỉnh, Ngoại lệ & Kiểm thử"),
        tr(
            lang,
            "Write custom EasyList/AdGuard/hosts rules, allowlist trusted sites, and test any URL against your active engine.",
            "Viết luật chuẩn EasyList/AdGuard/hosts, thêm trang tin cậy và kiểm thử ngay bất kỳ URL nào."
        ),
        t,
    );

    // 1. Interactive Rule Tester Card
    let mut tester_col = column![
        text(tr(lang, "Interactive Rule Tester", "Công cụ kiểm thử luật trực tiếp"))
            .size(16)
            .color(t.fg),
        row![
            text_input(
                "https://ads.doubleclick.net/banner.js?utm_source=test",
                &app.tester_url
            )
            .on_input(Message::TesterUrlChanged)
            .on_submit(Message::RunRuleTester)
            .padding(8)
            .width(Length::FillPortion(5))
            .style(theme::input_style(mode)),
            text_input(
                tr(lang, "Page domain (e.g. example.com)", "Tên miền trang nguồn"),
                &app.tester_page_host
            )
            .on_input(Message::TesterPageHostChanged)
            .on_submit(Message::RunRuleTester)
            .padding(8)
            .width(Length::FillPortion(2))
            .style(theme::input_style(mode)),
            pick_list(
                TesterResourceChoice::ALL,
                Some(app.tester_resource),
                Message::TesterResourceChanged
            )
            .padding(8),
            button(text(tr(lang, "Test URL", "Kiểm thử")).size(13))
                .padding([8, 16])
                .style(theme::accent_button_style(mode))
                .on_press(Message::RunRuleTester),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    ]
    .spacing(10);

    if let Some(report) = &app.tester_report {
        let (badge_label, badge_bg, badge_fg, rule_detail) = match &report.decision {
            NetworkDecision::Redirected {
                rule,
                resource_name,
            } => (
                "REDIRECT (SURROGATE)",
                t.warning_soft,
                t.warning,
                format!("{} -> {} ({})", rule.filter_list, resource_name, rule.raw),
            ),
            NetworkDecision::Blocked { rule } => (
                "BLOCKED",
                t.danger_soft,
                t.danger,
                format!("{} — {}", rule.filter_list, rule.raw),
            ),
            NetworkDecision::Allowed {
                exception: Some(exc),
            } => (
                "ALLOWED (EXCEPTION)",
                t.accent_soft,
                t.accent,
                format!("{} — {}", exc.filter_list, exc.raw),
            ),
            NetworkDecision::Allowed { exception: None } => (
                "ALLOWED",
                t.info_soft,
                t.info,
                tr(lang, "No blocking rule matched this request.", "Không có luật chặn nào khớp.").to_string(),
            ),
        };

        let mut res_col = column![
            row![
                container(text(badge_label).size(11).color(badge_fg))
                    .padding([4, 10])
                    .style(theme::pill_badge_style(badge_bg, badge_fg)),
                text(rule_detail).size(12).color(t.fg),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        ]
        .spacing(6);

        if let Some(cleaned) = &report.cleaned_url {
            res_col = res_col.push(
                text(format!(
                    "{} ({}): {}",
                    tr(lang, "Cleaned URL", "URL sau khi làm sạch"),
                    report.stripped_params.join(", "),
                    cleaned
                ))
                .size(12)
                .color(t.warning),
            );
        }

        if !report.response_directives.is_empty() {
            res_col = res_col.push(
                text(format!(
                    "Response modifiers: {} $csp • {} $replace • {} $responseheader",
                    report.response_directives.csp_policies.len(),
                    report.response_directives.replace_actions.len(),
                    report.response_directives.strip_headers.len()
                ))
                .size(12)
                .color(t.warning),
            );
        }

        if !report.cosmetic.is_empty() {
            res_col = res_col.push(
                text(format!(
                    "Cosmetic rules ready for document: {} CSS, {} ExtendedCSS procedural, {} style, {} scriptlets",
                    report.cosmetic.hide_selectors.len(),
                    report.cosmetic.procedural_selectors.len(),
                    report.cosmetic.css_injections.len(),
                    report.cosmetic.scriptlets.len()
                ))
                .size(12)
                .color(t.info),
            );
        }

        tester_col = tester_col.push(
            container(res_col)
                .padding(12)
                .width(Length::Fill)
                .style(theme::inset_panel_style(mode)),
        );
    }

    let tester_card = container(tester_col)
        .padding(18)
        .width(Length::Fill)
        .style(theme::card_style(mode));

    // 2. Two-column bottom: User Rules Editor (left) + Allowlist (right)
    let rules_card = container(
        column![
            row![
                column![
                    text(tr(lang, "Custom User Rules", "Luật người dùng tùy chỉnh"))
                        .size(16)
                        .color(t.fg),
                    text(tr(
                        lang,
                        "Supports ||domain^, @@exception, $third-party, $removeparam=, ##selector, and hosts syntax.",
                        "Hỗ trợ cú pháp ||domain^, @@ngoại lệ, $third-party, $removeparam=, ##selector và file hosts."
                    ))
                    .size(12)
                    .color(t.fg_muted),
                ]
                .spacing(2),
                space::horizontal(),
                button(text(tr(lang, "Save & Apply", "Lưu & Áp dụng")).size(13))
                    .padding([8, 16])
                    .style(theme::accent_button_style(mode))
                    .on_press(Message::SaveUserRules),
            ]
            .align_y(Alignment::Center),
            text_editor(&app.user_rules_editor)
                .font(Font::MONOSPACE)
                .height(Length::Fixed(310.0))
                .style(theme::editor_style(mode))
                .on_action(Message::UserRulesEdited),
        ]
        .spacing(12),
    )
    .padding(18)
    .width(Length::FillPortion(62))
    .style(theme::card_style(mode));

    let mut allow_list_col = column![
        text(tr(lang, "Allowlisted Domains", "Tên miền được bỏ qua (Allowlist)"))
            .size(16)
            .color(t.fg),
        text(tr(
            lang,
            "Filtering and Stealth Mode are paused completely on these websites.",
            "Tạm tắt hoàn toàn bộ lọc và chế độ ẩn danh trên các trang tin cậy này."
        ))
        .size(12)
        .color(t.fg_muted),
        row![
            text_input("example.com", &app.new_allow_domain)
                .on_input(Message::NewAllowDomainChanged)
                .on_submit(Message::AddAllowDomain)
                .padding(8)
                .width(Length::Fill)
                .style(theme::input_style(mode)),
            button(text(tr(lang, "Add", "Thêm")).size(12))
                .padding([8, 14])
                .style(theme::primary_button_style(mode))
                .on_press(Message::AddAllowDomain),
        ]
        .spacing(8),
        rule::horizontal(1).style(theme::divider_style(mode)),
    ]
    .spacing(10);

    if app.config.allowlist.is_empty() {
        allow_list_col = allow_list_col.push(
            text(tr(lang, "No allowlisted domains.", "Chưa có tên miền ngoại lệ."))
                .size(12)
                .color(t.fg_muted),
        );
    } else {
        for dom in &app.config.allowlist {
            let d_clone = dom.clone();
            allow_list_col = allow_list_col.push(
                container(
                    row![
                        text(dom.as_str()).size(13).color(t.fg),
                        space::horizontal(),
                        button(text(tr(lang, "Remove", "Xóa")).size(11))
                            .padding([4, 10])
                            .style(theme::danger_button_style(mode))
                            .on_press(Message::RemoveAllowDomain(d_clone)),
                    ]
                    .align_y(Alignment::Center),
                )
                .padding([8, 10])
                .width(Length::Fill)
                .style(theme::inset_panel_style(mode)),
            );
        }
    }

    let allow_card = container(allow_list_col)
        .padding(18)
        .width(Length::FillPortion(38))
        .style(theme::card_style(mode));

    column![
        header,
        tester_card,
        row![rules_card, allow_card].spacing(14).width(Length::Fill),
    ]
    .spacing(16)
    .width(Length::Fill)
    .into()
}
