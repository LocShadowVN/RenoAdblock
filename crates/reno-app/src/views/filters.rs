use crate::i18n::{format_count, tr};
use crate::icons;
use crate::state::{FilterCategoryTab, Message, RenoApp};
use crate::theme::{self, PaletteTokens};
use crate::views::page_header;
use iced::widget::{button, column, container, row, space, text, text_input, toggler};
use iced::{Alignment, Element, Length};
use reno_core::FilterCategory;

pub fn view(app: &RenoApp) -> Element<'_, Message> {
    let mode = app.config.ui.theme;
    let lang = app.config.ui.language;
    let t = PaletteTokens::for_mode(mode);

    let header = row![
        page_header(
            tr(lang, "Filter Lists", "Danh sách bộ lọc"),
            tr(
                lang,
                "Subscribe to EasyList, EasyPrivacy, AdGuard, Peter Lowe, OISD, or any custom URL/file.",
                "Bật EasyList, EasyPrivacy, AdGuard, Peter Lowe, OISD, ABPVN hoặc thêm URL/tệp bộ lọc tùy chỉnh."
            ),
            t
        ),
        space::horizontal(),
        button(
            row![
                icons::icon(icons::REFRESH, 15.0, t.on_accent),
                text(if app.updating_filters {
                    tr(lang, "Updating...", "Đang tải...")
                } else {
                    tr(lang, "Update All Enabled", "Cập nhật tất cả")
                })
                .size(13),
            ]
            .spacing(8)
            .align_y(Alignment::Center)
        )
        .padding([10, 16])
        .style(theme::accent_button_style(mode))
        .on_press_maybe((!app.updating_filters).then_some(Message::UpdateAllFilters)),
    ]
    .align_y(Alignment::Center);

    // Category tabs + search bar
    let tabs = [
        (FilterCategoryTab::All, tr(lang, "All", "Tất cả")),
        (FilterCategoryTab::Ads, tr(lang, "Ads", "Quảng cáo")),
        (FilterCategoryTab::Privacy, tr(lang, "Privacy", "Riêng tư")),
        (FilterCategoryTab::Annoyances, tr(lang, "Annoyances", "Phiền toái")),
        (FilterCategoryTab::Security, tr(lang, "Security", "Bảo mật")),
        (FilterCategoryTab::Regional, tr(lang, "Regional", "Khu vực")),
        (FilterCategoryTab::Custom, tr(lang, "Custom", "Tùy chỉnh")),
    ];

    let mut tab_row = row![].spacing(6).align_y(Alignment::Center);
    for (cat, label) in tabs {
        let active = app.filter_category == cat;
        tab_row = tab_row.push(
            button(text(label).size(12))
                .padding([6, 12])
                .style(theme::ghost_button_style(mode, active))
                .on_press(Message::SelectFilterCategory(cat)),
        );
    }

    let search = text_input(
        tr(lang, "Search filter lists...", "Tìm kiếm bộ lọc..."),
        &app.filter_search,
    )
    .on_input(Message::FilterSearchChanged)
    .padding(8)
    .width(Length::Fixed(240.0))
    .style(theme::input_style(mode));

    let toolbar = row![tab_row, space::horizontal(), search]
        .spacing(12)
        .align_y(Alignment::Center);

    // Add Custom Subscription Card
    let add_card = container(
        column![
            text(tr(lang, "Add Custom Filter List (URL or local .txt path)", "Thêm bộ lọc tùy chỉnh (URL hoặc đường dẫn tệp .txt)"))
                .size(14)
                .color(t.fg),
            row![
                text_input(
                    tr(lang, "List name (e.g. My Privacy Rules)", "Tên bộ lọc"),
                    &app.new_filter_name
                )
                .on_input(Message::NewFilterNameChanged)
                .padding(8)
                .width(Length::FillPortion(3))
                .style(theme::input_style(mode)),
                text_input(
                    "https://easylist.to/easylist/easyprivacy.txt",
                    &app.new_filter_url
                )
                .on_input(Message::NewFilterUrlChanged)
                .on_submit(Message::AddCustomFilter)
                .padding(8)
                .width(Length::FillPortion(6))
                .style(theme::input_style(mode)),
                button(text(tr(lang, "Add & Download", "Thêm & Tải")).size(13))
                    .padding([8, 16])
                    .style(theme::primary_button_style(mode))
                    .on_press(Message::AddCustomFilter),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        ]
        .spacing(10),
    )
    .padding(16)
    .width(Length::Fill)
    .style(theme::card_style(mode));

    // Subscriptions list
    let needle = app.filter_search.trim().to_ascii_lowercase();
    let mut list_col = column![].spacing(10).width(Length::Fill);

    for sub in &app.config.subscriptions {
        let cat_ok = match app.filter_category {
            FilterCategoryTab::All => true,
            FilterCategoryTab::Ads => sub.category == FilterCategory::Ads,
            FilterCategoryTab::Privacy => sub.category == FilterCategory::Privacy,
            FilterCategoryTab::Annoyances => sub.category == FilterCategory::Annoyances,
            FilterCategoryTab::Security => sub.category == FilterCategory::Security,
            FilterCategoryTab::Regional => sub.category == FilterCategory::Regional,
            FilterCategoryTab::Custom => sub.category == FilterCategory::Custom,
        };
        if !cat_ok {
            continue;
        }
        if !needle.is_empty()
            && !sub.name.to_ascii_lowercase().contains(&needle)
            && !sub.description.to_ascii_lowercase().contains(&needle)
            && !sub.url.to_ascii_lowercase().contains(&needle)
        {
            continue;
        }

        let id_toggle = sub.id.clone();
        let id_update = sub.id.clone();
        let id_remove = sub.id.clone();

        let updated_label = match sub.last_updated {
            Some(dt) => format!("Updated {}", dt.format("%Y-%m-%d %H:%M UTC")),
            None if sub.builtin => tr(lang, "Bundled offline", "Tích hợp sẵn ngoại tuyến").to_string(),
            None => tr(lang, "Not downloaded yet — click Update", "Chưa tải — bấm Cập nhật").to_string(),
        };

        let mut meta_row = row![
            container(text(sub.category.label(lang)).size(11).color(t.info))
                .padding([3, 8])
                .style(theme::pill_badge_style(t.info_soft, t.info)),
            text(format!(
                "{} {}",
                format_count(sub.rule_count as u64),
                tr(lang, "rules", "luật")
            ))
            .size(12)
            .color(t.accent),
            text("•").size(12).color(t.fg_muted),
            text(updated_label).size(12).color(t.fg_muted),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        if let Some(err) = &sub.last_error {
            meta_row = meta_row.push(text(format!("• Error: {err}")).size(11).color(t.danger));
        }

        let mut right_actions = row![].spacing(8).align_y(Alignment::Center);
        if !sub.builtin {
            right_actions = right_actions.push(
                button(text(tr(lang, "Update", "Tải")).size(12))
                    .padding([6, 10])
                    .style(theme::ghost_button_style(mode, false))
                    .on_press_maybe((!app.updating_filters).then_some(Message::UpdateSingleFilter(id_update))),
            );
        }
        if sub.category == FilterCategory::Custom {
            right_actions = right_actions.push(
                button(text(tr(lang, "Remove", "Xóa")).size(12))
                    .padding([6, 10])
                    .style(theme::danger_button_style(mode))
                    .on_press(Message::RemoveCustomFilter(id_remove)),
            );
        }
        right_actions = right_actions.push(
            toggler(sub.enabled)
                .size(22.0)
                .style(theme::toggler_style(mode))
                .on_toggle(move |v| Message::ToggleSubscription(id_toggle.clone(), v)),
        );

        let card = container(
            row![
                column![
                    text(sub.name.as_str()).size(15).color(t.fg),
                    text(sub.description.as_str()).size(12).color(t.fg_muted),
                    meta_row,
                ]
                .spacing(5)
                .width(Length::Fill),
                right_actions,
            ]
            .spacing(16)
            .align_y(Alignment::Center),
        )
        .padding(16)
        .width(Length::Fill)
        .style(theme::card_style(mode));

        list_col = list_col.push(card);
    }

    column![header, toolbar, add_card, list_col]
        .spacing(16)
        .width(Length::Fill)
        .into()
}
