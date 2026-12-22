//! Real-time 60-second streaming bar chart rendered with crisp pure-iced primitives.
//! Follows ui-ux-pro-max chart guidelines: live 60s window, clear scale labels, non-color indicators.

use crate::theme::PaletteTokens;
use iced::widget::{column, container, row, rule, space, text};
use iced::{Alignment, Background, Border, Color, Element, Length};
use reno_core::{ThemeMode, TrafficBucket};

pub fn traffic_chart_view<'a, Message: 'a>(
    timeline: &'a [TrafficBucket],
    mode: ThemeMode,
) -> Element<'a, Message> {
    let t = PaletteTokens::for_mode(mode);
    let max_val = timeline
        .iter()
        .map(|b| b.blocked + b.allowed + b.modified)
        .max()
        .unwrap_or(0)
        .max(4);

    let chart_height = 148.0f32;
    let total_bars = timeline.len().max(1);

    let mut bars = row![]
        .spacing(2)
        .align_y(Alignment::End)
        .width(Length::Fill)
        .height(Length::Fixed(chart_height));

    for (idx, bucket) in timeline.iter().enumerate() {
        let shielded = bucket.blocked + bucket.modified;
        let allowed = bucket.allowed;
        let total = shielded + allowed;
        let is_latest = idx + 1 == total_bars;

        let total_px = if total == 0 {
            3.0
        } else {
            ((total as f32 / max_val as f32) * (chart_height - 8.0)).max(6.0)
        };
        let shield_px = if total == 0 {
            0.0
        } else {
            ((shielded as f32 / total as f32) * total_px).clamp(0.0, total_px)
        };
        let allow_px = (total_px - shield_px).max(0.0);

        let bar_col: Element<'a, Message> = if total == 0 {
            container(space())
                .width(Length::FillPortion(1))
                .height(Length::Fixed(3.0))
                .style(move |_| container::Style {
                    background: Some(Background::Color(t.border_strong)),
                    border: Border {
                        radius: 2.0.into(),
                        ..Default::default()
                    },
                    ..Default::default()
                })
                .into()
        } else {
            let mut stack = column![]
                .width(Length::FillPortion(1))
                .align_x(Alignment::Center);

            if allow_px >= 1.0 {
                let allow_color = Color {
                    a: if is_latest { 0.85 } else { 0.45 },
                    ..t.info
                };
                stack = stack.push(
                    container(space())
                        .width(Length::Fill)
                        .height(Length::Fixed(allow_px))
                        .style(move |_| container::Style {
                            background: Some(Background::Color(allow_color)),
                            border: Border {
                                radius: iced::border::Radius {
                                    top_left: 3.0,
                                    top_right: 3.0,
                                    bottom_right: 0.0,
                                    bottom_left: 0.0,
                                },
                                ..Default::default()
                            },
                            ..Default::default()
                        }),
                );
            }

            if shield_px >= 1.0 {
                let shield_color = if is_latest {
                    t.accent
                } else {
                    Color { a: 0.82, ..t.accent }
                };
                stack = stack.push(
                    container(space())
                        .width(Length::Fill)
                        .height(Length::Fixed(shield_px))
                        .style(move |_| container::Style {
                            background: Some(Background::Color(shield_color)),
                            border: Border {
                                radius: iced::border::Radius {
                                    top_left: if allow_px < 1.0 { 3.0 } else { 0.0 },
                                    top_right: if allow_px < 1.0 { 3.0 } else { 0.0 },
                                    bottom_right: 2.0,
                                    bottom_left: 2.0,
                                },
                                ..Default::default()
                            },
                            ..Default::default()
                        }),
                );
            }

            stack.into()
        };

        bars = bars.push(bar_col);
    }

    let axis_footer = row![
        text("-60s").size(10).color(t.fg_muted),
        space::horizontal(),
        text(format!("Peak: {max_val} req/s")).size(10).color(t.fg_muted),
        space::horizontal(),
        text("Now").size(10).color(t.accent),
    ]
    .width(Length::Fill);

    column![
        bars,
        rule::horizontal(1).style(crate::theme::divider_style(mode)),
        axis_footer,
    ]
    .spacing(6)
    .width(Length::Fill)
    .into()
}
