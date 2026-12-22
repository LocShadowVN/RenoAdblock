//! Design tokens derived from design-system/renoadblock/MASTER.md
//! Style: Minimalism & Swiss Style — "Shield Dark + Connected Green" & "Trust Light + Emerald"

use iced::widget::{button, container, rule, text_editor, text_input, toggler};
use iced::{Background, Border, Color, Shadow, Theme, Vector};
use reno_core::ThemeMode;

#[derive(Debug, Clone, Copy)]
pub struct PaletteTokens {
    pub bg: Color,
    pub sidebar: Color,
    pub card: Color,
    pub card_alt: Color,
    pub input_bg: Color,
    pub border: Color,
    pub border_strong: Color,
    pub primary: Color,
    pub primary_hover: Color,
    pub accent: Color,
    pub accent_soft: Color,
    pub on_accent: Color,
    pub warning: Color,
    pub warning_soft: Color,
    pub danger: Color,
    pub danger_soft: Color,
    pub info: Color,
    pub info_soft: Color,
    pub fg: Color,
    pub fg_muted: Color,
}

impl PaletteTokens {
    pub fn for_mode(mode: ThemeMode) -> Self {
        match mode {
            ThemeMode::Dark => Self {
                bg: hex(0x0F172A),
                sidebar: hex(0x10192E),
                card: hex(0x192134),
                card_alt: hex(0x1E293B),
                input_bg: hex(0x0D1526),
                border: Color::from_rgba(1.0, 1.0, 1.0, 0.08),
                border_strong: Color::from_rgba(1.0, 1.0, 1.0, 0.16),
                primary: hex(0x1E3A5F),
                primary_hover: hex(0x2A4F80),
                accent: hex(0x22C55E),
                accent_soft: Color::from_rgba(0.133, 0.773, 0.369, 0.14),
                on_accent: hex(0x0F172A),
                warning: hex(0xF59E0B),
                warning_soft: Color::from_rgba(0.961, 0.620, 0.043, 0.16),
                danger: hex(0xEF4444),
                danger_soft: Color::from_rgba(0.937, 0.267, 0.267, 0.16),
                info: hex(0x38BDF8),
                info_soft: Color::from_rgba(0.220, 0.741, 0.973, 0.14),
                fg: hex(0xF8FAFC),
                fg_muted: hex(0x94A3B8),
            },
            ThemeMode::Light => Self {
                bg: hex(0xF8FAFC),
                sidebar: hex(0xEEF2F7),
                card: hex(0xFFFFFF),
                card_alt: hex(0xF1F5F9),
                input_bg: hex(0xF8FAFC),
                border: hex(0xCBD5E1),
                border_strong: hex(0x94A3B8),
                primary: hex(0x1E3A5F),
                primary_hover: hex(0x294D7C),
                accent: hex(0x16A34A),
                accent_soft: Color::from_rgba(0.086, 0.639, 0.290, 0.12),
                on_accent: hex(0xFFFFFF),
                warning: hex(0xD97706),
                warning_soft: Color::from_rgba(0.851, 0.467, 0.024, 0.12),
                danger: hex(0xDC2626),
                danger_soft: Color::from_rgba(0.863, 0.149, 0.149, 0.11),
                info: hex(0x0284C7),
                info_soft: Color::from_rgba(0.008, 0.518, 0.780, 0.11),
                fg: hex(0x0F172A),
                fg_muted: hex(0x475569),
            },
        }
    }
}

pub const fn hex(v: u32) -> Color {
    Color::from_rgb(
        ((v >> 16) & 0xFF) as f32 / 255.0,
        ((v >> 8) & 0xFF) as f32 / 255.0,
        (v & 0xFF) as f32 / 255.0,
    )
}

pub fn iced_theme(mode: ThemeMode) -> Theme {
    let t = PaletteTokens::for_mode(mode);
    let name = match mode {
        ThemeMode::Dark => "RenoAdblock Shield Dark",
        ThemeMode::Light => "RenoAdblock Trust Light",
    };
    Theme::custom(
        name,
        iced::theme::Palette {
            background: t.bg,
            text: t.fg,
            primary: t.accent,
            success: t.accent,
            warning: t.warning,
            danger: t.danger,
        },
    )
}

pub fn sidebar_style(mode: ThemeMode) -> impl Fn(&Theme) -> container::Style {
    let t = PaletteTokens::for_mode(mode);
    move |_| container::Style {
        background: Some(Background::Color(t.sidebar)),
        border: Border {
            color: t.border,
            width: 1.0,
            radius: 0.0.into(),
        },
        text_color: Some(t.fg),
        ..Default::default()
    }
}

pub fn card_style(mode: ThemeMode) -> impl Fn(&Theme) -> container::Style {
    let t = PaletteTokens::for_mode(mode);
    move |_| container::Style {
        background: Some(Background::Color(t.card)),
        border: Border {
            color: t.border,
            width: 1.0,
            radius: 12.0.into(),
        },
        shadow: Shadow {
            color: Color::from_rgba(0.0, 0.0, 0.0, if mode == ThemeMode::Dark { 0.22 } else { 0.06 }),
            offset: Vector::new(0.0, 2.0),
            blur_radius: 10.0,
        },
        text_color: Some(t.fg),
        snap: false,
    }
}

pub fn hero_card_style(mode: ThemeMode, active: bool) -> impl Fn(&Theme) -> container::Style {
    let t = PaletteTokens::for_mode(mode);
    move |_| container::Style {
        background: Some(Background::Color(t.card)),
        border: Border {
            color: if active { t.accent } else { t.warning },
            width: 1.5,
            radius: 16.0.into(),
        },
        shadow: Shadow {
            color: if active {
                Color::from_rgba(0.133, 0.773, 0.369, 0.14)
            } else {
                Color::from_rgba(0.961, 0.620, 0.043, 0.12)
            },
            offset: Vector::new(0.0, 4.0),
            blur_radius: 18.0,
        },
        text_color: Some(t.fg),
        snap: false,
    }
}

pub fn inset_panel_style(mode: ThemeMode) -> impl Fn(&Theme) -> container::Style {
    let t = PaletteTokens::for_mode(mode);
    move |_| container::Style {
        background: Some(Background::Color(t.card_alt)),
        border: Border {
            color: t.border,
            width: 1.0,
            radius: 8.0.into(),
        },
        text_color: Some(t.fg),
        ..Default::default()
    }
}

pub fn pill_badge_style(bg: Color, fg: Color) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 999.0.into(),
        },
        text_color: Some(fg),
        ..Default::default()
    }
}

pub fn nav_button_style(mode: ThemeMode, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    let t = PaletteTokens::for_mode(mode);
    move |_, status| {
        let bg = if active {
            Some(Background::Color(t.accent_soft))
        } else if matches!(status, button::Status::Hovered | button::Status::Pressed) {
            Some(Background::Color(t.card_alt))
        } else {
            None
        };
        button::Style {
            background: bg,
            text_color: if active { t.accent } else { t.fg_muted },
            border: Border {
                color: if active { t.accent } else { Color::TRANSPARENT },
                width: if active { 1.0 } else { 0.0 },
                radius: 10.0.into(),
            },
            ..Default::default()
        }
    }
}

pub fn accent_button_style(mode: ThemeMode) -> impl Fn(&Theme, button::Status) -> button::Style {
    let t = PaletteTokens::for_mode(mode);
    move |_, status| {
        let bg = match status {
            button::Status::Hovered => Color { a: 0.88, ..t.accent },
            button::Status::Pressed => Color { a: 0.78, ..t.accent },
            button::Status::Disabled => t.card_alt,
            button::Status::Active => t.accent,
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: if matches!(status, button::Status::Disabled) {
                t.fg_muted
            } else {
                t.on_accent
            },
            border: Border {
                color: Color::TRANSPARENT,
                width: 0.0,
                radius: 10.0.into(),
            },
            ..Default::default()
        }
    }
}

pub fn primary_button_style(mode: ThemeMode) -> impl Fn(&Theme, button::Status) -> button::Style {
    let t = PaletteTokens::for_mode(mode);
    move |_, status| {
        let bg = match status {
            button::Status::Hovered | button::Status::Pressed => t.primary_hover,
            button::Status::Disabled => t.card_alt,
            button::Status::Active => t.primary,
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: Color::WHITE,
            border: Border {
                color: t.border_strong,
                width: 1.0,
                radius: 10.0.into(),
            },
            ..Default::default()
        }
    }
}

pub fn ghost_button_style(mode: ThemeMode, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    let t = PaletteTokens::for_mode(mode);
    move |_, status| {
        let bg = if active {
            t.primary
        } else if matches!(status, button::Status::Hovered | button::Status::Pressed) {
            t.card_alt
        } else {
            Color::TRANSPARENT
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: if active { Color::WHITE } else { t.fg },
            border: Border {
                color: if active { t.primary } else { t.border_strong },
                width: 1.0,
                radius: 8.0.into(),
            },
            ..Default::default()
        }
    }
}

pub fn danger_button_style(mode: ThemeMode) -> impl Fn(&Theme, button::Status) -> button::Style {
    let t = PaletteTokens::for_mode(mode);
    move |_, status| {
        let bg = match status {
            button::Status::Hovered | button::Status::Pressed => t.danger,
            _ => t.danger_soft,
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: if matches!(status, button::Status::Hovered | button::Status::Pressed) {
                Color::WHITE
            } else {
                t.danger
            },
            border: Border {
                color: t.danger,
                width: 1.0,
                radius: 8.0.into(),
            },
            ..Default::default()
        }
    }
}

pub fn toggler_style(mode: ThemeMode) -> impl Fn(&Theme, toggler::Status) -> toggler::Style {
    let t = PaletteTokens::for_mode(mode);
    move |_, status| {
        let is_on = matches!(
            status,
            toggler::Status::Active { is_toggled: true }
                | toggler::Status::Hovered { is_toggled: true }
                | toggler::Status::Disabled { is_toggled: true }
        );
        toggler::Style {
            background: Background::Color(if is_on { t.accent } else { t.card_alt }),
            background_border_width: 1.0,
            background_border_color: if is_on { t.accent } else { t.border_strong },
            foreground: Background::Color(Color::WHITE),
            foreground_border_width: 0.0,
            foreground_border_color: Color::TRANSPARENT,
            text_color: Some(t.fg),
            border_radius: None,
            padding_ratio: 0.14,
        }
    }
}

pub fn input_style(mode: ThemeMode) -> impl Fn(&Theme, text_input::Status) -> text_input::Style {
    let t = PaletteTokens::for_mode(mode);
    move |_, status| {
        let focused = matches!(status, text_input::Status::Focused { .. });
        text_input::Style {
            background: Background::Color(t.input_bg),
            border: Border {
                color: if focused { t.accent } else { t.border_strong },
                width: if focused { 1.5 } else { 1.0 },
                radius: 8.0.into(),
            },
            icon: t.fg_muted,
            placeholder: t.fg_muted,
            value: t.fg,
            selection: t.accent_soft,
        }
    }
}

pub fn editor_style(mode: ThemeMode) -> impl Fn(&Theme, text_editor::Status) -> text_editor::Style {
    let t = PaletteTokens::for_mode(mode);
    move |_, status| {
        let focused = matches!(status, text_editor::Status::Focused { .. });
        text_editor::Style {
            background: Background::Color(t.input_bg),
            border: Border {
                color: if focused { t.accent } else { t.border_strong },
                width: if focused { 1.5 } else { 1.0 },
                radius: 10.0.into(),
            },
            placeholder: t.fg_muted,
            value: t.fg,
            selection: t.accent_soft,
        }
    }
}

pub fn divider_style(mode: ThemeMode) -> impl Fn(&Theme) -> rule::Style {
    let t = PaletteTokens::for_mode(mode);
    move |_| rule::Style {
        color: t.border,
        radius: 0.0.into(),
        fill_mode: rule::FillMode::Full,
        snap: true,
    }
}
