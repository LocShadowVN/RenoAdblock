//! Cross-platform native System Tray integration:
//! - Linux: Pure-Rust D-Bus StatusNotifierItem (`ksni`) — zero GTK main-loop conflicts.
//! - Windows & macOS: Native OS tray icon (`tray-icon`).

use std::sync::mpsc::{self, Receiver};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayCommand {
    ShowWindow,
    ToggleProtection,
    ToggleSystemProxy,
    UpdateFilters,
    Quit,
}

/// Renders a crisp procedural 32x32 shield badge in RGBA (or ARGB) for the OS tray icon.
fn render_shield_pixels(active: bool, argb_order: bool) -> Vec<u8> {
    let size = 32i32;
    let mut out = vec![0u8; (size * size * 4) as usize];
    let (r, g, b) = if active {
        (0x22u8, 0xC5u8, 0x5Eu8) // Connected Emerald Green
    } else {
        (0xF5u8, 0x9Eu8, 0x0Bu8) // Paused Amber
    };
    let (bg_r, bg_g, bg_b) = (0x0Fu8, 0x17u8, 0x2Au8);

    for y in 0..size {
        for x in 0..size {
            let nx = (x as f32 - 15.5) / 13.0; // -1..1
            let ny = (y as f32 - 4.0) / 24.0; // 0..1
            let inside_shield = if (0.0..=1.0).contains(&ny) {
                let half_w = if ny < 0.48 {
                    0.92
                } else {
                    let t = (ny - 0.48) / 0.52;
                    0.92 * (1.0 - t * t)
                };
                nx.abs() <= half_w
            } else {
                false
            };

            let inside_inner = if (0.12..=0.88).contains(&ny) {
                let half_w = if ny < 0.48 {
                    0.66
                } else {
                    let t = (ny - 0.48) / 0.40;
                    (0.66 * (1.0 - t * t)).max(0.0)
                };
                nx.abs() <= half_w
            } else {
                false
            };

            let (pr, pg, pb, pa) = if inside_inner {
                (bg_r, bg_g, bg_b, 255)
            } else if inside_shield {
                (r, g, b, 255)
            } else {
                (0, 0, 0, 0)
            };

            // Checkmark stroke inside the shield when active
            let is_check = active
                && inside_inner
                && (((11..=15).contains(&x) && (y - (13 + (x - 11))).abs() <= 1)
                    || ((15..=21).contains(&x) && (y - (17 - (x - 15))).abs() <= 1));

            let (fr, fg, fb, fa) = if is_check {
                (r, g, b, 255)
            } else {
                (pr, pg, pb, pa)
            };

            let idx = ((y * size + x) * 4) as usize;
            if argb_order {
                out[idx] = fa;
                out[idx + 1] = fr;
                out[idx + 2] = fg;
                out[idx + 3] = fb;
            } else {
                out[idx] = fr;
                out[idx + 1] = fg;
                out[idx + 2] = fb;
                out[idx + 3] = fa;
            }
        }
    }
    out
}

#[cfg(target_os = "linux")]
mod platform_tray {
    use super::*;
    use std::sync::mpsc::Sender;
    use ksni::blocking::TrayMethods;
    use ksni::menu::StandardItem;
    use ksni::{Icon, MenuItem, ToolTip, Tray};

    struct RenoTray {
        protection_on: bool,
        proxy_on: bool,
        tx: Sender<TrayCommand>,
    }

    impl Tray for RenoTray {
        fn id(&self) -> String {
            "renoadblock".into()
        }

        fn title(&self) -> String {
            "RenoAdblock".into()
        }

        fn icon_pixmap(&self) -> Vec<Icon> {
            vec![Icon {
                width: 32,
                height: 32,
                data: render_shield_pixels(self.protection_on, true),
            }]
        }

        fn tool_tip(&self) -> ToolTip {
            ToolTip {
                title: "RenoAdblock".into(),
                description: if self.protection_on {
                    "Protection Active".into()
                } else {
                    "Protection Paused".into()
                },
                ..Default::default()
            }
        }

        fn activate(&mut self, _x: i32, _y: i32) {
            let _ = self.tx.send(TrayCommand::ShowWindow);
        }

        fn menu(&self) -> Vec<MenuItem<Self>> {
            vec![
                StandardItem {
                    label: "Open RenoAdblock".into(),
                    activate: Box::new(|this: &mut Self| {
                        let _ = this.tx.send(TrayCommand::ShowWindow);
                    }),
                    ..Default::default()
                }
                .into(),
                MenuItem::Separator,
                StandardItem {
                    label: if self.protection_on {
                        "Pause Protection".into()
                    } else {
                        "Resume Protection".into()
                    },
                    activate: Box::new(|this: &mut Self| {
                        let _ = this.tx.send(TrayCommand::ToggleProtection);
                    }),
                    ..Default::default()
                }
                .into(),
                StandardItem {
                    label: if self.proxy_on {
                        "Disable System Proxy".into()
                    } else {
                        "Enable System Proxy".into()
                    },
                    activate: Box::new(|this: &mut Self| {
                        let _ = this.tx.send(TrayCommand::ToggleSystemProxy);
                    }),
                    ..Default::default()
                }
                .into(),
                StandardItem {
                    label: "Update Filter Lists".into(),
                    activate: Box::new(|this: &mut Self| {
                        let _ = this.tx.send(TrayCommand::UpdateFilters);
                    }),
                    ..Default::default()
                }
                .into(),
                MenuItem::Separator,
                StandardItem {
                    label: "Quit RenoAdblock".into(),
                    activate: Box::new(|this: &mut Self| {
                        let _ = this.tx.send(TrayCommand::Quit);
                    }),
                    ..Default::default()
                }
                .into(),
            ]
        }
    }

    pub struct TrayHandle {
        handle: ksni::blocking::Handle<RenoTray>,
    }

    impl TrayHandle {
        pub fn spawn(
            protection_on: bool,
            proxy_on: bool,
        ) -> Option<(Self, Receiver<TrayCommand>)> {
            let (tx, rx) = mpsc::channel();
            let tray = RenoTray {
                protection_on,
                proxy_on,
                tx,
            };
            match tray.spawn() {
                Ok(handle) => Some((Self { handle }, rx)),
                Err(e) => {
                    tracing::debug!("Linux StatusNotifierItem tray unavailable: {e}");
                    None
                }
            }
        }

        pub fn update_state(&self, protection_on: bool, proxy_on: bool) {
            self.handle.update(move |t| {
                t.protection_on = protection_on;
                t.proxy_on = proxy_on;
            });
        }
    }
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
mod platform_tray {
    use super::*;
    use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
    use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

    pub struct TrayHandle {
        tray: TrayIcon,
        item_protect: MenuItem,
        item_proxy: MenuItem,
    }

    impl TrayHandle {
        pub fn spawn(
            protection_on: bool,
            proxy_on: bool,
        ) -> Option<(Self, Receiver<TrayCommand>)> {
            let (tx, rx) = mpsc::channel();
            let menu = Menu::new();
            let item_open = MenuItem::with_id(MenuId::new("open"), "Open RenoAdblock", true, None);
            let item_protect = MenuItem::with_id(
                MenuId::new("protect"),
                if protection_on {
                    "Pause Protection"
                } else {
                    "Resume Protection"
                },
                true,
                None,
            );
            let item_proxy = MenuItem::with_id(
                MenuId::new("proxy"),
                if proxy_on {
                    "Disable System Proxy"
                } else {
                    "Enable System Proxy"
                },
                true,
                None,
            );
            let item_update =
                MenuItem::with_id(MenuId::new("update"), "Update Filter Lists", true, None);
            let item_quit = MenuItem::with_id(MenuId::new("quit"), "Quit RenoAdblock", true, None);

            let _ = menu.append(&item_open);
            let _ = menu.append(&PredefinedMenuItem::separator());
            let _ = menu.append(&item_protect);
            let _ = menu.append(&item_proxy);
            let _ = menu.append(&item_update);
            let _ = menu.append(&PredefinedMenuItem::separator());
            let _ = menu.append(&item_quit);

            let rgba = render_shield_pixels(protection_on, false);
            let icon = Icon::from_rgba(rgba, 32, 32).ok()?;
            let tray = TrayIconBuilder::new()
                .with_menu(Box::new(menu))
                .with_tooltip("RenoAdblock — Local Ad & Privacy Shield")
                .with_icon(icon)
                .build()
                .ok()?;

            std::thread::spawn(move || {
                let event_rx = MenuEvent::receiver();
                while let Ok(ev) = event_rx.recv() {
                    let cmd = match ev.id().0.as_str() {
                        "open" => Some(TrayCommand::ShowWindow),
                        "protect" => Some(TrayCommand::ToggleProtection),
                        "proxy" => Some(TrayCommand::ToggleSystemProxy),
                        "update" => Some(TrayCommand::UpdateFilters),
                        "quit" => Some(TrayCommand::Quit),
                        _ => None,
                    };
                    if let Some(c) = cmd
                        && tx.send(c).is_err()
                    {
                        break;
                    }
                }
            });

            Some((
                Self {
                    tray,
                    item_protect,
                    item_proxy,
                },
                rx,
            ))
        }

        pub fn update_state(&self, protection_on: bool, proxy_on: bool) {
            self.item_protect.set_text(if protection_on {
                "Pause Protection"
            } else {
                "Resume Protection"
            });
            self.item_proxy.set_text(if proxy_on {
                "Disable System Proxy"
            } else {
                "Enable System Proxy"
            });
            if let Ok(icon) = Icon::from_rgba(render_shield_pixels(protection_on, false), 32, 32) {
                let _ = self.tray.set_icon(Some(icon));
            }
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
mod platform_tray {
    use super::*;

    pub struct TrayHandle;

    impl TrayHandle {
        pub fn spawn(_: bool, _: bool) -> Option<(Self, Receiver<TrayCommand>)> {
            None
        }
        pub fn update_state(&self, _: bool, _: bool) {}
    }
}

pub use platform_tray::TrayHandle;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_32x32_shield_icon_pixels() {
        let rgba = render_shield_pixels(true, false);
        assert_eq!(rgba.len(), 32 * 32 * 4);
        let argb = render_shield_pixels(false, true);
        assert_eq!(argb.len(), 32 * 32 * 4);
    }
}
