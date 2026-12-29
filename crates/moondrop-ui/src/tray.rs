use crate::theme::generate_app_icon_rgba;
use std::sync::mpsc;
use tray_icon::{
    menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem},
    Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
};

#[derive(Clone, Copy)]
pub enum Action {
    Show,
    Dropzone,
    Rate,
    Control,
    Exit,
    ExitAll,
}
pub struct Tray {
    _icon: TrayIcon,
    control: CheckMenuItem,
    pub events: mpsc::Receiver<Action>,
}
impl Tray {
    pub fn new(ctx: egui::Context) -> anyhow::Result<Self> {
        let menu = Menu::new();
        let show = MenuItem::new("显示主界面", true, None);
        let bar = MenuItem::new("显示/隐藏顶部控制栏", true, None);
        let rate = MenuItem::new("切换传输限速保护", true, None);
        let control = CheckMenuItem::new("允许本机被控", true, false, None);
        let exit = MenuItem::new("退出界面（保持后台守护）", true, None);
        let exit_all = MenuItem::new("彻底退出 MoonDrop（关闭全部服务）", true, None);
        menu.append_items(&[
            &show,
            &bar,
            &rate,
            &control,
            &PredefinedMenuItem::separator(),
            &exit,
            &exit_all,
        ])?;
        let actions = [
            (show.id().clone(), Action::Show),
            (bar.id().clone(), Action::Dropzone),
            (rate.id().clone(), Action::Rate),
            (control.id().clone(), Action::Control),
            (exit.id().clone(), Action::Exit),
            (exit_all.id().clone(), Action::ExitAll),
        ];
        let icon = TrayIconBuilder::new()
            .with_tooltip("MoonDrop · 空月互联")
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(false)
            .with_icon(Icon::from_rgba(generate_app_icon_rgba(64), 64, 64)?)
            .build()?;
        let (tx, events) = mpsc::channel();
        let notify = move |action| {
            let _ = tx.send(action);
            ctx.request_repaint_of(egui::ViewportId::ROOT);
        };
        let on_menu = notify.clone();
        MenuEvent::set_event_handler(Some(move |e: MenuEvent| {
            if let Some((_, action)) = actions.iter().find(|(id, _)| id == &e.id) {
                on_menu(*action)
            }
        }));
        TrayIconEvent::set_event_handler(Some(move |e| {
            if matches!(
                e,
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                }
            ) {
                notify(Action::Show)
            }
        }));
        Ok(Self {
            _icon: icon,
            control,
            events,
        })
    }
    pub fn sync(&self, allow: bool) {
        if self.control.is_checked() != allow {
            self.control.set_checked(allow)
        }
    }
}
