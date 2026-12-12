//! Icône de la zone de notification (StatusNotifierItem, standard freedesktop / KDE :
//! KDE, waybar sous Hyprland, XFCE… ; sous GNOME il faut l'extension AppIndicator).

use ksni::blocking::TrayMethods;
use std::sync::mpsc::Sender;

pub enum TrayEvent {
    Show,
    Revoke,
    LockVault,
    Quit,
}

#[derive(Clone, Default, PartialEq)]
pub struct State {
    pub keys: usize,
    pub policy: String,
    pub vault_open: bool,
}

pub struct Tray {
    ui: Sender<TrayEvent>,
    pub state: State,
}

impl Tray {
    fn status_line(&self) -> String {
        match self.state.keys {
            0 => "Agent SSH : aucune clé".into(),
            1 => format!("Agent SSH : 1 clé · {}", self.state.policy),
            n => format!("Agent SSH : {n} clés · {}", self.state.policy),
        }
    }
}

impl ksni::Tray for Tray {
    fn id(&self) -> String {
        "kura".into()
    }
    fn title(&self) -> String {
        "Kura".into()
    }
    fn icon_name(&self) -> String {
        "io.github.getsugah.kura".into()
    }
    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            title: "Kura".into(),
            description: format!("{}\nCoffre {}", self.status_line(), if self.state.vault_open { "ouvert" } else { "verrouillé" }),
            icon_name: "io.github.getsugah.kura".into(),
            icon_pixmap: Vec::new(),
        }
    }
    fn activate(&mut self, _x: i32, _y: i32) {
        let _ = self.ui.send(TrayEvent::Show);
    }
    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::*;
        vec![
            StandardItem { label: self.status_line(), enabled: false, ..Default::default() }.into(),
            MenuItem::Separator,
            StandardItem { label: "Ouvrir Kura".into(), activate: Box::new(|t: &mut Self| drop(t.ui.send(TrayEvent::Show))), ..Default::default() }.into(),
            StandardItem {
                label: "Révoquer toutes les clés de l'agent".into(),
                enabled: self.state.keys > 0,
                activate: Box::new(|t: &mut Self| drop(t.ui.send(TrayEvent::Revoke))),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "Verrouiller le coffre".into(),
                enabled: self.state.vault_open,
                activate: Box::new(|t: &mut Self| drop(t.ui.send(TrayEvent::LockVault))),
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: "Quitter Kura (arrête l'agent)".into(),
                icon_name: "application-exit".into(),
                activate: Box::new(|t: &mut Self| drop(t.ui.send(TrayEvent::Quit))),
                ..Default::default()
            }
            .into(),
        ]
    }
}

/// None si aucun hôte de notification n'est joignable (Kura marche quand même).
pub fn spawn(ui: Sender<TrayEvent>) -> Option<ksni::blocking::Handle<Tray>> {
    (Tray { ui, state: State::default() }).assume_sni_available(true).spawn().ok()
}
