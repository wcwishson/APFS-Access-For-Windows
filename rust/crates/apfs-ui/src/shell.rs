//! Window, WebView2 and tray icon. The dashboard page (assets/) is embedded in the binary and served on
//! a private custom protocol; the app drives it with [`HostCommand`]s from any thread and receives
//! [`HostEvent`]s on the UI thread. The page is a pure renderer (see assets/app.js), so the window and
//! its browser processes exist only while the dashboard is open; in the tray the app is just an icon.

use std::borrow::Cow;
use std::path::PathBuf;
use tao::dpi::{LogicalSize, PhysicalPosition, PhysicalSize};
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy, EventLoopWindowTarget};
use tao::platform::windows::WindowExtWindows;
use tao::window::{Theme, UserAttentionType, Window, WindowBuilder};
use tray_icon::menu::{CheckMenuItem, IsMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use wry::http::{header::CONTENT_TYPE, Request, Response, StatusCode};
use windows_sys::Win32::UI::WindowsAndMessaging::{SetWindowPos, HWND_BOTTOM, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_SHOWWINDOW};
use wry::{WebContext, WebView, WebViewBuilder, WebViewBuilderExtWindows};

use crate::words::{self, say};

const INDEX_HTML: &str = include_str!("../assets/index.html");
const APP_CSS: &str = include_str!("../assets/app.css");
const APP_JS: &str = include_str!("../assets/app.js");
const DRIVES_JS: &str = include_str!("../assets/drives.js");
const WORDS_JS: &str = include_str!("../assets/words.js");

const PROTOCOL: &str = "apfs";
/// WebView2 maps custom protocols to http://<scheme>.localhost/.
const START_URL: &str = "http://apfs.localhost/index.html";
const START_ORIGIN: &str = "http://apfs.localhost/";

const DARK_BACKGROUND: (u8, u8, u8, u8) = (0x1C, 0x1C, 0x1E, 0xFF);
const LIGHT_BACKGROUND: (u8, u8, u8, u8) = (0xF3, 0xF4, 0xF6, 0xFF);

/// Commands the app sends to the UI thread.
#[derive(Debug, Clone)]
pub enum HostCommand {
    /// Whole view model as JSON (see the contract at the top of assets/app.js).
    Render { json: String, dark: bool },
    /// The person asked for the dashboard: opens it, or brings it to the front.
    Show,
    /// Opens the dashboard behind all other windows. One that is open stays where it is.
    ShowBehind,
    /// The same, and the button in the taskbar blinks until somebody looks.
    CallAttention,
    SetTray { icon: TrayIconKind, tooltip: String },
    SetTrayMenu(Vec<TrayItem>),
    Quit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayItem {
    Separator,
    Item { id: String, label: String, enabled: bool },
    Check { id: String, label: String, checked: bool },
    Group { label: String, items: Vec<TrayItem> },
}

impl TrayItem {
    /// The same in the language of the app.
    pub fn said(self) -> Self {
        match self {
            TrayItem::Separator => self,
            TrayItem::Item { id, label, enabled } => TrayItem::Item { id, label: say(&label), enabled },
            TrayItem::Check { id, label, checked } => TrayItem::Check { id, label: say(&label), checked },
            TrayItem::Group { label, items } => TrayItem::Group { label: say(&label), items: items.into_iter().map(Self::said).collect() },
        }
    }
}

/// Which tray icon to show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayIconKind {
    Idle,
    MountedReadWrite,
    MountedReadOnly,
    Error,
}

/// Events the app receives on the UI thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostEvent {
    /// An action id of the dashboard.
    Action(String),
    /// An action id of the tray menu.
    TrayAction(String),
    /// The answer to a dialog: its fields, or `None` when it was closed.
    Dialog { id: String, values: Option<Vec<(String, String)>> },
    /// Left click on the tray icon.
    TrayClicked,
    /// Whether the window is open now.
    Shown(bool),
    /// The dashboard cannot be opened, with the reason.
    WindowFailed(String),
}

/// Tray icon images, supplied by the binary (they live in its resources).
pub struct TrayIcons {
    pub idle: Icon,
    pub mounted_read_write: Icon,
    pub mounted_read_only: Icon,
    pub error: Icon,
}

impl TrayIcons {
    fn get(&self, kind: TrayIconKind) -> Icon {
        match kind {
            TrayIconKind::Idle => self.idle.clone(),
            TrayIconKind::MountedReadWrite => self.mounted_read_write.clone(),
            TrayIconKind::MountedReadOnly => self.mounted_read_only.clone(),
            TrayIconKind::Error => self.error.clone(),
        }
    }
}

pub struct HostConfig {
    pub title: String,
    pub window_icon: Option<tao::window::Icon>,
    pub tray_icons: TrayIcons,
    pub tray_tooltip: String,
    /// Where WebView2 keeps its files.
    pub web_data: PathBuf,
}

#[derive(Debug)]
enum UserEvent {
    Command(HostCommand),
    Ipc(String),
    Tray(TrayIconEvent),
    Menu(MenuEvent),
}

/// Cloneable, Send handle for posting commands to the UI thread.
#[derive(Clone)]
pub struct HostHandle {
    proxy: EventLoopProxy<UserEvent>,
}

impl HostHandle {
    /// Returns false once the UI has shut down.
    pub fn send(&self, command: HostCommand) -> bool {
        self.proxy.send_event(UserEvent::Command(command)).is_ok()
    }
}

fn asset(request: Request<Vec<u8>>) -> Response<Cow<'static, [u8]>> {
    let path = request.uri().path();
    let texts = path.strip_prefix("/words/").and_then(|name| words::list(name.strip_suffix(".txt")?));
    let (body, kind): (&'static str, &str) = match path {
        _ if texts.is_some() => (texts.unwrap_or_default(), "text/plain; charset=utf-8"),
        "/" | "/index.html" => (INDEX_HTML, "text/html; charset=utf-8"),
        "/app.css" => (APP_CSS, "text/css; charset=utf-8"),
        "/app.js" => (APP_JS, "text/javascript; charset=utf-8"),
        "/drives.js" => (DRIVES_JS, "text/javascript; charset=utf-8"),
        "/words.js" => (WORDS_JS, "text/javascript; charset=utf-8"),
        _ => {
            return Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Cow::Borrowed(&b""[..]))
                .expect("static response")
        }
    };
    Response::builder()
        .header(CONTENT_TYPE, kind)
        .body(Cow::Borrowed(body.as_bytes()))
        .expect("static response")
}

enum PageMessage {
    Ready,
    Event(HostEvent),
}

/// `{type: "ready"}`, `{type: "action", id}` or `{type: "dialog", id, values}`.
fn parse_page_message(text: &str) -> Option<PageMessage> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    let id = || value.get("id")?.as_str().filter(|id| !id.is_empty() && id.len() <= 2048).map(str::to_owned);
    match value.get("type")?.as_str()? {
        "ready" => Some(PageMessage::Ready),
        "action" => Some(PageMessage::Event(HostEvent::Action(id()?))),
        "dialog" => {
            let values = value.get("values")?.as_object().map(|fields| {
                fields.iter().filter_map(|(key, value)| Some((key.clone(), value.as_str()?.to_owned()))).collect()
            });
            Some(PageMessage::Event(HostEvent::Dialog { id: id()?, values }))
        }
        _ => None,
    }
}

fn center(window: &Window) {
    if let Some(monitor) = window.current_monitor().or_else(|| window.primary_monitor()) {
        let area = monitor.size();
        let origin = monitor.position();
        let size = window.outer_size();
        let x = origin.x + (area.width.saturating_sub(size.width) / 2) as i32;
        let y = origin.y + (area.height.saturating_sub(size.height) / 2) as i32;
        window.set_outer_position(PhysicalPosition::new(x, y));
    }
}

/// Below all other windows, without taking the keyboard from the program somebody works in.
fn show_behind(window: &Window) {
    let flags = SWP_NOACTIVATE | SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW;
    // SAFETY: the handle belongs to the window, which outlives the call.
    unsafe { SetWindowPos(window.hwnd() as _, HWND_BOTTOM, 0, 0, 0, 0, flags) };
}

fn show(window: &Window) {
    window.set_visible(true);
    window.set_minimized(false);
    window.set_focus();
}

fn tray_item(item: &TrayItem) -> Box<dyn IsMenuItem> {
    match item {
        TrayItem::Separator => Box::new(PredefinedMenuItem::separator()),
        TrayItem::Item { id, label, enabled } => Box::new(MenuItem::with_id(id.as_str(), label, *enabled, None)),
        TrayItem::Check { id, label, checked } => Box::new(CheckMenuItem::with_id(id.as_str(), label, true, *checked, None)),
        TrayItem::Group { label, items } => {
            let group = Submenu::new(label, true);
            for item in items {
                let _ = group.append(&*tray_item(item));
            }
            Box::new(group)
        }
    }
}

fn build_tray_menu(items: &[TrayItem]) -> Box<Menu> {
    let menu = Menu::new();
    for item in items {
        let _ = menu.append(&*tray_item(item));
    }
    Box::new(menu)
}

/// The open dashboard. The browser control goes before the window it lives in.
struct Dashboard {
    webview: WebView,
    window: Window,
    is_ready: bool,
    /// Once it is ready: whether it comes to the front, and whether it blinks instead.
    comes_forward: bool,
    calls: bool,
}

impl Dashboard {
    fn open(
        target: &EventLoopWindowTarget<UserEvent>,
        proxy: EventLoopProxy<UserEvent>,
        config: &HostConfig,
        context: &mut WebContext,
        dark: bool,
        place: Option<(PhysicalPosition<i32>, PhysicalSize<u32>)>,
        comes_forward: bool,
    ) -> Result<Self, String> {
        let window = WindowBuilder::new()
            .with_title(&config.title)
            .with_window_icon(config.window_icon.clone())
            .with_inner_size(LogicalSize::new(820.0, 680.0))
            .with_min_inner_size(LogicalSize::new(560.0, 420.0))
            .with_visible(false)
            .with_focused(comes_forward)
            .build(target)
            .map_err(|e| e.to_string())?;
        match place {
            Some((position, size)) => {
                window.set_inner_size(size);
                window.set_outer_position(position);
            }
            None => center(&window),
        }
        // The monitor it was on may be gone.
        let corner = window.outer_position().unwrap_or_default();
        let is_seen = window.available_monitors().any(|m| {
            let (at, size) = (m.position(), m.size());
            corner.x + 200 > at.x && corner.x < at.x + size.width as i32 - 100 && corner.y >= at.y - 10 && corner.y < at.y + size.height as i32 - 50
        });
        if !is_seen {
            center(&window);
        }
        let builder = WebViewBuilder::new_with_web_context(context);
        // Only in test builds, never in the released app: lets a test on this computer press the buttons.
        #[cfg(feature = "test-window")]
        let builder = wry::WebViewBuilderExtWindows::with_additional_browser_args(
            builder,
            format!(
                "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection --remote-debugging-port={}",
                std::env::var("APFSACCESS_TEST_PORT").as_deref().unwrap_or("9334")
            ),
        );
        let webview = builder
            .with_custom_protocol(PROTOCOL.into(), |_id, request| asset(request))
            .with_ipc_handler(move |request: Request<String>| {
                let _ = proxy.send_event(UserEvent::Ipc(request.into_body()));
            })
            // Only the embedded page; nothing on it can lead elsewhere.
            .with_navigation_handler(|url| url.starts_with(START_ORIGIN))
            .with_devtools(false)
            .with_focused(comes_forward)
            .with_browser_accelerator_keys(false)
            .with_url(START_URL)
            .build(&window)
            .map_err(|e| e.to_string())?;
        let dashboard = Dashboard { webview, window, is_ready: false, comes_forward, calls: false };
        dashboard.set_dark(dark);
        Ok(dashboard)
    }

    fn set_dark(&self, dark: bool) {
        self.window.set_theme(Some(if dark { Theme::Dark } else { Theme::Light }));
        let _ = self.webview.set_background_color(if dark { DARK_BACKGROUND } else { LIGHT_BACKGROUND });
    }

    /// Blinks in the taskbar, unless it is the window somebody works in.
    fn call(&self) {
        if !self.window.is_focused() {
            self.window.request_user_attention(Some(UserAttentionType::Informational));
        }
    }

    fn render(&self, json: &str) {
        if self.is_ready {
            let _ = self.webview.evaluate_script(&format!("apfs.render({json})"));
        }
    }
}

/// When the app is started again right after it was quit, the browser part of the old window
/// is still closing and keeps its folder ("resource in use"). That takes a moment.
const STILL_CLOSING: &str = "0x800700AA";
const NEXT_TRY: std::time::Duration = std::time::Duration::from_millis(250);
const MOST_TRIES: u32 = 60;

/// Runs the UI on the current thread (it must be the main thread) until [`HostCommand::Quit`].
/// `start` receives a handle once, before the loop starts; `on_event` gets every [`HostEvent`].
pub fn run(
    config: HostConfig,
    start: impl FnOnce(HostHandle),
    mut on_event: impl FnMut(HostEvent, &HostHandle) + 'static,
) -> ! {
    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let handle = HostHandle { proxy: event_loop.create_proxy() };

    let tray_proxy = event_loop.create_proxy();
    TrayIconEvent::set_event_handler(Some(move |event| {
        let _ = tray_proxy.send_event(UserEvent::Tray(event));
    }));
    let menu_proxy = event_loop.create_proxy();
    let menu_proxy = std::sync::Mutex::new(menu_proxy);
    MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |event| {
        if let Ok(proxy) = menu_proxy.lock() {
            let _ = proxy.send_event(UserEvent::Menu(event));
        }
    })));

    let tray: TrayIcon = TrayIconBuilder::new()
        .with_icon(config.tray_icons.get(TrayIconKind::Idle))
        .with_tooltip(&config.tray_tooltip)
        .with_menu(build_tray_menu(&[]))
        .with_menu_on_left_click(false)
        .build()
        .expect("create the tray icon");

    let mut context = WebContext::new(Some(config.web_data.clone()));
    let mut dashboard: Option<Dashboard> = None;
    let mut place = None;
    let mut latest = (String::from("null"), false);
    let mut is_quitting = false;
    let mut tries = 0;
    start(handle.clone());

    event_loop.run(move |event, target, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::WindowEvent { event: WindowEvent::CloseRequested, .. } => {
                place = dashboard.as_ref().filter(|d| !d.window.is_maximized() && !d.window.is_minimized()).and_then(|d| {
                    Some((d.window.outer_position().ok()?, d.window.inner_size()))
                });
                dashboard = None;
                on_event(HostEvent::Shown(false), &handle);
            }
            Event::UserEvent(UserEvent::Ipc(text)) => match (parse_page_message(&text), &mut dashboard) {
                (Some(PageMessage::Ready), Some(open)) => {
                    open.is_ready = true;
                    // Shown only with its first real frame, so no blank window ever appears.
                    open.render(&latest.0);
                    if open.comes_forward {
                        show(&open.window);
                    } else {
                        show_behind(&open.window);
                    }
                    if open.calls {
                        open.call();
                    }
                    on_event(HostEvent::Shown(true), &handle);
                }
                (Some(PageMessage::Event(event)), _) => on_event(event, &handle),
                _ => {}
            },
            Event::UserEvent(UserEvent::Tray(TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            })) => on_event(HostEvent::TrayClicked, &handle),
            Event::UserEvent(UserEvent::Menu(event)) => on_event(HostEvent::TrayAction(event.id.0), &handle),
            Event::UserEvent(UserEvent::Command(command)) => match command {
                HostCommand::Render { json, dark } => {
                    if let Some(open) = &dashboard {
                        open.render(&json);
                        if dark != latest.1 {
                            open.set_dark(dark);
                        }
                    }
                    latest = (json, dark);
                }
                HostCommand::Show | HostCommand::ShowBehind | HostCommand::CallAttention => {
                    let (forward, calls) = (matches!(command, HostCommand::Show), matches!(command, HostCommand::CallAttention));
                    if dashboard.is_none() {
                        match Dashboard::open(target, handle.proxy.clone(), &config, &mut context, latest.1, place, forward) {
                            Ok(open) => (dashboard, tries) = (Some(open), 0),
                            Err(error) if error.contains(STILL_CLOSING) && tries < MOST_TRIES => {
                                tries += 1;
                                let handle = handle.clone();
                                std::thread::spawn(move || {
                                    std::thread::sleep(NEXT_TRY);
                                    handle.send(command)
                                });
                                return;
                            }
                            Err(error) => {
                                tries = 0;
                                on_event(HostEvent::WindowFailed(error), &handle);
                            }
                        }
                    }
                    match &mut dashboard {
                        Some(open) if open.is_ready && forward => show(&open.window),
                        Some(open) if open.is_ready && calls => open.call(),
                        Some(open) if !open.is_ready => {
                            open.comes_forward |= forward;
                            open.calls |= calls;
                        }
                        _ => {}
                    }
                }
                HostCommand::SetTray { icon, tooltip } => {
                    let _ = tray.set_icon(Some(config.tray_icons.get(icon)));
                    let _ = tray.set_tooltip(Some(tooltip));
                }
                HostCommand::SetTrayMenu(items) => tray.set_menu(Some(build_tray_menu(&items))),
                HostCommand::Quit => {
                    is_quitting = true;
                    dashboard = None;
                    let _ = tray.set_visible(false);
                    *control_flow = ControlFlow::Exit;
                }
            },
            // Windows ends the session, and tao ends this process as soon as this returns.
            Event::LoopDestroyed if !is_quitting => crate::desktop::session_ends(),
            _ => {}
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_messages_are_parsed_strictly() {
        let event = |text: &str| match parse_page_message(text) {
            Some(PageMessage::Event(event)) => Some(event),
            _ => None,
        };
        assert!(matches!(parse_page_message(r#"{"type":"ready"}"#), Some(PageMessage::Ready)));
        assert_eq!(event(r#"{"type":"action","id":"vol:open"}"#), Some(HostEvent::Action("vol:open".into())));
        assert_eq!(event(r#"{"type":"action","id":""}"#), None);
        assert_eq!(event(&format!(r#"{{"type":"action","id":"{}"}}"#, "x".repeat(2049))), None);
        assert_eq!(event(r#"{"type":"eval","id":"x"}"#), None);
        assert!(parse_page_message("not json").is_none());
        let answer = |values| Some(HostEvent::Dialog { id: "3".into(), values });
        assert_eq!(event(r#"{"type":"dialog","id":"3","values":null}"#), answer(None));
        let name = vec![("name".to_string(), "Work".to_string())];
        assert_eq!(event(r#"{"type":"dialog","id":"3","values":{"name":"Work"}}"#), answer(Some(name)));
    }

    #[test]
    fn assets_are_served_and_unknown_paths_are_not() {
        let ok = asset(Request::builder().uri("http://apfs.localhost/app.js").body(vec![]).unwrap());
        assert_eq!(ok.status(), StatusCode::OK);
        assert!(ok.body().starts_with(b"// APFS Access dashboard renderer."));
        let missing = asset(Request::builder().uri("http://apfs.localhost/../secret").body(vec![]).unwrap());
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    }
}
