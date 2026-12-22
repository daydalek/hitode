//! Linux Wayland/X11 desktop window backed by `winit` and Vulkan swapchain
//! presentation (`adv_display::compositor::SwapchainCompositor`).

#[path = "linux/dialogs.rs"]
mod dialogs;
#[path = "linux/keys.rs"]
mod keys;

use super::{Event, Pointer, WakeEvent};
use crate::{Finished, Options, RunError, Session};
use adv_display::compositor::SwapchainCompositor;
use adv_runtime::{DialogSet, MenuBar};
use raw_window_handle::{HasDisplayHandle, HasWindowHandle};
use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::{Duration, Instant};
use winit::application::ApplicationHandler;
use winit::dpi::LogicalSize;
use winit::event::{ElementState, Ime, Modifiers, MouseButton, MouseScrollDelta, WindowEvent};
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop, EventLoopProxy};
use winit::keyboard::{KeyCode, PhysicalKey};
use winit::window::{Fullscreen, Window, WindowAttributes, WindowId};

const WM_MOUSEMOVE: u32 = 0x200;
const WM_LBUTTONDOWN: u32 = 0x201;
const WM_LBUTTONUP: u32 = 0x202;
const WM_RBUTTONDOWN: u32 = 0x204;
const WM_RBUTTONUP: u32 = 0x205;
const WM_MBUTTONDOWN: u32 = 0x207;
const WM_MBUTTONUP: u32 = 0x208;
const WM_MOUSEWHEEL: u32 = 0x20a;

const MK_LBUTTON: u32 = 0x0001;
const MK_RBUTTON: u32 = 0x0002;
const MK_SHIFT: u32 = 0x0004;
const MK_CONTROL: u32 = 0x0008;
const MK_MBUTTON: u32 = 0x0010;

/// Shared event queue and state between `GameView`, `Session`, and `winit`.
pub(crate) struct Hub {
    events: RefCell<Vec<Event>>,
    wake: RefCell<Option<WakeEvent>>,
    pub(crate) scaling: Cell<crate::Scaling>,
    active: Cell<bool>,
    paused: Cell<bool>,
    close_requested: Cell<bool>,
    minimized: Cell<bool>,
}

impl Hub {
    fn new() -> Self {
        Self {
            events: RefCell::new(Vec::new()),
            wake: RefCell::new(None),
            scaling: Cell::new(crate::Scaling::Fit),
            active: Cell::new(true),
            paused: Cell::new(false),
            close_requested: Cell::new(false),
            minimized: Cell::new(false),
        }
    }

    pub(crate) fn push(&self, event: Event) {
        self.events.borrow_mut().push(event);
        if let Some(wake) = self.wake.borrow().as_ref() {
            wake.signal();
        }
    }

    pub(crate) fn activate(&self, active: bool) {
        if self.active.replace(active) != active {
            self.push(Event::Input {
                message: 0x1c,
                wparam: u32::from(active),
                lparam: 0,
            });
            if !active {
                self.push(Event::FocusLost);
            }
        }
    }

    pub(crate) fn pause(&self, paused: bool) {
        if self.paused.replace(paused) != paused {
            self.push(Event::Paused(paused));
        }
    }

    pub(crate) fn request_close(&self) {
        if self.close_requested.replace(true) {
            self.force_close();
        } else {
            self.push(Event::Close);
        }
    }

    pub(crate) fn minimized(&self, minimized: bool, canvas: (u32, u32)) {
        if self.minimized.replace(minimized) == minimized {
            return;
        }
        self.push(Event::Input {
            message: 5,
            wparam: u32::from(minimized),
            lparam: if minimized {
                0
            } else {
                canvas.0.min(65535) | canvas.1.min(65535) << 16
            },
        });
        self.push(Event::Repaint);
    }

    pub(crate) fn force_close(&self) {
        self.push(Event::ForceClose);
    }
}

/// Native Linux desktop game view wrapping a `winit::window::Window`.
pub struct GameView {
    window: Arc<Window>,
    hub: Hub,
    pub(crate) vsync: Arc<adv_sync::vsync::Vsync>,
    view_size: Arc<AtomicU64>,
    client: Cell<(u32, u32)>,
    scale: Cell<f64>,
    canvas: Cell<(u32, u32)>,
    placement: Cell<Option<crate::display::Placement>>,
    pointer: RefCell<Pointer>,
    cursor: Cell<(f64, f64)>,
    buttons: Cell<u32>,
    modifiers: Cell<Modifiers>,
    fullscreen_enter: Cell<bool>,
    toggle_control: Cell<bool>,
    control_latched: Cell<bool>,
    video_cursor_regions: RefCell<Arc<[adv_runtime::VideoCursorRegion]>>,
    host_ui: RefCell<dialogs::HostUi>,
    host_cursor: Cell<(WindowId, f64, f64)>,
}

impl GameView {
    pub(crate) fn new(window: Arc<Window>, canvas: (u32, u32)) -> Rc<Self> {
        let size = window.inner_size();
        let scale = window.scale_factor().max(1.0);
        let client = (size.width, size.height);
        let window_id = window.id();
        let view_size = Arc::new(AtomicU64::new(SwapchainCompositor::pack_extent(
            client.0, client.1,
        )));
        Rc::new(Self {
            window,
            hub: Hub::new(),
            vsync: Arc::default(),
            view_size,
            client: Cell::new(client),
            scale: Cell::new(scale),
            canvas: Cell::new((canvas.0.max(1), canvas.1.max(1))),
            placement: Cell::new(None),
            pointer: RefCell::new(Pointer::default()),
            cursor: Cell::new((0.0, 0.0)),
            buttons: Cell::new(0),
            modifiers: Cell::new(Modifiers::default()),
            fullscreen_enter: Cell::new(false),
            toggle_control: Cell::new(false),
            control_latched: Cell::new(false),
            video_cursor_regions: RefCell::new(Arc::from([])),
            host_ui: RefCell::new(dialogs::HostUi::new()),
            host_cursor: Cell::new((window_id, 0.0, 0.0)),
        })
    }

    pub(crate) fn hub(&self) -> &Hub {
        &self.hub
    }

    pub(crate) fn watch(&self, wake: WakeEvent) {
        *self.hub.wake.borrow_mut() = Some(wake);
    }

    pub(crate) fn take_events(&self) -> Vec<Event> {
        std::mem::take(&mut *self.hub.events.borrow_mut())
    }

    pub(crate) fn create_display(
        &self,
        software: bool,
        wake: WakeEvent,
        cache_dir: Option<PathBuf>,
    ) -> Result<(crate::display::Startup, crate::display::Ui), String> {
        let display_handle = self
            .window
            .display_handle()
            .map_err(|e| format!("display handle: {e}"))?
            .as_raw();
        let window_handle = self
            .window
            .window_handle()
            .map_err(|e| format!("window handle: {e}"))?
            .as_raw();
        let extent = self.client.get();
        let view_size = Arc::clone(&self.view_size);
        crate::display::open_with(software, cache_dir.clone(), |device, queue| {
            let caps = crate::display::platform_caps(Some(&device));
            // SAFETY: `self.window` stays alive inside `GameView` until after
            // `Session` drops `Display` and its `SwapchainCompositor`.
            let surface = match unsafe {
                adv_gpu::LinuxSurface::new(device.clone(), display_handle, window_handle, extent)
            } {
                Ok(surface) => surface,
                Err(error) => return Ok(Err(format!("Linux Vulkan surface: {error}"))),
            };
            let compositor = Box::new(SwapchainCompositor::new(surface, caps, view_size.clone()));
            let (startup, ui) = crate::display::channel_with_cache(
                device,
                queue,
                compositor,
                extent,
                wake.clone(),
                cache_dir.as_deref(),
            )?;
            Ok(Ok((startup, ui)))
        })
    }

    pub(crate) fn native_client_size(&self) -> Result<(u32, u32), String> {
        Ok(self.client.get())
    }

    pub(crate) fn native_scale(&self) -> f64 {
        self.scale.get()
    }

    pub(crate) fn native_canvas(&self, canvas: (u32, u32)) -> Result<(), String> {
        let next = (canvas.0.max(1), canvas.1.max(1));
        if self.canvas.replace(next) != next {
            let _ = self
                .window
                .request_inner_size(LogicalSize::new(f64::from(next.0), f64::from(next.1)));
        }
        Ok(())
    }

    pub(crate) fn frame_presented(&self) {
        self.window.request_redraw();
    }

    pub(crate) fn place(&self, placement: Option<crate::display::Placement>) {
        self.placement.set(placement);
    }

    pub(crate) fn place_windows(&self, windows: Arc<[crate::display::WindowLayer]>) {
        self.pointer.borrow_mut().set_layers(windows);
    }

    pub(crate) fn set_video_cursor_regions(&self, regions: Arc<[adv_runtime::VideoCursorRegion]>) {
        *self.video_cursor_regions.borrow_mut() = regions;
        self.refresh_cursor();
    }

    fn refresh_cursor(&self) {
        let (x, y) = self.cursor.get();
        let canvas = self.map_to_canvas((x, y));
        let gx = i32::from(canvas as u16 as i16);
        let gy = i32::from((canvas >> 16) as u16 as i16);
        let hidden =
            adv_runtime::VideoCursorRegion::hidden_at(&self.video_cursor_regions.borrow(), gx, gy);
        self.window.set_cursor_visible(!hidden);
    }

    pub(crate) fn hide(&self) {
        self.window.set_visible(false);
    }

    pub(crate) fn minimize(&self) {
        self.window.set_minimized(true);
    }

    pub(crate) fn open_link(&self, url: String) {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }

    pub(crate) fn presentation(&self, menus: &MenuBar, dialogs: &DialogSet) -> Result<(), String> {
        self.host_ui.borrow_mut().store(menus, dialogs);
        Ok(())
    }

    pub(crate) fn sync_host_ui(&self, event_loop: &ActiveEventLoop) -> Result<(), String> {
        let hub = &self.hub;
        self.host_ui
            .borrow_mut()
            .sync(event_loop, &self.window, &|event| {
                hub.push(event);
            })
    }

    pub(crate) fn host_ui_owns(&self, id: WindowId) -> bool {
        self.host_ui.borrow().owns(id)
    }

    pub(crate) fn host_ui_event(&self, id: WindowId, event: &WindowEvent) {
        let hub = &self.hub;
        let mut ui = self.host_ui.borrow_mut();
        if let WindowEvent::CursorMoved { position, .. } = event {
            self.host_cursor.set((id, position.x, position.y));
            ui.pointer(id, position.x, position.y, None, &|event| hub.push(event));
        }
        if let WindowEvent::MouseInput {
            state,
            button: MouseButton::Left,
            ..
        } = event
        {
            let (cursor_id, x, y) = self.host_cursor.get();
            if cursor_id == id {
                ui.pointer(id, x, y, Some(*state == ElementState::Pressed), &|event| {
                    hub.push(event)
                });
            }
        }
        ui.event(id, event, &|event| hub.push(event));
    }

    pub(crate) fn application_focused(&self) -> bool {
        self.window.has_focus() || self.host_ui.borrow().focused()
    }

    pub(crate) fn blocks_game(&self) -> bool {
        self.host_ui.borrow().blocks_game()
    }

    pub(crate) fn sync_minimized(&self) {
        let minimized = self.window.is_minimized().unwrap_or(false);
        self.hub.minimized(minimized, self.canvas.get());
    }

    pub(crate) fn fast_forward_toggle(&self) -> bool {
        self.toggle_control.get()
    }

    pub(crate) fn set_fast_forward_toggle(&self, toggle: bool) {
        if !toggle {
            self.clear_control_latch();
        }
        self.toggle_control.set(toggle);
    }

    pub(crate) fn clear_control_latch(&self) {
        if self.control_latched.replace(false) {
            let key = keys::key(KeyCode::ControlLeft).unwrap();
            let (message, wparam, lparam) = keys::message(key, false, false, false);
            self.hub.push(Event::Input {
                message,
                wparam,
                lparam,
            });
        }
    }

    pub(crate) fn overlay_key(&self, code: u32, down: bool) {
        let message = if down {
            keys::WM_KEYDOWN
        } else {
            keys::WM_KEYUP
        };
        let lparam = 1 | u32::from(!down) << 30 | u32::from(!down) << 31;
        self.hub.push(Event::Input {
            message,
            wparam: code,
            lparam,
        });
    }

    pub(crate) fn mouse_button_code(&self, button: u8, down: bool) {
        let (flag, message) = match (button, down) {
            (0, true) => (MK_LBUTTON, WM_LBUTTONDOWN),
            (0, false) => (MK_LBUTTON, WM_LBUTTONUP),
            (1, true) => (MK_RBUTTON, WM_RBUTTONDOWN),
            (1, false) => (MK_RBUTTON, WM_RBUTTONUP),
            (2, true) => (MK_MBUTTON, WM_MBUTTONDOWN),
            (2, false) => (MK_MBUTTON, WM_MBUTTONUP),
            _ => return,
        };
        let mut buttons = self.buttons.get();
        if down {
            buttons |= flag;
        } else {
            buttons &= !flag;
        }
        self.buttons.set(buttons);
        self.send_pointer(message, self.pointer_wparam(buttons), self.cursor.get());
    }

    pub(crate) fn wheel(&self, notches: i32) {
        if notches == 0 {
            return;
        }
        let delta = (notches.saturating_mul(120)).clamp(i16::MIN as i32, i16::MAX as i32) as i16;
        let wparam = self.pointer_wparam(self.buttons.get()) | (u32::from(delta as u16) << 16);
        self.send_pointer(WM_MOUSEWHEEL, wparam, self.cursor.get());
    }

    pub(crate) fn move_cursor_delta(&self, dx: f32, dy: f32) {
        let (x, y) = self.cursor.get();
        let (w, h) = self.client.get();
        let next = (
            (x + f64::from(dx)).clamp(0.0, f64::from(w.saturating_sub(1))),
            (y + f64::from(dy)).clamp(0.0, f64::from(h.saturating_sub(1))),
        );
        self.cursor.set(next);
        self.send_pointer(WM_MOUSEMOVE, self.pointer_wparam(self.buttons.get()), next);
    }

    fn pointer_wparam(&self, buttons: u32) -> u32 {
        let mods = self.modifiers.get().state();
        let mut wparam = buttons;
        if mods.shift_key() {
            wparam |= MK_SHIFT;
        }
        if mods.control_key() || self.control_latched.get() {
            wparam |= MK_CONTROL;
        }
        wparam
    }

    fn map_to_canvas(&self, at: (f64, f64)) -> u32 {
        let (cw, ch) = self.canvas.get();
        let (vw, vh) = self.client.get();
        let rect = self.placement.get().map_or_else(
            || {
                self.hub
                    .scaling
                    .get()
                    .rectangle((f64::from(vw), f64::from(vh)), (cw, ch))
            },
            |p| p.rectangle.map(f64::from),
        );
        let [left, top, width, height] = rect;
        let x = (((at.0 - left) * f64::from(cw) / width.max(1.0)).floor() as i32)
            .clamp(0, cw.saturating_sub(1) as i32);
        let y = (((at.1 - top) * f64::from(ch) / height.max(1.0)).floor() as i32)
            .clamp(0, ch.saturating_sub(1) as i32);
        u32::from(x as i16 as u16) | (u32::from(y as i16 as u16) << 16)
    }

    fn send_pointer(&self, message: u32, wparam: u32, at: (f64, f64)) {
        let canvas = self.map_to_canvas(at);
        let event = Event::mouse(&mut self.pointer.borrow_mut(), message, wparam, at, canvas);
        self.hub.push(event);
    }

    fn on_resized(&self, width: u32, height: u32) {
        self.client.set((width, height));
        self.view_size.store(
            SwapchainCompositor::pack_extent(width, height),
            Ordering::Release,
        );
        self.hub.push(Event::Repaint);
    }

    fn on_scale_changed(&self, scale: f64) {
        self.scale.set(scale.max(1.0));
        self.hub.push(Event::Repaint);
    }

    fn toggle_fullscreen(&self) {
        let next = if self.window.fullscreen().is_some() {
            None
        } else {
            Some(Fullscreen::Borderless(None))
        };
        self.window.set_fullscreen(next);
    }
}

#[derive(Debug)]
enum UserEvent {
    Wake,
}

struct WakeBridge {
    stop: Arc<AtomicBool>,
    wake: WakeEvent,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl WakeBridge {
    fn start(wake: WakeEvent, proxy: EventLoopProxy<UserEvent>) -> Result<Self, String> {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let thread_wake = wake.clone();
        let thread = std::thread::Builder::new()
            .name("adv-linux-wake".into())
            .spawn(move || {
                while !stop_flag.load(Ordering::Acquire) {
                    match thread_wake.wait(None) {
                        Ok(true) => {
                            if stop_flag.load(Ordering::Acquire) {
                                break;
                            }
                            if proxy.send_event(UserEvent::Wake).is_err() {
                                break;
                            }
                        }
                        Ok(false) => {}
                        Err(_) => break,
                    }
                }
            })
            .map_err(|e| format!("wake bridge thread: {e}"))?;
        Ok(Self {
            stop,
            wake,
            thread: Some(thread),
        })
    }
}

impl Drop for WakeBridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.wake.signal();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum WindowTarget {
    Game,
    Auxiliary,
}

fn window_target(
    id: WindowId,
    game: WindowId,
    owns: impl FnOnce(WindowId) -> bool,
) -> Option<WindowTarget> {
    if id == game {
        Some(WindowTarget::Game)
    } else {
        owns(id).then_some(WindowTarget::Auxiliary)
    }
}

struct LinuxCliApp {
    options: Option<Options>,
    proxy: EventLoopProxy<UserEvent>,
    view: Option<Rc<GameView>>,
    session: Option<Session>,
    bridge: Option<WakeBridge>,
    result: Rc<RefCell<Option<Result<Finished, RunError>>>>,
    startup_error: Option<String>,
    exiting: Rc<Cell<bool>>,
    focus_check: Cell<bool>,
}

impl LinuxCliApp {
    fn drive(&mut self, event_loop: &ActiveEventLoop) {
        let Some(session) = self.session.as_ref() else {
            return;
        };
        if let Some(next) = session.drive_linux() {
            event_loop.set_control_flow(ControlFlow::WaitUntil(next));
        } else {
            event_loop.set_control_flow(ControlFlow::Wait);
        }
        if let Some(view) = self.view.as_ref()
            && let Err(error) = view.sync_host_ui(event_loop)
        {
            self.startup_error = Some(error);
            self.exiting.set(true);
            event_loop.exit();
        }
        if self.exiting.get() {
            event_loop.exit();
        }
    }

    fn apply_focus(&self) {
        if self.focus_check.replace(false)
            && let (Some(view), Some(session)) = (self.view.as_ref(), self.session.as_ref())
        {
            session.set_active(view.application_focused());
        }
    }
}

impl ApplicationHandler<UserEvent> for LinuxCliApp {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.session.is_some() || self.startup_error.is_some() {
            return;
        }
        let Some(options) = self.options.take() else {
            return;
        };
        let title = format!(
            "ADV — {}",
            options
                .started()
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or_default()
        );
        let attrs = WindowAttributes::default()
            .with_title(title)
            .with_inner_size(LogicalSize::new(
                f64::from(options.width),
                f64::from(options.height),
            ))
            .with_visible(!options.hidden);
        let window = match event_loop.create_window(attrs) {
            Ok(w) => Arc::new(w),
            Err(error) => {
                self.startup_error = Some(format!("create Linux window: {error}"));
                event_loop.exit();
                return;
            }
        };
        window.set_ime_allowed(true);
        let view = GameView::new(Arc::clone(&window), (options.width, options.height));
        let output = Rc::clone(&self.result);
        let exiting = Rc::clone(&self.exiting);
        let proxy = self.proxy.clone();
        let session = match Session::new(
            Rc::clone(&view),
            options,
            Box::new(move |value| {
                *output.borrow_mut() = Some(value);
                exiting.set(true);
                let _ = proxy.send_event(UserEvent::Wake);
            }),
        ) {
            Ok(session) => session,
            Err(error) => {
                self.startup_error = Some(error);
                event_loop.exit();
                return;
            }
        };
        let bridge = match WakeBridge::start(session.wake_event(), self.proxy.clone()) {
            Ok(bridge) => bridge,
            Err(error) => {
                drop(session);
                self.startup_error = Some(error);
                event_loop.exit();
                return;
            }
        };
        self.view = Some(view);
        self.session = Some(session);
        self.bridge = Some(bridge);
        self.drive(event_loop);
    }

    fn user_event(&mut self, event_loop: &ActiveEventLoop, _event: UserEvent) {
        self.drive(event_loop);
    }

    fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
        if self.exiting.get() {
            event_loop.exit();
            return;
        }
        self.apply_focus();
        self.drive(event_loop);
    }

    fn window_event(
        &mut self,
        event_loop: &ActiveEventLoop,
        window_id: WindowId,
        event: WindowEvent,
    ) {
        let Some(view) = self.view.as_ref() else {
            return;
        };
        match window_target(window_id, view.window.id(), |id| view.host_ui_owns(id)) {
            Some(WindowTarget::Game) => {}
            Some(WindowTarget::Auxiliary) => {
                view.host_ui_event(window_id, &event);
                if matches!(event, WindowEvent::Focused(_)) {
                    self.focus_check.set(true);
                }
                self.drive(event_loop);
                return;
            }
            // A replaced popup may still have events queued for its old native window.
            None => return,
        }
        if view.blocks_game()
            && !matches!(
                event,
                WindowEvent::CloseRequested
                    | WindowEvent::RedrawRequested
                    | WindowEvent::Resized(_)
                    | WindowEvent::ScaleFactorChanged { .. }
                    | WindowEvent::ModifiersChanged(_)
                    | WindowEvent::Focused(_)
                    | WindowEvent::MouseInput {
                        state: ElementState::Released,
                        ..
                    }
            )
        {
            self.drive(event_loop);
            return;
        }
        match event {
            WindowEvent::CloseRequested => {
                view.hub().request_close();
            }
            WindowEvent::Resized(size) => {
                view.on_resized(size.width, size.height);
                view.sync_minimized();
            }
            WindowEvent::Occluded(_) => {
                view.sync_minimized();
            }
            WindowEvent::ScaleFactorChanged { scale_factor, .. } => {
                view.on_scale_changed(scale_factor);
                let size = view.window.inner_size();
                view.on_resized(size.width, size.height);
            }
            WindowEvent::Focused(_) => {
                self.focus_check.set(true);
                view.sync_minimized();
            }
            WindowEvent::ModifiersChanged(modifiers) => {
                view.modifiers.set(modifiers);
            }
            WindowEvent::CursorMoved { position, .. } => {
                let at = (position.x, position.y);
                view.cursor.set(at);
                view.refresh_cursor();
                view.send_pointer(WM_MOUSEMOVE, view.pointer_wparam(view.buttons.get()), at);
            }
            WindowEvent::MouseInput { state, button, .. } => {
                let down = state == ElementState::Pressed;
                match button {
                    MouseButton::Left => view.mouse_button_code(0, down),
                    MouseButton::Right => view.mouse_button_code(1, down),
                    MouseButton::Middle => view.mouse_button_code(2, down),
                    _ => {}
                }
            }
            WindowEvent::MouseWheel { delta, .. } => {
                let notches = match delta {
                    MouseScrollDelta::LineDelta(_, y) => y.round() as i32,
                    MouseScrollDelta::PixelDelta(pos) => (pos.y / 32.0).round() as i32,
                };
                view.wheel(notches);
            }
            WindowEvent::KeyboardInput { event, .. } => {
                let down = event.state == ElementState::Pressed;
                let mods = view.modifiers.get().state();
                let alt = mods.alt_key() && !mods.control_key();
                if let PhysicalKey::Code(code) = event.physical_key {
                    if keys::fullscreen_key(code, down, event.repeat, alt, &view.fullscreen_enter) {
                        if down && !event.repeat {
                            view.toggle_fullscreen();
                        }
                        return;
                    }
                    if matches!(code, KeyCode::ControlLeft | KeyCode::ControlRight)
                        && view.toggle_control.get()
                    {
                        if down && !event.repeat {
                            let next = !view.control_latched.get();
                            view.control_latched.set(next);
                            if let Some(key) = keys::key(code) {
                                let (message, wparam, lparam) =
                                    keys::message(key, next, false, false);
                                view.hub().push(Event::Input {
                                    message,
                                    wparam,
                                    lparam,
                                });
                            }
                        }
                        return;
                    }
                    if let Some(key) = keys::key(code) {
                        let (message, wparam, lparam) = keys::message(key, down, event.repeat, alt);
                        view.hub().push(Event::Input {
                            message,
                            wparam,
                            lparam,
                        });
                    }
                }
                if down
                    && !mods.control_key()
                    && !mods.alt_key()
                    && !mods.super_key()
                    && let Some(text) = event.text.as_deref()
                {
                    let printable: String = text.chars().filter(|c| !c.is_control()).collect();
                    if !printable.is_empty()
                        && let Some(session) = self.session.as_ref()
                    {
                        session.post_text(&printable);
                    }
                }
            }
            WindowEvent::Ime(Ime::Commit(text)) => {
                if !text.is_empty()
                    && let Some(session) = self.session.as_ref()
                {
                    session.post_text(&text);
                }
            }
            WindowEvent::RedrawRequested => {
                view.vsync
                    .publish(Instant::now(), Duration::from_nanos(16_666_667));
                if let Some(session) = self.session.as_ref() {
                    session.refreshed_linux();
                }
            }
            _ => {}
        }
        self.drive(event_loop);
    }
}

pub(crate) fn run_cli(options: Options) -> Result<u8, String> {
    let event_loop = EventLoop::<UserEvent>::with_user_event()
        .build()
        .map_err(|e| format!("Linux event loop: {e}"))?;
    let proxy = event_loop.create_proxy();
    let result = Rc::new(RefCell::new(None));
    let mut app = LinuxCliApp {
        options: Some(options),
        proxy,
        view: None,
        session: None,
        bridge: None,
        result: Rc::clone(&result),
        startup_error: None,
        exiting: Rc::new(Cell::new(false)),
        focus_check: Cell::new(false),
    };
    event_loop
        .run_app(&mut app)
        .map_err(|e| format!("Linux event loop run: {e}"))?;
    drop(app.bridge.take());
    drop(app.session.take());
    drop(app.view.take());
    if let Some(error) = app.startup_error {
        return Err(error);
    }
    result
        .borrow_mut()
        .take()
        .unwrap_or_else(|| {
            Err(RunError::from(
                "application run loop stopped before the game finished".to_owned(),
            ))
        })
        .map(|finished| finished.exit_code)
        .map_err(|error| error.message)
}

#[cfg(test)]
mod tests {
    use super::*;

    // spec: HOST-MENU-1
    #[test]
    fn events_from_a_retired_popup_are_not_routed_to_the_game() {
        let game = WindowId::from(1);
        let old_popup = WindowId::from(2);
        let new_popup = WindowId::from(3);
        let owns = |id| id == new_popup;
        assert_eq!(window_target(old_popup, game, owns), None);
        assert_eq!(
            window_target(new_popup, game, owns),
            Some(WindowTarget::Auxiliary)
        );
        assert_eq!(window_target(game, game, owns), Some(WindowTarget::Game));
    }
}
