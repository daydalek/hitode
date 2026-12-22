//! Linux CLI dialogs and menus: guest snapshots become host windows whose
//! pixels are drawn here and whose input returns as dialog and menu events.

use adv_device::ui::Rect;
use adv_runtime::{
    ControlKind, DialogControl, DialogEvent, DialogSet, DialogTarget, DialogWindow, MenuBar,
    MenuEvent, MenuItem, PopupPresentation,
};
use fontdb::{Database, Family, Query};
use skrifa::{
    FontRef, MetadataProvider,
    instance::{LocationRef, Size},
    outline::{DrawSettings, OutlinePen},
};
use softbuffer::{Context, Surface};
use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::sync::Arc;
use winit::dpi::{LogicalPosition, LogicalSize};
use winit::event::{ElementState, MouseScrollDelta, WindowEvent};
use winit::event_loop::ActiveEventLoop;
use winit::keyboard::{Key, NamedKey};
use winit::window::{Window, WindowAttributes, WindowId};
use zeno::{Command, Mask, Vector};

const FACE: u32 = 0x00f0_f0f0;
const TEXT: u32 = 0x0020_2020;
const BUTTON: u32 = 0x00e4_e4e4;
const BUTTON_EDGE: u32 = 0x0080_8080;
const EDIT: u32 = 0x00ff_ffff;
const DISABLED: u32 = 0x00a0_a0a0;
const MENU: u32 = 0x00f4_f4f4;
const MENU_HOT: u32 = 0x00c8_d8f0;
const BAR_HEIGHT: u32 = 24;
const MF_SEPARATOR: u32 = 0x800;

pub(super) struct HostUi {
    pending_dialogs: DialogSet,
    pending_menu: MenuBar,
    last_bar: MenuBar,
    dialogs: BTreeMap<u32, HostDialog>,
    menu: Option<HostMenu>,
    popup: Option<HostPopup>,
    font: Option<Font>,
    blocks_game: bool,
    dirty: bool,
}

impl HostUi {
    pub(super) fn new() -> Self {
        Self {
            pending_dialogs: DialogSet::default(),
            pending_menu: MenuBar::default(),
            last_bar: MenuBar::default(),
            dialogs: BTreeMap::new(),
            menu: None,
            popup: None,
            font: Font::load(),
            blocks_game: false,
            dirty: false,
        }
    }

    pub(super) fn store(&mut self, menus: &MenuBar, dialogs: &DialogSet) {
        if self.pending_menu != *menus || self.pending_dialogs != *dialogs {
            self.dirty = true;
        }
        if menus.popup.is_none() {
            self.last_bar = menus.clone();
        }
        self.pending_menu = menus.clone();
        self.pending_dialogs = dialogs.clone();
        self.blocks_game = dialogs.blocks_game;
    }

    pub(super) fn blocks_game(&self) -> bool {
        self.blocks_game
    }

    pub(super) fn owns(&self, id: WindowId) -> bool {
        self.dialogs.values().any(|dialog| dialog.window.id() == id)
            || self
                .menu
                .as_ref()
                .is_some_and(|menu| menu.window.id() == id)
            || self
                .popup
                .as_ref()
                .is_some_and(|popup| popup.window.id() == id)
    }

    pub(super) fn focused(&self) -> bool {
        self.dialogs
            .values()
            .any(|dialog| dialog.window.has_focus())
            || self
                .menu
                .as_ref()
                .is_some_and(|menu| menu.window.has_focus())
            || self
                .popup
                .as_ref()
                .is_some_and(|popup| popup.window.has_focus())
    }

    pub(super) fn sync(
        &mut self,
        event_loop: &ActiveEventLoop,
        owner: &Window,
        _push: &dyn Fn(super::Event),
    ) -> Result<(), String> {
        if !self.dirty {
            return Ok(());
        }
        self.dirty = false;
        let gone: Vec<u32> = self
            .dialogs
            .keys()
            .copied()
            .filter(|hwnd| {
                !self
                    .pending_dialogs
                    .dialogs
                    .iter()
                    .any(|dialog| dialog.target.hwnd == *hwnd)
            })
            .collect();
        for hwnd in gone {
            self.dialogs.remove(&hwnd);
        }
        for source in &self.pending_dialogs.dialogs {
            if !source.visible {
                self.dialogs.remove(&source.target.hwnd);
                continue;
            }
            if let Some(dialog) = self.dialogs.get_mut(&source.target.hwnd) {
                dialog.set_owner(owner);
                dialog.update(source)?;
            } else {
                self.dialogs.insert(
                    source.target.hwnd,
                    HostDialog::open(event_loop, owner, source, self.font.clone())?,
                );
            }
        }
        if self.last_bar.items.is_empty() {
            self.menu = None;
        } else if let Some(menu) = self.menu.as_mut() {
            menu.update(&self.last_bar, owner)?;
        } else {
            self.menu = Some(HostMenu::open(
                event_loop,
                owner,
                &self.last_bar,
                self.font.clone(),
            )?);
        }
        if let Some(popup) = self.pending_menu.popup.clone() {
            if let Some(host) = self.popup.as_mut() {
                host.update(&self.pending_menu, &popup)?;
            } else {
                self.popup = Some(HostPopup::open(
                    event_loop,
                    owner,
                    &self.pending_menu,
                    &popup,
                    self.font.clone(),
                )?);
            }
        } else {
            self.popup = None;
        }
        Ok(())
    }

    pub(super) fn event(
        &mut self,
        id: WindowId,
        event: &WindowEvent,
        push: &dyn Fn(super::Event),
    ) -> bool {
        if let Some(menu) = self.menu.as_mut()
            && menu.window.id() == id
        {
            menu.event(event, push);
            return true;
        }
        if let Some(popup) = self.popup.as_mut()
            && popup.window.id() == id
        {
            popup.event(event, push);
            return true;
        }
        let Some(hwnd) = self
            .dialogs
            .iter()
            .find(|(_, dialog)| dialog.window.id() == id)
            .map(|(&hwnd, _)| hwnd)
        else {
            return false;
        };
        if let Some(dialog) = self.dialogs.get_mut(&hwnd) {
            dialog.event(event, push);
        }
        true
    }

    pub(super) fn pointer(
        &mut self,
        id: WindowId,
        x: f64,
        y: f64,
        pressed: Option<bool>,
        push: &dyn Fn(super::Event),
    ) {
        if let Some(menu) = self.menu.as_mut()
            && menu.window.id() == id
        {
            if pressed == Some(true) {
                let scale = menu.window.scale_factor().max(1.0);
                menu.press(x / scale, y / scale, push);
            }
            return;
        }
        if let Some(popup) = self.popup.as_mut()
            && popup.window.id() == id
        {
            if pressed == Some(true) {
                let scale = popup.window.scale_factor().max(1.0);
                popup.press(x / scale, y / scale, push);
            }
            return;
        }
        if let Some(dialog) = self
            .dialogs
            .values_mut()
            .find(|dialog| dialog.window.id() == id)
        {
            let scale = dialog.window.scale_factor().max(1.0);
            dialog.pointer(x / scale, y / scale, pressed, push);
        }
    }
}

struct HostDialog {
    window: Arc<Window>,
    surface: Surface<Arc<Window>, Arc<Window>>,
    source: DialogWindow,
    focus: Option<DialogTarget>,
    edit: String,
    font: Option<Font>,
    open_list: Option<DialogTarget>,
    tracking: Option<DialogTarget>,
    track_now: i32,
    shift: bool,
    owner_origin: (i32, i32),
    list_scroll: BTreeMap<u32, i32>,
}

impl HostDialog {
    fn open(
        event_loop: &ActiveEventLoop,
        owner: &Window,
        source: &DialogWindow,
        font: Option<Font>,
    ) -> Result<Self, String> {
        let width = source.client_size.0.max(80) as u32;
        let height = source.client_size.1.max(40) as u32;
        let mut attrs = WindowAttributes::default()
            .with_title(source.text.clone())
            .with_inner_size(LogicalSize::new(f64::from(width), f64::from(height)))
            .with_resizable(false);
        let owner_origin = owner_logical_origin(owner);
        if let Some(origin) = owner_origin {
            attrs = attrs.with_position(LogicalPosition::new(
                origin.0 + f64::from(source.rect.left),
                origin.1 + f64::from(source.rect.top),
            ));
        }
        let window = Arc::new(
            event_loop
                .create_window(attrs)
                .map_err(|error| format!("Linux dialog window: {error}"))?,
        );
        window.set_ime_allowed(true);
        let context = Context::new(window.clone())
            .map_err(|error| format!("Linux dialog surface: {error}"))?;
        let surface = Surface::new(&context, window.clone())
            .map_err(|error| format!("Linux dialog surface: {error}"))?;
        let focus = source
            .controls
            .iter()
            .find(|control| control.target.hwnd == source.focus)
            .map(|control| control.target);
        let edit = focus
            .and_then(|target| {
                source
                    .controls
                    .iter()
                    .find(|control| control.target == target && control.kind == ControlKind::Edit)
            })
            .map(|control| control.text.clone())
            .unwrap_or_default();
        let mut dialog = Self {
            window,
            surface,
            source: source.clone(),
            focus,
            edit,
            font,
            open_list: None,
            tracking: None,
            track_now: 0,
            shift: false,
            owner_origin: owner_origin
                .map(|origin| (origin.0.round() as i32, origin.1.round() as i32))
                .unwrap_or((0, 0)),
            list_scroll: BTreeMap::new(),
        };
        dialog.reveal_lists();
        dialog.paint()?;
        if source.enabled {
            dialog.window.focus_window();
        }
        Ok(dialog)
    }

    fn set_owner(&mut self, owner: &Window) {
        if let Some(origin) = owner_logical_origin(owner) {
            self.owner_origin = (origin.0.round() as i32, origin.1.round() as i32);
        }
    }

    fn update(&mut self, source: &DialogWindow) -> Result<(), String> {
        let resized =
            self.source.client_size != source.client_size || self.source.text != source.text;
        let guest_focus_changed = self.source.focus != source.focus;
        if guest_focus_changed {
            self.focus = snapshot_focus(source);
            self.edit = edit_buffer(source, self.focus);
        } else if let Some(focus) = self.focus
            && let Some(control) = source
                .controls
                .iter()
                .find(|control| control.target == focus && control.kind == ControlKind::Edit)
            && self
                .source
                .controls
                .iter()
                .find(|old| old.target == focus)
                .is_none_or(|old| old.text != control.text)
        {
            self.edit = control.text.clone();
        }
        self.source = source.clone();
        self.reveal_lists();
        if resized {
            self.window.set_title(&source.text);
        }
        self.fit_window();
        self.paint()
    }

    fn reveal_lists(&mut self) {
        for (control, rect) in placed_controls(&self.source) {
            if control.kind != ControlKind::List {
                continue;
            }
            let rows = list_rows(rect);
            let scroll = self
                .list_scroll
                .get(&control.target.hwnd)
                .copied()
                .unwrap_or(0);
            self.list_scroll.insert(
                control.target.hwnd,
                reveal_selection(scroll, control.selection, control.items.len(), rows),
            );
        }
    }

    fn fit_window(&self) {
        let width = self.source.client_size.0.max(80) as u32;
        let mut height = self.source.client_size.1.max(40) as u32;
        if let Some(target) = self.open_list
            && let Some((control, rect)) = placed_controls(&self.source)
                .into_iter()
                .find(|(control, _)| control.target == target)
        {
            let drop = rect.bottom.max(0) as u32 + 16 * control.items.len() as u32;
            height = height.max(drop);
        }
        let scale = self.window.scale_factor().max(1.0);
        let size = self.window.inner_size();
        let want = (
            (f64::from(width) * scale).round() as u32,
            (f64::from(height) * scale).round() as u32,
        );
        if (size.width, size.height) != want {
            let _ = self
                .window
                .request_inner_size(LogicalSize::new(f64::from(width), f64::from(height)));
        }
    }

    fn event(&mut self, event: &WindowEvent, push: &dyn Fn(super::Event)) {
        if !self.source.enabled
            && matches!(
                event,
                WindowEvent::CloseRequested
                    | WindowEvent::KeyboardInput { .. }
                    | WindowEvent::Ime(_)
                    | WindowEvent::MouseInput { .. }
            )
        {
            return;
        }
        match event {
            WindowEvent::CloseRequested => {
                push(super::Event::Dialog(DialogEvent::Close(self.source.target)));
            }
            WindowEvent::Focused(true) => {
                push(super::Event::Dialog(DialogEvent::Activate(
                    self.source.target,
                )));
            }
            WindowEvent::Moved(position) => {
                let scale = self.window.scale_factor().max(1.0);
                let (x, y) = guest_dialog_origin(position.x, position.y, self.owner_origin, scale);
                push(super::Event::Dialog(DialogEvent::Move {
                    target: self.source.target,
                    x,
                    y,
                }));
            }
            WindowEvent::MouseWheel { delta, .. } => {
                self.scroll_list(*delta);
            }
            WindowEvent::RedrawRequested | WindowEvent::ScaleFactorChanged { .. } => {
                let _ = self.paint();
            }
            WindowEvent::ModifiersChanged(modifiers) => {
                self.shift = modifiers.state().shift_key();
            }
            WindowEvent::KeyboardInput { event, .. } if event.state == ElementState::Pressed => {
                self.key(event, push);
            }
            WindowEvent::Ime(winit::event::Ime::Commit(text)) => {
                self.insert_text(text, push);
            }
            _ => {}
        }
    }

    fn pointer(&mut self, x: f64, y: f64, pressed: Option<bool>, push: &dyn Fn(super::Event)) {
        if !self.source.enabled {
            return;
        }
        match pressed {
            Some(true) => self.press(x, y, push),
            Some(false) => self.release(push),
            None => self.drag(x, y, push),
        }
    }

    fn press(&mut self, x: f64, y: f64, push: &dyn Fn(super::Event)) {
        if let Some(target) = self.open_list
            && let Some(index) = list_index(&self.source, target, x, y, 0)
        {
            push(super::Event::Dialog(DialogEvent::Select { target, index }));
            self.open_list = None;
            self.fit_window();
            let _ = self.paint();
            return;
        }
        let Some(control) = hit(&self.source, x, y) else {
            self.open_list = None;
            self.fit_window();
            return;
        };
        if !control.enabled || !control.visible {
            return;
        }
        self.focus = Some(control.target);
        push(super::Event::Dialog(DialogEvent::Focus(control.target)));
        match control.kind {
            ControlKind::Push | ControlKind::Check | ControlKind::Radio => {
                push(super::Event::Dialog(DialogEvent::Click(control.target)));
            }
            ControlKind::Edit => {
                self.edit = control.text.clone();
            }
            ControlKind::Combo => {
                self.open_list = if self.open_list == Some(control.target) {
                    None
                } else {
                    Some(control.target)
                };
                self.fit_window();
            }
            ControlKind::List => {
                let scroll = self
                    .list_scroll
                    .get(&control.target.hwnd)
                    .copied()
                    .unwrap_or(0);
                if let Some(index) = list_index(&self.source, control.target, x, y, scroll) {
                    push(super::Event::Dialog(DialogEvent::Select {
                        target: control.target,
                        index,
                    }));
                }
            }
            ControlKind::Track => {
                self.tracking = Some(control.target);
                self.track(control.target, x, y, 5, push);
            }
            _ => {}
        }
        let _ = self.paint();
    }

    fn scroll_list(&mut self, delta: MouseScrollDelta) {
        let Some(target) = self.focus else {
            return;
        };
        let Some((control, rect)) = placed_controls(&self.source)
            .into_iter()
            .find(|(control, _)| control.target == target && control.kind == ControlKind::List)
        else {
            return;
        };
        let step = match delta {
            MouseScrollDelta::LineDelta(_, y) => -y.round() as i32,
            MouseScrollDelta::PixelDelta(pos) => -(pos.y / 16.0).round() as i32,
        };
        if step == 0 {
            return;
        }
        let rows = list_rows(rect);
        let scroll = self.list_scroll.get(&target.hwnd).copied().unwrap_or(0) + step;
        self.list_scroll
            .insert(target.hwnd, clamp_scroll(scroll, control.items.len(), rows));
        let _ = self.paint();
    }

    fn drag(&mut self, x: f64, y: f64, push: &dyn Fn(super::Event)) {
        if let Some(target) = self.tracking {
            self.track(target, x, y, 5, push);
        }
    }

    fn release(&mut self, push: &dyn Fn(super::Event)) {
        if let Some(target) = self.tracking.take() {
            let value = self.track_now;
            push(super::Event::Dialog(DialogEvent::Track {
                target,
                value,
                code: 4,
            }));
            push(super::Event::Dialog(DialogEvent::Track {
                target,
                value,
                code: 8,
            }));
            let _ = self.paint();
        }
    }

    fn track(
        &mut self,
        target: DialogTarget,
        x: f64,
        y: f64,
        code: u16,
        push: &dyn Fn(super::Event),
    ) {
        let Some((control, rect)) = placed_controls(&self.source)
            .into_iter()
            .find(|(control, _)| control.target == target)
        else {
            return;
        };
        let Some((min, max)) = control.range else {
            return;
        };
        let vertical = control.style & 0x2 != 0;
        let value = track_value(x, y, rect, min, max, vertical);
        self.track_now = value;
        push(super::Event::Dialog(DialogEvent::Track {
            target,
            value,
            code,
        }));
        let _ = self.paint();
    }

    fn key(&mut self, event: &winit::event::KeyEvent, push: &dyn Fn(super::Event)) {
        if !self.source.enabled {
            return;
        }
        let Some(target) = self.focus.or(Some(self.source.target)) else {
            return;
        };
        let key = match event.logical_key {
            Key::Named(NamedKey::Tab) => Some(9),
            Key::Named(NamedKey::Enter) => Some(13),
            Key::Named(NamedKey::Escape) => Some(27),
            _ => None,
        };
        if let Some(key) = key {
            push(super::Event::Dialog(DialogEvent::Key {
                target,
                key,
                shift: self.shift,
            }));
            return;
        }
        match event.logical_key {
            Key::Named(NamedKey::Backspace) => {
                if self.focused_edit() {
                    self.edit.pop();
                    self.commit_edit(push);
                }
            }
            _ => {
                if let Some(text) = event.text.as_deref() {
                    self.insert_text(text, push);
                }
            }
        }
    }

    fn focused_edit(&self) -> bool {
        self.focus.is_some_and(|target| {
            self.source.controls.iter().any(|control| {
                control.target == target && control.kind == ControlKind::Edit && control.enabled
            })
        })
    }

    fn insert_text(&mut self, text: &str, push: &dyn Fn(super::Event)) {
        if !self.focused_edit() {
            return;
        }
        for ch in text.chars().filter(|ch| !ch.is_control()) {
            self.edit.push(ch);
        }
        self.commit_edit(push);
    }

    fn commit_edit(&mut self, push: &dyn Fn(super::Event)) {
        let Some(target) = self.focus else {
            return;
        };
        push(super::Event::Dialog(DialogEvent::Text {
            target,
            text: self.edit.clone(),
        }));
        let _ = self.paint();
    }

    fn paint(&mut self) -> Result<(), String> {
        let size = self.window.inner_size();
        let width = size.width.max(1);
        let height = size.height.max(1);
        let scale = self.window.scale_factor().max(1.0);
        self.surface
            .resize(
                NonZeroU32::new(width).unwrap(),
                NonZeroU32::new(height).unwrap(),
            )
            .map_err(|error| format!("Linux dialog resize: {error}"))?;
        let mut buffer = self
            .surface
            .buffer_mut()
            .map_err(|error| format!("Linux dialog buffer: {error}"))?;
        fill(&mut buffer, width, height, FACE);
        let placed = placed_controls(&self.source);
        for (control, rect) in placed {
            if !control.visible || control.kind == ControlKind::Container {
                continue;
            }
            let edit = (self.focus == Some(control.target) && control.kind == ControlKind::Edit)
                .then_some(self.edit.as_str());
            let list_top = self
                .list_scroll
                .get(&control.target.hwnd)
                .copied()
                .unwrap_or(0);
            draw_control(
                &mut buffer,
                width,
                height,
                control,
                rect,
                self.font.as_ref(),
                self.focus == Some(control.target),
                edit,
                scale,
                list_top,
            );
        }
        if let Some(target) = self.open_list
            && let Some((control, rect)) = placed_controls(&self.source)
                .into_iter()
                .find(|(control, _)| control.target == target)
        {
            draw_drop_list(
                &mut buffer,
                width,
                height,
                control,
                rect,
                self.font.as_ref(),
                scale,
            );
        }
        buffer
            .present()
            .map_err(|error| format!("Linux dialog present: {error}"))
    }
}

struct HostMenu {
    window: Arc<Window>,
    surface: Surface<Arc<Window>, Arc<Window>>,
    bar: MenuBar,
    open: Option<usize>,
    logical_width: u32,
    font: Option<Font>,
}

impl HostMenu {
    fn open(
        event_loop: &ActiveEventLoop,
        owner: &Window,
        bar: &MenuBar,
        font: Option<Font>,
    ) -> Result<Self, String> {
        let logical_width = logical_width(owner).max(160);
        let mut attrs = WindowAttributes::default()
            .with_title("Menu")
            .with_inner_size(LogicalSize::new(
                f64::from(logical_width),
                f64::from(BAR_HEIGHT),
            ))
            .with_resizable(false)
            .with_decorations(false);
        if let Ok(origin) = owner.outer_position() {
            let scale = owner.scale_factor().max(1.0);
            attrs = attrs.with_position(LogicalPosition::new(
                f64::from(origin.x) / scale,
                f64::from(origin.y) / scale - f64::from(BAR_HEIGHT),
            ));
        }
        let window = Arc::new(
            event_loop
                .create_window(attrs)
                .map_err(|error| format!("Linux menu window: {error}"))?,
        );
        let context =
            Context::new(window.clone()).map_err(|error| format!("Linux menu surface: {error}"))?;
        let surface = Surface::new(&context, window.clone())
            .map_err(|error| format!("Linux menu surface: {error}"))?;
        let mut menu = Self {
            window,
            surface,
            bar: bar.clone(),
            open: None,
            logical_width,
            font,
        };
        menu.paint()?;
        Ok(menu)
    }

    fn update(&mut self, bar: &MenuBar, owner: &Window) -> Result<(), String> {
        let width = logical_width(owner).max(160);
        let changed = self.bar != *bar || self.logical_width != width;
        self.bar = bar.clone();
        self.logical_width = width;
        if self.open.is_some_and(|index| index >= self.bar.items.len()) {
            self.open = None;
        }
        if changed {
            self.resize();
            self.paint()?;
        }
        Ok(())
    }

    fn resize(&self) {
        let rows = self
            .open
            .and_then(|index| self.bar.items.get(index))
            .map(|item| visible_rows(&item.children))
            .unwrap_or(0);
        let height = BAR_HEIGHT + rows * BAR_HEIGHT;
        let _ = self.window.request_inner_size(LogicalSize::new(
            f64::from(self.logical_width),
            f64::from(height),
        ));
    }

    fn event(&mut self, event: &WindowEvent, push: &dyn Fn(super::Event)) {
        match event {
            WindowEvent::RedrawRequested | WindowEvent::ScaleFactorChanged { .. } => {
                let _ = self.paint();
            }
            WindowEvent::CloseRequested => {
                push(super::Event::Menu(MenuEvent::Cancel {
                    window: self.bar.key.window,
                    root: self.bar.key.menu,
                }));
            }
            _ => {}
        }
    }

    fn press(&mut self, x: f64, y: f64, push: &dyn Fn(super::Event)) {
        if !self.bar.key.enabled {
            return;
        }
        let y = y.max(0.0) as u32;
        if y < BAR_HEIGHT {
            let mut left = 8u32;
            for (index, item) in self.bar.items.iter().enumerate() {
                if separator(item) {
                    continue;
                }
                let label = menu_text(item);
                let width = item_width(self.font.as_ref(), &label);
                if (x as u32) >= left && (x as u32) < left + width {
                    if !item_enabled(&self.bar, item) {
                        return;
                    }
                    if item.children.is_empty() {
                        push(super::Event::Menu(MenuEvent::Command(item.command)));
                        self.open = None;
                    } else {
                        push(super::Event::Menu(MenuEvent::Initialize {
                            window: self.bar.key.window,
                            root: self.bar.key.menu,
                            menu: item.submenu,
                            position: Some(index as u16),
                        }));
                        self.open = if self.open == Some(index) {
                            None
                        } else {
                            Some(index)
                        };
                    }
                    self.resize();
                    let _ = self.paint();
                    return;
                }
                left += width;
            }
            return;
        }
        let Some(index) = self.open else {
            return;
        };
        let Some(item) = self.bar.items.get(index) else {
            return;
        };
        let row = ((y - BAR_HEIGHT) / BAR_HEIGHT) as usize;
        if let Some(child) = visible_children(&item.children).get(row)
            && item_enabled(&self.bar, child)
            && child.children.is_empty()
        {
            push(super::Event::Menu(MenuEvent::Command(child.command)));
            self.open = None;
            self.resize();
            let _ = self.paint();
        }
    }

    fn paint(&mut self) -> Result<(), String> {
        let size = self.window.inner_size();
        let width = size.width.max(1);
        let height = size.height.max(1);
        let scale = self.window.scale_factor().max(1.0);
        self.surface
            .resize(
                NonZeroU32::new(width).unwrap(),
                NonZeroU32::new(height).unwrap(),
            )
            .map_err(|error| format!("Linux menu resize: {error}"))?;
        let mut buffer = self
            .surface
            .buffer_mut()
            .map_err(|error| format!("Linux menu buffer: {error}"))?;
        fill(&mut buffer, width, height, MENU);
        let mut left = 8u32;
        for (index, item) in self.bar.items.iter().enumerate() {
            if separator(item) {
                continue;
            }
            let label = menu_text(item);
            let item_width = item_width(self.font.as_ref(), &label);
            let enabled = item_enabled(&self.bar, item);
            if self.open == Some(index) {
                rect_fill(
                    &mut buffer,
                    width,
                    height,
                    scaled(left, scale),
                    0,
                    scaled(item_width, scale),
                    scaled(BAR_HEIGHT, scale),
                    MENU_HOT,
                );
            }
            draw_text(
                &mut buffer,
                width,
                height,
                self.font.as_ref(),
                scaled(left + 6, scale),
                scaled(5, scale),
                &label,
                if enabled { TEXT } else { DISABLED },
                scale,
            );
            left += item_width;
        }
        if let Some(index) = self.open
            && let Some(item) = self.bar.items.get(index)
        {
            for (row, child) in visible_children(&item.children).iter().enumerate() {
                let top = BAR_HEIGHT + row as u32 * BAR_HEIGHT;
                if separator(child) {
                    rect_fill(
                        &mut buffer,
                        width,
                        height,
                        scaled(8, scale),
                        scaled(top + BAR_HEIGHT / 2, scale),
                        width.saturating_sub(scaled(16, scale)),
                        1,
                        BUTTON_EDGE,
                    );
                    continue;
                }
                draw_text(
                    &mut buffer,
                    width,
                    height,
                    self.font.as_ref(),
                    scaled(10, scale),
                    scaled(top + 5, scale),
                    &menu_text(child),
                    if item_enabled(&self.bar, child) {
                        TEXT
                    } else {
                        DISABLED
                    },
                    scale,
                );
            }
        }
        buffer
            .present()
            .map_err(|error| format!("Linux menu present: {error}"))
    }
}

struct HostPopup {
    window: Arc<Window>,
    surface: Surface<Arc<Window>, Arc<Window>>,
    bar: MenuBar,
    font: Option<Font>,
}

impl HostPopup {
    fn open(
        event_loop: &ActiveEventLoop,
        owner: &Window,
        bar: &MenuBar,
        popup: &PopupPresentation,
        font: Option<Font>,
    ) -> Result<Self, String> {
        let rows = visible_rows(&bar.items).max(1);
        let width = popup_width(font.as_ref(), &bar.items);
        let mut attrs = WindowAttributes::default()
            .with_title("Popup")
            .with_inner_size(LogicalSize::new(
                f64::from(width),
                f64::from(rows * BAR_HEIGHT),
            ))
            .with_resizable(false)
            .with_decorations(false);
        if let Ok(origin) = owner.outer_position() {
            let scale = owner.scale_factor().max(1.0);
            attrs = attrs.with_position(LogicalPosition::new(
                f64::from(origin.x) / scale + f64::from(popup.x),
                f64::from(origin.y) / scale + f64::from(popup.y),
            ));
        }
        let window = Arc::new(
            event_loop
                .create_window(attrs)
                .map_err(|error| format!("Linux popup window: {error}"))?,
        );
        let context = Context::new(window.clone())
            .map_err(|error| format!("Linux popup surface: {error}"))?;
        let surface = Surface::new(&context, window.clone())
            .map_err(|error| format!("Linux popup surface: {error}"))?;
        let mut host = Self {
            window,
            surface,
            bar: bar.clone(),
            font,
        };
        host.paint()?;
        Ok(host)
    }

    fn update(&mut self, bar: &MenuBar, popup: &PopupPresentation) -> Result<(), String> {
        let rows = visible_rows(&bar.items).max(1);
        let width = popup_width(self.font.as_ref(), &bar.items);
        self.bar = bar.clone();
        let _ = self.window.request_inner_size(LogicalSize::new(
            f64::from(width),
            f64::from(rows * BAR_HEIGHT),
        ));
        let _ = popup;
        self.paint()
    }

    fn event(&mut self, event: &WindowEvent, push: &dyn Fn(super::Event)) {
        match event {
            WindowEvent::RedrawRequested | WindowEvent::ScaleFactorChanged { .. } => {
                let _ = self.paint();
            }
            WindowEvent::CloseRequested => {
                push(super::Event::Menu(MenuEvent::Cancel {
                    window: self.bar.key.window,
                    root: self.bar.key.menu,
                }));
            }
            _ => {}
        }
    }

    fn press(&mut self, _x: f64, y: f64, push: &dyn Fn(super::Event)) {
        let row = (y.max(0.0) as u32 / BAR_HEIGHT) as usize;
        if let Some(item) = visible_children(&self.bar.items).get(row)
            && item_enabled(&self.bar, item)
            && item.children.is_empty()
        {
            push(super::Event::Menu(MenuEvent::Command(item.command)));
        }
    }

    fn paint(&mut self) -> Result<(), String> {
        let size = self.window.inner_size();
        let width = size.width.max(1);
        let height = size.height.max(1);
        let scale = self.window.scale_factor().max(1.0);
        self.surface
            .resize(
                NonZeroU32::new(width).unwrap(),
                NonZeroU32::new(height).unwrap(),
            )
            .map_err(|error| format!("Linux popup resize: {error}"))?;
        let mut buffer = self
            .surface
            .buffer_mut()
            .map_err(|error| format!("Linux popup buffer: {error}"))?;
        fill(&mut buffer, width, height, MENU);
        for (row, item) in visible_children(&self.bar.items).iter().enumerate() {
            let top = row as u32 * BAR_HEIGHT;
            if separator(item) {
                rect_fill(
                    &mut buffer,
                    width,
                    height,
                    scaled(8, scale),
                    scaled(top + BAR_HEIGHT / 2, scale),
                    width.saturating_sub(scaled(16, scale)),
                    1,
                    BUTTON_EDGE,
                );
                continue;
            }
            draw_text(
                &mut buffer,
                width,
                height,
                self.font.as_ref(),
                scaled(10, scale),
                scaled(top + 5, scale),
                &menu_text(item),
                if item_enabled(&self.bar, item) {
                    TEXT
                } else {
                    DISABLED
                },
                scale,
            );
        }
        buffer
            .present()
            .map_err(|error| format!("Linux popup present: {error}"))
    }
}

fn logical_width(window: &Window) -> u32 {
    window
        .inner_size()
        .to_logical::<f64>(window.scale_factor().max(1.0))
        .width
        .round()
        .max(1.0) as u32
}

fn scaled(value: u32, scale: f64) -> u32 {
    (f64::from(value) * scale).round().max(0.0) as u32
}

fn separator(item: &MenuItem) -> bool {
    item.flags & MF_SEPARATOR != 0
}

fn item_enabled(bar: &MenuBar, item: &MenuItem) -> bool {
    bar.key.enabled && item.supported && item.flags & 3 == 0 && !separator(item)
}

fn visible_children(items: &[MenuItem]) -> Vec<&MenuItem> {
    items.iter().collect()
}

fn visible_rows(items: &[MenuItem]) -> u32 {
    items.len() as u32
}

fn item_width(font: Option<&Font>, label: &str) -> u32 {
    font.map(|font| font.width(label, 1.0) + 16)
        .unwrap_or_else(|| label.chars().count() as u32 * 8 + 16)
        .max(40)
}

fn popup_width(font: Option<&Font>, items: &[MenuItem]) -> u32 {
    items
        .iter()
        .map(|item| item_width(font, &menu_text(item)))
        .max()
        .unwrap_or(80)
        .max(80)
}

fn placed_controls(dialog: &DialogWindow) -> Vec<(&DialogControl, Rect)> {
    let mut origins = BTreeMap::new();
    origins.insert(dialog.target.hwnd, (0, 0));
    let mut placed = Vec::new();
    for control in &dialog.controls {
        let (px, py) = origins
            .get(&control.target.parent)
            .copied()
            .unwrap_or((0, 0));
        let rect = Rect {
            left: control.rect.left + px,
            top: control.rect.top + py,
            right: control.rect.right + px,
            bottom: control.rect.bottom + py,
        };
        if control.kind == ControlKind::Container {
            origins.insert(control.target.hwnd, (rect.left, rect.top));
        }
        placed.push((control, rect));
    }
    placed
}

fn hit(dialog: &DialogWindow, x: f64, y: f64) -> Option<&DialogControl> {
    placed_controls(dialog)
        .into_iter()
        .rev()
        .find(|(control, rect)| {
            control.visible
                && control.kind != ControlKind::Container
                && x >= f64::from(rect.left)
                && x < f64::from(rect.right)
                && y >= f64::from(rect.top)
                && y < f64::from(rect.bottom)
        })
        .map(|(control, _)| control)
}

fn list_index(
    dialog: &DialogWindow,
    target: DialogTarget,
    x: f64,
    y: f64,
    scroll: i32,
) -> Option<i32> {
    let (control, rect) = placed_controls(dialog)
        .into_iter()
        .find(|(control, _)| control.target == target)?;
    if control.items.is_empty() {
        return None;
    }
    let top = if control.kind == ControlKind::Combo {
        rect.bottom
    } else {
        rect.top
    };
    if x < f64::from(rect.left) || x >= f64::from(rect.right) || y < f64::from(top) {
        return None;
    }
    let row = ((y - f64::from(top)) / 16.0).floor() as i32;
    let index = if control.kind == ControlKind::Combo {
        row
    } else {
        row + scroll.max(0)
    };
    if control.kind == ControlKind::List && row >= list_rows(rect) {
        return None;
    }
    (index >= 0 && (index as usize) < control.items.len()).then_some(index)
}

const LIST_ROW: i32 = 16;

fn list_rows(rect: Rect) -> i32 {
    ((rect.bottom - rect.top) / LIST_ROW).max(1)
}

fn clamp_scroll(scroll: i32, items: usize, rows: i32) -> i32 {
    scroll.clamp(0, (items as i32 - rows).max(0))
}

fn reveal_selection(scroll: i32, selection: i32, items: usize, rows: i32) -> i32 {
    let mut scroll = clamp_scroll(scroll, items, rows);
    if selection >= 0 {
        if selection < scroll {
            scroll = selection;
        } else if selection >= scroll + rows {
            scroll = selection - rows + 1;
        }
    }
    clamp_scroll(scroll, items, rows)
}

fn snapshot_focus(source: &DialogWindow) -> Option<DialogTarget> {
    source
        .controls
        .iter()
        .find(|control| control.target.hwnd == source.focus)
        .map(|control| control.target)
}

fn edit_buffer(source: &DialogWindow, focus: Option<DialogTarget>) -> String {
    focus
        .and_then(|target| {
            source
                .controls
                .iter()
                .find(|control| control.target == target && control.kind == ControlKind::Edit)
        })
        .map(|control| control.text.clone())
        .unwrap_or_default()
}

fn owner_logical_origin(owner: &Window) -> Option<(f64, f64)> {
    let origin = owner.outer_position().ok()?;
    let scale = owner.scale_factor().max(1.0);
    Some((f64::from(origin.x) / scale, f64::from(origin.y) / scale))
}

fn guest_dialog_origin(x: i32, y: i32, owner_origin: (i32, i32), scale: f64) -> (i32, i32) {
    (
        (f64::from(x) / scale).round() as i32 - owner_origin.0,
        (f64::from(y) / scale).round() as i32 - owner_origin.1,
    )
}

fn track_value(x: f64, y: f64, rect: Rect, min: i32, max: i32, vertical: bool) -> i32 {
    if max <= min {
        return min;
    }
    let (pos, start, span) = if vertical {
        (
            y,
            f64::from(rect.top),
            f64::from((rect.bottom - rect.top).max(1)),
        )
    } else {
        (
            x,
            f64::from(rect.left),
            f64::from((rect.right - rect.left).max(1)),
        )
    };
    let t = ((pos - start) / span).clamp(0.0, 1.0);
    min + ((max - min) as f64 * t).round() as i32
}

fn draw_drop_list(
    buffer: &mut [u32],
    width: u32,
    height: u32,
    control: &DialogControl,
    rect: Rect,
    font: Option<&Font>,
    scale: f64,
) {
    let left = scaled(rect.left.max(0) as u32, scale);
    let top = scaled(rect.bottom.max(0) as u32, scale);
    let w = scaled((rect.right - rect.left).max(0) as u32, scale);
    let row_h = scaled(16, scale).max(1);
    let h = row_h.saturating_mul(control.items.len() as u32);
    rect_fill(buffer, width, height, left, top, w, h, EDIT);
    stroke(buffer, width, height, left, top, w, h, BUTTON_EDGE);
    for (index, item) in control.items.iter().enumerate() {
        let row_top = top + index as u32 * row_h;
        if control.selection == index as i32 {
            rect_fill(
                buffer,
                width,
                height,
                left + 1,
                row_top,
                w.saturating_sub(2),
                row_h,
                MENU_HOT,
            );
        }
        draw_text(
            buffer,
            width,
            height,
            font,
            left + scaled(4, scale),
            row_top + scaled(2, scale),
            item,
            TEXT,
            scale,
        );
    }
}

fn progress_fill(value: i32, min: i32, max: i32, width: u32) -> u32 {
    if max <= min || width <= 2 {
        return 0;
    }
    let span = i64::from(max) - i64::from(min);
    let pos = i64::from(value.clamp(min, max)) - i64::from(min);
    ((pos as u64).saturating_mul(u64::from(width.saturating_sub(2))) / span as u64) as u32
}

fn draw_control(
    buffer: &mut [u32],
    width: u32,
    height: u32,
    control: &DialogControl,
    rect: Rect,
    font: Option<&Font>,
    focused: bool,
    edit: Option<&str>,
    scale: f64,
    list_top: i32,
) {
    let left = scaled(rect.left.max(0) as u32, scale);
    let top = scaled(rect.top.max(0) as u32, scale);
    let w = scaled((rect.right - rect.left).max(0) as u32, scale);
    let h = scaled((rect.bottom - rect.top).max(0) as u32, scale);
    let color = if control.enabled { TEXT } else { DISABLED };
    match control.kind {
        ControlKind::Push => {
            rect_fill(buffer, width, height, left, top, w, h, BUTTON);
            stroke(buffer, width, height, left, top, w, h, BUTTON_EDGE);
            draw_text(
                buffer,
                width,
                height,
                font,
                left + scaled(6, scale),
                top + h.saturating_sub(scaled(16, scale)) / 2,
                &control.caption(),
                color,
                scale,
            );
        }
        ControlKind::Check | ControlKind::Radio => {
            let box_size = scaled(12, scale).min(h);
            stroke(
                buffer,
                width,
                height,
                left,
                top + scaled(2, scale),
                box_size,
                box_size,
                TEXT,
            );
            if control.check != 0 {
                rect_fill(
                    buffer,
                    width,
                    height,
                    left + scaled(3, scale),
                    top + scaled(5, scale),
                    box_size.saturating_sub(scaled(6, scale)),
                    box_size.saturating_sub(scaled(6, scale)),
                    TEXT,
                );
            }
            draw_text(
                buffer,
                width,
                height,
                font,
                left + box_size + scaled(6, scale),
                top + scaled(2, scale),
                &control.caption(),
                color,
                scale,
            );
        }
        ControlKind::Edit | ControlKind::Text => {
            rect_fill(buffer, width, height, left, top, w, h, EDIT);
            stroke(
                buffer,
                width,
                height,
                left,
                top,
                w,
                h,
                if focused { 0x0030_60c0 } else { BUTTON_EDGE },
            );
            let text = edit.unwrap_or(&control.text);
            draw_text(
                buffer,
                width,
                height,
                font,
                left + scaled(4, scale),
                top + scaled(3, scale),
                text,
                color,
                scale,
            );
        }
        ControlKind::Combo => {
            rect_fill(buffer, width, height, left, top, w, h, EDIT);
            stroke(
                buffer,
                width,
                height,
                left,
                top,
                w,
                h,
                if focused { 0x0030_60c0 } else { BUTTON_EDGE },
            );
            let text = control
                .items
                .get(control.selection.max(0) as usize)
                .map(String::as_str)
                .unwrap_or(control.text.as_str());
            draw_text(
                buffer,
                width,
                height,
                font,
                left + scaled(4, scale),
                top + scaled(3, scale),
                text,
                color,
                scale,
            );
        }
        ControlKind::List => {
            rect_fill(buffer, width, height, left, top, w, h, EDIT);
            stroke(
                buffer,
                width,
                height,
                left,
                top,
                w,
                h,
                if focused { 0x0030_60c0 } else { BUTTON_EDGE },
            );
            let row_h = scaled(16, scale).max(1);
            let start = list_top.max(0) as usize;
            for (row, item) in control.items.iter().enumerate().skip(start) {
                let index = row - start;
                let row_top = top + index as u32 * row_h;
                if row_top >= top + h {
                    break;
                }
                if control.selection == row as i32 {
                    rect_fill(
                        buffer,
                        width,
                        height,
                        left + 1,
                        row_top,
                        w.saturating_sub(2),
                        row_h.min(top + h - row_top),
                        MENU_HOT,
                    );
                }
                draw_text(
                    buffer,
                    width,
                    height,
                    font,
                    left + scaled(4, scale),
                    row_top + scaled(2, scale),
                    item,
                    color,
                    scale,
                );
            }
        }
        ControlKind::Track => {
            rect_fill(buffer, width, height, left, top, w, h, FACE);
            let vertical = control.style & 0x2 != 0;
            if let Some((min, max)) = control.range
                && max > min
            {
                let span = (max - min) as u32;
                let pos = (control.value.clamp(min, max) - min) as u32;
                if vertical {
                    let thumb =
                        top + pos.saturating_mul(h.saturating_sub(scaled(8, scale))) / span.max(1);
                    rect_fill(buffer, width, height, left + w / 2, top, 1, h, BUTTON_EDGE);
                    rect_fill(
                        buffer,
                        width,
                        height,
                        left + scaled(2, scale),
                        thumb,
                        w.saturating_sub(scaled(4, scale)),
                        scaled(8, scale),
                        BUTTON,
                    );
                } else {
                    let thumb =
                        left + pos.saturating_mul(w.saturating_sub(scaled(8, scale))) / span.max(1);
                    rect_fill(buffer, width, height, left, top + h / 2, w, 1, BUTTON_EDGE);
                    rect_fill(
                        buffer,
                        width,
                        height,
                        thumb,
                        top + scaled(2, scale),
                        scaled(8, scale),
                        h.saturating_sub(scaled(4, scale)),
                        BUTTON,
                    );
                }
            }
        }
        ControlKind::Label | ControlKind::Group | ControlKind::Frame => {
            if control.kind != ControlKind::Label {
                stroke(buffer, width, height, left, top, w, h, BUTTON_EDGE);
            }
            draw_text(
                buffer,
                width,
                height,
                font,
                left + scaled(2, scale),
                top + scaled(2, scale),
                &control.caption(),
                color,
                scale,
            );
        }
        ControlKind::Progress => {
            rect_fill(buffer, width, height, left, top, w, h, EDIT);
            stroke(buffer, width, height, left, top, w, h, BUTTON_EDGE);
            if let Some((min, max)) = control.range {
                let filled = progress_fill(control.value, min, max, w);
                rect_fill(
                    buffer,
                    width,
                    height,
                    left + 1,
                    top + 1,
                    filled,
                    h.saturating_sub(2),
                    0x0030_60c0,
                );
            }
        }
        ControlKind::Image => {
            if let Some(image) = &control.image {
                blit_bgra(buffer, width, height, left, top, image);
            }
        }
        _ => {}
    }
}

fn menu_text(item: &MenuItem) -> String {
    let text = String::from_utf16_lossy(&item.text);
    let caption = text.split('\t').next().unwrap_or_default();
    let mut title = String::with_capacity(caption.len());
    let mut chars = caption.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '&' || chars.next_if_eq(&'&').is_some() {
            title.push(c);
        }
    }
    title
}

fn fill(buffer: &mut [u32], width: u32, height: u32, color: u32) {
    let n = ((width * height) as usize).min(buffer.len());
    buffer[..n].fill(color);
}

fn rect_fill(
    buffer: &mut [u32],
    width: u32,
    height: u32,
    left: u32,
    top: u32,
    w: u32,
    h: u32,
    color: u32,
) {
    for y in top..top.saturating_add(h).min(height) {
        for x in left..left.saturating_add(w).min(width) {
            buffer[(y * width + x) as usize] = color;
        }
    }
}

fn stroke(
    buffer: &mut [u32],
    width: u32,
    height: u32,
    left: u32,
    top: u32,
    w: u32,
    h: u32,
    color: u32,
) {
    if w == 0 || h == 0 {
        return;
    }
    rect_fill(buffer, width, height, left, top, w, 1, color);
    rect_fill(buffer, width, height, left, top + h - 1, w, 1, color);
    rect_fill(buffer, width, height, left, top, 1, h, color);
    rect_fill(buffer, width, height, left + w - 1, top, 1, h, color);
}

fn blit_bgra(
    buffer: &mut [u32],
    width: u32,
    height: u32,
    left: u32,
    top: u32,
    image: &adv_runtime::DialogImage,
) {
    for y in 0..image.height {
        for x in 0..image.width {
            let dx = left + x;
            let dy = top + y;
            if dx >= width || dy >= height {
                continue;
            }
            let at = ((y * image.width + x) * 4) as usize;
            if at + 3 >= image.bgra.len() {
                continue;
            }
            let b = u32::from(image.bgra[at]);
            let g = u32::from(image.bgra[at + 1]);
            let r = u32::from(image.bgra[at + 2]);
            buffer[(dy * width + dx) as usize] = (r << 16) | (g << 8) | b;
        }
    }
}

fn draw_text(
    buffer: &mut [u32],
    width: u32,
    height: u32,
    font: Option<&Font>,
    mut x: u32,
    y: u32,
    text: &str,
    color: u32,
    scale: f64,
) {
    let Some(font) = font else {
        return;
    };
    for ch in text.chars() {
        x += font.blit(buffer, width, height, x, y, ch, color, scale);
    }
}

#[derive(Clone)]
struct Font {
    faces: Vec<(Vec<u8>, u32)>,
}

impl Font {
    fn load() -> Option<Self> {
        let mut faces = Vec::new();
        let mut db = Database::new();
        db.load_system_fonts();
        for family in [
            Family::SansSerif,
            Family::Name("Noto Sans CJK JP"),
            Family::Name("Noto Sans CJK SC"),
            Family::Name("Noto Sans JP"),
            Family::Name("WenQuanYi Micro Hei"),
        ] {
            if let Some(id) = db.query(&Query {
                families: &[family],
                ..Query::default()
            }) && let Some(face) = db.with_face_data(id, |data, index| (data.to_vec(), index))
                && !faces.iter().any(|existing| existing == &face)
            {
                faces.push(face);
            }
        }
        for path in [
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
            "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/opentype/noto/NotoSansCJKjp-Regular.otf",
        ] {
            if let Ok(data) = std::fs::read(path)
                && !faces.iter().any(|(existing, _)| existing == &data)
            {
                faces.push((data, 0));
            }
        }
        (!faces.is_empty()).then_some(Self { faces })
    }

    fn width(&self, text: &str, scale: f64) -> u32 {
        text.chars()
            .map(|ch| self.advance(ch, scale))
            .sum::<u32>()
            .max(1)
    }

    fn advance(&self, ch: char, scale: f64) -> u32 {
        let Some((data, index, glyph)) = self.face_for(ch) else {
            return scaled(8, scale);
        };
        let Ok(font) = FontRef::from_index(&data, index) else {
            return scaled(8, scale);
        };
        font.glyph_metrics(Size::new(13.0 * scale as f32), LocationRef::default())
            .advance_width(glyph)
            .unwrap_or(8.0 * scale as f32)
            .ceil()
            .max(1.0) as u32
    }

    fn face_for(&self, ch: char) -> Option<(Vec<u8>, u32, skrifa::GlyphId)> {
        for (data, index) in &self.faces {
            let Ok(font) = FontRef::from_index(data, *index) else {
                continue;
            };
            if let Some(glyph) = font.charmap().map(ch)
                && glyph.to_u32() != 0
            {
                return Some((data.clone(), *index, glyph));
            }
        }
        self.faces.first().and_then(|(data, index)| {
            let font = FontRef::from_index(data, *index).ok()?;
            Some((
                data.clone(),
                *index,
                font.charmap().map(ch).unwrap_or_default(),
            ))
        })
    }

    fn blit(
        &self,
        buffer: &mut [u32],
        width: u32,
        height: u32,
        x: u32,
        y: u32,
        ch: char,
        color: u32,
        scale: f64,
    ) -> u32 {
        let Some((data, index, glyph)) = self.face_for(ch) else {
            return scaled(8, scale);
        };
        let Ok(font) = FontRef::from_index(&data, index) else {
            return scaled(8, scale);
        };
        let size = Size::new(13.0 * scale as f32);
        let advance = font
            .glyph_metrics(size, LocationRef::default())
            .advance_width(glyph)
            .unwrap_or(8.0 * scale as f32)
            .ceil()
            .max(1.0) as u32;
        let Some(outline) = font.outline_glyphs().get(glyph) else {
            return advance;
        };
        let mut pen = Pen::default();
        if outline
            .draw(
                DrawSettings::unhinted(size, LocationRef::default()),
                &mut pen,
            )
            .is_err()
        {
            return advance;
        }
        if pen.commands.is_empty() {
            return advance;
        }
        let path: Vec<_> = pen
            .commands
            .iter()
            .map(|command| command.transform(&zeno::Transform::scale(1.0, -1.0)))
            .collect();
        let bounds = zeno::bounds(&path, zeno::Fill::NonZero, None);
        let left = bounds.min.x.floor() as i32;
        let top = bounds.min.y.floor() as i32;
        let gw = (bounds.max.x.ceil() as i32 - left).max(0) as u32;
        let gh = (bounds.max.y.ceil() as i32 - top).max(0) as u32;
        if gw == 0 || gh == 0 || gw > 256 || gh > 256 {
            return advance;
        }
        let mut coverage = vec![0; (gw * gh) as usize];
        Mask::new(&path)
            .size(gw, gh)
            .offset([-left as f32, -top as f32])
            .render_into(&mut coverage, None);
        let origin_x = x as i32 + left;
        let origin_y = y as i32 + scaled(12, scale) as i32 + top;
        for gy in 0..gh {
            for gx in 0..gw {
                let alpha = coverage[(gy * gw + gx) as usize];
                if alpha == 0 {
                    continue;
                }
                let dx = origin_x + gx as i32;
                let dy = origin_y + gy as i32;
                if dx < 0 || dy < 0 || dx >= width as i32 || dy >= height as i32 {
                    continue;
                }
                let at = (dy as u32 * width + dx as u32) as usize;
                buffer[at] = blend(buffer[at], color, alpha);
            }
        }
        advance
    }
}

fn blend(dst: u32, src: u32, alpha: u8) -> u32 {
    let a = u32::from(alpha);
    let mix = |shift: u32| {
        let d = (dst >> shift) & 0xff;
        let s = (src >> shift) & 0xff;
        ((s * a + d * (255 - a)) / 255) & 0xff
    };
    (mix(16) << 16) | (mix(8) << 8) | mix(0)
}

#[derive(Default)]
struct Pen {
    commands: Vec<Command>,
}

impl OutlinePen for Pen {
    fn move_to(&mut self, x: f32, y: f32) {
        self.commands.push(Command::MoveTo(Vector::new(x, y)));
    }
    fn line_to(&mut self, x: f32, y: f32) {
        self.commands.push(Command::LineTo(Vector::new(x, y)));
    }
    fn quad_to(&mut self, x1: f32, y1: f32, x: f32, y: f32) {
        self.commands
            .push(Command::QuadTo(Vector::new(x1, y1), Vector::new(x, y)));
    }
    fn curve_to(&mut self, x1: f32, y1: f32, x2: f32, y2: f32, x: f32, y: f32) {
        self.commands.push(Command::CurveTo(
            Vector::new(x1, y1),
            Vector::new(x2, y2),
            Vector::new(x, y),
        ));
    }
    fn close(&mut self) {
        self.commands.push(Command::Close);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use adv_runtime::{DialogTarget, MenuCommand, MenuKey};

    fn item(text: &str, flags: u32, supported: bool) -> MenuItem {
        MenuItem {
            text: text.encode_utf16().collect(),
            flags,
            supported,
            command: MenuCommand::default(),
            submenu: 0,
            children: Vec::new(),
        }
    }

    fn control(parent: u32, hwnd: u32, kind: ControlKind, rect: Rect) -> DialogControl {
        DialogControl {
            target: DialogTarget {
                dialog: 1,
                hwnd,
                parent,
                id: hwnd,
                created_us: 0,
            },
            class: String::new(),
            style: 0,
            ex_style: 0,
            text: String::new(),
            rect,
            visible: true,
            enabled: true,
            check: 0,
            items: Vec::new(),
            selection: -1,
            range: None,
            value: 0,
            font: None,
            kind,
            image: None,
        }
    }

    #[test]
    fn menu_text_drops_mnemonics_and_the_accelerator_column() {
        assert_eq!(menu_text(&item("&Save\tCtrl+S", 0, true)), "Save");
        assert_eq!(menu_text(&item("&&File", 0, true)), "&File");
    }

    #[test]
    fn disabled_and_separator_menu_items_are_not_commands() {
        let bar = MenuBar {
            key: MenuKey {
                enabled: true,
                ..MenuKey::default()
            },
            items: Vec::new(),
            popup: None,
        };
        assert!(!item_enabled(&bar, &item("Cut", 1, true)));
        assert!(!item_enabled(&bar, &item("", MF_SEPARATOR, true)));
        assert!(item_enabled(&bar, &item("Copy", 0, true)));
        let disabled = MenuBar {
            key: MenuKey {
                enabled: false,
                ..MenuKey::default()
            },
            ..bar
        };
        assert!(!item_enabled(&disabled, &item("Copy", 0, true)));
    }

    #[test]
    fn nested_container_controls_keep_their_parent_offset() {
        let dialog = DialogWindow {
            target: DialogTarget {
                dialog: 1,
                hwnd: 1,
                parent: 0,
                id: 0,
                created_us: 0,
            },
            owner: 0,
            owner_enabled: true,
            class: "#32770".into(),
            style: 0,
            ex_style: 0,
            text: String::new(),
            rect: Rect::default(),
            client_size: (200, 120),
            visible: true,
            enabled: true,
            modal: false,
            focus: 0,
            font: None,
            controls: vec![
                control(
                    1,
                    2,
                    ControlKind::Container,
                    Rect {
                        left: 20,
                        top: 30,
                        right: 180,
                        bottom: 100,
                    },
                ),
                control(
                    2,
                    3,
                    ControlKind::Push,
                    Rect {
                        left: 8,
                        top: 10,
                        right: 48,
                        bottom: 30,
                    },
                ),
            ],
        };
        let placed = placed_controls(&dialog);
        assert_eq!(placed[1].1.left, 28);
        assert_eq!(placed[1].1.top, 40);
        assert_eq!(hit(&dialog, 30.0, 42.0).map(|c| c.target.hwnd), Some(3));
    }

    #[test]
    fn progress_fill_clamps_out_of_range_values() {
        assert_eq!(progress_fill(-10, 0, 100, 102), 0);
        assert_eq!(progress_fill(150, 0, 100, 102), 100);
        assert_eq!(progress_fill(50, 0, 100, 102), 50);
    }

    #[test]
    fn track_value_maps_the_pointer_onto_the_control_range() {
        let rect = Rect {
            left: 10,
            top: 20,
            right: 110,
            bottom: 40,
        };
        assert_eq!(track_value(10.0, 20.0, rect, 0, 100, false), 0);
        assert_eq!(track_value(110.0, 20.0, rect, 0, 100, false), 100);
        assert_eq!(track_value(60.0, 20.0, rect, 0, 100, false), 50);
    }

    #[test]
    fn guest_focus_selects_the_edit_buffer_for_the_new_field() {
        let mut first = control(
            1,
            10,
            ControlKind::Edit,
            Rect {
                left: 8,
                top: 8,
                right: 80,
                bottom: 24,
            },
        );
        first.text = "one".into();
        let mut second = control(
            1,
            11,
            ControlKind::Edit,
            Rect {
                left: 8,
                top: 28,
                right: 80,
                bottom: 44,
            },
        );
        second.text = "two".into();
        let mut dialog = DialogWindow {
            target: DialogTarget {
                dialog: 1,
                hwnd: 1,
                parent: 0,
                id: 0,
                created_us: 0,
            },
            owner: 0,
            owner_enabled: true,
            class: "#32770".into(),
            style: 0,
            ex_style: 0,
            text: String::new(),
            rect: Rect::default(),
            client_size: (120, 80),
            visible: true,
            enabled: true,
            modal: false,
            focus: 11,
            font: None,
            controls: vec![first, second],
        };
        let focus = snapshot_focus(&dialog);
        assert_eq!(focus.map(|target| target.hwnd), Some(11));
        assert_eq!(edit_buffer(&dialog, focus), "two");
        dialog.focus = 10;
        let focus = snapshot_focus(&dialog);
        assert_eq!(edit_buffer(&dialog, focus), "one");
    }

    #[test]
    fn list_hit_testing_follows_the_scrolled_viewport() {
        let mut list = control(
            1,
            20,
            ControlKind::List,
            Rect {
                left: 4,
                top: 4,
                right: 80,
                bottom: 36,
            },
        );
        list.items = (0..8).map(|index| format!("item{index}")).collect();
        let dialog = DialogWindow {
            target: DialogTarget {
                dialog: 1,
                hwnd: 1,
                parent: 0,
                id: 0,
                created_us: 0,
            },
            owner: 0,
            owner_enabled: true,
            class: "#32770".into(),
            style: 0,
            ex_style: 0,
            text: String::new(),
            rect: Rect::default(),
            client_size: (120, 80),
            visible: true,
            enabled: true,
            modal: false,
            focus: 20,
            font: None,
            controls: vec![list],
        };
        assert_eq!(
            list_index(&dialog, dialog.controls[0].target, 10.0, 6.0, 0),
            Some(0)
        );
        assert_eq!(
            list_index(&dialog, dialog.controls[0].target, 10.0, 6.0, 5),
            Some(5)
        );
        assert_eq!(reveal_selection(0, 6, 8, 2), 5);
        assert_eq!(clamp_scroll(9, 8, 2), 6);
    }

    #[test]
    fn dialog_moves_report_guest_coordinates_from_the_owner_origin() {
        assert_eq!(guest_dialog_origin(150, 130, (50, 50), 1.0), (100, 80));
        assert_eq!(guest_dialog_origin(300, 260, (50, 50), 2.0), (100, 80));
    }
}
