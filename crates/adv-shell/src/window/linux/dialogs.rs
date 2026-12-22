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
        if let Some(popup) = &self.pending_menu.popup {
            if let Some(host) = self.popup.as_mut()
                && same_menu_session(&host.bar, &self.pending_menu)
            {
                host.update(&self.pending_menu)?;
            } else {
                self.popup = Some(HostPopup::open(
                    event_loop,
                    owner,
                    &self.pending_menu,
                    popup,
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
    list_scroll: BTreeMap<u32, ListViewport>,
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
        dialog.sync_lists();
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
        self.sync_lists();
        if resized {
            self.window.set_title(&source.text);
        }
        self.fit_window();
        self.paint()
    }

    fn sync_lists(&mut self) {
        self.list_scroll = self
            .source
            .controls
            .iter()
            .filter(|c| c.kind == ControlKind::List)
            .map(|c| {
                (
                    c.target.hwnd,
                    ListViewport::updated(self.list_scroll.get(&c.target.hwnd), c),
                )
            })
            .collect();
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
                    .map_or(0, |v| v.top);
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
        let Some(viewport) = self.list_scroll.get_mut(&target.hwnd) else {
            return;
        };
        viewport.top = clamp_scroll(viewport.top.saturating_add(step), control.items.len(), rows);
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
        let mut canvas = Canvas::new(&mut buffer, width, height, scale, FACE);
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
                .map_or(0, |v| v.top);
            draw_control(
                &mut canvas,
                control,
                rect,
                self.font.as_ref(),
                self.focus == Some(control.target),
                edit,
                list_top,
            );
        }
        if let Some(target) = self.open_list
            && let Some((control, rect)) = placed_controls(&self.source)
                .into_iter()
                .find(|(control, _)| control.target == target)
        {
            draw_drop_list(&mut canvas, control, rect, self.font.as_ref());
        }
        buffer
            .present()
            .map_err(|error| format!("Linux dialog present: {error}"))
    }
}

/// Keep guest submenu handles, not row numbers: WM_INITMENUPOPUP may
/// repopulate or reorder the tree while a submenu is open.
#[derive(Default)]
struct MenuPath(Vec<u32>);

#[derive(Clone, Copy)]
enum MenuRow<'a> {
    Back(&'a MenuItem),
    Item(usize, &'a MenuItem),
}

impl MenuRow<'_> {
    fn label(self) -> String {
        match self {
            Self::Back(parent) => format!("‹ {}", menu_text(parent)),
            Self::Item(_, item) if item.submenu != 0 => format!("{} ›", menu_text(item)),
            Self::Item(_, item) => menu_text(item),
        }
    }
}

// A fresh tracking token may reuse the same HWND and HMENU. Only reuse the
// native popup within that session; opening a replacement requests placement
// for its own guest anchor.
fn same_menu_session(old: &MenuBar, new: &MenuBar) -> bool {
    old.key.window == new.key.window
        && old.key.menu == new.key.menu
        && old.popup.as_ref().map(|p| Arc::as_ptr(&p.active))
            == new.popup.as_ref().map(|p| Arc::as_ptr(&p.active))
}

impl MenuPath {
    fn resolve<'a>(&self, bar: &'a MenuBar) -> (usize, Option<&'a MenuItem>) {
        let mut parent = None;
        let mut items = &bar.items;
        for (depth, &handle) in self.0.iter().enumerate() {
            let Some(item) = items
                .iter()
                .find(|i| i.submenu == handle && item_enabled(bar, i))
            else {
                return (depth, parent);
            };
            parent = Some(item);
            items = &item.children;
        }
        (self.0.len(), parent)
    }

    fn update(&mut self, old: &MenuBar, new: &MenuBar) {
        if same_menu_session(old, new) {
            self.0.truncate(self.resolve(new).0);
        } else {
            self.0.clear();
        }
    }

    fn rows<'a>(&self, bar: &'a MenuBar) -> impl Iterator<Item = MenuRow<'a>> + use<'a> {
        let (depth, parent) = self.resolve(bar);
        let popup = bar.popup.is_some();
        let items = parent.map_or_else(
            || if popup { bar.items.as_slice() } else { &[] },
            |item| item.children.as_slice(),
        );
        let back = parent.filter(|_| popup || depth > 1).map(MenuRow::Back);
        back.into_iter().chain(
            items
                .iter()
                .enumerate()
                .map(|(i, item)| MenuRow::Item(i, item)),
        )
    }

    fn top(&mut self, bar: &MenuBar, index: usize, push: &dyn Fn(super::Event)) {
        let item = &bar.items[index];
        if !item_enabled(bar, item) {
            return;
        }
        let close = self.0.first() == Some(&item.submenu);
        let first = self.0.is_empty();
        self.0.clear();
        if close {
            return;
        }
        if first && item.submenu != 0 {
            push(super::Event::Menu(MenuEvent::Initialize {
                window: bar.key.window,
                root: bar.key.menu,
                menu: bar.key.menu,
                position: None,
            }));
        }
        self.activate(bar, MenuRow::Item(index, item), push);
    }

    fn activate(&mut self, bar: &MenuBar, row: MenuRow<'_>, push: &dyn Fn(super::Event)) {
        match row {
            MenuRow::Back(_) => {
                self.0.pop();
            }
            MenuRow::Item(_, item) if !item_enabled(bar, item) => {}
            MenuRow::Item(position, item) if item.submenu != 0 => {
                self.0.push(item.submenu);
                push(super::Event::Menu(MenuEvent::Initialize {
                    window: bar.key.window,
                    root: bar.key.menu,
                    menu: item.submenu,
                    position: Some(position as u16),
                }));
            }
            MenuRow::Item(_, item) => {
                self.0.clear();
                push(super::Event::Menu(MenuEvent::Command(item.command)));
            }
        }
    }

    fn press(&mut self, bar: &MenuBar, row: usize, push: &dyn Fn(super::Event)) {
        if let Some(entry) = self.rows(bar).nth(row) {
            self.activate(bar, entry, push);
        }
    }
}

fn paint_menu_rows(
    canvas: &mut Canvas<'_>,
    font: Option<&Font>,
    bar: &MenuBar,
    path: &MenuPath,
    start: u32,
) {
    let scale = canvas.scale;
    for (index, row) in path.rows(bar).enumerate() {
        let top = start + index as u32 * BAR_HEIGHT;
        let color = match row {
            MenuRow::Item(_, item) if separator(item) => {
                rect_fill(
                    canvas,
                    scaled(8, scale),
                    scaled(top + BAR_HEIGHT / 2, scale),
                    canvas.width.saturating_sub(scaled(16, scale)),
                    1,
                    BUTTON_EDGE,
                );
                continue;
            }
            MenuRow::Item(_, item) if !item_enabled(bar, item) => DISABLED,
            _ => TEXT,
        };
        draw_text(
            canvas,
            font,
            scaled(10, scale),
            scaled(top + 5, scale),
            &row.label(),
            color,
        );
    }
}

struct HostMenu {
    window: Arc<Window>,
    surface: Surface<Arc<Window>, Arc<Window>>,
    bar: MenuBar,
    path: MenuPath,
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
            path: MenuPath::default(),
            logical_width,
            font,
        };
        menu.paint()?;
        Ok(menu)
    }

    fn update(&mut self, bar: &MenuBar, owner: &Window) -> Result<(), String> {
        let width = logical_width(owner).max(160);
        let changed = self.bar != *bar || self.logical_width != width;
        self.path.update(&self.bar, bar);
        self.bar = bar.clone();
        self.logical_width = width;
        if changed {
            self.resize();
            self.paint()?;
        }
        Ok(())
    }

    fn resize(&self) {
        let rows = self.path.rows(&self.bar).count() as u32;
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
                    self.path.top(&self.bar, index, push);
                    self.resize();
                    let _ = self.paint();
                    return;
                }
                left += width;
            }
            return;
        }
        let row = ((y - BAR_HEIGHT) / BAR_HEIGHT) as usize;
        self.path.press(&self.bar, row, push);
        self.resize();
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
            .map_err(|error| format!("Linux menu resize: {error}"))?;
        let mut buffer = self
            .surface
            .buffer_mut()
            .map_err(|error| format!("Linux menu buffer: {error}"))?;
        let mut canvas = Canvas::new(&mut buffer, width, height, scale, MENU);
        let mut left = 8u32;
        for item in &self.bar.items {
            if separator(item) {
                continue;
            }
            let label = menu_text(item);
            let item_width = item_width(self.font.as_ref(), &label);
            let enabled = item_enabled(&self.bar, item);
            if self.path.0.first() == Some(&item.submenu) {
                rect_fill(
                    &mut canvas,
                    scaled(left, scale),
                    0,
                    scaled(item_width, scale),
                    scaled(BAR_HEIGHT, scale),
                    MENU_HOT,
                );
            }
            draw_text(
                &mut canvas,
                self.font.as_ref(),
                scaled(left + 6, scale),
                scaled(5, scale),
                &label,
                if enabled { TEXT } else { DISABLED },
            );
            left += item_width;
        }
        paint_menu_rows(
            &mut canvas,
            self.font.as_ref(),
            &self.bar,
            &self.path,
            BAR_HEIGHT,
        );
        buffer
            .present()
            .map_err(|error| format!("Linux menu present: {error}"))
    }
}

struct HostPopup {
    window: Arc<Window>,
    surface: Surface<Arc<Window>, Arc<Window>>,
    bar: MenuBar,
    path: MenuPath,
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
        let path = MenuPath::default();
        let (width, height) = popup_size(&path, bar, font.as_ref());
        let mut attrs = WindowAttributes::default()
            .with_title("Popup")
            .with_inner_size(LogicalSize::new(f64::from(width), f64::from(height)))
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
            path,
            font,
        };
        host.paint()?;
        Ok(host)
    }

    fn update(&mut self, bar: &MenuBar) -> Result<(), String> {
        self.path.update(&self.bar, bar);
        self.bar = bar.clone();
        self.resize();
        self.paint()
    }

    fn resize(&self) {
        let (w, h) = popup_size(&self.path, &self.bar, self.font.as_ref());
        let _ = self
            .window
            .request_inner_size(LogicalSize::new(f64::from(w), f64::from(h)));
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
        self.path.press(&self.bar, row, push);
        self.resize();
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
            .map_err(|error| format!("Linux popup resize: {error}"))?;
        let mut buffer = self
            .surface
            .buffer_mut()
            .map_err(|error| format!("Linux popup buffer: {error}"))?;
        let mut canvas = Canvas::new(&mut buffer, width, height, scale, MENU);
        paint_menu_rows(&mut canvas, self.font.as_ref(), &self.bar, &self.path, 0);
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

fn item_width(font: Option<&Font>, label: &str) -> u32 {
    font.map(|font| font.width(label, 1.0) + 16)
        .unwrap_or_else(|| label.chars().count() as u32 * 8 + 16)
        .max(40)
}

fn popup_size(path: &MenuPath, bar: &MenuBar, font: Option<&Font>) -> (u32, u32) {
    let (width, rows) = path.rows(bar).fold((80, 0), |(width, rows), row| {
        (width.max(item_width(font, &row.label())), rows + 1)
    });
    (width, rows.max(1) * BAR_HEIGHT)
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

struct ListViewport {
    target: DialogTarget,
    selection: Option<usize>,
    top: i32,
}

impl ListViewport {
    fn updated(previous: Option<&Self>, control: &DialogControl) -> Self {
        let selection = selected_index(control);
        let rows = list_rows(control.rect);
        let count = control.items.len();
        let previous = previous.filter(|v| v.target == control.target);
        let top = previous.map_or(0, |v| v.top);
        // Only a new or changed guest selection asks to reveal a row. A
        // passive snapshot must not undo the user's wheel scroll.
        let top = if let Some(i) = selection
            && previous.is_none_or(|v| v.selection != selection)
        {
            reveal_selection(top, i as i32, count, rows)
        } else {
            clamp_scroll(top, count, rows)
        };
        Self {
            target: control.target,
            selection,
            top,
        }
    }
}

fn selected_index(control: &DialogControl) -> Option<usize> {
    usize::try_from(control.selection)
        .ok()
        .filter(|&i| i < control.items.len())
}

fn combo_caption(control: &DialogControl) -> &str {
    selected_index(control).map_or(control.text.as_str(), |i| control.items[i].as_str())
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
    canvas: &mut Canvas<'_>,
    control: &DialogControl,
    rect: Rect,
    font: Option<&Font>,
) {
    let scale = canvas.scale;
    let left = scaled(rect.left.max(0) as u32, scale);
    let top = scaled(rect.bottom.max(0) as u32, scale);
    let w = scaled((rect.right - rect.left).max(0) as u32, scale);
    let row_h = scaled(16, scale).max(1);
    let h = row_h.saturating_mul(control.items.len() as u32);
    rect_fill(canvas, left, top, w, h, EDIT);
    stroke(canvas, left, top, w, h, BUTTON_EDGE);
    for (index, item) in control.items.iter().enumerate() {
        let row_top = top + index as u32 * row_h;
        if control.selection == index as i32 {
            rect_fill(
                canvas,
                left + 1,
                row_top,
                w.saturating_sub(2),
                row_h,
                MENU_HOT,
            );
        }
        draw_text(
            canvas,
            font,
            left + scaled(4, scale),
            row_top + scaled(2, scale),
            item,
            TEXT,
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
    canvas: &mut Canvas<'_>,
    control: &DialogControl,
    rect: Rect,
    font: Option<&Font>,
    focused: bool,
    edit: Option<&str>,
    list_top: i32,
) {
    let scale = canvas.scale;
    let left = scaled(rect.left.max(0) as u32, scale);
    let top = scaled(rect.top.max(0) as u32, scale);
    let w = scaled((rect.right - rect.left).max(0) as u32, scale);
    let h = scaled((rect.bottom - rect.top).max(0) as u32, scale);
    let color = if control.enabled { TEXT } else { DISABLED };
    match control.kind {
        ControlKind::Push => {
            rect_fill(canvas, left, top, w, h, BUTTON);
            stroke(canvas, left, top, w, h, BUTTON_EDGE);
            draw_text(
                canvas,
                font,
                left + scaled(6, scale),
                top + h.saturating_sub(scaled(16, scale)) / 2,
                &control.caption(),
                color,
            );
        }
        ControlKind::Check | ControlKind::Radio => {
            let box_size = scaled(12, scale).min(h);
            stroke(
                canvas,
                left,
                top + scaled(2, scale),
                box_size,
                box_size,
                TEXT,
            );
            if control.check != 0 {
                rect_fill(
                    canvas,
                    left + scaled(3, scale),
                    top + scaled(5, scale),
                    box_size.saturating_sub(scaled(6, scale)),
                    box_size.saturating_sub(scaled(6, scale)),
                    TEXT,
                );
            }
            draw_text(
                canvas,
                font,
                left + box_size + scaled(6, scale),
                top + scaled(2, scale),
                &control.caption(),
                color,
            );
        }
        ControlKind::Edit | ControlKind::Text => {
            rect_fill(canvas, left, top, w, h, EDIT);
            stroke(
                canvas,
                left,
                top,
                w,
                h,
                if focused { 0x0030_60c0 } else { BUTTON_EDGE },
            );
            let text = edit.unwrap_or(&control.text);
            draw_text(
                canvas,
                font,
                left + scaled(4, scale),
                top + scaled(3, scale),
                text,
                color,
            );
        }
        ControlKind::Combo => {
            rect_fill(canvas, left, top, w, h, EDIT);
            stroke(
                canvas,
                left,
                top,
                w,
                h,
                if focused { 0x0030_60c0 } else { BUTTON_EDGE },
            );
            let text = combo_caption(control);
            draw_text(
                canvas,
                font,
                left + scaled(4, scale),
                top + scaled(3, scale),
                text,
                color,
            );
        }
        ControlKind::List => {
            rect_fill(canvas, left, top, w, h, EDIT);
            stroke(
                canvas,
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
                        canvas,
                        left + 1,
                        row_top,
                        w.saturating_sub(2),
                        row_h.min(top + h - row_top),
                        MENU_HOT,
                    );
                }
                draw_text(
                    canvas,
                    font,
                    left + scaled(4, scale),
                    row_top + scaled(2, scale),
                    item,
                    color,
                );
            }
        }
        ControlKind::Track => {
            rect_fill(canvas, left, top, w, h, FACE);
            let vertical = control.style & 0x2 != 0;
            if let Some((min, max)) = control.range
                && max > min
            {
                let span = (max - min) as u32;
                let pos = (control.value.clamp(min, max) - min) as u32;
                if vertical {
                    let thumb =
                        top + pos.saturating_mul(h.saturating_sub(scaled(8, scale))) / span.max(1);
                    rect_fill(canvas, left + w / 2, top, 1, h, BUTTON_EDGE);
                    rect_fill(
                        canvas,
                        left + scaled(2, scale),
                        thumb,
                        w.saturating_sub(scaled(4, scale)),
                        scaled(8, scale),
                        BUTTON,
                    );
                } else {
                    let thumb =
                        left + pos.saturating_mul(w.saturating_sub(scaled(8, scale))) / span.max(1);
                    rect_fill(canvas, left, top + h / 2, w, 1, BUTTON_EDGE);
                    rect_fill(
                        canvas,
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
                stroke(canvas, left, top, w, h, BUTTON_EDGE);
            }
            draw_text(
                canvas,
                font,
                left + scaled(2, scale),
                top + scaled(2, scale),
                &control.caption(),
                color,
            );
        }
        ControlKind::Progress => {
            rect_fill(canvas, left, top, w, h, EDIT);
            stroke(canvas, left, top, w, h, BUTTON_EDGE);
            if let Some((min, max)) = control.range {
                let filled = progress_fill(control.value, min, max, w);
                rect_fill(
                    canvas,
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
                blit_bgra(canvas, left, top, image);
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

// One pixel surface and its logical-to-physical scale for this paint pass.
struct Canvas<'a> {
    pixels: &'a mut [u32],
    width: u32,
    height: u32,
    scale: f64,
}

impl<'a> Canvas<'a> {
    fn new(pixels: &'a mut [u32], width: u32, height: u32, scale: f64, background: u32) -> Self {
        let n = ((width * height) as usize).min(pixels.len());
        pixels[..n].fill(background);
        Self {
            pixels,
            width,
            height,
            scale,
        }
    }
}

fn rect_fill(canvas: &mut Canvas<'_>, left: u32, top: u32, w: u32, h: u32, color: u32) {
    let (width, height) = (canvas.width, canvas.height);
    for y in top..top.saturating_add(h).min(height) {
        for x in left..left.saturating_add(w).min(width) {
            canvas.pixels[(y * width + x) as usize] = color;
        }
    }
}

fn stroke(canvas: &mut Canvas<'_>, left: u32, top: u32, w: u32, h: u32, color: u32) {
    if w == 0 || h == 0 {
        return;
    }
    rect_fill(canvas, left, top, w, 1, color);
    rect_fill(canvas, left, top + h - 1, w, 1, color);
    rect_fill(canvas, left, top, 1, h, color);
    rect_fill(canvas, left + w - 1, top, 1, h, color);
}

fn blit_bgra(canvas: &mut Canvas<'_>, left: u32, top: u32, image: &adv_runtime::DialogImage) {
    let (width, height) = (canvas.width, canvas.height);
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
            canvas.pixels[(dy * width + dx) as usize] = (r << 16) | (g << 8) | b;
        }
    }
}

fn draw_text(
    canvas: &mut Canvas<'_>,
    font: Option<&Font>,
    mut x: u32,
    y: u32,
    text: &str,
    color: u32,
) {
    let Some(font) = font else {
        return;
    };
    for ch in text.chars() {
        x += font.blit(canvas, x, y, ch, color);
    }
}

#[derive(Clone)]
struct Font {
    faces: Arc<[(Vec<u8>, u32)]>,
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
        (!faces.is_empty()).then(|| Self {
            faces: faces.into(),
        })
    }

    fn width(&self, text: &str, scale: f64) -> u32 {
        text.chars()
            .map(|ch| self.advance(ch, scale))
            .sum::<u32>()
            .max(1)
    }

    fn advance(&self, ch: char, scale: f64) -> u32 {
        let Some((font, glyph)) = self.face_for(ch) else {
            return scaled(8, scale);
        };
        font.glyph_metrics(Size::new(13.0 * scale as f32), LocationRef::default())
            .advance_width(glyph)
            .unwrap_or(8.0 * scale as f32)
            .ceil()
            .max(1.0) as u32
    }

    fn face_for(&self, ch: char) -> Option<(FontRef<'_>, skrifa::GlyphId)> {
        for (data, index) in self.faces.iter() {
            let Ok(font) = FontRef::from_index(data, *index) else {
                continue;
            };
            if let Some(glyph) = font.charmap().map(ch)
                && glyph.to_u32() != 0
            {
                return Some((font, glyph));
            }
        }
        self.faces.first().and_then(|(data, index)| {
            let font = FontRef::from_index(data, *index).ok()?;
            let glyph = font.charmap().map(ch).unwrap_or_default();
            Some((font, glyph))
        })
    }

    fn blit(&self, canvas: &mut Canvas<'_>, x: u32, y: u32, ch: char, color: u32) -> u32 {
        let (width, height) = (canvas.width, canvas.height);
        let scale = canvas.scale;
        let Some((font, glyph)) = self.face_for(ch) else {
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
                canvas.pixels[at] = blend(canvas.pixels[at], color, alpha);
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

    #[test]
    fn shared_dialog_fonts_keep_fallback_glyphs() {
        let latin = include_bytes!("../../../../adv-device/tests/fixtures/font-resource.ttf");
        let japanese =
            include_bytes!("../../../../adv-device/tests/fixtures/font-resource-japanese.ttf");
        let font = Font {
            faces: Arc::from([(latin.to_vec(), 0), (japanese.to_vec(), 0)]),
        };
        let clone = font.clone();
        assert!(Arc::ptr_eq(&font.faces, &clone.faces));
        assert_ne!(clone.face_for('A').unwrap().1.to_u32(), 0);
        assert_ne!(clone.face_for('あ').unwrap().1.to_u32(), 0);
        assert_eq!(clone.face_for('☃').unwrap().1.to_u32(), 0);
    }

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

    fn nested_menu(popup: bool) -> MenuBar {
        let command = MenuCommand {
            window: 1,
            root: 10,
            menu: 30,
            position: 1,
            id: 123,
        };
        let nested = MenuItem {
            submenu: 30,
            children: vec![
                item("Disabled", 1, true),
                MenuItem {
                    command,
                    ..item("Play", 0, true)
                },
            ],
            ..item("Slot", 0, true)
        };
        MenuBar {
            key: MenuKey {
                window: 1,
                menu: 10,
                enabled: true,
                ..Default::default()
            },
            items: vec![
                item("Separator", MF_SEPARATOR, true),
                MenuItem {
                    submenu: 20,
                    children: vec![item("Separator", MF_SEPARATOR, true), nested],
                    ..item("File", 0, true)
                },
            ],
            popup: popup.then(|| PopupPresentation {
                window: 1,
                x: 0,
                y: 0,
                flags: 0,
                exclude: None,
                active: Arc::new(true.into()),
            }),
        }
    }

    // spec: HOST-MENU-1
    #[test]
    fn bar_initializes_an_empty_submenu_then_routes_its_new_command() {
        let mut bar = nested_menu(false);
        let commands = std::mem::take(&mut bar.items[1].children[1].children);
        let command = commands[1].command;
        let events = std::cell::RefCell::new(Vec::new());
        let push = |event| {
            if let super::super::Event::Menu(event) = event {
                events.borrow_mut().push(event)
            }
        };
        let init = |menu, position| MenuEvent::Initialize {
            window: 1,
            root: 10,
            menu,
            position,
        };
        let mut path = MenuPath::default();
        path.top(&bar, 1, &push);
        path.press(&bar, 1, &push);
        assert_eq!(
            *events.borrow(),
            [init(10, None), init(20, Some(1)), init(30, Some(1))]
        );
        assert_eq!(path.rows(&bar).next().unwrap().label(), "‹ Slot");
        let mut populated = bar.clone();
        populated.items.swap(0, 1); // open top moved, but is still the same submenu.
        populated.items[0].children[1].children = commands;
        path.update(&bar, &populated);
        path.press(&populated, 1, &push); // disabled child
        assert_eq!(events.borrow().len(), 3);
        path.press(&populated, 2, &push);
        assert_eq!(events.borrow().last(), Some(&MenuEvent::Command(command)));
        assert!(path.rows(&populated).next().is_none());
    }

    // spec: HOST-MENU-1
    #[test]
    fn tracked_popup_navigates_back_and_forgets_disabled_or_replaced_ancestors() {
        let bar = nested_menu(true);
        let mut path = MenuPath::default();
        let events = std::cell::RefCell::new(Vec::new());
        let push = |event| {
            if let super::super::Event::Menu(event) = event {
                events.borrow_mut().push(event)
            }
        };
        path.press(&bar, 1, &push);
        path.press(&bar, 2, &push);
        assert_eq!(path.rows(&bar).nth(2).unwrap().label(), "Play");
        path.press(&bar, 0, &push);
        assert_eq!(path.rows(&bar).next().unwrap().label(), "‹ File");
        assert_eq!(events.borrow().len(), 2);
        assert!(matches!(
            events.borrow()[0],
            MenuEvent::Initialize {
                menu: 20,
                position: Some(1),
                ..
            }
        ));
        path.press(&bar, 2, &push);
        path.press(&bar, 2, &push);
        assert_eq!(
            events.borrow().last(),
            Some(&MenuEvent::Command(
                bar.items[1].children[1].children[1].command
            ))
        );
        path.press(&bar, 1, &push);
        path.press(&bar, 2, &push);
        let mut disabled = bar.clone();
        disabled.items[1].children[1].flags = 1;
        path.update(&bar, &disabled);
        assert_eq!(path.0, [20]);
        path.press(&disabled, 2, &push);
        assert_eq!(path.0, [20]);
        path.update(&disabled, &nested_menu(true));
        assert!(path.0.is_empty());
    }

    // spec: HOST-MENU-1
    #[test]
    fn popup_placement_is_reused_only_for_updates_to_the_same_session() {
        let first = nested_menu(true);
        let mut update = first.clone();
        update.key.revision += 1;
        update.items.reverse();
        assert!(same_menu_session(&first, &update));

        // The guest can open the same menu elsewhere without publishing an
        // intervening empty snapshot. The native window must be reopened.
        let mut replacement = nested_menu(true);
        let popup = replacement.popup.as_mut().unwrap();
        popup.x = 120;
        popup.y = 80;
        assert!(!same_menu_session(&first, &replacement));
        update.key.window += 1;
        assert!(!same_menu_session(&first, &update));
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

    // spec: HOST-MENU-2
    #[test]
    fn scrolling_survives_snapshots_until_the_guest_changes_selection() {
        let mut list = control(
            1,
            20,
            ControlKind::List,
            Rect {
                left: 0,
                top: 0,
                right: 80,
                bottom: 32,
            },
        );
        list.items = (0..12).map(|i| i.to_string()).collect();
        list.selection = 2;
        let mut view = ListViewport::updated(None, &list);
        assert_eq!(view.top, 1);
        view.top = 7; // scrolled away from selected row
        list.text = "unrelated label refresh".into();
        let view = ListViewport::updated(Some(&view), &list);
        assert_eq!(view.top, 7);
        list.items.truncate(8);
        let view = ListViewport::updated(Some(&view), &list);
        assert_eq!(view.top, 6); // shrink: clamp only
        list.selection = 0;
        let mut view = ListViewport::updated(Some(&view), &list);
        assert_eq!(view.top, 0);
        view.top = 4;
        list.target.created_us += 1; // same HWND, new control
        assert_eq!(ListViewport::updated(Some(&view), &list).top, 0);
    }

    // spec: HOST-MENU-2
    #[test]
    fn a_combo_without_a_selection_shows_guest_text_not_item_zero() {
        let mut combo = control(1, 20, ControlKind::Combo, Rect::default());
        combo.items = vec!["First".into(), "Second".into()];
        assert_eq!(combo_caption(&combo), "");
        combo.text = "Choose…".into();
        assert_eq!(combo_caption(&combo), "Choose…");
        combo.selection = 0;
        assert_eq!(combo_caption(&combo), "First");
        combo.selection = 1;
        assert_eq!(combo_caption(&combo), "Second");
        combo.selection = 2;
        assert_eq!(combo_caption(&combo), "Choose…");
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
