//! Linux CLI dialogs and menus: guest snapshots become host windows whose
//! pixels are drawn here and whose input returns as dialog and menu events.

use adv_runtime::{
    ControlKind, DialogControl, DialogEvent, DialogSet, DialogTarget, DialogWindow, MenuBar,
    MenuEvent, MenuItem,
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
use winit::event::{ElementState, MouseButton, WindowEvent};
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

pub(super) struct HostUi {
    pending_dialogs: DialogSet,
    pending_menu: MenuBar,
    dialogs: BTreeMap<u32, HostDialog>,
    menu: Option<HostMenu>,
    font: Option<Font>,
    blocks_game: bool,
}

impl HostUi {
    pub(super) fn new() -> Self {
        Self {
            pending_dialogs: DialogSet::default(),
            pending_menu: MenuBar::default(),
            dialogs: BTreeMap::new(),
            menu: None,
            font: Font::load(),
            blocks_game: false,
        }
    }

    pub(super) fn store(&mut self, menus: &MenuBar, dialogs: &DialogSet) {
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
    }

    pub(super) fn sync(
        &mut self,
        event_loop: &ActiveEventLoop,
        owner: &Window,
        _push: &dyn Fn(super::Event),
    ) -> Result<(), String> {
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
                dialog.update(source)?;
            } else {
                self.dialogs.insert(
                    source.target.hwnd,
                    HostDialog::open(event_loop, owner, source, self.font.clone())?,
                );
            }
        }
        if self.pending_menu.items.is_empty() {
            self.menu = None;
        } else if let Some(menu) = self.menu.as_mut() {
            menu.update(&self.pending_menu)?;
        } else {
            self.menu = Some(HostMenu::open(
                event_loop,
                owner,
                &self.pending_menu,
                self.font.clone(),
            )?);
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
}

struct HostDialog {
    window: Arc<Window>,
    surface: Surface<Arc<Window>, Arc<Window>>,
    source: DialogWindow,
    focus: Option<DialogTarget>,
    edit: String,
    font: Option<Font>,
}

impl HostDialog {
    fn open(
        event_loop: &ActiveEventLoop,
        owner: &Window,
        source: &DialogWindow,
        font: Option<Font>,
    ) -> Result<Self, String> {
        let width = (source.rect.right - source.rect.left).max(80) as u32;
        let height = (source.rect.bottom - source.rect.top).max(40) as u32;
        let mut attrs = WindowAttributes::default()
            .with_title(source.text.clone())
            .with_inner_size(LogicalSize::new(f64::from(width), f64::from(height)))
            .with_resizable(false);
        if let Ok(origin) = owner.outer_position() {
            attrs = attrs.with_position(LogicalPosition::new(
                f64::from(origin.x + source.rect.left),
                f64::from(origin.y + source.rect.top),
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
        let mut dialog = Self {
            window,
            surface,
            source: source.clone(),
            focus: source
                .controls
                .iter()
                .find(|control| control.target.hwnd == source.focus)
                .map(|control| control.target),
            edit: String::new(),
            font,
        };
        dialog.paint()?;
        if source.target.hwnd == source.focus || dialog.source.enabled {
            dialog.window.focus_window();
            // Activation is requested when the guest asks; showing is enough
            // for the first frame.
        }
        Ok(dialog)
    }

    fn update(&mut self, source: &DialogWindow) -> Result<(), String> {
        let resized = self.source.rect != source.rect || self.source.text != source.text;
        self.source = source.clone();
        if let Some(focus) = self.focus
            && let Some(control) = source
                .controls
                .iter()
                .find(|control| control.target == focus)
            && matches!(control.kind, ControlKind::Edit | ControlKind::Text)
        {
            self.edit = control.text.clone();
        }
        if resized {
            let width = (source.rect.right - source.rect.left).max(80) as u32;
            let height = (source.rect.bottom - source.rect.top).max(40) as u32;
            let _ = self
                .window
                .request_inner_size(LogicalSize::new(f64::from(width), f64::from(height)));
            self.window.set_title(&source.text);
        }
        self.paint()
    }

    fn event(&mut self, event: &WindowEvent, push: &dyn Fn(super::Event)) {
        match event {
            WindowEvent::CloseRequested => {
                push(super::Event::Dialog(DialogEvent::Close(self.source.target)));
            }
            WindowEvent::Focused(true) => {
                push(super::Event::Dialog(DialogEvent::Activate(
                    self.source.target,
                )));
            }
            WindowEvent::RedrawRequested => {
                let _ = self.paint();
            }
            WindowEvent::CursorMoved { .. } => {}
            WindowEvent::MouseInput {
                state: ElementState::Pressed,
                button: MouseButton::Left,
                ..
            } => {
                // Hit testing uses the last cursor position stored on the window
                // through CursorMoved; winit does not pass it here, so the
                // press is handled in a dedicated path from the parent.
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

    fn press(&mut self, x: f64, y: f64, push: &dyn Fn(super::Event)) {
        let Some(control) = hit(&self.source, x, y) else {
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
            ControlKind::Edit | ControlKind::Text => {
                self.edit = control.text.clone();
            }
            ControlKind::Combo | ControlKind::List => {
                let next = if control.items.is_empty() {
                    -1
                } else {
                    (control.selection + 1).rem_euclid(control.items.len() as i32)
                };
                push(super::Event::Dialog(DialogEvent::Select {
                    target: control.target,
                    index: next,
                }));
            }
            _ => {}
        }
        let _ = self.paint();
    }

    fn key(&mut self, event: &winit::event::KeyEvent, push: &dyn Fn(super::Event)) {
        let Some(target) = self.focus.or(Some(self.source.target)) else {
            return;
        };
        match event.logical_key {
            Key::Named(NamedKey::Enter) => {
                if let Some(control) = self
                    .source
                    .controls
                    .iter()
                    .find(|control| control.target == target)
                    && matches!(
                        control.kind,
                        ControlKind::Push | ControlKind::Check | ControlKind::Radio
                    )
                {
                    push(super::Event::Dialog(DialogEvent::Click(control.target)));
                    return;
                }
                if let Some(ok) = self
                    .source
                    .controls
                    .iter()
                    .find(|control| control.kind == ControlKind::Push && control.target.id == 1)
                {
                    push(super::Event::Dialog(DialogEvent::Click(ok.target)));
                }
            }
            Key::Named(NamedKey::Escape) => {
                push(super::Event::Dialog(DialogEvent::Close(self.source.target)));
            }
            Key::Named(NamedKey::Backspace) => {
                self.edit.pop();
                self.commit_edit(push);
            }
            Key::Named(NamedKey::Tab) => {
                self.cycle_focus(push);
            }
            _ => {
                if let Some(text) = event.text.as_deref() {
                    self.insert_text(text, push);
                }
            }
        }
    }

    fn insert_text(&mut self, text: &str, push: &dyn Fn(super::Event)) {
        let Some(target) = self.focus else {
            return;
        };
        let Some(control) = self
            .source
            .controls
            .iter()
            .find(|control| control.target == target)
        else {
            return;
        };
        if !matches!(control.kind, ControlKind::Edit | ControlKind::Text) || !control.enabled {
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

    fn cycle_focus(&mut self, push: &dyn Fn(super::Event)) {
        let focusable: Vec<_> = self
            .source
            .controls
            .iter()
            .filter(|control| {
                control.visible
                    && control.enabled
                    && matches!(
                        control.kind,
                        ControlKind::Push
                            | ControlKind::Check
                            | ControlKind::Radio
                            | ControlKind::Edit
                            | ControlKind::Text
                            | ControlKind::Combo
                            | ControlKind::List
                    )
            })
            .map(|control| control.target)
            .collect();
        if focusable.is_empty() {
            return;
        }
        let next = self
            .focus
            .and_then(|current| focusable.iter().position(|target| *target == current))
            .map(|index| (index + 1) % focusable.len())
            .unwrap_or(0);
        self.focus = Some(focusable[next]);
        push(super::Event::Dialog(DialogEvent::Focus(focusable[next])));
        let _ = self.paint();
    }

    fn paint(&mut self) -> Result<(), String> {
        let size = self.window.inner_size();
        let width = size.width.max(1);
        let height = size.height.max(1);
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
        for control in &self.source.controls {
            if !control.visible {
                continue;
            }
            draw_control(
                &mut buffer,
                width,
                height,
                control,
                self.font.as_ref(),
                self.focus == Some(control.target),
                (self.focus == Some(control.target)).then_some(self.edit.as_str()),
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
    font: Option<Font>,
}

impl HostMenu {
    fn open(
        event_loop: &ActiveEventLoop,
        owner: &Window,
        bar: &MenuBar,
        font: Option<Font>,
    ) -> Result<Self, String> {
        let width = owner.inner_size().width.max(160);
        let mut attrs = WindowAttributes::default()
            .with_title("Menu")
            .with_inner_size(LogicalSize::new(f64::from(width), f64::from(BAR_HEIGHT)))
            .with_resizable(false)
            .with_decorations(false);
        if let Ok(origin) = owner.outer_position() {
            attrs = attrs.with_position(LogicalPosition::new(
                f64::from(origin.x),
                f64::from(origin.y.saturating_sub(BAR_HEIGHT as i32)),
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
            font,
        };
        menu.paint()?;
        Ok(menu)
    }

    fn update(&mut self, bar: &MenuBar) -> Result<(), String> {
        self.bar = bar.clone();
        if self.open.is_some_and(|index| index >= self.bar.items.len()) {
            self.open = None;
        }
        self.resize();
        self.paint()
    }

    fn resize(&self) {
        let width = self.window.inner_size().width.max(160);
        let rows = self
            .open
            .and_then(|index| self.bar.items.get(index))
            .map(|item| item.children.len() as u32)
            .unwrap_or(0);
        let height = BAR_HEIGHT + rows * BAR_HEIGHT;
        let _ = self
            .window
            .request_inner_size(LogicalSize::new(f64::from(width), f64::from(height)));
    }

    fn event(&mut self, event: &WindowEvent, push: &dyn Fn(super::Event)) {
        match event {
            WindowEvent::RedrawRequested => {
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
        let y = y.max(0.0) as u32;
        if y < BAR_HEIGHT {
            let mut left = 8u32;
            for (index, item) in self.bar.items.iter().enumerate() {
                let label = menu_text(item);
                let width = (label.chars().count() as u32 * 8 + 16).max(40);
                if (x as u32) >= left && (x as u32) < left + width {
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
        if let Some(child) = item.children.get(row)
            && child.supported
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
            let label = menu_text(item);
            let item_width = (label.chars().count() as u32 * 8 + 16).max(40);
            if self.open == Some(index) {
                rect(
                    &mut buffer,
                    width,
                    height,
                    left,
                    0,
                    item_width,
                    BAR_HEIGHT,
                    MENU_HOT,
                );
            }
            draw_text(
                &mut buffer,
                width,
                height,
                self.font.as_ref(),
                left + 6,
                5,
                &label,
                if item.supported { TEXT } else { DISABLED },
            );
            left += item_width;
        }
        if let Some(index) = self.open
            && let Some(item) = self.bar.items.get(index)
        {
            for (row, child) in item.children.iter().enumerate() {
                let top = BAR_HEIGHT + row as u32 * BAR_HEIGHT;
                draw_text(
                    &mut buffer,
                    width,
                    height,
                    self.font.as_ref(),
                    10,
                    top + 5,
                    &menu_text(child),
                    if child.supported { TEXT } else { DISABLED },
                );
            }
        }
        buffer
            .present()
            .map_err(|error| format!("Linux menu present: {error}"))
    }
}

fn hit(dialog: &DialogWindow, x: f64, y: f64) -> Option<&DialogControl> {
    dialog.controls.iter().rev().find(|control| {
        control.visible
            && x >= f64::from(control.rect.left)
            && x < f64::from(control.rect.right)
            && y >= f64::from(control.rect.top)
            && y < f64::from(control.rect.bottom)
    })
}

fn draw_control(
    buffer: &mut [u32],
    width: u32,
    height: u32,
    control: &DialogControl,
    font: Option<&Font>,
    focused: bool,
    edit: Option<&str>,
) {
    let left = control.rect.left.max(0) as u32;
    let top = control.rect.top.max(0) as u32;
    let w = (control.rect.right - control.rect.left).max(0) as u32;
    let h = (control.rect.bottom - control.rect.top).max(0) as u32;
    let color = if control.enabled { TEXT } else { DISABLED };
    match control.kind {
        ControlKind::Push => {
            rect(buffer, width, height, left, top, w, h, BUTTON);
            stroke(buffer, width, height, left, top, w, h, BUTTON_EDGE);
            draw_text(
                buffer,
                width,
                height,
                font,
                left + 6,
                top + h.saturating_sub(16) / 2,
                &control.caption(),
                color,
            );
        }
        ControlKind::Check | ControlKind::Radio => {
            let box_size = 12.min(h);
            stroke(
                buffer,
                width,
                height,
                left,
                top + 2,
                box_size,
                box_size,
                TEXT,
            );
            if control.check != 0 {
                rect(
                    buffer,
                    width,
                    height,
                    left + 3,
                    top + 5,
                    box_size.saturating_sub(6),
                    box_size.saturating_sub(6),
                    TEXT,
                );
            }
            draw_text(
                buffer,
                width,
                height,
                font,
                left + box_size + 6,
                top + 2,
                &control.caption(),
                color,
            );
        }
        ControlKind::Edit | ControlKind::Text | ControlKind::Combo | ControlKind::List => {
            rect(buffer, width, height, left, top, w, h, EDIT);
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
            draw_text(buffer, width, height, font, left + 4, top + 3, text, color);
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
                left + 2,
                top + 2,
                &control.caption(),
                color,
            );
        }
        ControlKind::Progress => {
            rect(buffer, width, height, left, top, w, h, EDIT);
            stroke(buffer, width, height, left, top, w, h, BUTTON_EDGE);
            if let Some((min, max)) = control.range
                && max > min
            {
                let filled = ((control.value - min) as u32).saturating_mul(w.saturating_sub(2))
                    / (max - min) as u32;
                rect(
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
    let mut caption = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '&' || chars.next_if_eq(&'&').is_some() {
            caption.push(c);
        }
    }
    caption
}

fn fill(buffer: &mut [u32], width: u32, height: u32, color: u32) {
    let n = ((width * height) as usize).min(buffer.len());
    buffer[..n].fill(color);
}

fn rect(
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
    rect(buffer, width, height, left, top, w, 1, color);
    rect(buffer, width, height, left, top + h - 1, w, 1, color);
    rect(buffer, width, height, left, top, 1, h, color);
    rect(buffer, width, height, left + w - 1, top, 1, h, color);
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
) {
    let Some(font) = font else {
        return;
    };
    for ch in text.chars() {
        x += font.blit(buffer, width, height, x, y, ch, color);
    }
}

#[derive(Clone)]
struct Font {
    data: Vec<u8>,
    index: u32,
}

impl Font {
    fn load() -> Option<Self> {
        let mut db = Database::new();
        db.load_system_fonts();
        if let Some(id) = db.query(&Query {
            families: &[Family::SansSerif],
            ..Query::default()
        }) && let Some(font) = db.with_face_data(id, |data, index| Self {
            data: data.to_vec(),
            index,
        }) {
            return Some(font);
        }
        for path in [
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
            "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        ] {
            if let Ok(data) = std::fs::read(path) {
                return Some(Self { data, index: 0 });
            }
        }
        None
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
    ) -> u32 {
        let Ok(font) = FontRef::from_index(&self.data, self.index) else {
            return 8;
        };
        let glyph = font.charmap().map(ch).unwrap_or_default();
        let size = Size::new(13.0);
        let advance = font
            .glyph_metrics(size, LocationRef::default())
            .advance_width(glyph)
            .unwrap_or(8.0)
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
        if gw == 0 || gh == 0 || gw > 128 || gh > 128 {
            return advance;
        }
        let mut coverage = vec![0; (gw * gh) as usize];
        Mask::new(&path)
            .size(gw, gh)
            .offset([-left as f32, -top as f32])
            .render_into(&mut coverage, None);
        let origin_x = x as i32 + left;
        let origin_y = y as i32 + 12 + top;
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

impl HostUi {
    pub(super) fn pointer(
        &mut self,
        id: WindowId,
        x: f64,
        y: f64,
        pressed: bool,
        push: &dyn Fn(super::Event),
    ) {
        if !pressed {
            return;
        }
        if let Some(menu) = self.menu.as_mut()
            && menu.window.id() == id
        {
            menu.press(x, y, push);
            return;
        }
        if let Some(dialog) = self
            .dialogs
            .values_mut()
            .find(|dialog| dialog.window.id() == id)
        {
            dialog.press(x, y, push);
        }
    }
}
