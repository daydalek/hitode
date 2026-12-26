//! Win64 GDI, DirectDraw, Direct3D, DirectSound, DirectShow and input fronts.
//!
//! These fronts decode the Microsoft x64 ABI and draw, mix and decode through
//! the shared `adv-device` store. They do not add a second device stack.

mod d3d9_pipeline;
mod d3d9_surface;
mod d3d9_swapchain;
mod dsound_buffer;

use super::surface::guest_memory;
use adv_abi::types::D3DCAPS9;
use adv_cpu::amd64::GuestAddressSpace;
use adv_device::AudioControl;
use adv_device::surface::{
    Access, Blt, BltError, BltFailure, BltSurface, MemoryClass, PixelFormat, Rect, Snapshot,
    SurfaceStore,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Instant;

const PAGE: u64 = 4096;
const D3DERR_INVALIDCALL: u64 = 0x8876_086c;
const D3DERR_DEVICELOST: u64 = 0x8876_0868;
const D3DERR_DEVICENOTRESET: u64 = 0x8876_0869;
const D3DERR_NOTAVAILABLE: u64 = 0x8876_086a;
const D3DERR_INVALIDDEVICE: u64 = 0x8876_086b;
const D3DFMT_UNKNOWN: u32 = 0;
const D3DFMT_A8R8G8B8: u32 = 21;
const D3DFMT_X8R8G8B8: u32 = 22;
const D3DFMT_R5G6B5: u32 = 23;

fn d3d_color_format(format: u32) -> bool {
    matches!(format, D3DFMT_A8R8G8B8 | D3DFMT_X8R8G8B8)
}

fn d3d_offscreen_format(format: u32) -> Option<PixelFormat> {
    match format {
        D3DFMT_A8R8G8B8 | D3DFMT_X8R8G8B8 => Some(PixelFormat::Bgra32),
        D3DFMT_R5G6B5 => Some(PixelFormat::Rgb565),
        _ => None,
    }
}

// Color-only transfer policy for the software StretchRect front. RGB565 is
// decoded by the shared SurfaceStore; the X byte is not destination alpha.
fn d3d_stretch_formats(source: u32, destination: u32) -> bool {
    (source == destination && d3d_offscreen_format(source).is_some())
        || matches!(
            (source, destination),
            (D3DFMT_R5G6B5, D3DFMT_X8R8G8B8) | (D3DFMT_X8R8G8B8, D3DFMT_R5G6B5)
        )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FrontCall {
    GdiCreateCompatibleDc,
    GdiCreateDibSection,
    GdiBitBlt,
    GdiPatBlt,
    GdiFillRect,
    GdiGetStockObject,
    GdiSelectObject,
    GdiDeleteObject,
    GdiCreatePatternBrush,
    UserRegisterClass,
    UserCreateWindow,
    UserShowWindow,
    UserGetDc,
    UserGetDesktopWindow,
    UserReleaseDc,
    UserBeginPaint,
    UserEndPaint,
    UserDefWindowProc,
    UserGetMessage,
    UserPeekMessage,
    UserDispatchMessage,
    UserPostMessage,
    UserSendMessage,
    UserDestroyWindow,
    UserPostQuitMessage,
    UserGetWindowRect,
    UserGetClientRect,
    UserSetWindowPos,
    UserMoveWindow,
    UserGetAsyncKeyState,
    UserGetKeyboardState,
    UserMessageBoxA,
    UserMessageBoxW,
    DdCreate,
    DdQuery,
    DdAddRef,
    DdRelease,
    DdCreateSurface,
    DdSetCooperative,
    DdGetSurfaceDesc,
    DdLock,
    DdUnlock,
    DdBlt,
    DdSurfaceQuery,
    DdSurfaceAddRef,
    DdSurfaceRelease,
    D3dCreate9,
    D3dCreate9Ex,
    D3dQuery,
    D3dAddRef,
    D3dRelease,
    D3dAdapterCount,
    D3dAdapterModeCount,
    D3dEnumAdapterModes,
    D3dAdapterDisplayMode,
    D3dAdapterDisplayModeEx,
    D3dGetAdapterLuid,
    D3dCheckDeviceType,
    D3dCheckDeviceFormat,
    D3dCheckDeviceMultiSampleType,
    D3dCheckDepthStencilMatch,
    D3dCheckDeviceFormatConversion,
    D3dGetDeviceCaps,
    D3dCreateDevice,
    D3dCreateDeviceEx,
    DevQuery,
    DevAddRef,
    DevRelease,
    DevGetDirect3D,
    DevGetDeviceCaps,
    DevGetDisplayMode,
    DevGetCreationParameters,
    DevCreateAdditionalChain,
    DevGetSwapChain,
    DevCountSwapChains,
    ChainQuery,
    ChainAddRef,
    ChainRelease,
    ChainPresent,
    ChainGetBackBuffer,
    ChainGetDisplayMode,
    ChainGetDevice,
    ChainGetPresentParameters,
    DevGetBackBuffer,
    DevCreateUnsupportedTarget,
    DevSetRenderTarget,
    DevGetRenderTarget,
    DevSetDepthStencil,
    DevGetDepthStencil,
    DevCreateOffscreen,
    DevStretchRect,
    DevColorFill,
    DevUpdateSurface,
    DevReadback,
    SurfQuery,
    SurfAddRef,
    SurfRelease,
    SurfGetDevice,
    SurfGetType,
    SurfGetDesc,
    SurfLockRect,
    SurfUnlockRect,
    SurfGetDc,
    SurfReleaseDc,
    DevSetRenderState,
    DevGetRenderState,
    DevSetScissor,
    DevGetScissor,
    DevBeginScene,
    DevEndScene,
    DevClear,
    DevTestCooperativeLevel,
    DevReset,
    DevSetViewport,
    DevGetViewport,
    DevCreateTexture,
    DevUpdateTexture,
    DevCreateVertexBuffer,
    DevCreateIndexBuffer,
    DevCreateRenderTarget,
    DevSetTransform,
    DevGetTransform,
    DevSetTexture,
    DevGetTexture,
    DevSetTextureStageState,
    DevGetTextureStageState,
    DevSetSamplerState,
    DevGetSamplerState,
    DevSetFvf,
    DevGetFvf,
    DevSetStreamSource,
    DevGetStreamSource,
    DevSetIndices,
    DevGetIndices,
    DevCreateVertexDeclaration,
    DevSetVertexDeclaration,
    DevGetVertexDeclaration,
    DevCreateVertexShader,
    DevSetVertexShader,
    DevGetVertexShader,
    DevCreatePixelShader,
    DevSetPixelShader,
    DevGetPixelShader,
    DevDrawPrimitive,
    DevDrawIndexedPrimitive,
    DevDrawPrimitiveUp,
    DevDrawIndexedPrimitiveUp,
    TexQuery,
    TexAddRef,
    TexRelease,
    TexGetDevice,
    TexGetType,
    TexGetLevelCount,
    TexGetLevelDesc,
    TexGetSurfaceLevel,
    TexLockRect,
    TexUnlockRect,
    TexAddDirtyRect,
    BufQuery,
    BufAddRef,
    BufRelease,
    BufGetDevice,
    BufGetType,
    BufLock,
    BufUnlock,
    BufGetDesc,
    DummyComQuery,
    DummyComAddRef,
    DummyComRelease,
    DummyComDevice,
    NotImplemented,
    DevPresent,
    DsCreate,
    DsQuery,
    DsAddRef,
    DsRelease,
    DsCreateBuffer,
    DsGetCaps,
    DsDuplicateBuffer,
    DsSetCooperativeLevel,
    DsCompact,
    DsGetSpeakerConfig,
    DsSetSpeakerConfig,
    DsBufQuery,
    DsBufAddRef,
    DsBufRelease,
    DsBufCaps,
    DsBufPosition,
    DsBufFormat,
    DsBufSetFormat,
    DsBufStatus,
    DsBufSeek,
    DsBufStop,
    DsBufGetVolume,
    DsBufGetPan,
    DsBufGetFrequency,
    DsBufVolume,
    DsBufPan,
    DsBufFrequency,
    DsBufLock,
    DsBufUnlock,
    DsBufPlay,
    CoInitialize,
    CoUninitialize,
    CoCreateInstance,
    GraphQuery,
    GraphAddRef,
    GraphRelease,
    GraphRenderFile,
    ReturnZero,
}

pub const FRONT_CALLS: &[FrontCall] = &[
    FrontCall::GdiCreateCompatibleDc,
    FrontCall::GdiCreateDibSection,
    FrontCall::GdiBitBlt,
    FrontCall::GdiPatBlt,
    FrontCall::GdiFillRect,
    FrontCall::GdiGetStockObject,
    FrontCall::GdiSelectObject,
    FrontCall::GdiDeleteObject,
    FrontCall::GdiCreatePatternBrush,
    FrontCall::UserRegisterClass,
    FrontCall::UserCreateWindow,
    FrontCall::UserShowWindow,
    FrontCall::UserGetDc,
    FrontCall::UserGetDesktopWindow,
    FrontCall::UserReleaseDc,
    FrontCall::UserBeginPaint,
    FrontCall::UserEndPaint,
    FrontCall::UserDefWindowProc,
    FrontCall::UserGetMessage,
    FrontCall::UserPeekMessage,
    FrontCall::UserDispatchMessage,
    FrontCall::UserPostMessage,
    FrontCall::UserSendMessage,
    FrontCall::UserDestroyWindow,
    FrontCall::UserPostQuitMessage,
    FrontCall::UserGetWindowRect,
    FrontCall::UserGetClientRect,
    FrontCall::UserSetWindowPos,
    FrontCall::UserMoveWindow,
    FrontCall::UserGetAsyncKeyState,
    FrontCall::UserGetKeyboardState,
    FrontCall::UserMessageBoxA,
    FrontCall::UserMessageBoxW,
    FrontCall::DdCreate,
    FrontCall::DdQuery,
    FrontCall::DdAddRef,
    FrontCall::DdRelease,
    FrontCall::DdCreateSurface,
    FrontCall::DdSetCooperative,
    FrontCall::DdGetSurfaceDesc,
    FrontCall::DdLock,
    FrontCall::DdUnlock,
    FrontCall::DdBlt,
    FrontCall::DdSurfaceQuery,
    FrontCall::DdSurfaceAddRef,
    FrontCall::DdSurfaceRelease,
    FrontCall::D3dCreate9,
    FrontCall::D3dCreate9Ex,
    FrontCall::D3dQuery,
    FrontCall::D3dAddRef,
    FrontCall::D3dRelease,
    FrontCall::D3dAdapterCount,
    FrontCall::D3dAdapterModeCount,
    FrontCall::D3dEnumAdapterModes,
    FrontCall::D3dAdapterDisplayMode,
    FrontCall::D3dAdapterDisplayModeEx,
    FrontCall::D3dGetAdapterLuid,
    FrontCall::D3dCheckDeviceType,
    FrontCall::D3dCheckDeviceFormat,
    FrontCall::D3dCheckDeviceMultiSampleType,
    FrontCall::D3dCheckDepthStencilMatch,
    FrontCall::D3dCheckDeviceFormatConversion,
    FrontCall::D3dGetDeviceCaps,
    FrontCall::D3dCreateDevice,
    FrontCall::D3dCreateDeviceEx,
    FrontCall::DevQuery,
    FrontCall::DevAddRef,
    FrontCall::DevRelease,
    FrontCall::DevGetDirect3D,
    FrontCall::DevGetDeviceCaps,
    FrontCall::DevGetDisplayMode,
    FrontCall::DevGetCreationParameters,
    FrontCall::DevCreateAdditionalChain,
    FrontCall::DevGetSwapChain,
    FrontCall::DevCountSwapChains,
    FrontCall::ChainQuery,
    FrontCall::ChainAddRef,
    FrontCall::ChainRelease,
    FrontCall::ChainPresent,
    FrontCall::ChainGetBackBuffer,
    FrontCall::ChainGetDisplayMode,
    FrontCall::ChainGetDevice,
    FrontCall::ChainGetPresentParameters,
    FrontCall::DevGetBackBuffer,
    FrontCall::DevCreateUnsupportedTarget,
    FrontCall::DevSetRenderTarget,
    FrontCall::DevGetRenderTarget,
    FrontCall::DevSetDepthStencil,
    FrontCall::DevGetDepthStencil,
    FrontCall::DevCreateOffscreen,
    FrontCall::DevStretchRect,
    FrontCall::DevColorFill,
    FrontCall::DevUpdateSurface,
    FrontCall::DevReadback,
    FrontCall::SurfQuery,
    FrontCall::SurfAddRef,
    FrontCall::SurfRelease,
    FrontCall::SurfGetDevice,
    FrontCall::SurfGetType,
    FrontCall::SurfGetDesc,
    FrontCall::SurfLockRect,
    FrontCall::SurfUnlockRect,
    FrontCall::SurfGetDc,
    FrontCall::SurfReleaseDc,
    FrontCall::DevSetRenderState,
    FrontCall::DevGetRenderState,
    FrontCall::DevSetScissor,
    FrontCall::DevGetScissor,
    FrontCall::DevBeginScene,
    FrontCall::DevEndScene,
    FrontCall::DevClear,
    FrontCall::DevTestCooperativeLevel,
    FrontCall::DevReset,
    FrontCall::DevSetViewport,
    FrontCall::DevGetViewport,
    FrontCall::DevCreateTexture,
    FrontCall::DevUpdateTexture,
    FrontCall::DevCreateVertexBuffer,
    FrontCall::DevCreateIndexBuffer,
    FrontCall::DevCreateRenderTarget,
    FrontCall::DevSetTransform,
    FrontCall::DevGetTransform,
    FrontCall::DevSetTexture,
    FrontCall::DevGetTexture,
    FrontCall::DevSetTextureStageState,
    FrontCall::DevGetTextureStageState,
    FrontCall::DevSetSamplerState,
    FrontCall::DevGetSamplerState,
    FrontCall::DevSetFvf,
    FrontCall::DevGetFvf,
    FrontCall::DevSetStreamSource,
    FrontCall::DevGetStreamSource,
    FrontCall::DevSetIndices,
    FrontCall::DevGetIndices,
    FrontCall::DevCreateVertexDeclaration,
    FrontCall::DevSetVertexDeclaration,
    FrontCall::DevGetVertexDeclaration,
    FrontCall::DevCreateVertexShader,
    FrontCall::DevSetVertexShader,
    FrontCall::DevGetVertexShader,
    FrontCall::DevCreatePixelShader,
    FrontCall::DevSetPixelShader,
    FrontCall::DevGetPixelShader,
    FrontCall::DevDrawPrimitive,
    FrontCall::DevDrawIndexedPrimitive,
    FrontCall::DevDrawPrimitiveUp,
    FrontCall::DevDrawIndexedPrimitiveUp,
    FrontCall::TexQuery,
    FrontCall::TexAddRef,
    FrontCall::TexRelease,
    FrontCall::TexGetDevice,
    FrontCall::TexGetType,
    FrontCall::TexGetLevelCount,
    FrontCall::TexGetLevelDesc,
    FrontCall::TexGetSurfaceLevel,
    FrontCall::TexLockRect,
    FrontCall::TexUnlockRect,
    FrontCall::TexAddDirtyRect,
    FrontCall::BufQuery,
    FrontCall::BufAddRef,
    FrontCall::BufRelease,
    FrontCall::BufGetDevice,
    FrontCall::BufGetType,
    FrontCall::BufLock,
    FrontCall::BufUnlock,
    FrontCall::BufGetDesc,
    FrontCall::DummyComQuery,
    FrontCall::DummyComAddRef,
    FrontCall::DummyComRelease,
    FrontCall::DummyComDevice,
    FrontCall::NotImplemented,
    FrontCall::DevPresent,
    FrontCall::DsCreate,
    FrontCall::DsQuery,
    FrontCall::DsAddRef,
    FrontCall::DsRelease,
    FrontCall::DsCreateBuffer,
    FrontCall::DsGetCaps,
    FrontCall::DsDuplicateBuffer,
    FrontCall::DsSetCooperativeLevel,
    FrontCall::DsCompact,
    FrontCall::DsGetSpeakerConfig,
    FrontCall::DsSetSpeakerConfig,
    FrontCall::DsBufQuery,
    FrontCall::DsBufAddRef,
    FrontCall::DsBufRelease,
    FrontCall::DsBufCaps,
    FrontCall::DsBufPosition,
    FrontCall::DsBufFormat,
    FrontCall::DsBufSetFormat,
    FrontCall::DsBufStatus,
    FrontCall::DsBufSeek,
    FrontCall::DsBufStop,
    FrontCall::DsBufGetVolume,
    FrontCall::DsBufGetPan,
    FrontCall::DsBufGetFrequency,
    FrontCall::DsBufVolume,
    FrontCall::DsBufPan,
    FrontCall::DsBufFrequency,
    FrontCall::DsBufLock,
    FrontCall::DsBufUnlock,
    FrontCall::DsBufPlay,
    FrontCall::CoInitialize,
    FrontCall::CoUninitialize,
    FrontCall::CoCreateInstance,
    FrontCall::GraphQuery,
    FrontCall::GraphAddRef,
    FrontCall::GraphRelease,
    FrontCall::GraphRenderFile,
    FrontCall::ReturnZero,
];

pub struct Fronts {
    pub store: SurfaceStore,
    audio_out: AudioControl,
    next_handle: u64,
    dcs: HashMap<u64, Dc>,
    windows: HashMap<u64, Window>,
    classes: HashMap<u16, u64>,
    class_names: HashMap<String, u16>,
    next_class_atom: u16,
    d3d_factories: HashMap<u64, u32>,
    d3d_devices: HashMap<u64, D3dDevice>,
    d3d_surfaces: HashMap<u64, d3d9_surface::Resource>,
    d3d_chains: HashMap<u64, d3d9_swapchain::Chain>,
    d3d_textures: HashMap<u64, d3d9_pipeline::Texture>,
    d3d_buffers: HashMap<u64, d3d9_pipeline::Buffer>,
    d3d_dummies: HashMap<u64, d3d9_pipeline::DummyObject>,
    d3d_buf_cursor: u64,
    desktop: u64,
    dibs: HashMap<u64, u32>,
    pattern_brushes: HashMap<u64, u32>,
    cursors: HashSet<u64>,
    cursor_cache: HashMap<u64, u64>,
    keys: [u8; 256],
    posted: VecDeque<PostedMessage>,
    timers: Vec<WindowTimer>,
    next_timer_id: u64,
    message_clock: Instant,
    process_dpi_context: Option<u32>,
    sound_devices: HashMap<u64, dsound_buffer::Device>,
    sound_primaries: HashMap<u64, dsound_buffer::Primary>,
    sound_buffers: HashMap<u64, dsound_buffer::Buffer>,
    last_graph: u64,
    presented: u64,
    thunks: HashMap<FrontCall, u64>,
}

const WM_QUIT: u32 = 0x0012;
const WM_TIMER: u32 = 0x0113;
const USER_TIMER_MIN_MS: u32 = 10;
const USER_TIMER_MAX_MS: u32 = 0x7fff_ffff;
const POSTED_MESSAGE_LIMIT: usize = 10_000;

struct WindowTimer {
    hwnd: u64,
    id: u64,
    proc: u64,
    interval: std::time::Duration,
    next_fire: Instant,
}

#[derive(Clone, Copy)]
struct PostedMessage {
    hwnd: u64,
    id: u32,
    wparam: u64,
    lparam: u64,
    time: u32,
}

impl PostedMessage {
    fn matches(self, hwnd: u64, min: u32, max: u32) -> bool {
        (hwnd == 0 || hwnd == self.hwnd || (hwnd == u64::MAX && self.hwnd == 0))
            && (self.id == WM_QUIT || (min == 0 && max == 0) || (min..=max).contains(&self.id))
    }

    fn write(self, memory: &mut GuestAddressSpace, out: u64) -> Result<(), String> {
        // MSG on Win64: HWND, message, padding, WPARAM, LPARAM, time, POINT, padding.
        let mut msg = [0u8; 48];
        msg[0..8].copy_from_slice(&self.hwnd.to_le_bytes());
        msg[8..12].copy_from_slice(&self.id.to_le_bytes());
        msg[16..24].copy_from_slice(&self.wparam.to_le_bytes());
        msg[24..32].copy_from_slice(&self.lparam.to_le_bytes());
        msg[32..36].copy_from_slice(&self.time.to_le_bytes());
        memory.write(out, &msg).map_err(|e| format!("{e:?}"))
    }
}

// Stock brush handles are stable, distinct from bitmap and DC identities.
const STOCK_BRUSH_BASE: u64 = 0x300;
const PATCOPY: u32 = 0x00f0_0021;
const BLACKNESS: u32 = 0x0000_0042;
const WHITENESS: u32 = 0x00ff_0062;
fn stock_brush(index: u32) -> Option<u64> {
    (index <= 5).then(|| STOCK_BRUSH_BASE + u64::from(index) * 4)
}
fn stock_color(handle: u64) -> Option<Option<u32>> {
    let offset = handle.checked_sub(STOCK_BRUSH_BASE)?;
    if offset % 4 != 0 {
        return None;
    }
    match offset / 4 {
        0 => Some(Some(0xffff_ffff)),
        1 => Some(Some(0xffc0_c0c0)),
        2 => Some(Some(0xff80_8080)),
        3 => Some(Some(0xff40_4040)),
        4 => Some(Some(0xff00_0000)),
        5 => Some(None), // NULL_BRUSH (hollow)
        _ => None,
    }
}

struct Dc {
    surface: u32,
    default_bitmap: Option<u64>,
    selected_bitmap: Option<u64>,
    selected_brush: u64,
    window: Option<u64>,
}

struct Window {
    surface: u32,
    visible: bool,
    paint_pending: bool,
    paint_dc: Option<u64>,
    x: i32,
    y: i32,
    width: u32,
    height: u32,
    wndproc: u64,
    longs: HashMap<i32, u64>,
}

/// One software color buffer per device, retained from Clear through Present.
struct D3dDevice {
    scissor: Rect,
    scissor_enabled: bool,
    in_scene: bool,
    factory: u64,
    copy_swap: bool,
    focus: u64,
    behavior_flags: u32,
    windowed: bool,
    color_format: u32,
    backbuffer_object: Option<u64>,
    swap_chain: Option<u64>,
    present_parameters: Option<[u8; 64]>,
    backbuffer: Option<u32>,
    current_rt: Option<u32>,
    viewport: Rect,
    depth_range: [u32; 2],
    hwnd: u64,
    refs: u32,
    render_states: HashMap<u32, u32>,
    textures: [Option<u64>; 8],
    stage_states: HashMap<(u32, u32), u32>,
    sampler_states: HashMap<(u32, u32), u32>,
    transforms: HashMap<u32, [f32; 16]>,
    fvf: u32,
    vertex_decl: u64,
    streams: [(u64, u32, u32); 4],
    indices: u64,
    vertex_shader: u64,
    pixel_shader: u64,
}

impl Fronts {
    pub fn new(
        memory: &mut GuestAddressSpace,
        arena: u64,
        arena_len: u32,
        thunks: HashMap<FrontCall, u64>,
    ) -> Result<Self, String> {
        memory
            .map_zeroed(
                arena,
                u64::from(arena_len),
                adv_cpu::amd64::Permissions {
                    read: true,
                    write: true,
                    execute: false,
                },
            )
            .map_err(|error| format!("surface arena: {error:?}"))?;
        let snapshot = Snapshot {
            width: 640,
            height: 480,
            bgra: vec![0; 640 * 480 * 4],
            frames: 0,
            ..Default::default()
        };
        let store = SurfaceStore::new(640, 480, arena, arena_len, snapshot)?;
        Ok(Self {
            store,
            audio_out: AudioControl::new(true),
            next_handle: 0x1000,
            dcs: HashMap::new(),
            windows: HashMap::new(),
            classes: HashMap::new(),
            class_names: HashMap::new(),
            next_class_atom: 0xc1a5,
            d3d_factories: HashMap::new(),
            d3d_devices: HashMap::new(),
            d3d_surfaces: HashMap::new(),
            d3d_chains: HashMap::new(),
            d3d_textures: HashMap::new(),
            d3d_buffers: HashMap::new(),
            d3d_dummies: HashMap::new(),
            d3d_buf_cursor: 0x0000_7e00_0000_0000,
            desktop: 0,
            dibs: HashMap::new(),
            pattern_brushes: HashMap::new(),
            cursors: HashSet::new(),
            cursor_cache: HashMap::new(),
            keys: [0; 256],
            posted: VecDeque::new(),
            timers: Vec::new(),
            next_timer_id: 1,
            message_clock: Instant::now(),
            process_dpi_context: None,
            sound_devices: HashMap::new(),
            sound_primaries: HashMap::new(),
            sound_buffers: HashMap::new(),
            last_graph: 0,
            presented: 0,
            thunks,
        })
    }

    // Wine's public user32 wrapper converts DPI_AWARENESS_CONTEXT pseudo-handles
    // into these versioned NtUser values. The synthetic desktop currently reports 96 DPI.
    const DPI_UNAWARE: u32 = (96 << 8) | (1 << 4);
    const DPI_SYSTEM: u32 = Self::DPI_UNAWARE | 1;
    const DPI_MONITOR: u32 = (1 << 4) | 2;
    const DPI_MONITOR_V2: u32 = (2 << 4) | 2;
    const DPI_GDI_SCALED: u32 = Self::DPI_UNAWARE | 0x4000_0000;

    pub fn set_process_dpi(&mut self, context: u32) -> bool {
        let base = context & !0x8000_0000; // optional process-context tag
        if self.process_dpi_context.is_some()
            || !matches!(
                base,
                Self::DPI_UNAWARE
                    | Self::DPI_SYSTEM
                    | Self::DPI_MONITOR
                    | Self::DPI_MONITOR_V2
                    | Self::DPI_GDI_SCALED
            )
        {
            return false;
        }
        self.process_dpi_context = Some(context);
        true
    }

    pub fn process_dpi(&self, process: u64) -> u32 {
        if process == 0 || process == u64::MAX {
            self.process_dpi_context.unwrap_or(Self::DPI_UNAWARE)
        } else {
            Self::DPI_UNAWARE
        }
    }

    pub fn presented(&self) -> u64 {
        self.presented
    }

    pub fn read_primary_bgra(&self, memory: &GuestAddressSpace) -> Option<(u32, u32, Vec<u8>)> {
        // Present can publish a backbuffer distinct from the window's GDI
        // surface. Prefer the store's converted pixels, frozen at Present.
        let frame = &self.store.presenter;
        if self.presented != 0 && frame.frames == self.presented {
            return Some((frame.width, frame.height, frame.bgra.clone()));
        }
        let surface_id = self
            .store
            .base_source()
            .or_else(|| self.store.primary_id())
            .or_else(|| {
                self.windows
                    .values()
                    .find(|w| w.visible)
                    .or_else(|| self.windows.values().next())
                    .map(|w| w.surface)
            })
            .or_else(|| self.d3d_devices.values().find_map(|d| d.backbuffer))?;
        let surface = self.store.get(surface_id)?;
        let (width, height) = (surface.width, surface.height);
        if width == 0 || height == 0 {
            return None;
        }
        let row_bytes = (width as usize).checked_mul(4)?;
        let total = row_bytes.checked_mul(height as usize)?;
        let mut pixels = vec![0u8; total];
        for y in 0..height {
            let src = surface.row(0, y);
            let dst = (y as usize) * row_bytes;
            if memory.read(src, &mut pixels[dst..dst + row_bytes]).is_err() {
                return None;
            }
        }
        Some((width, height, pixels))
    }

    pub fn inject_host_input(&mut self, message: u32, wparam: u32, lparam: u32) {
        const WM_KEYDOWN: u32 = 0x0100;
        const WM_KEYUP: u32 = 0x0101;
        const WM_SYSKEYDOWN: u32 = 0x0104;
        const WM_SYSKEYUP: u32 = 0x0105;
        match message {
            WM_KEYDOWN | WM_SYSKEYDOWN => {
                let vk = (wparam & 0xff) as usize;
                self.keys[vk] |= 0x80;
            }
            WM_KEYUP | WM_SYSKEYUP => {
                let vk = (wparam & 0xff) as usize;
                self.keys[vk] &= !0x80;
            }
            _ => {}
        }
        let target = self
            .windows
            .iter()
            .find_map(|(&hwnd, w)| w.visible.then_some(hwnd))
            .or_else(|| self.windows.keys().next().copied())
            .unwrap_or(0);
        if self.posted.len() < POSTED_MESSAGE_LIMIT {
            self.posted.push_back(PostedMessage {
                hwnd: target,
                id: message,
                wparam: u64::from(wparam),
                lparam: u64::from(lparam),
                time: self.message_clock.elapsed().as_millis() as u32,
            });
        }
    }

    pub fn create_bitmap(
        &mut self,
        memory: &mut GuestAddressSpace,
        width: u32,
        height: u32,
    ) -> Result<u64, String> {
        let surface = self.store.create(
            width.max(1),
            height.max(1),
            false,
            PixelFormat::Bgra32,
            &mut guest_memory(memory),
        )?;
        let handle = self.handle();
        self.dibs.insert(handle, surface);
        Ok(handle)
    }

    pub fn write_bitmap_object(
        &self,
        memory: &mut GuestAddressSpace,
        handle: u64,
        count: u32,
        buffer: u64,
    ) -> Result<u64, String> {
        if buffer == 0 || count < 32 {
            return Ok(32);
        }
        let (width, height, pitch, bits) = if let Some(&surface) = self.dibs.get(&handle) {
            let entry = &self.store[surface];
            (
                entry.width as i32,
                entry.height as i32,
                entry.pitch as i32,
                entry.pixels,
            )
        } else {
            (64, 64, 256, 0)
        };
        memory
            .write(buffer, &0i32.to_le_bytes())
            .map_err(|error| format!("{error:?}"))?;
        memory
            .write(buffer + 4, &width.to_le_bytes())
            .map_err(|error| format!("{error:?}"))?;
        memory
            .write(buffer + 8, &height.to_le_bytes())
            .map_err(|error| format!("{error:?}"))?;
        memory
            .write(buffer + 12, &pitch.to_le_bytes())
            .map_err(|error| format!("{error:?}"))?;
        memory
            .write(buffer + 16, &1u16.to_le_bytes())
            .map_err(|error| format!("{error:?}"))?;
        memory
            .write(buffer + 18, &32u16.to_le_bytes())
            .map_err(|error| format!("{error:?}"))?;
        write_u64(memory, buffer + 24, bits)?;
        Ok(32)
    }

    pub fn create_cursor(&mut self) -> u64 {
        let handle = self.handle();
        self.cursors.insert(handle);
        handle
    }

    pub fn find_cursor(&self, key: u64) -> u64 {
        self.cursor_cache.get(&key).copied().unwrap_or(0)
    }

    pub fn set_cursor_data(
        &mut self,
        memory: &GuestAddressSpace,
        handle: u64,
        desc: u64,
    ) -> Result<u64, String> {
        if !self.cursors.contains(&handle) {
            return Ok(0);
        }
        if desc != 0 {
            let rsrc = read_u64(memory, desc + 40)?;
            if rsrc != 0 {
                self.cursor_cache.insert(rsrc, handle);
            }
        }
        Ok(1)
    }

    pub fn destroy_cursor(&mut self, handle: u64) -> u64 {
        u64::from(self.cursors.remove(&handle))
    }

    pub fn desktop_window(&mut self, memory: &mut GuestAddressSpace) -> Result<u64, String> {
        if self.desktop != 0 {
            return Ok(self.desktop);
        }
        let hwnd = self.create_window(memory, &[0, 0, 0, 0, 0, 0, 640, 480])?;
        self.desktop = hwnd;
        Ok(hwnd)
    }

    pub fn write_screen_rect(
        &self,
        memory: &mut GuestAddressSpace,
        rect: u64,
    ) -> Result<u64, String> {
        if rect != 0 {
            memory
                .write(rect, &0i32.to_le_bytes())
                .map_err(|error| format!("{error:?}"))?;
            memory
                .write(rect + 4, &0i32.to_le_bytes())
                .map_err(|error| format!("{error:?}"))?;
            memory
                .write(rect + 8, &640i32.to_le_bytes())
                .map_err(|error| format!("{error:?}"))?;
            memory
                .write(rect + 12, &480i32.to_le_bytes())
                .map_err(|error| format!("{error:?}"))?;
        }
        Ok(1)
    }

    fn handle(&mut self) -> u64 {
        let handle = self.next_handle;
        self.next_handle += 4;
        handle
    }

    fn page_handle(&mut self) -> u64 {
        let handle = (self.next_handle + PAGE - 1) & !(PAGE - 1);
        self.next_handle = handle + PAGE;
        handle
    }

    fn thunk(&self, call: FrontCall) -> u64 {
        self.thunks
            .get(&call)
            .copied()
            .or_else(|| self.thunks.get(&FrontCall::ReturnZero).copied())
            .unwrap_or(0)
    }

    pub fn dispatch(
        &mut self,
        call: FrontCall,
        memory: &mut GuestAddressSpace,
        args: &[u64; 8],
    ) -> Result<u64, String> {
        match call {
            FrontCall::GdiCreateCompatibleDc => self.create_dc(memory, 0),
            FrontCall::GdiCreateDibSection => self.create_dib(memory, args),
            FrontCall::GdiBitBlt => self.bit_blt(memory, args),
            FrontCall::GdiPatBlt => self.pat_blt(memory, args),
            FrontCall::GdiFillRect => self.fill_rect(memory, args),
            FrontCall::GdiGetStockObject => {
                let index = args[0] as u32;
                // The other stock object families still use their legacy
                // placeholder; they are not recognized as solid brushes.
                Ok(stock_brush(index).unwrap_or(if (6..=19).contains(&index) { 0x200 } else { 0 }))
            }
            FrontCall::GdiSelectObject => {
                if stock_color(args[1]).is_some() || self.pattern_brushes.contains_key(&args[1]) {
                    Ok(self
                        .dcs
                        .get_mut(&args[0])
                        .map_or(0, |dc| std::mem::replace(&mut dc.selected_brush, args[1])))
                } else {
                    Ok(self.select_bitmap(args[0], args[1]))
                }
            }
            FrontCall::GdiDeleteObject => Ok(self.delete_gdi_object(args[0])),
            FrontCall::GdiCreatePatternBrush => self.create_pattern_brush(memory, args[0]),
            FrontCall::UserRegisterClass => self.register_class(memory, args[0]),
            FrontCall::UserCreateWindow => self.create_window(memory, args),
            FrontCall::UserShowWindow => {
                let Some(window) = self.windows.get_mut(&args[0]) else {
                    return Ok(0);
                };
                let was_visible = window.visible;
                window.visible = args[1] as i32 != 0;
                if window.visible && !was_visible {
                    window.paint_pending = true;
                }
                Ok(u64::from(was_visible))
            }
            FrontCall::UserGetDc => self.get_window_dc(memory, args[0]),
            FrontCall::UserGetDesktopWindow => self.desktop_window(memory),
            FrontCall::UserBeginPaint => self.begin_paint(memory, args[0], args[1]),
            FrontCall::UserReleaseDc => Ok(self.release_window_dc(args[0], args[1])),
            FrontCall::UserEndPaint => self.end_paint(memory, args[0], args[1]),
            FrontCall::UserDefWindowProc | FrontCall::UserDispatchMessage => Ok(0),
            FrontCall::UserGetMessage | FrontCall::UserPeekMessage => {
                let get = call == FrontCall::UserGetMessage;
                let remove = get || args[4] & 1 != 0;
                let message = if let Some(index) = self
                    .posted
                    .iter()
                    .position(|m| m.matches(args[1], args[2] as u32, args[3] as u32))
                {
                    let m = self.posted[index];
                    m.write(memory, args[0])?;
                    if remove {
                        self.posted.remove(index);
                    }
                    Some(m)
                } else if let Some(m) =
                    self.next_expired_timer(args[1], args[2] as u32, args[3] as u32, remove)
                {
                    m.write(memory, args[0])?;
                    Some(m)
                } else {
                    None
                };
                let Some(message) = message else {
                    if get {
                        // No host wake source is attached to this front yet: don't invent WM_QUIT.
                        return Err(
                            "Win64 GetMessage: blocking on the host event pump is not supported"
                                .into(),
                        );
                    }
                    return Ok(0);
                };
                Ok(u64::from(!get || message.id != WM_QUIT))
            }
            FrontCall::UserPostMessage => {
                if self.posted.len() >= POSTED_MESSAGE_LIMIT
                    || (args[0] != 0 && !self.windows.contains_key(&args[0]))
                {
                    return Ok(0);
                }
                self.posted.push_back(PostedMessage {
                    hwnd: args[0],
                    id: args[1] as u32,
                    wparam: args[2],
                    lparam: args[3],
                    time: self.message_clock.elapsed().as_millis() as u32,
                });
                Ok(1)
            }
            FrontCall::UserSendMessage => Ok(0),
            FrontCall::UserDestroyWindow => Ok(self.destroy_window(args[0])),
            FrontCall::UserPostQuitMessage => {
                self.post_quit_message(args[0]);
                Ok(0)
            }
            FrontCall::UserGetWindowRect => self.get_window_rect(memory, args[0], args[1]),
            FrontCall::UserGetClientRect => self.get_client_rect(memory, args[0], args[1]),
            FrontCall::UserSetWindowPos => self.set_window_pos(
                memory,
                args[0],
                args[2] as i32,
                args[3] as i32,
                args[4] as i32,
                args[5] as i32,
                args[6] as u32,
            ),
            FrontCall::UserMoveWindow => self.set_window_pos(
                memory,
                args[0],
                args[1] as i32,
                args[2] as i32,
                args[3] as i32,
                args[4] as i32,
                0,
            ),
            FrontCall::UserGetAsyncKeyState => {
                Ok(u64::from(self.keys[(args[0] as usize) & 255] != 0) * 0x8000)
            }
            FrontCall::UserMessageBoxA | FrontCall::UserMessageBoxW => Ok(1),
            FrontCall::UserGetKeyboardState => {
                if args[0] != 0 {
                    memory
                        .write(args[0], &self.keys)
                        .map_err(|error| format!("{error:?}"))?;
                }
                Ok(1)
            }
            FrontCall::DdCreate => self.factory(memory, args[1], DD_VTBL),
            FrontCall::D3dCreate9 => {
                if !matches!(args[0] as u32 & !0x8000_0000, 31 | 32) {
                    return Ok(0);
                }
                let factory = self.create_object(memory, 0xd3d9, D3D_VTBL)?;
                self.d3d_factories.insert(factory, 1);
                Ok(factory)
            }
            FrontCall::D3dCreate9Ex => {
                if args[1] == 0 {
                    return Ok(D3DERR_INVALIDCALL);
                }
                write_u64(memory, args[1], 0)?;
                if !matches!(args[0] as u32 & !0x8000_0000, 31 | 32) {
                    return Ok(D3DERR_NOTAVAILABLE);
                }
                let factory = self.create_object(memory, 0xd3d9, D3D9EX_VTBL)?;
                self.d3d_factories.insert(factory, 1);
                write_u64(memory, args[1], factory)?;
                Ok(0)
            }
            FrontCall::D3dAdapterDisplayModeEx => {
                if !self.d3d_factories.contains_key(&args[0]) || args[1] != 0 || args[2] == 0 {
                    return Ok(D3DERR_INVALIDCALL);
                }
                // D3DDISPLAYMODEEX: Size (24), Width, Height, RefreshRate, Format, ScanLineOrdering
                let mut mode = [0u8; 24];
                mode[0..4].copy_from_slice(&24u32.to_le_bytes());
                mode[4..8].copy_from_slice(&self.store.width.to_le_bytes());
                mode[8..12].copy_from_slice(&self.store.height.to_le_bytes());
                mode[12..16].copy_from_slice(&60u32.to_le_bytes());
                mode[16..20].copy_from_slice(&22u32.to_le_bytes()); // D3DFMT_X8R8G8B8
                mode[20..24].copy_from_slice(&1u32.to_le_bytes()); // PROGRESSIVE
                memory
                    .write(args[2], &mode)
                    .map_err(|error| format!("{error:?}"))?;
                if args[3] != 0 {
                    memory
                        .write(args[3], &1u32.to_le_bytes())
                        .map_err(|error| format!("{error:?}"))?;
                }
                Ok(0)
            }
            FrontCall::D3dGetAdapterLuid => {
                if !self.d3d_factories.contains_key(&args[0]) || args[1] != 0 || args[2] == 0 {
                    return Ok(D3DERR_INVALIDCALL);
                }
                let mut luid = [0u8; 8];
                luid[0..4].copy_from_slice(&1u32.to_le_bytes());
                memory
                    .write(args[2], &luid)
                    .map_err(|error| format!("{error:?}"))?;
                Ok(0)
            }
            FrontCall::D3dCreateDeviceEx => {
                let mut forwarded = *args;
                forwarded[6] = args[7];
                self.create_d3d_device(memory, &forwarded)
            }
            FrontCall::D3dQuery
            | FrontCall::D3dAddRef
            | FrontCall::D3dRelease
            | FrontCall::D3dAdapterCount
            | FrontCall::D3dAdapterModeCount
            | FrontCall::D3dEnumAdapterModes
            | FrontCall::D3dAdapterDisplayMode
            | FrontCall::D3dGetDeviceCaps => self.d3d_factory_call(call, memory, args),
            FrontCall::D3dCheckDeviceType
            | FrontCall::D3dCheckDeviceFormat
            | FrontCall::D3dCheckDeviceMultiSampleType
            | FrontCall::D3dCheckDepthStencilMatch
            | FrontCall::D3dCheckDeviceFormatConversion => {
                Ok(self.d3d_check_capability(call, memory, args))
            }
            FrontCall::DsCreate => self.create_sound_device(memory, args),
            FrontCall::DsQuery
            | FrontCall::DsAddRef
            | FrontCall::DsRelease
            | FrontCall::DsGetCaps
            | FrontCall::DsSetCooperativeLevel
            | FrontCall::DsGetSpeakerConfig
            | FrontCall::DsSetSpeakerConfig
            | FrontCall::DsCompact => self.sound_device_call(call, memory, args),
            FrontCall::DsDuplicateBuffer => self.duplicate_sound_buffer(memory, args),
            FrontCall::CoInitialize | FrontCall::CoUninitialize => Ok(0),
            FrontCall::CoCreateInstance => self.create_graph(memory, args),
            FrontCall::DdQuery | FrontCall::DdSurfaceQuery | FrontCall::GraphQuery => {
                self.query(memory, args)
            }
            FrontCall::DdAddRef | FrontCall::DdSurfaceAddRef | FrontCall::GraphAddRef => Ok(2),
            FrontCall::DdRelease | FrontCall::DdSurfaceRelease | FrontCall::GraphRelease => Ok(1),
            FrontCall::DdSetCooperative => Ok(0),
            FrontCall::DdCreateSurface => self.dd_create_surface(memory, args),
            FrontCall::DdLock => self.dd_lock(memory, args),
            FrontCall::DdUnlock => self.dd_unlock(memory, args),
            FrontCall::DdGetSurfaceDesc => self.dd_get_desc(memory, args),
            FrontCall::DdBlt => self.dd_blt(memory, args),
            FrontCall::D3dCreateDevice => self.create_d3d_device(memory, args),
            FrontCall::DevQuery => {
                let Some(device) = self.d3d_devices.get_mut(&args[0]) else {
                    return Ok(D3DERR_INVALIDCALL);
                };
                if args[1] == 0 || args[2] == 0 {
                    return Ok(0x8000_4003); // E_POINTER
                }
                let mut iid = [0u8; 16];
                memory
                    .read(args[1], &mut iid)
                    .map_err(|e| format!("{e:?}"))?;
                // IID_IUnknown and IID_IDirect3DDevice9, in Windows GUID byte order.
                if iid != [0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46]
                    && iid
                        != [
                            0x96, 0x3b, 0x22, 0xd0, 0x7a, 0xbf, 0xfd, 0x43, 0x92, 0xbd, 0xa4, 0x3b,
                            0x0d, 0x82, 0xb9, 0xeb,
                        ]
                {
                    write_u64(memory, args[2], 0)?;
                    return Ok(0x8000_4002); // E_NOINTERFACE
                }
                write_u64(memory, args[2], args[0])?;
                device.refs = device.refs.saturating_add(1);
                Ok(0)
            }
            FrontCall::DevAddRef => Ok(self.d3d_devices.get_mut(&args[0]).map_or(0, |d| {
                d.refs = d.refs.saturating_add(1);
                u64::from(d.refs)
            })),
            FrontCall::DevRelease => Ok(self.release_device(args[0])),
            FrontCall::DevGetDirect3D
            | FrontCall::DevGetDeviceCaps
            | FrontCall::DevGetDisplayMode
            | FrontCall::DevGetCreationParameters => self.dev_metadata(call, memory, args),
            FrontCall::DevCreateAdditionalChain
            | FrontCall::DevGetSwapChain
            | FrontCall::DevCountSwapChains
            | FrontCall::ChainQuery
            | FrontCall::ChainAddRef
            | FrontCall::ChainRelease
            | FrontCall::ChainPresent
            | FrontCall::ChainGetBackBuffer
            | FrontCall::ChainGetDisplayMode
            | FrontCall::ChainGetDevice
            | FrontCall::ChainGetPresentParameters => self.swap_chain_call(call, memory, args),
            FrontCall::DevGetBackBuffer
            | FrontCall::DevCreateUnsupportedTarget
            | FrontCall::DevSetRenderTarget
            | FrontCall::DevGetRenderTarget
            | FrontCall::DevSetDepthStencil
            | FrontCall::DevGetDepthStencil
            | FrontCall::DevCreateOffscreen
            | FrontCall::DevStretchRect
            | FrontCall::DevColorFill
            | FrontCall::DevUpdateSurface
            | FrontCall::DevReadback
            | FrontCall::SurfQuery
            | FrontCall::SurfAddRef
            | FrontCall::SurfRelease
            | FrontCall::SurfGetDevice
            | FrontCall::SurfGetType
            | FrontCall::SurfGetDesc
            | FrontCall::SurfLockRect
            | FrontCall::SurfGetDc
            | FrontCall::SurfReleaseDc
            | FrontCall::SurfUnlockRect => self.d3d_surface_call(call, memory, args),
            FrontCall::DevTestCooperativeLevel => Ok(match self.d3d_devices.get(&args[0]) {
                None => D3DERR_INVALIDCALL,
                Some(d) if d.backbuffer.is_none() => D3DERR_DEVICENOTRESET,
                Some(_) => 0,
            }),
            FrontCall::DevReset => self.dev_reset(memory, args),
            FrontCall::DevSetRenderState
            | FrontCall::DevGetRenderState
            | FrontCall::DevSetScissor
            | FrontCall::DevGetScissor => self.dev_scissor(call, memory, args),
            FrontCall::DevBeginScene | FrontCall::DevEndScene => {
                let Some(device) = self.d3d_devices.get_mut(&args[0]) else {
                    return Ok(D3DERR_INVALIDCALL);
                };
                if device.backbuffer.is_none() {
                    return Ok(D3DERR_DEVICELOST);
                }
                let begin = call == FrontCall::DevBeginScene;
                if device.in_scene == begin {
                    return Ok(D3DERR_INVALIDCALL);
                }
                device.in_scene = begin;
                Ok(0)
            }
            FrontCall::DevClear => self.dev_clear(memory, args),
            FrontCall::DevSetViewport | FrontCall::DevGetViewport => {
                self.dev_viewport(memory, args, call)
            }
            FrontCall::DevCreateTexture
            | FrontCall::DevUpdateTexture
            | FrontCall::DevCreateVertexBuffer
            | FrontCall::DevCreateIndexBuffer
            | FrontCall::DevCreateRenderTarget
            | FrontCall::DevSetTransform
            | FrontCall::DevGetTransform
            | FrontCall::DevSetTexture
            | FrontCall::DevGetTexture
            | FrontCall::DevSetTextureStageState
            | FrontCall::DevGetTextureStageState
            | FrontCall::DevSetSamplerState
            | FrontCall::DevGetSamplerState
            | FrontCall::DevSetFvf
            | FrontCall::DevGetFvf
            | FrontCall::DevSetStreamSource
            | FrontCall::DevGetStreamSource
            | FrontCall::DevSetIndices
            | FrontCall::DevGetIndices
            | FrontCall::DevCreateVertexDeclaration
            | FrontCall::DevSetVertexDeclaration
            | FrontCall::DevGetVertexDeclaration
            | FrontCall::DevCreateVertexShader
            | FrontCall::DevSetVertexShader
            | FrontCall::DevGetVertexShader
            | FrontCall::DevCreatePixelShader
            | FrontCall::DevSetPixelShader
            | FrontCall::DevGetPixelShader
            | FrontCall::DevDrawPrimitive
            | FrontCall::DevDrawIndexedPrimitive
            | FrontCall::DevDrawPrimitiveUp
            | FrontCall::DevDrawIndexedPrimitiveUp
            | FrontCall::TexQuery
            | FrontCall::TexAddRef
            | FrontCall::TexRelease
            | FrontCall::TexGetDevice
            | FrontCall::TexGetType
            | FrontCall::TexGetLevelCount
            | FrontCall::TexGetLevelDesc
            | FrontCall::TexGetSurfaceLevel
            | FrontCall::TexLockRect
            | FrontCall::TexUnlockRect
            | FrontCall::TexAddDirtyRect
            | FrontCall::BufQuery
            | FrontCall::BufAddRef
            | FrontCall::BufRelease
            | FrontCall::BufGetDevice
            | FrontCall::BufGetType
            | FrontCall::BufLock
            | FrontCall::BufUnlock
            | FrontCall::BufGetDesc
            | FrontCall::DummyComQuery
            | FrontCall::DummyComAddRef
            | FrontCall::DummyComRelease
            | FrontCall::DummyComDevice => self.d3d_pipeline_call(call, memory, args),
            FrontCall::NotImplemented => Ok(0x8000_4001),
            FrontCall::DevPresent => self.dev_present(memory, args),
            FrontCall::DsCreateBuffer => self.create_sound_buffer(memory, args),
            FrontCall::DsBufQuery
            | FrontCall::DsBufAddRef
            | FrontCall::DsBufRelease
            | FrontCall::DsBufLock
            | FrontCall::DsBufUnlock
            | FrontCall::DsBufPlay
            | FrontCall::DsBufCaps
            | FrontCall::DsBufPosition
            | FrontCall::DsBufFormat
            | FrontCall::DsBufSetFormat
            | FrontCall::DsBufStatus
            | FrontCall::DsBufSeek
            | FrontCall::DsBufStop
            | FrontCall::DsBufGetVolume
            | FrontCall::DsBufGetPan
            | FrontCall::DsBufGetFrequency
            | FrontCall::DsBufVolume
            | FrontCall::DsBufPan
            | FrontCall::DsBufFrequency => self.sound_buffer_call(call, memory, args),
            FrontCall::GraphRenderFile => Ok(0),
            FrontCall::ReturnZero => Ok(0),
        }
    }

    fn create_dc(&mut self, memory: &mut GuestAddressSpace, window: u64) -> Result<u64, String> {
        let (surface, default_bitmap) = if let Some(window) = self.windows.get(&window) {
            (window.surface, None)
        } else {
            let surface = self.store.create(
                64,
                64,
                false,
                PixelFormat::Bgra32,
                &mut guest_memory(memory),
            )?;
            let bitmap = self.handle();
            self.dibs.insert(bitmap, surface);
            (surface, Some(bitmap))
        };
        Ok(self.register_dc(
            surface,
            default_bitmap,
            self.windows.contains_key(&window).then_some(window),
        ))
    }

    fn register_dc(
        &mut self,
        surface: u32,
        default_bitmap: Option<u64>,
        window: Option<u64>,
    ) -> u64 {
        let handle = self.handle();
        self.dcs.insert(
            handle,
            Dc {
                surface,
                default_bitmap,
                selected_bitmap: default_bitmap,
                selected_brush: STOCK_BRUSH_BASE,
                window,
            },
        );
        handle
    }

    fn select_bitmap(&mut self, dc: u64, bitmap: u64) -> u64 {
        let Some(current) = self.dcs.get(&dc) else {
            return 0;
        };
        // Keep the existing stock-object path; bitmap selection is separate.
        if bitmap == 0x200 {
            return bitmap;
        }
        let Some(previous) = current.selected_bitmap else {
            return 0; // A window DC cannot select a bitmap.
        };
        let Some(&surface) = self.dibs.get(&bitmap) else {
            return 0;
        };
        if self.dcs.iter().any(|(&other, d)| {
            other != dc && (d.selected_bitmap == Some(bitmap) || d.default_bitmap == Some(bitmap))
        }) {
            return 0;
        }
        let current = self.dcs.get_mut(&dc).unwrap();
        current.surface = surface;
        current.selected_bitmap = Some(bitmap);
        previous
    }

    fn delete_gdi_object(&mut self, handle: u64) -> u64 {
        if stock_color(handle).is_some() {
            return 1;
        } // stock lifetime is session-wide
        if let Some(surface) = self.pattern_brushes.remove(&handle) {
            for dc in self.dcs.values_mut() {
                if dc.selected_brush == handle {
                    dc.selected_brush = STOCK_BRUSH_BASE;
                }
            }
            return u64::from(self.store.delete(surface));
        }
        // Both window DCs and Direct3D surface DCs borrow pixels; only their
        // owning API may retire the handle. Memory DCs own a default bitmap.
        if self
            .dcs
            .get(&handle)
            .is_some_and(|dc| dc.default_bitmap.is_none())
        {
            return 0;
        }
        if let Some(dc) = self.dcs.remove(&handle) {
            if let Some(bitmap) = dc.default_bitmap
                && let Some(surface) = self.dibs.remove(&bitmap)
            {
                self.store.delete(surface);
            }
            return 1;
        }
        if self
            .dcs
            .values()
            .any(|d| d.selected_bitmap == Some(handle) || d.default_bitmap == Some(handle))
        {
            return 0;
        }
        self.dibs
            .remove(&handle)
            .map_or(0, |id| u64::from(self.store.delete(id)))
    }

    pub fn create_pattern_brush(
        &mut self,
        memory: &mut GuestAddressSpace,
        hbitmap: u64,
    ) -> Result<u64, String> {
        let (width, height, src_surface) = if let Some(&surface) = self.dibs.get(&hbitmap) {
            let entry = &self.store[surface];
            (entry.width.max(1), entry.height.max(1), Some(surface))
        } else {
            (1, 1, None)
        };
        let cloned = self.store.create(
            width,
            height,
            false,
            PixelFormat::Bgra32,
            &mut guest_memory(memory),
        )?;
        if let Some(src) = src_surface {
            let rect = Rect {
                x: 0,
                y: 0,
                w: width,
                h: height,
            };
            self.store
                .copy(src, rect, cloned, rect, &mut guest_memory(memory))?;
        }
        let handle = self.handle();
        self.pattern_brushes.insert(handle, cloned);
        Ok(handle)
    }

    fn tile_pattern(
        &mut self,
        memory: &mut GuestAddressSpace,
        dst: u32,
        pat: u32,
        rect: Rect,
    ) -> Result<(), String> {
        if rect.empty() {
            return Ok(());
        }
        let Some(p) = self.store.get(pat) else {
            return Ok(());
        };
        let (pw, ph) = (p.width.max(1), p.height.max(1));
        let mut y = rect.y;
        let end_y = rect.y + rect.h;
        let end_x = rect.x + rect.w;
        while y < end_y {
            let sy = y % ph;
            let th = (ph - sy).min(end_y - y);
            let mut x = rect.x;
            while x < end_x {
                let sx = x % pw;
                let tw = (pw - sx).min(end_x - x);
                self.store.copy(
                    pat,
                    Rect {
                        x: sx,
                        y: sy,
                        w: tw,
                        h: th,
                    },
                    dst,
                    Rect { x, y, w: tw, h: th },
                    &mut guest_memory(memory),
                )?;
                x += tw;
            }
            y += th;
        }
        Ok(())
    }

    fn create_dib(
        &mut self,
        memory: &mut GuestAddressSpace,
        args: &[u64; 8],
    ) -> Result<u64, String> {
        let export_bmi = bitmap_info(memory, args[1]);
        let info = if export_bmi { args[1] } else { args[3] };
        let width = read_i32(memory, info + 4)?.unsigned_abs().max(1);
        let height = read_i32(memory, info + 8)?.unsigned_abs().max(1);
        let surface = self.store.create(
            width,
            height,
            false,
            PixelFormat::Bgra32,
            &mut guest_memory(memory),
        )?;
        let pixels = self.store[surface].pixels;
        // CreateDIBSection keeps ppvBits in r9. The syscall form needs a ninth argument.
        let bits_out = if export_bmi { args[3] } else { 0 };
        if bits_out != 0 {
            write_u64(memory, bits_out, pixels)?;
        }
        let handle = self.handle();
        self.dibs.insert(handle, surface);
        Ok(handle)
    }

    fn bit_blt(&mut self, memory: &mut GuestAddressSpace, args: &[u64; 8]) -> Result<u64, String> {
        let (Some(dst), Some(src)) = (self.dcs.get(&args[0]), self.dcs.get(&args[5])) else {
            return Ok(0);
        };
        let (dst, src) = (dst.surface, src.surface);
        let (Some(d), Some(s)) = (self.store.get(dst), self.store.get(src)) else {
            return Ok(0);
        };
        // Pairwise clipping preserves the translation between source and destination.
        // The current frontend still implements only the existing ordinary pixel copy.
        let axis = |source: u64, dest: u64, length: u64, sw: u32, dw: u32| {
            let (source, dest, length) = (
                source as i32 as i64,
                dest as i32 as i64,
                length as i32 as i64,
            );
            let start = 0.max(-source).max(-dest);
            let end = length.min(i64::from(sw) - source).min(i64::from(dw) - dest);
            (end > start).then(|| {
                (
                    (source + start) as u32,
                    (dest + start) as u32,
                    (end - start) as u32,
                )
            })
        };
        let Some((sx, dx, w)) = axis(args[6], args[1], args[3], s.width, d.width) else {
            return Ok(1);
        };
        let Some((sy, dy, h)) = axis(args[7], args[2], args[4], s.height, d.height) else {
            return Ok(1);
        };
        self.store.copy(
            src,
            Rect { x: sx, y: sy, w, h },
            dst,
            Rect { x: dx, y: dy, w, h },
            &mut guest_memory(memory),
        )?;
        Ok(1)
    }

    fn pat_blt(&mut self, memory: &mut GuestAddressSpace, args: &[u64; 8]) -> Result<u64, String> {
        let Some(dc) = self.dcs.get(&args[0]) else {
            return Ok(0);
        };
        let surface = dc.surface;
        let selected_brush = dc.selected_brush;
        let Some(bounds) = self.store.get(surface).map(|s| s.rect()) else {
            return Ok(0);
        };
        let (x, y, w, h) = (
            args[1] as i32 as i64,
            args[2] as i32 as i64,
            args[3] as i32 as i64,
            args[4] as i32 as i64,
        );
        let Some(rect) = clip_gdi_rect(bounds, [x, y, x + w, y + h]) else {
            return Ok(0);
        };
        let color = match args[5] as u32 {
            PATCOPY => {
                if let Some(&pat) = self.pattern_brushes.get(&selected_brush) {
                    self.tile_pattern(memory, surface, pat, rect)?;
                    return Ok(1);
                }
                let Some(color) = stock_color(selected_brush) else {
                    return Ok(0);
                };
                color
            }
            BLACKNESS => Some(0xff00_0000),
            WHITENESS => Some(0xffff_ffff),
            _ => return Ok(0), // no substitution for an unimplemented raster operation
        };
        if let Some(color) = color
            && !rect.empty()
        {
            self.store
                .fill_raw(surface, rect, color, &mut guest_memory(memory))?;
        }
        Ok(1)
    }

    fn fill_rect(
        &mut self,
        memory: &mut GuestAddressSpace,
        args: &[u64; 8],
    ) -> Result<u64, String> {
        let Some(dc) = self.dcs.get(&args[0]) else {
            return Ok(0);
        };
        if args[1] == 0 {
            return Ok(0);
        }
        let surface = dc.surface;
        let Some(bounds) = self.store.get(surface).map(|s| s.rect()) else {
            return Ok(0);
        };
        let Some(rect) = clip_gdi_rect(bounds, rect_words(memory, args[1])?.map(i64::from)) else {
            return Ok(0);
        };
        if let Some(&pat) = self.pattern_brushes.get(&args[2]) {
            self.tile_pattern(memory, surface, pat, rect)?;
            return Ok(1);
        }
        let Some(color) = stock_color(args[2]) else {
            return Ok(0);
        };
        if let Some(color) = color
            && !rect.empty()
        {
            self.store
                .fill_raw(surface, rect, color, &mut guest_memory(memory))?;
        }
        Ok(1)
    }

    fn get_window_dc(&mut self, memory: &mut GuestAddressSpace, hwnd: u64) -> Result<u64, String> {
        let hwnd = if hwnd == 0 {
            self.desktop_window(memory)?
        } else {
            hwnd
        };
        if !self.windows.contains_key(&hwnd) {
            return Ok(0);
        }
        self.create_dc(memory, hwnd)
    }

    fn release_window_dc(&mut self, hwnd: u64, dc: u64) -> u64 {
        let owner = if hwnd == 0 { self.desktop } else { hwnd };
        if owner == 0
            || !self.windows.contains_key(&owner)
            || self.dcs.get(&dc).is_none_or(|d| d.window != Some(owner))
            || self.windows[&owner].paint_dc == Some(dc)
        {
            return 0;
        }
        self.dcs.remove(&dc);
        1
    }

    fn begin_paint(
        &mut self,
        memory: &mut GuestAddressSpace,
        hwnd: u64,
        out: u64,
    ) -> Result<u64, String> {
        use adv_cpu::amd64::Access as GuestAccess;
        let Some(w) = self.windows.get(&hwnd) else {
            return Ok(0);
        };
        if w.paint_dc.is_some() || out == 0 || memory.check(out, 72, GuestAccess::Write).is_err() {
            return Ok(0);
        }
        let bounds = self.store[w.surface].rect();
        let dirty = w.paint_pending;
        let dc = self.create_dc(memory, hwnd)?;
        // PAINTSTRUCT on Win64: HDC, BOOL, RECT, two BOOLs, reserved bytes.
        let mut paint = [0; 72];
        paint[..8].copy_from_slice(&dc.to_le_bytes());
        if dirty {
            paint[20..24].copy_from_slice(&(bounds.w as i32).to_le_bytes());
            paint[24..28].copy_from_slice(&(bounds.h as i32).to_le_bytes());
        }
        if let Err(e) = memory.write(out, &paint) {
            self.dcs.remove(&dc);
            return Err(format!("{e:?}"));
        }
        self.windows.get_mut(&hwnd).unwrap().paint_dc = Some(dc);
        Ok(dc)
    }

    fn end_paint(
        &mut self,
        memory: &GuestAddressSpace,
        hwnd: u64,
        paint: u64,
    ) -> Result<u64, String> {
        let Some(w) = self.windows.get_mut(&hwnd) else {
            return Ok(0);
        };
        let Some(dc) = w.paint_dc else {
            return Ok(0);
        };
        if paint == 0 || read_u64(memory, paint).ok() != Some(dc) {
            return Ok(0);
        }
        w.paint_dc = None;
        w.paint_pending = false;
        self.dcs.remove(&dc);
        Ok(1)
    }

    fn destroy_window(&mut self, hwnd: u64) -> u64 {
        if hwnd == self.desktop {
            return 0;
        }
        let Some(window) = self.windows.remove(&hwnd) else {
            return 0;
        };
        self.dcs.retain(|_, dc| dc.window != Some(hwnd));
        self.posted.retain(|m| m.hwnd != hwnd);
        self.timers.retain(|t| t.hwnd != hwnd);
        self.store.delete(window.surface);
        1
    }

    #[allow(clippy::too_many_arguments)]
    pub fn set_window_pos(
        &mut self,
        memory: &mut GuestAddressSpace,
        hwnd: u64,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        flags: u32,
    ) -> Result<u64, String> {
        const SWP_NOSIZE: u32 = 0x1;
        const SWP_NOMOVE: u32 = 0x2;
        const SWP_SHOWWINDOW: u32 = 0x40;
        const SWP_HIDEWINDOW: u32 = 0x80;

        let Some(window) = self.windows.get(&hwnd) else {
            return Ok(0);
        };
        let old_surface = window.surface;
        let old_w = window.width;
        let old_h = window.height;
        let mut new_x = window.x;
        let mut new_y = window.y;
        let mut new_w = old_w;
        let mut new_h = old_h;
        let mut visible = window.visible;
        let mut paint_pending = window.paint_pending;
        if flags & SWP_NOMOVE == 0 {
            new_x = x;
            new_y = y;
        }
        if flags & SWP_NOSIZE == 0 {
            new_w = cx.max(1) as u32;
            new_h = cy.max(1) as u32;
        }
        if flags & SWP_SHOWWINDOW != 0 && !visible {
            visible = true;
            paint_pending = true;
        }
        if flags & SWP_HIDEWINDOW != 0 {
            visible = false;
        }
        let mut new_surface = old_surface;
        if new_w != old_w || new_h != old_h {
            new_surface = self.store.create(
                new_w,
                new_h,
                false,
                PixelFormat::Bgra32,
                &mut guest_memory(memory),
            )?;
            let copy_w = old_w.min(new_w);
            let copy_h = old_h.min(new_h);
            let rect = Rect {
                x: 0,
                y: 0,
                w: copy_w,
                h: copy_h,
            };
            if !rect.empty() {
                self.store.copy(
                    old_surface,
                    rect,
                    new_surface,
                    rect,
                    &mut guest_memory(memory),
                )?;
            }
            for dc in self.dcs.values_mut() {
                if dc.window == Some(hwnd) && dc.surface == old_surface {
                    dc.surface = new_surface;
                }
            }
            self.store.delete(old_surface);
            paint_pending = true;
        }
        let window = self.windows.get_mut(&hwnd).unwrap();
        window.surface = new_surface;
        window.x = new_x;
        window.y = new_y;
        window.width = new_w;
        window.height = new_h;
        window.visible = visible;
        window.paint_pending = paint_pending;
        Ok(1)
    }

    fn register_class(&mut self, memory: &GuestAddressSpace, wc_ptr: u64) -> Result<u64, String> {
        if wc_ptr == 0 {
            return Ok(0xc1a5);
        }
        let wndproc = read_u64(memory, wc_ptr + 8).unwrap_or(0);
        let mut cb_buf = [0u8; 4];
        let is_ex = memory.read(wc_ptr, &mut cb_buf).is_ok() && u32::from_le_bytes(cb_buf) == 80;
        let name_off = if is_ex { 64 } else { 56 };
        let name_ptr = read_u64(memory, wc_ptr + name_off).unwrap_or(0);
        let atom = self.next_class_atom;
        self.next_class_atom = self.next_class_atom.wrapping_add(1).max(0xc000);
        self.classes.insert(atom, wndproc);
        if name_ptr >= 0x10000
            && let Some(name) = read_class_name(memory, name_ptr)
        {
            self.class_names.insert(name, atom);
        }
        Ok(u64::from(atom))
    }

    pub fn try_get_message(
        &mut self,
        memory: &mut GuestAddressSpace,
        msg_ptr: u64,
        hwnd: u64,
        min: u32,
        max: u32,
    ) -> Result<Option<u64>, String> {
        if let Some(index) = self.posted.iter().position(|m| m.matches(hwnd, min, max)) {
            let message = self.posted[index];
            message.write(memory, msg_ptr)?;
            self.posted.remove(index);
            return Ok(Some(u64::from(message.id != WM_QUIT)));
        }
        if let Some(message) = self.next_expired_timer(hwnd, min, max, true) {
            message.write(memory, msg_ptr)?;
            return Ok(Some(1));
        }
        Ok(None)
    }

    pub fn set_timer(&mut self, hwnd: u64, id: u64, timeout_ms: u32, proc: u64) -> u64 {
        if hwnd != 0 && !self.windows.contains_key(&hwnd) {
            return 0;
        }
        let clamped = timeout_ms.clamp(USER_TIMER_MIN_MS, USER_TIMER_MAX_MS);
        let interval = std::time::Duration::from_millis(u64::from(clamped));
        let next_fire = Instant::now() + interval;
        if hwnd == 0 {
            if id != 0
                && let Some(existing) = self.timers.iter_mut().find(|t| t.hwnd == 0 && t.id == id)
            {
                existing.proc = proc;
                existing.interval = interval;
                existing.next_fire = next_fire;
                return id;
            }
            let allocated = self.next_timer_id.max(1);
            self.next_timer_id = allocated.wrapping_add(1).max(1);
            self.timers.push(WindowTimer {
                hwnd: 0,
                id: allocated,
                proc,
                interval,
                next_fire,
            });
            return allocated;
        }
        if let Some(existing) = self
            .timers
            .iter_mut()
            .find(|t| t.hwnd == hwnd && t.id == id)
        {
            existing.proc = proc;
            existing.interval = interval;
            existing.next_fire = next_fire;
        } else {
            self.timers.push(WindowTimer {
                hwnd,
                id,
                proc,
                interval,
                next_fire,
            });
        }
        if id != 0 { id } else { 1 }
    }

    pub fn kill_timer(&mut self, hwnd: u64, id: u64) -> u64 {
        let Some(pos) = self
            .timers
            .iter()
            .position(|t| t.hwnd == hwnd && t.id == id)
        else {
            return 0;
        };
        self.timers.remove(pos);
        1
    }

    pub fn nearest_timer_deadline(&self) -> Option<Instant> {
        self.timers.iter().map(|t| t.next_fire).min()
    }

    pub fn message_tick_ms(&self) -> u32 {
        self.message_clock.elapsed().as_millis() as u32
    }

    pub fn def_window_proc(&mut self, hwnd: u64, msg: u32) -> u64 {
        match msg {
            // WM_NCCREATE / WM_ERASEBKGND
            0x0081 | 0x0014 => 1,
            // WM_CLOSE destroys the window by default.
            0x0010 => {
                self.destroy_window(hwnd);
                0
            }
            _ => 0,
        }
    }

    fn next_expired_timer(
        &mut self,
        hwnd: u64,
        min: u32,
        max: u32,
        consume: bool,
    ) -> Option<PostedMessage> {
        let now = Instant::now();
        let time = self.message_clock.elapsed().as_millis() as u32;
        for timer in &mut self.timers {
            if now < timer.next_fire {
                continue;
            }
            let msg = PostedMessage {
                hwnd: timer.hwnd,
                id: WM_TIMER,
                wparam: timer.id,
                lparam: timer.proc,
                time,
            };
            if msg.matches(hwnd, min, max) {
                if consume {
                    timer.next_fire = now + timer.interval;
                }
                return Some(msg);
            }
        }
        None
    }

    pub fn has_window(&self, hwnd: u64) -> bool {
        hwnd != 0 && (hwnd == self.desktop || self.windows.contains_key(&hwnd))
    }

    pub fn window_proc(&self, hwnd: u64) -> Option<u64> {
        self.windows
            .get(&hwnd)
            .map(|w| w.wndproc)
            .filter(|&p| p != 0)
    }

    pub fn set_window_long_ptr(&mut self, hwnd: u64, offset: i32, value: u64) -> u64 {
        let Some(w) = self.windows.get_mut(&hwnd) else {
            return 0;
        };
        if offset == -4 {
            let prev = w.wndproc;
            w.wndproc = value;
            return prev;
        }
        w.longs.insert(offset, value).unwrap_or(0)
    }

    pub fn get_window_long_ptr(&self, hwnd: u64, offset: i32) -> u64 {
        let Some(w) = self.windows.get(&hwnd) else {
            return 0;
        };
        if offset == -4 {
            return w.wndproc;
        }
        w.longs.get(&offset).copied().unwrap_or(0)
    }

    pub fn client_to_screen(
        &self,
        memory: &mut GuestAddressSpace,
        hwnd: u64,
        pt_ptr: u64,
        to_screen: bool,
    ) -> Result<u64, String> {
        let Some(w) = self.windows.get(&hwnd) else {
            return Ok(0);
        };
        if pt_ptr == 0 {
            return Ok(0);
        }
        let mut buf = [0u8; 8];
        memory
            .read(pt_ptr, &mut buf)
            .map_err(|e| format!("{e:?}"))?;
        let x = i32::from_le_bytes(buf[0..4].try_into().unwrap());
        let y = i32::from_le_bytes(buf[4..8].try_into().unwrap());
        let (nx, ny) = if to_screen {
            (x.saturating_add(w.x), y.saturating_add(w.y))
        } else {
            (x.saturating_sub(w.x), y.saturating_sub(w.y))
        };
        buf[0..4].copy_from_slice(&nx.to_le_bytes());
        buf[4..8].copy_from_slice(&ny.to_le_bytes());
        memory.write(pt_ptr, &buf).map_err(|e| format!("{e:?}"))?;
        Ok(1)
    }

    pub fn post_quit_message(&mut self, exit_code: u64) {
        if self.posted.len() < POSTED_MESSAGE_LIMIT {
            self.posted.push_back(PostedMessage {
                hwnd: 0,
                id: WM_QUIT,
                wparam: exit_code,
                lparam: 0,
                time: self.message_clock.elapsed().as_millis() as u32,
            });
        }
    }

    pub fn get_window_rect(
        &self,
        memory: &mut GuestAddressSpace,
        hwnd: u64,
        rect_ptr: u64,
    ) -> Result<u64, String> {
        let Some(w) = self.windows.get(&hwnd) else {
            return Ok(0);
        };
        if rect_ptr == 0 {
            return Ok(0);
        }
        let mut rect = [0u8; 16];
        rect[0..4].copy_from_slice(&w.x.to_le_bytes());
        rect[4..8].copy_from_slice(&w.y.to_le_bytes());
        rect[8..12].copy_from_slice(&(w.x.saturating_add(w.width as i32)).to_le_bytes());
        rect[12..16].copy_from_slice(&(w.y.saturating_add(w.height as i32)).to_le_bytes());
        memory
            .write(rect_ptr, &rect)
            .map_err(|e| format!("{e:?}"))?;
        Ok(1)
    }

    pub fn get_client_rect(
        &self,
        memory: &mut GuestAddressSpace,
        hwnd: u64,
        rect_ptr: u64,
    ) -> Result<u64, String> {
        let Some(w) = self.windows.get(&hwnd) else {
            return Ok(0);
        };
        if rect_ptr == 0 {
            return Ok(0);
        }
        let mut rect = [0u8; 16];
        rect[8..12].copy_from_slice(&(w.width as i32).to_le_bytes());
        rect[12..16].copy_from_slice(&(w.height as i32).to_le_bytes());
        memory
            .write(rect_ptr, &rect)
            .map_err(|e| format!("{e:?}"))?;
        Ok(1)
    }

    fn create_window(
        &mut self,
        memory: &mut GuestAddressSpace,
        args: &[u64; 8],
    ) -> Result<u64, String> {
        let dimension = |raw: u64, default: u32| match raw as i32 {
            i32::MIN => default, // CW_USEDEFAULT
            n => n.max(1) as u32,
        };
        let coord = |raw: u64| match raw as i32 {
            i32::MIN => 0,
            n => n,
        };
        let x = coord(args[4]);
        let y = coord(args[5]);
        let width = dimension(args[6], self.store.width);
        let height = dimension(args[7], self.store.height);
        let wndproc = if args[1] != 0 && args[1] < 0x10000 {
            self.classes.get(&(args[1] as u16)).copied().unwrap_or(0)
        } else if args[1] >= 0x10000 {
            read_class_name(memory, args[1])
                .and_then(|name| self.class_names.get(&name).copied())
                .and_then(|atom| self.classes.get(&atom).copied())
                .unwrap_or(0)
        } else {
            0
        };
        let surface = self.store.create(
            width,
            height,
            false,
            PixelFormat::Bgra32,
            &mut guest_memory(memory),
        )?;
        let handle = self.handle();
        self.windows.insert(
            handle,
            Window {
                surface,
                visible: false,
                paint_pending: true,
                paint_dc: None,
                x,
                y,
                width,
                height,
                wndproc,
                longs: HashMap::new(),
            },
        );
        Ok(handle)
    }

    fn factory(
        &mut self,
        memory: &mut GuestAddressSpace,
        out: u64,
        slots: &[FrontCall],
    ) -> Result<u64, String> {
        let object = self.create_object(memory, 0, slots)?;
        if out != 0 {
            write_u64(memory, out, object)?;
        }
        Ok(0)
    }

    fn create_object(
        &mut self,
        memory: &mut GuestAddressSpace,
        tag: u64,
        slots: &[FrontCall],
    ) -> Result<u64, String> {
        let vtbl = self.page_handle() | 0x7f00_0000_0000;
        let object = self.page_handle() | 0x7f00_0000_0000;
        map_write(memory, vtbl, PAGE)?;
        map_write(memory, object, PAGE)?;
        for (index, call) in slots.iter().enumerate() {
            write_u64(memory, vtbl + index as u64 * 8, self.thunk(*call))?;
        }
        write_u64(memory, object, vtbl)?;
        write_u64(memory, object + 8, tag)?;
        Ok(object)
    }

    fn query(&mut self, memory: &mut GuestAddressSpace, args: &[u64; 8]) -> Result<u64, String> {
        if args[2] != 0 {
            write_u64(memory, args[2], args[0])?;
        }
        Ok(0)
    }

    fn dd_create_surface(
        &mut self,
        memory: &mut GuestAddressSpace,
        args: &[u64; 8],
    ) -> Result<u64, String> {
        let (width, height) = if args[1] != 0 {
            let width = read_i32(memory, args[1] + 12)?.unsigned_abs().max(1);
            let height = read_i32(memory, args[1] + 8)?.unsigned_abs().max(1);
            (width, height)
        } else {
            (64, 64)
        };
        let surface = self.store.create(
            width,
            height,
            false,
            PixelFormat::Bgra32,
            &mut guest_memory(memory),
        )?;
        let object = self.create_object(memory, u64::from(surface), DDS_VTBL)?;
        if args[2] != 0 {
            write_u64(memory, args[2], object)?;
        }
        Ok(0)
    }

    fn dd_surface_id(&self, memory: &GuestAddressSpace, object: u64) -> Option<u32> {
        if object == 0 {
            return None;
        }
        let id = u32::try_from(read_u64(memory, object.checked_add(8)?).ok()?).ok()?;
        self.store.get(id).map(|_| id)
    }

    fn surface_region(&self, memory: &GuestAddressSpace, id: u32, at: u64) -> Option<Rect> {
        let bounds = self.store.get(id)?.rect();
        if at == 0 {
            return Some(bounds);
        }
        let [l, t, r, b] = rect_words(memory, at).ok()?;
        if l < 0 || t < 0 || r <= l || b <= t || r as u32 > bounds.w || b as u32 > bounds.h {
            return None;
        }
        Some(Rect {
            x: l as u32,
            y: t as u32,
            w: (r - l) as u32,
            h: (b - t) as u32,
        })
    }

    fn dd_write_desc(
        &self,
        memory: &mut GuestAddressSpace,
        id: u32,
        out: u64,
        pixels: u64,
    ) -> Result<u64, String> {
        let Ok(len @ (120 | 136)) = read_i32(memory, out) else {
            return Ok(0x8007_0057);
        };
        let view = &self.store[id];
        // Existing software surfaces are system-memory RGB offscreen targets.
        // Both x64 SDK structures share these offsets; the v2 suffix is zero.
        let (r, g, b) = view.format.masks();
        let fields = [
            (0, len as u32),
            (4, 0x100f),
            (8, view.height),
            (12, view.width),
            (16, view.pitch),
            (80, 32),
            (84, 0x40),
            (92, view.format.bytes() * 8),
            (96, r),
            (100, g),
            (104, b),
            (112, 0x840),
        ];
        let mut desc = [0u8; 136];
        for (off, val) in fields {
            desc[off..off + 4].copy_from_slice(&val.to_le_bytes());
        }
        desc[40..48].copy_from_slice(&pixels.to_le_bytes());
        if memory.write(out, &desc[..len as usize]).is_err() {
            return Ok(0x8007_0057);
        }
        Ok(0)
    }

    fn dd_get_desc(&self, memory: &mut GuestAddressSpace, args: &[u64; 8]) -> Result<u64, String> {
        let Some(id) = self.dd_surface_id(memory, args[0]) else {
            return Ok(0x8007_0057);
        };
        if args[1] == 0 {
            return Ok(0x8007_0057);
        }
        self.dd_write_desc(memory, id, args[1], 0)
    }

    fn dd_lock(&mut self, memory: &mut GuestAddressSpace, args: &[u64; 8]) -> Result<u64, String> {
        let Some(id) = self.dd_surface_id(memory, args[0]) else {
            return Ok(0x8007_0057);
        };
        let flags = args[3] as u32;
        if args[2] == 0 || !matches!(read_i32(memory, args[2]), Ok(120 | 136)) || args[4] != 0 {
            return Ok(0x8007_0057);
        }
        if flags & !(0x31 | 0x800 | 0x2000 | 0x4000) != 0 {
            return Ok(0x8000_4001);
        }
        if self.store[id].locked.is_some() {
            return Ok(0x8876_01ae);
        }
        let Some(rect) = self.surface_region(memory, id, args[1]) else {
            return Ok(0x8007_0057);
        };
        let readonly = flags & 0x10 != 0;
        let access = if readonly {
            Access::Read
        } else {
            Access::Write
        };
        let pixels = self
            .store
            .cpu_access(id, rect, access, &mut guest_memory(memory))?
            .row(rect.x, rect.y);
        let hr = self.dd_write_desc(memory, id, args[2], pixels)?;
        if hr == 0 {
            self.store.get_mut(id).unwrap().locked = Some((rect, readonly));
            self.store.stats.locks += 1;
        }
        Ok(hr)
    }

    fn dd_unlock(
        &mut self,
        memory: &mut GuestAddressSpace,
        args: &[u64; 8],
    ) -> Result<u64, String> {
        let Some(id) = self.dd_surface_id(memory, args[0]) else {
            return Ok(0x8007_0057);
        };
        let Some((rect, readonly)) = self.store[id].locked else {
            return Ok(0x8876_0248);
        };
        if args[1] != 0
            && args[1] != self.store[id].row(rect.x, rect.y)
            && self.surface_region(memory, id, args[1]) != Some(rect)
        {
            return Ok(0x8007_0057);
        }
        let s = self.store.get_mut(id).unwrap();
        s.locked = None;
        if !readonly {
            s.version += 1;
        }
        self.store.stats.unlocks += 1;
        Ok(0)
    }

    fn dd_blt(&mut self, memory: &mut GuestAddressSpace, args: &[u64; 8]) -> Result<u64, String> {
        const INVALID: u64 = 0x8007_0057;
        const INVALID_RECT: u64 = 0x8876_0096;
        const UNSUPPORTED: u64 = 0x8000_4001;
        const COLOR_FILL: u32 = 0x400;
        let flags = args[4] as u32;
        // The software command completes synchronously. Other effects are not implemented.
        if flags & !(COLOR_FILL | 0x200 | 0x0100_0000 | 0x0800_0000) != 0 {
            return Ok(UNSUPPORTED);
        }
        let mut fx = [0u8; 128]; // Win64 DDBLTFX
        if args[5] != 0 {
            if memory.read(args[5], &mut fx).is_err() || fx[0..4] != 128u32.to_le_bytes() {
                return Ok(INVALID);
            }
        } else if flags & COLOR_FILL != 0 {
            return Ok(INVALID);
        }
        let mut targets = [BltSurface {
            id: 0,
            rect: Rect::default(),
            memory: MemoryClass::System,
        }; 2];
        let n = if flags & COLOR_FILL != 0 { 1 } else { 2 };
        for (i, t) in targets.iter_mut().enumerate().take(n) {
            let obj = args[2 * i];
            let rect = args[2 * i + 1];
            let Some(id) = self.dd_surface_id(memory, obj) else {
                return Ok(INVALID);
            };
            let Some(r) = self.surface_region(memory, id, rect) else {
                return Ok(INVALID_RECT);
            };
            *t = BltSurface {
                id,
                rect: r,
                memory: MemoryClass::System,
            };
        }
        if targets[..n]
            .iter()
            .any(|t| self.store[t.id].locked.is_some())
        {
            return Ok(0x8876_01ae); // DDERR_SURFACEBUSY
        }
        let op = if flags & COLOR_FILL != 0 {
            Blt::Fill(u32::from_le_bytes(fx[104..108].try_into().unwrap()))
        } else {
            Blt::Copy {
                source: targets[1],
                mirror: [false; 2],
                key: None,
            }
        };
        match self.store.blt(targets[0], op, &mut guest_memory(memory)) {
            Ok(_) => Ok(0),
            Err(BltFailure::Storage(e)) => Err(e),
            Err(BltFailure::Rule(BltError::InvalidRect)) => Ok(INVALID_RECT),
            Err(BltFailure::Rule(BltError::InvalidArgument)) => Ok(INVALID),
            Err(BltFailure::Rule(_)) => Ok(UNSUPPORTED),
        }
    }

    fn release_d3d_factory(&mut self, factory: u64) -> u64 {
        let Some(refs) = self.d3d_factories.get_mut(&factory) else {
            return 0;
        };
        *refs -= 1;
        let refs = *refs;
        if refs == 0 {
            self.d3d_factories.remove(&factory);
        }
        u64::from(refs)
    }

    fn d3d_factory_call(
        &mut self,
        call: FrontCall,
        memory: &mut GuestAddressSpace,
        a: &[u64; 8],
    ) -> Result<u64, String> {
        use FrontCall::*;
        let live = self.d3d_factories.contains_key(&a[0]);
        match call {
            D3dAdapterCount => Ok(u64::from(live)),
            // The software frontend exposes only its existing virtual desktop mode;
            // do not advertise fullscreen display modes or unavailable formats.
            D3dAdapterModeCount => Ok(u64::from(live && a[1] == 0 && a[2] == 22)),
            D3dAdapterDisplayMode | D3dEnumAdapterModes => {
                let enumerate = call == D3dEnumAdapterModes;
                let out = if enumerate { a[4] } else { a[2] };
                if !live || a[1] != 0 || out == 0 || (enumerate && (a[2] != 22 || a[3] != 0)) {
                    return Ok(D3DERR_INVALIDCALL);
                }
                self.write_virtual_display_mode(memory, out)
            }
            D3dGetDeviceCaps => {
                if !live || a[1] as u32 != 0 || a[2] as u32 != 1 {
                    return Ok(D3DERR_INVALIDCALL);
                }
                Ok(Self::write_d3d_device_caps(memory, a[3]))
            }
            D3dQuery => {
                if !live || a[1] == 0 || a[2] == 0 {
                    return Ok(0x8000_4003);
                }
                let mut iid = [0; 16];
                memory.read(a[1], &mut iid).map_err(|e| format!("{e:?}"))?;
                let known = matches!(
                    iid,
                    [0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46]
                        | [
                            0xca, 0xcb, 0xbd, 0x81, 0xd4, 0x64, 0x6d, 0x42, 0xae, 0x8d, 0xad, 1,
                            0x47, 0xf4, 0x27, 0x5c
                        ]
                );
                write_u64(memory, a[2], if known { a[0] } else { 0 })?;
                if !known {
                    return Ok(0x8000_4002);
                }
                let refs = self.d3d_factories.get_mut(&a[0]).unwrap();
                *refs = refs.saturating_add(1);
                Ok(0)
            }
            D3dAddRef => Ok(self.d3d_factories.get_mut(&a[0]).map_or(0, |r| {
                *r = r.saturating_add(1);
                u64::from(*r)
            })),
            D3dRelease => Ok(self.release_d3d_factory(a[0])),
            _ => unreachable!(),
        }
    }

    // Keep these probes strictly within the operations the Win64 fronts
    // implement; the richer Win32 D3D9 resource/usage matrix is not applicable.
    fn d3d_check_capability(
        &self,
        call: FrontCall,
        memory: &mut GuestAddressSpace,
        a: &[u64; 8],
    ) -> u64 {
        use FrontCall::*;
        let word = |i: usize| a[i] as u32;
        if !self.d3d_factories.contains_key(&a[0]) || word(1) != 0 {
            return D3DERR_INVALIDCALL;
        }
        if word(2) != 1 {
            return if call == D3dCheckDeviceMultiSampleType {
                D3DERR_INVALIDDEVICE
            } else {
                D3DERR_INVALIDCALL
            };
        }
        let supported = match call {
            D3dCheckDeviceType => {
                word(3) == D3DFMT_X8R8G8B8
                    && ((word(5) != 0 && (word(4) == D3DFMT_UNKNOWN || d3d_color_format(word(4))))
                        || (word(5) == 0 && word(4) == D3DFMT_X8R8G8B8))
            }
            D3dCheckDeviceFormat => {
                if word(6) == D3DFMT_UNKNOWN {
                    return D3DERR_INVALIDCALL;
                }
                let usage = word(4);
                let rtype = word(5);
                let fmt = word(6);
                let usage_ok = usage & !(1 | 0x200) == 0; // plain, RENDERTARGET, DYNAMIC
                word(3) == D3DFMT_X8R8G8B8
                    && usage_ok
                    && matches!(rtype, 1 | 3)
                    && (d3d_offscreen_format(fmt).is_some()
                        || matches!(fmt, 21 | 22 | 23 | 25 | 28))
            }
            D3dCheckDeviceMultiSampleType => {
                if word(5) > 16 {
                    return D3DERR_INVALIDCALL;
                }
                let supported = word(4) != 0 && word(5) == 0 && d3d_color_format(word(3));
                if supported && a[6] != 0 && memory.write(a[6], &1u32.to_le_bytes()).is_err() {
                    return D3DERR_INVALIDCALL;
                }
                supported
            }
            D3dCheckDepthStencilMatch => false,
            D3dCheckDeviceFormatConversion => d3d_stretch_formats(word(3), word(4)),
            _ => unreachable!(),
        };
        if supported { 0 } else { D3DERR_NOTAVAILABLE }
    }

    // Both interfaces report the same single adapter. Reuse the shared ABI
    // layout, but do not copy the Win32 renderer's texture/draw/shader caps.
    fn write_d3d_device_caps(memory: &mut GuestAddressSpace, out: u64) -> u64 {
        use std::mem::{offset_of, size_of};
        let mut caps = [0u8; size_of::<D3DCAPS9>()];
        let fields = [
            (offset_of!(D3DCAPS9, DeviceType), 1u32),   // D3DDEVTYPE_HAL
            (offset_of!(D3DCAPS9, Caps2), 0x2000_0000), // D3DCAPS2_DYNAMICTEXTURES
            (offset_of!(D3DCAPS9, PresentationIntervals), 0x8000_0001),
            (
                offset_of!(D3DCAPS9, DevCaps),
                0x0001_0000 | 0x0000_0040 | 0x0000_0800,
            ), // HWTRANSFORMANDLIGHT | DRAWPRIMTLVERTEX | TEXTURENONLOCALVIDMEM
            (
                offset_of!(D3DCAPS9, PrimitiveMiscCaps),
                0x0000_0010 | 0x0000_0020 | 0x0000_0040,
            ),
            (offset_of!(D3DCAPS9, RasterCaps), 0x0100_0000), // SCISSORTEST
            (offset_of!(D3DCAPS9, SrcBlendCaps), 0x0000_1fff),
            (offset_of!(D3DCAPS9, DestBlendCaps), 0x0000_1fff),
            (offset_of!(D3DCAPS9, AlphaCmpCaps), 0x0000_00ff),
            (
                offset_of!(D3DCAPS9, TextureCaps),
                0x0000_0001 | 0x0000_0002 | 0x0000_0004 | 0x0000_0040,
            ), // PERSPECTIVE | POW2 | ALPHA | NONPOW2CONDITIONAL
            (offset_of!(D3DCAPS9, TextureFilterCaps), 0x0303_0300),
            (offset_of!(D3DCAPS9, TextureAddressCaps), 0x0000_003f),
            (offset_of!(D3DCAPS9, MaxTextureWidth), 4096),
            (offset_of!(D3DCAPS9, MaxTextureHeight), 4096),
            (offset_of!(D3DCAPS9, MaxTextureRepeat), 4096),
            (offset_of!(D3DCAPS9, MaxTextureAspectRatio), 4096),
            (offset_of!(D3DCAPS9, MaxAnisotropy), 1),
            (offset_of!(D3DCAPS9, MaxTextureBlendStages), 8),
            (offset_of!(D3DCAPS9, MaxSimultaneousTextures), 8),
            (offset_of!(D3DCAPS9, MaxActiveLights), 8),
            (offset_of!(D3DCAPS9, MaxVertexBlendMatrices), 4),
            (offset_of!(D3DCAPS9, MaxPrimitiveCount), 65535),
            (offset_of!(D3DCAPS9, MaxVertexIndex), 65535),
            (offset_of!(D3DCAPS9, MaxStreams), 4),
            (offset_of!(D3DCAPS9, MaxStreamStride), 256),
            (offset_of!(D3DCAPS9, VertexShaderVersion), 0xfffe_0200),
            (offset_of!(D3DCAPS9, MaxVertexShaderConst), 256),
            (offset_of!(D3DCAPS9, PixelShaderVersion), 0xffff_0200),
            (offset_of!(D3DCAPS9, NumberOfAdaptersInGroup), 1),
            (offset_of!(D3DCAPS9, NumSimultaneousRTs), 1),
            (offset_of!(D3DCAPS9, StretchRectFilterCaps), 0x0100_0100),
        ];
        for (offset, value) in fields {
            caps[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        if out == 0 || memory.write(out, &caps).is_err() {
            D3DERR_INVALIDCALL
        } else {
            0
        }
    }

    fn write_virtual_display_mode(
        &self,
        memory: &mut GuestAddressSpace,
        out: u64,
    ) -> Result<u64, String> {
        let fields = [self.store.width, self.store.height, 60, D3DFMT_X8R8G8B8];
        let mut mode = [0; 16];
        for (field, value) in mode.as_chunks_mut::<4>().0.iter_mut().zip(fields) {
            field.copy_from_slice(&value.to_le_bytes());
        }
        if out == 0 || memory.write(out, &mode).is_err() {
            return Ok(D3DERR_INVALIDCALL);
        }
        Ok(0)
    }

    fn dev_metadata(
        &mut self,
        call: FrontCall,
        memory: &mut GuestAddressSpace,
        a: &[u64; 8],
    ) -> Result<u64, String> {
        let Some(device) = self.d3d_devices.get(&a[0]) else {
            return Ok(D3DERR_INVALIDCALL);
        };
        match call {
            FrontCall::DevGetDirect3D => {
                if a[1] == 0 || memory.write(a[1], &device.factory.to_le_bytes()).is_err() {
                    return Ok(D3DERR_INVALIDCALL);
                }
                // The device already owns one reference. Each returned interface
                // owns an additional caller reference, as on the Win32 front.
                let refs = self.d3d_factories.get_mut(&device.factory).unwrap();
                *refs = refs.saturating_add(1);
                Ok(0)
            }
            FrontCall::DevGetDeviceCaps => Ok(Self::write_d3d_device_caps(memory, a[1])),
            FrontCall::DevGetDisplayMode => {
                if a[1] as u32 != 0 || a[2] == 0 {
                    return Ok(D3DERR_INVALIDCALL);
                }
                if !device.windowed {
                    return Ok(0x8000_4001); // no exclusive display-mode switching
                }
                self.write_virtual_display_mode(memory, a[2])
            }
            FrontCall::DevGetCreationParameters => {
                // Win64 D3DDEVICE_CREATION_PARAMETERS: adapter and type,
                // 64-bit focus HWND, behavior flags, and trailing alignment.
                let mut raw = [0u8; 24];
                raw[4..8].copy_from_slice(&1u32.to_le_bytes()); // HAL
                raw[8..16].copy_from_slice(&device.focus.to_le_bytes());
                raw[16..20].copy_from_slice(&device.behavior_flags.to_le_bytes());
                if a[1] == 0 || memory.write(a[1], &raw).is_err() {
                    return Ok(D3DERR_INVALIDCALL);
                }
                Ok(0)
            }
            _ => unreachable!(),
        }
    }

    fn release_device(&mut self, object: u64) -> u64 {
        let Some(d) = self.d3d_devices.get_mut(&object) else {
            return 0;
        };
        d.refs -= 1;
        let refs = d.refs;
        if refs == 0 {
            let surface = d.backbuffer;
            let factory = d.factory;
            if let Some(chain) = d.swap_chain {
                self.d3d_chains.remove(&chain);
            }
            self.d3d_devices.remove(&object);
            self.release_d3d_factory(factory);
            if let Some(id) = surface {
                self.store.delete(id);
            }
        }
        u64::from(refs)
    }

    fn create_d3d9_device_object(&mut self, memory: &mut GuestAddressSpace) -> Result<u64, String> {
        let object = self.create_object(memory, 0xd3de, DEV_VTBL)?;
        let vtbl = read_u64(memory, object)?;
        // The dense prefix ends at GetViewport. Populate only known sparse
        // state and draw slots; other signatures remain untouched.
        for (slot, call) in [
            (57, FrontCall::DevSetRenderState),
            (58, FrontCall::DevGetRenderState),
            (64, FrontCall::DevGetTexture),
            (65, FrontCall::DevSetTexture),
            (66, FrontCall::DevGetTextureStageState),
            (67, FrontCall::DevSetTextureStageState),
            (68, FrontCall::DevGetSamplerState),
            (69, FrontCall::DevSetSamplerState),
            (75, FrontCall::DevSetScissor),
            (76, FrontCall::DevGetScissor),
            (81, FrontCall::DevDrawPrimitive),
            (82, FrontCall::DevDrawIndexedPrimitive),
            (83, FrontCall::DevDrawPrimitiveUp),
            (84, FrontCall::DevDrawIndexedPrimitiveUp),
            (86, FrontCall::DevCreateVertexDeclaration),
            (87, FrontCall::DevSetVertexDeclaration),
            (88, FrontCall::DevGetVertexDeclaration),
            (89, FrontCall::DevSetFvf),
            (90, FrontCall::DevGetFvf),
            (91, FrontCall::DevCreateVertexShader),
            (92, FrontCall::DevSetVertexShader),
            (93, FrontCall::DevGetVertexShader),
            (94, FrontCall::ReturnZero),
            (100, FrontCall::DevSetStreamSource),
            (101, FrontCall::DevGetStreamSource),
            (104, FrontCall::DevSetIndices),
            (105, FrontCall::DevGetIndices),
            (106, FrontCall::DevCreatePixelShader),
            (107, FrontCall::DevSetPixelShader),
            (108, FrontCall::DevGetPixelShader),
            (109, FrontCall::ReturnZero),
            (121, FrontCall::DevPresent),
            (125, FrontCall::ReturnZero),
            (126, FrontCall::ReturnZero),
            (127, FrontCall::ReturnZero),
            (132, FrontCall::DevReset),
        ] {
            write_u64(memory, vtbl + 8 * slot, self.thunk(call))?;
        }
        let unsupported = self.thunk(FrontCall::NotImplemented);
        for &slot in DEV_UNSUPPORTED_DRAW_SLOTS {
            write_u64(memory, vtbl + 8 * slot, unsupported)?;
        }
        Ok(object)
    }

    fn create_d3d_device(
        &mut self,
        memory: &mut GuestAddressSpace,
        args: &[u64; 8],
    ) -> Result<u64, String> {
        if args[6] == 0 {
            return Ok(D3DERR_INVALIDCALL);
        }
        write_u64(memory, args[6], 0)?;
        if !self.d3d_factories.contains_key(&args[0]) || args[1] != 0 || args[2] != 1 {
            return Ok(D3DERR_INVALIDCALL);
        }
        if args[5] == 0 {
            return Ok(D3DERR_INVALIDCALL);
        }
        // D3DPRESENT_PARAMETERS (Win64): width, height, later the HWND and Windowed.
        let mut pp = [0u8; 44];
        memory
            .read(args[5], &mut pp)
            .map_err(|e| format!("{e:?}"))?;
        let color_format = match u32::from_le_bytes(pp[8..12].try_into().unwrap()) {
            D3DFMT_UNKNOWN => D3DFMT_X8R8G8B8,
            format if d3d_color_format(format) => format,
            _ => return Ok(D3DERR_INVALIDCALL),
        };
        let Some((hwnd, width, height)) = self.presentation_extent(&pp, args[3]) else {
            return Ok(D3DERR_INVALIDCALL);
        };
        let word = |i: usize| u32::from_le_bytes(pp[i..i + 4].try_into().unwrap());
        let copy_swap = word(24) == 3;
        if copy_swap
            && (word(40) == 0
                || word(12) > 1
                || word(16) != 0
                || word(20) != 0
                || !self.windows.contains_key(&hwnd))
        {
            return Ok(D3DERR_INVALIDCALL);
        }
        // Older creation paths accept more than Reset supports. Never invent
        // presentation parameters for an unsupported or incomplete configuration.
        let mut entire = [0; 64];
        entire[..44].copy_from_slice(&pp);
        let present_parameters = args[5]
            .checked_add(44)
            .and_then(|tail| memory.read(tail, &mut entire[44..]).ok())
            .and_then(|()| {
                d3d9_swapchain::effective_parameters(&entire, width, height, color_format, hwnd)
            });
        // Never silently downgrade an explicit lockable request to an
        // ordinary backbuffer when its configuration is outside our subset.
        if d3d9_swapchain::lockable(&entire) && present_parameters.is_none() {
            return Ok(D3DERR_INVALIDCALL);
        }
        let backbuffer = self.store.create(
            width,
            height,
            false,
            PixelFormat::Bgra32,
            &mut guest_memory(memory),
        )?;
        let object = match self.create_d3d9_device_object(memory) {
            Ok(obj) => obj,
            Err(error) => {
                self.store.delete(backbuffer);
                return Err(error);
            }
        };
        if let Err(error) = write_u64(memory, args[6], object) {
            self.store.delete(backbuffer);
            return Err(error);
        }
        self.d3d_devices.insert(
            object,
            D3dDevice {
                in_scene: false,
                factory: args[0],
                copy_swap,
                focus: args[3],
                behavior_flags: args[4] as u32,
                windowed: word(40) != 0,
                color_format,
                backbuffer_object: None,
                swap_chain: None,
                present_parameters,
                backbuffer: Some(backbuffer),
                current_rt: None,
                viewport: self.store[backbuffer].rect(),
                scissor: self.store[backbuffer].rect(),
                scissor_enabled: false,
                depth_range: [0.0f32.to_bits(), 1.0f32.to_bits()],
                hwnd,
                refs: 1,
                render_states: HashMap::new(),
                textures: [None; 8],
                stage_states: HashMap::new(),
                sampler_states: HashMap::new(),
                transforms: HashMap::new(),
                fvf: 0,
                vertex_decl: 0,
                streams: [(0, 0, 0); 4],
                indices: 0,
                vertex_shader: 0,
                pixel_shader: 0,
            },
        );
        let refs = self.d3d_factories.get_mut(&args[0]).unwrap();
        *refs = refs.saturating_add(1);
        Ok(0)
    }

    fn presentation_extent(&self, pp: &[u8], focus: u64) -> Option<(u64, u32, u32)> {
        let mut width = u32::from_le_bytes(pp[0..4].try_into().unwrap());
        let mut height = u32::from_le_bytes(pp[4..8].try_into().unwrap());
        let device_hwnd = u64::from_le_bytes(pp[32..40].try_into().unwrap());
        let hwnd = if device_hwnd == 0 { focus } else { device_hwnd };
        if width == 0 || height == 0 {
            let window = self.windows.get(&hwnd)?;
            if pp[40..44] == [0; 4] {
                return None;
            }
            let client = &self.store[window.surface];
            if width == 0 {
                width = client.width;
            }
            if height == 0 {
                height = client.height;
            }
        }
        if adv_device::surface::size(width, height).is_err() {
            return None;
        }
        Some((hwnd, width, height))
    }

    fn dev_reset(
        &mut self,
        memory: &mut GuestAddressSpace,
        args: &[u64; 8],
    ) -> Result<u64, String> {
        // A referenced default-pool surface must be released before Reset.
        if self.has_default_surface(args[0]) {
            return Ok(D3DERR_INVALIDCALL);
        }
        let Some(d) = self.d3d_devices.get_mut(&args[0]) else {
            return Ok(D3DERR_INVALIDCALL);
        };
        let focus = d.focus;
        // Drop the previous implicit chain first: resizing may need the same surface arena.
        if let Some(old) = d.backbuffer.take() {
            self.store.delete(old);
        }
        if args[1] == 0 {
            return Ok(D3DERR_INVALIDCALL);
        }
        let mut pp = [0u8; 64];
        memory
            .read(args[1], &mut pp)
            .map_err(|e| format!("{e:?}"))?;
        let word = |i: usize| u32::from_le_bytes(pp[i..i + 4].try_into().unwrap());
        let Some((hwnd, w, h)) = self.presentation_extent(&pp, focus) else {
            return Ok(D3DERR_INVALIDCALL);
        };
        let color_format = match word(8) {
            D3DFMT_UNKNOWN => D3DFMT_X8R8G8B8,
            format if d3d_color_format(format) => format,
            _ => return Ok(D3DERR_INVALIDCALL),
        };
        let Some(present_parameters) =
            d3d9_swapchain::effective_parameters(&pp, w, h, color_format, hwnd)
        else {
            return Ok(D3DERR_INVALIDCALL);
        };
        let copy_swap = word(24) == 3;
        if copy_swap && !self.windows.contains_key(&hwnd) {
            return Ok(D3DERR_INVALIDCALL);
        }
        let buffer =
            match self
                .store
                .create(w, h, false, PixelFormat::Bgra32, &mut guest_memory(memory))
            {
                Ok(id) => id,
                Err(e) if e == "surface arena exhausted" => return Ok(0x8876_017c),
                Err(e) => return Err(e),
            };
        // Reset clears width, height, format (in windowed mode) and count on return.
        if let Err(error) = memory.write(args[1], &[0; 16]) {
            self.store.delete(buffer);
            return Err(format!("{error:?}"));
        }
        let d = self.d3d_devices.get_mut(&args[0]).unwrap();
        d.color_format = color_format;
        d.backbuffer = Some(buffer);
        d.in_scene = false; // a successful Reset discards scene state
        d.viewport = self.store[buffer].rect();
        d.scissor = self.store[buffer].rect();
        d.scissor_enabled = false;
        d.depth_range = [0f32.to_bits(), 1f32.to_bits()];
        d.hwnd = hwnd;
        d.present_parameters = Some(present_parameters);
        d.windowed = true;
        d.copy_swap = copy_swap;
        Ok(0)
    }

    fn dev_viewport(
        &mut self,
        memory: &mut GuestAddressSpace,
        args: &[u64; 8],
        call: FrontCall,
    ) -> Result<u64, String> {
        let Some(device) = self.d3d_devices.get_mut(&args[0]) else {
            return Ok(D3DERR_INVALIDCALL);
        };
        let Some(target) = device.backbuffer else {
            return Ok(D3DERR_DEVICELOST);
        };
        if args[1] == 0 {
            return Ok(D3DERR_INVALIDCALL);
        }
        if call == FrontCall::DevGetViewport {
            let r = device.viewport;
            let words = [
                r.x,
                r.y,
                r.w,
                r.h,
                device.depth_range[0],
                device.depth_range[1],
            ];
            let mut raw = [0; 24];
            for (bytes, word) in raw.as_chunks_mut::<4>().0.iter_mut().zip(words) {
                bytes.copy_from_slice(&word.to_le_bytes());
            }
            memory.write(args[1], &raw).map_err(|e| format!("{e:?}"))?;
        } else {
            let mut raw = [0; 24];
            memory
                .read(args[1], &mut raw)
                .map_err(|e| format!("{e:?}"))?;
            let word = |i: usize| u32::from_le_bytes(raw[i * 4..i * 4 + 4].try_into().unwrap());
            let r = Rect {
                x: word(0),
                y: word(1),
                w: word(2),
                h: word(3),
            };
            let min = f32::from_bits(word(4));
            let max = f32::from_bits(word(5));
            if r.empty()
                || r.clipped(self.store[target].rect()) != r
                || !(0.0..=1.0).contains(&min)
                || !(min..=1.0).contains(&max)
            {
                return Ok(D3DERR_INVALIDCALL);
            }
            device.viewport = r;
            device.depth_range = [word(4), word(5)];
        }
        Ok(0)
    }

    // Subset of the Win32 fixed state contract: no other render states are
    // modeled. This mask affects color clears, not Present or surface copies.
    fn dev_scissor(
        &mut self,
        call: FrontCall,
        memory: &mut GuestAddressSpace,
        a: &[u64; 8],
    ) -> Result<u64, String> {
        let Some(d) = self.d3d_devices.get_mut(&a[0]) else {
            return Ok(D3DERR_INVALIDCALL);
        };
        let Some(target) = d.backbuffer else {
            return Ok(D3DERR_DEVICELOST);
        };
        match call {
            FrontCall::DevSetRenderState | FrontCall::DevGetRenderState => {
                let state = a[1] as u32;
                if state == 174 {
                    // D3DRS_SCISSORTESTENABLE
                    if call == FrontCall::DevSetRenderState {
                        d.scissor_enabled = match a[2] as u32 {
                            0 => false,
                            1 => true,
                            _ => return Ok(D3DERR_INVALIDCALL),
                        };
                        d.render_states.insert(state, a[2] as u32);
                    } else if a[2] == 0
                        || memory
                            .write(a[2], &u32::from(d.scissor_enabled).to_le_bytes())
                            .is_err()
                    {
                        return Ok(D3DERR_INVALIDCALL);
                    }
                } else if call == FrontCall::DevSetRenderState {
                    d.render_states.insert(state, a[2] as u32);
                } else {
                    let val = d.render_states.get(&state).copied().unwrap_or(0);
                    if a[2] == 0 || memory.write(a[2], &val.to_le_bytes()).is_err() {
                        return Ok(D3DERR_INVALIDCALL);
                    }
                }
            }
            FrontCall::DevSetScissor => {
                let Ok([l, t, r, b]) = rect_words(memory, a[1]) else {
                    return Ok(D3DERR_INVALIDCALL);
                };
                // D3D9 bounds the scissor by the target, not by the viewport.
                // The legacy Win32 front also accepts larger rectangles; this
                // Win64 subset only stores rectangles valid for this target.
                let surface = &self.store[target];
                if a[1] == 0
                    || l < 0
                    || t < 0
                    || r <= l
                    || b <= t
                    || r as u32 > surface.width
                    || b as u32 > surface.height
                {
                    return Ok(D3DERR_INVALIDCALL);
                }
                d.scissor = Rect {
                    x: l as u32,
                    y: t as u32,
                    w: (r - l) as u32,
                    h: (b - t) as u32,
                };
            }
            FrontCall::DevGetScissor => {
                let r = d.scissor;
                let mut data = [0; 16];
                for (dst, value) in
                    data.as_chunks_mut::<4>()
                        .0
                        .iter_mut()
                        .zip([r.x, r.y, r.x + r.w, r.y + r.h])
                {
                    dst.copy_from_slice(&value.to_le_bytes());
                }
                if a[1] == 0 || memory.write(a[1], &data).is_err() {
                    return Ok(D3DERR_INVALIDCALL);
                }
            }
            _ => unreachable!(),
        }
        Ok(0)
    }

    fn dev_clear(
        &mut self,
        memory: &mut GuestAddressSpace,
        args: &[u64; 8],
    ) -> Result<u64, String> {
        let Some(device) = self.d3d_devices.get(&args[0]) else {
            return Ok(D3DERR_INVALIDCALL);
        };
        let Some(surface) = device.backbuffer else {
            return Ok(D3DERR_DEVICELOST);
        };
        if self.store[surface].locked.is_some() {
            return Ok(D3DERR_INVALIDCALL);
        }
        let viewport = if device.scissor_enabled {
            device.viewport.clipped(device.scissor)
        } else {
            device.viewport
        };
        let count = args[1] as u32;
        let color = args[4] as u32;
        if (count == 0) != (args[2] == 0) || args[3] as u32 != 1 {
            return Ok(D3DERR_INVALIDCALL);
        }
        if count == 0 {
            if !viewport.empty() {
                self.store
                    .fill_raw(surface, viewport, color, &mut guest_memory(memory))?;
            }
        } else {
            for i in 0..count {
                let address = args[2]
                    .checked_add(u64::from(i) * 16)
                    .ok_or("D3DRECT array overflow")?;
                let [left, top, right, bottom] = rect_words(memory, address)?;
                let (x, y) = (left.max(0) as u32, top.max(0) as u32);
                let rect = Rect {
                    x,
                    y,
                    w: (right.max(0) as u32).saturating_sub(x),
                    h: (bottom.max(0) as u32).saturating_sub(y),
                }
                .clipped(viewport);
                if !rect.empty() {
                    self.store
                        .fill_raw(surface, rect, color, &mut guest_memory(memory))?;
                }
            }
        }
        Ok(0)
    }

    fn dev_present(
        &mut self,
        memory: &mut GuestAddressSpace,
        args: &[u64; 8],
    ) -> Result<u64, String> {
        let Some(device) = self.d3d_devices.get(&args[0]) else {
            return Ok(D3DERR_INVALIDCALL);
        };
        // Device and implicit-chain Present both arrive here. Its single
        // backbuffer is always the current render target, so the additional-
        // chain exception to the D3D9 in-scene Present rule cannot apply.
        if device.in_scene && device.backbuffer.is_some() {
            return Ok(D3DERR_INVALIDCALL);
        }
        if (args[3] != 0 && args[3] != device.hwnd) || args[4] != 0 {
            return Ok(D3DERR_INVALIDCALL);
        }
        let Some(surface) = device.backbuffer else {
            return Ok(D3DERR_DEVICELOST);
        };
        if self.store[surface].locked.is_some() {
            return Ok(D3DERR_INVALIDCALL);
        }
        let present = if device.copy_swap {
            let Some(window) = self.windows.get(&device.hwnd) else {
                return Ok(D3DERR_INVALIDCALL);
            };
            let target = window.surface;
            let src = self.store[surface].rect();
            let dst = self.store[target].rect();
            let edges = |at, bounds: Rect| -> Result<[i32; 4], String> {
                if at == 0 {
                    Ok([0, 0, bounds.w as i32, bounds.h as i32])
                } else {
                    rect_words(memory, at)
                }
            };
            let source = edges(args[1], src)?;
            let destination = edges(args[2], dst)?;
            let extent = |r: [i32; 4]| {
                (
                    i64::from(r[2]) - i64::from(r[0]),
                    i64::from(r[3]) - i64::from(r[1]),
                )
            };
            let (sw, sh) = extent(source);
            let (dw, dh) = extent(destination);
            if sw <= 0 || sh <= 0 || dw <= 0 || dh <= 0 {
                return Ok(D3DERR_INVALIDCALL);
            }
            if (sw, sh) == (dw, dh) {
                if let Some((sr, dr)) = adv_device::surface::translated_rects(
                    source,
                    destination,
                    (src.w, src.h),
                    (dst.w, dst.h),
                ) {
                    self.store
                        .copy(surface, sr, target, dr, &mut guest_memory(memory))?;
                }
            } else {
                // Reuse the same linear GPU sampling path as StretchRect; clipped
                // scaling needs a separate phase-aware mapping, not a point fallback.
                #[cfg(feature = "gpu")]
                {
                    let Some(sr) = self.surface_region(memory, surface, args[1]) else {
                        return Ok(D3DERR_INVALIDCALL);
                    };
                    let Some(dr) = self.surface_region(memory, target, args[2]) else {
                        return Ok(D3DERR_INVALIDCALL);
                    };
                    self.store.linear_blit_to_cpu(
                        surface,
                        sr,
                        target,
                        dr,
                        &mut guest_memory(memory),
                    )?;
                }
                #[cfg(not(feature = "gpu"))]
                return Ok(D3DERR_INVALIDCALL);
            }
            target
        } else {
            if args[1] != 0 || args[2] != 0 {
                return Ok(D3DERR_INVALIDCALL);
            }
            surface
        };
        let rect = self.store[present].rect();
        self.store.present(present, &guest_memory(memory), rect)?;
        self.presented = self.store.stats.presentations;
        Ok(0)
    }

    fn create_graph(
        &mut self,
        memory: &mut GuestAddressSpace,
        args: &[u64; 8],
    ) -> Result<u64, String> {
        let object = self.create_object(memory, 0xd510, GRAPH_VTBL)?;
        self.last_graph = object;
        if args[4] != 0 {
            write_u64(memory, args[4], object)?;
        }
        Ok(0)
    }
}

const DD_VTBL: &[FrontCall] = &[
    FrontCall::DdQuery,
    FrontCall::DdAddRef,
    FrontCall::DdRelease,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::DdCreateSurface,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::DdSetCooperative,
];
const DDS_VTBL: &[FrontCall] = &[
    FrontCall::DdSurfaceQuery,
    FrontCall::DdSurfaceAddRef,
    FrontCall::DdSurfaceRelease,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::DdBlt,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::DdGetSurfaceDesc,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::DdLock,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::DdUnlock,
];
const D3D_VTBL: &[FrontCall] = &[
    FrontCall::D3dQuery,
    FrontCall::D3dAddRef,
    FrontCall::D3dRelease,
    FrontCall::ReturnZero,
    FrontCall::D3dAdapterCount,
    FrontCall::ReturnZero,
    FrontCall::D3dAdapterModeCount,
    FrontCall::D3dEnumAdapterModes,
    FrontCall::D3dAdapterDisplayMode,
    FrontCall::D3dCheckDeviceType,
    FrontCall::D3dCheckDeviceFormat,
    FrontCall::D3dCheckDeviceMultiSampleType,
    FrontCall::D3dCheckDepthStencilMatch,
    FrontCall::D3dCheckDeviceFormatConversion,
    FrontCall::D3dGetDeviceCaps,
    FrontCall::ReturnZero,
    FrontCall::D3dCreateDevice,
];
const D3D9EX_VTBL: &[FrontCall] = &[
    FrontCall::D3dQuery,
    FrontCall::D3dAddRef,
    FrontCall::D3dRelease,
    FrontCall::ReturnZero,
    FrontCall::D3dAdapterCount,
    FrontCall::ReturnZero,
    FrontCall::D3dAdapterModeCount,
    FrontCall::D3dEnumAdapterModes,
    FrontCall::D3dAdapterDisplayMode,
    FrontCall::D3dCheckDeviceType,
    FrontCall::D3dCheckDeviceFormat,
    FrontCall::D3dCheckDeviceMultiSampleType,
    FrontCall::D3dCheckDepthStencilMatch,
    FrontCall::D3dCheckDeviceFormatConversion,
    FrontCall::D3dGetDeviceCaps,
    FrontCall::ReturnZero,
    FrontCall::D3dCreateDevice,
    FrontCall::D3dAdapterModeCount,
    FrontCall::D3dEnumAdapterModes,
    FrontCall::D3dAdapterDisplayModeEx,
    FrontCall::D3dCreateDeviceEx,
    FrontCall::D3dGetAdapterLuid,
];
// IDirect3DDevice9 patch draw slots remain unsupported.
const DEV_UNSUPPORTED_DRAW_SLOTS: &[u64] = &[115, 116];
const DEV_VTBL: &[FrontCall] = &[
    FrontCall::DevQuery,
    FrontCall::DevAddRef,
    FrontCall::DevRelease,
    FrontCall::DevTestCooperativeLevel,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::DevGetDirect3D,
    FrontCall::DevGetDeviceCaps,
    FrontCall::DevGetDisplayMode,
    FrontCall::DevGetCreationParameters,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::DevCreateAdditionalChain,
    FrontCall::DevGetSwapChain,
    FrontCall::DevCountSwapChains,
    FrontCall::DevReset,
    FrontCall::DevPresent,
    FrontCall::DevGetBackBuffer,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::DevCreateTexture,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::DevCreateVertexBuffer,
    FrontCall::DevCreateIndexBuffer,
    FrontCall::DevCreateRenderTarget,
    FrontCall::DevCreateUnsupportedTarget,
    FrontCall::DevUpdateSurface,
    FrontCall::DevUpdateTexture,
    FrontCall::DevReadback,
    FrontCall::ReturnZero,
    FrontCall::DevStretchRect,
    FrontCall::DevColorFill,
    FrontCall::DevCreateOffscreen,
    FrontCall::DevSetRenderTarget,
    FrontCall::DevGetRenderTarget,
    FrontCall::DevSetDepthStencil,
    FrontCall::DevGetDepthStencil,
    FrontCall::DevBeginScene,
    FrontCall::DevEndScene,
    FrontCall::DevClear, // 43
    FrontCall::DevSetTransform,
    FrontCall::DevGetTransform,
    FrontCall::NotImplemented, // MultiplyTransform
    FrontCall::DevSetViewport,
    FrontCall::DevGetViewport,
];
const DS_VTBL: &[FrontCall] = &[
    FrontCall::DsQuery,
    FrontCall::DsAddRef,
    FrontCall::DsRelease,
    FrontCall::DsCreateBuffer,
    FrontCall::DsGetCaps,
    FrontCall::DsDuplicateBuffer,
    FrontCall::DsSetCooperativeLevel,
    FrontCall::DsCompact,
    FrontCall::DsGetSpeakerConfig,
    FrontCall::DsSetSpeakerConfig,
    FrontCall::NotImplemented, // Initialize
    FrontCall::NotImplemented, // VerifyCertification (8)
];
const DSBUF_VTBL: &[FrontCall] = &[
    FrontCall::DsBufQuery,
    FrontCall::DsBufAddRef,
    FrontCall::DsBufRelease,
    FrontCall::DsBufCaps,
    FrontCall::DsBufPosition,
    FrontCall::DsBufFormat,
    FrontCall::DsBufGetVolume,
    FrontCall::DsBufGetPan,
    FrontCall::DsBufGetFrequency,
    FrontCall::DsBufStatus,
    FrontCall::NotImplemented,
    FrontCall::DsBufLock,
    FrontCall::DsBufPlay,
    FrontCall::DsBufSeek,
    FrontCall::DsBufSetFormat,
    FrontCall::DsBufVolume,
    FrontCall::DsBufPan,
    FrontCall::DsBufFrequency,
    FrontCall::DsBufStop,
    FrontCall::DsBufUnlock,
    FrontCall::ReturnZero,     // Restore
    FrontCall::NotImplemented, // SetFX
    FrontCall::NotImplemented, // AcquireResources
    FrontCall::NotImplemented, // GetObjectInPath
];
const GRAPH_VTBL: &[FrontCall] = &[
    FrontCall::GraphQuery,
    FrontCall::GraphAddRef,
    FrontCall::GraphRelease,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::ReturnZero,
    FrontCall::GraphRenderFile,
];

/// Clip signed GDI rectangle edges before converting to a surface region.
fn clip_gdi_rect(bounds: Rect, edges: [i64; 4]) -> Option<Rect> {
    let [l, t, r, b] = edges;
    if r < l || b < t {
        return None;
    }
    let x = l.clamp(0, i64::from(bounds.w)) as u32;
    let y = t.clamp(0, i64::from(bounds.h)) as u32;
    let right = r.clamp(0, i64::from(bounds.w)) as u32;
    let bottom = b.clamp(0, i64::from(bounds.h)) as u32;
    Some(Rect {
        x,
        y,
        w: right.saturating_sub(x),
        h: bottom.saturating_sub(y),
    })
}

fn map_write(memory: &mut GuestAddressSpace, address: u64, len: u64) -> Result<(), String> {
    if memory.page_permissions(address).is_none() {
        memory
            .map_zeroed(
                address & !0xfff,
                len,
                adv_cpu::amd64::Permissions {
                    read: true,
                    write: true,
                    execute: false,
                },
            )
            .map_err(|error| format!("{error:?}"))?;
    }
    Ok(())
}

fn read_class_name(memory: &GuestAddressSpace, address: u64) -> Option<String> {
    let mut head = [0u8; 2];
    memory.read(address, &mut head).ok()?;
    if head[0] == 0 && head[1] == 0 {
        return None;
    }
    if head[1] == 0 {
        let mut units = Vec::new();
        for i in 0..128u64 {
            let mut pair = [0u8; 2];
            if memory.read(address + i * 2, &mut pair).is_err() {
                break;
            }
            let unit = u16::from_le_bytes(pair);
            if unit == 0 {
                break;
            }
            units.push(unit);
        }
        return Some(String::from_utf16_lossy(&units).to_ascii_lowercase());
    }
    let mut bytes = Vec::new();
    for i in 0..128u64 {
        let mut b = [0u8; 1];
        if memory.read(address + i, &mut b).is_err() || b[0] == 0 {
            break;
        }
        bytes.push(b[0].to_ascii_lowercase());
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn read_u64(memory: &GuestAddressSpace, address: u64) -> Result<u64, String> {
    let mut bytes = [0; 8];
    memory
        .read(address, &mut bytes)
        .map_err(|error| format!("{error:?}"))?;
    Ok(u64::from_le_bytes(bytes))
}

fn bitmap_info(memory: &GuestAddressSpace, address: u64) -> bool {
    if address == 0 {
        return false;
    }
    matches!(read_i32(memory, address), Ok(12 | 40 | 52 | 56 | 108 | 124))
}

fn rect_words(memory: &GuestAddressSpace, address: u64) -> Result<[i32; 4], String> {
    let mut raw = [0; 16];
    memory
        .read(address, &mut raw)
        .map_err(|e| format!("{e:?}"))?;
    Ok(std::array::from_fn(|i| {
        i32::from_le_bytes(raw[i * 4..i * 4 + 4].try_into().unwrap())
    }))
}

fn read_i32(memory: &GuestAddressSpace, address: u64) -> Result<i32, String> {
    let mut bytes = [0; 4];
    memory
        .read(address, &mut bytes)
        .map_err(|error| format!("{error:?}"))?;
    Ok(i32::from_le_bytes(bytes))
}

fn write_u64(memory: &mut GuestAddressSpace, address: u64, value: u64) -> Result<(), String> {
    memory
        .write(address, &value.to_le_bytes())
        .map_err(|error| format!("{error:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use adv_cpu::amd64::{GuestAddressSpace, Permissions};
    use adv_device::surface::SurfaceMemory;

    pub(super) fn fronts() -> (GuestAddressSpace, Fronts) {
        let mut memory = GuestAddressSpace::new(8192);
        let mut thunks = HashMap::new();
        for (index, call) in FRONT_CALLS.iter().enumerate() {
            thunks.insert(*call, 0x1000 + index as u64 * 8);
        }
        let fronts = Fronts::new(&mut memory, 0x1_0000_0000, 1 << 20, thunks).unwrap();
        (memory, fronts)
    }

    pub(super) fn args(values: &[u64]) -> [u64; 8] {
        let mut args = [0u64; 8];
        args[..values.len()].copy_from_slice(values);
        args
    }

    // spec: EXEC-AMD64-61
    #[test]
    fn scene_lifecycle_is_per_device_and_presentation_cannot_finish_it() {
        let (mut m, mut f) = fronts();
        m.map_zeroed(
            0x2000,
            PAGE,
            Permissions {
                read: true,
                write: true,
                execute: false,
            },
        )
        .unwrap();
        let (pp, out) = (0x2100, 0x2200);
        let factory = f
            .dispatch(FrontCall::D3dCreate9, &mut m, &args(&[32]))
            .unwrap();
        for (off, word) in [(0, 4u32), (4, 3), (24, 1), (40, 1)] {
            m.write(pp + off, &word.to_le_bytes()).unwrap();
        }
        let call = |f: &mut Fronts, m: &mut GuestAddressSpace, c, a: &[u64]| {
            f.dispatch(c, m, &args(a)).unwrap()
        };
        let create = |f: &mut Fronts, m: &mut GuestAddressSpace| {
            assert_eq!(call(f, m, D3D_VTBL[16], &[factory, 0, 1, 0, 0, pp, out]), 0);
            read_u64(m, out).unwrap()
        };
        let dev = create(&mut f, &mut m);
        let other = create(&mut f, &mut m);
        let table = read_u64(&m, dev).unwrap();
        for (slot, entry) in [(41, FrontCall::DevBeginScene), (42, FrontCall::DevEndScene)] {
            assert_eq!(read_u64(&m, table + 8 * slot).unwrap(), f.thunks[&entry]);
            assert_eq!(call(&mut f, &mut m, entry, &[0]), D3DERR_INVALIDCALL);
        }
        assert_eq!(call(&mut f, &mut m, DEV_VTBL[14], &[dev, 0, out]), 0);
        let chain = read_u64(&m, out).unwrap();
        assert_eq!(
            call(&mut f, &mut m, DEV_VTBL[42], &[dev]),
            D3DERR_INVALIDCALL
        );
        assert_eq!(call(&mut f, &mut m, DEV_VTBL[41], &[dev]), 0);
        assert_eq!(
            call(&mut f, &mut m, DEV_VTBL[41], &[dev]),
            D3DERR_INVALIDCALL
        );
        for slot in [115, 116] {
            let address = read_u64(&m, table + 8 * slot).unwrap();
            let actual = f
                .thunks
                .iter()
                .find_map(|(c, a)| (*a == address).then_some(*c))
                .unwrap();
            assert_eq!(call(&mut f, &mut m, actual, &[dev]), 0x8000_4001);
        }
        assert_eq!(
            call(&mut f, &mut m, DEV_VTBL[43], &[dev, 0, 0, 1, 0xff123456]),
            0
        );
        let id = f.d3d_devices[&dev].backbuffer.unwrap();
        assert_eq!(
            read_i32(&m, f.store[id].row(3, 2)).unwrap() as u32,
            0xff123456
        );
        assert_eq!(call(&mut f, &mut m, DEV_VTBL[17], &[other]), 0);
        let frames = f.presented();
        assert_eq!(
            call(&mut f, &mut m, DEV_VTBL[17], &[dev]),
            D3DERR_INVALIDCALL
        );
        assert_eq!(
            call(&mut f, &mut m, FrontCall::ChainPresent, &[chain]),
            D3DERR_INVALIDCALL
        );
        assert_eq!(f.presented(), frames);
        assert_eq!(call(&mut f, &mut m, DEV_VTBL[42], &[dev]), 0);
        assert_eq!(
            call(&mut f, &mut m, DEV_VTBL[42], &[dev]),
            D3DERR_INVALIDCALL
        );
        assert_eq!(call(&mut f, &mut m, DEV_VTBL[41], &[dev]), 0);
        assert_eq!(call(&mut f, &mut m, DEV_VTBL[42], &[dev]), 0);
        assert_eq!(call(&mut f, &mut m, FrontCall::ChainPresent, &[chain]), 0);
        assert_eq!(f.presented(), frames + 1);

        assert_eq!(call(&mut f, &mut m, DEV_VTBL[41], &[dev]), 0);
        assert_eq!(call(&mut f, &mut m, DEV_VTBL[16], &[dev, pp]), 0);
        assert_eq!(
            call(&mut f, &mut m, DEV_VTBL[42], &[dev]),
            D3DERR_INVALIDCALL
        );
        assert_eq!(call(&mut f, &mut m, DEV_VTBL[41], &[dev]), 0);
        assert_eq!(call(&mut f, &mut m, DEV_VTBL[42], &[dev]), 0);
        assert_eq!(call(&mut f, &mut m, DEV_VTBL[17], &[dev]), 0);
        assert_eq!(call(&mut f, &mut m, FrontCall::ChainRelease, &[chain]), 0);
        assert_eq!(call(&mut f, &mut m, DEV_VTBL[2], &[dev]), 0);
        assert_eq!(call(&mut f, &mut m, DEV_VTBL[2], &[other]), 0);
        assert_eq!(call(&mut f, &mut m, D3D_VTBL[2], &[factory]), 0);
    }

    // spec: GFX-REC-2 EXEC-AMD64-61
    #[test]
    fn scissor_passes_only_the_intersection_to_each_color_clear() {
        let (mut m, mut f) = fronts();
        let (pp, out, sr, areas, vp) = (0x2100, 0x2180, 0x2200, 0x2240, 0x2300);
        m.map_zeroed(
            0x2000,
            PAGE,
            Permissions {
                read: true,
                write: true,
                execute: false,
            },
        )
        .unwrap();
        let put = |m: &mut GuestAddressSpace, at: u64, words: &[u32]| {
            for (i, word) in words.iter().enumerate() {
                m.write(at + 4 * i as u64, &word.to_le_bytes()).unwrap();
            }
        };
        let factory = f
            .dispatch(FrontCall::D3dCreate9, &mut m, &args(&[32]))
            .unwrap();
        for (i, v) in [(0, 6), (4, 4), (24, 1), (40, 1)] {
            put(&mut m, pp + i, &[v]);
        }
        assert_eq!(
            f.dispatch(D3D_VTBL[16], &mut m, &args(&[factory, 0, 1, 0, 0, pp, out]))
                .unwrap(),
            0
        );
        let dev = read_u64(&m, out).unwrap();
        let vtable = read_u64(&m, dev).unwrap();
        let slot = |f: &mut Fronts, m: &mut GuestAddressSpace, index: u64, rest: &[u64]| {
            let address = read_u64(m, vtable + 8 * index).unwrap();
            let call = f
                .thunks
                .iter()
                .find_map(|(c, a)| (*a == address).then_some(*c))
                .unwrap();
            let mut a = [0; 8];
            a[0] = dev;
            a[1..1 + rest.len()].copy_from_slice(rest);
            f.dispatch(call, m, &a).unwrap()
        };
        let full = [0, 0, 6, 4];
        let clip = [1, 1, 5, 4];
        assert_eq!(slot(&mut f, &mut m, 76, &[sr]), 0);
        assert_eq!(rect_words(&m, sr).unwrap(), full);
        put(&mut m, sr, &clip);
        assert_eq!(slot(&mut f, &mut m, 75, &[sr]), 0);
        assert_eq!(slot(&mut f, &mut m, 58, &[174, out]), 0);
        assert_eq!(read_i32(&m, out).unwrap(), 0);
        let a = 0xff11_2233u32;
        let b = 0xff55_6677u32;
        assert_eq!(slot(&mut f, &mut m, 43, &[0, 0, 1, u64::from(a)]), 0);
        assert_eq!(slot(&mut f, &mut m, 57, &[174, 1]), 0);
        assert_eq!(slot(&mut f, &mut m, 57, &[174, 2]), D3DERR_INVALIDCALL);
        assert_eq!(slot(&mut f, &mut m, 57, &[99, 1]), 0);
        assert_eq!(slot(&mut f, &mut m, 58, &[99, out]), 0);
        assert_eq!(read_i32(&m, out).unwrap(), 1);
        assert_eq!(slot(&mut f, &mut m, 58, &[174, out]), 0);
        assert_eq!(read_i32(&m, out).unwrap(), 1);
        put(&mut m, vp, &[2, 0, 4, 3, 0, 1f32.to_bits()]);
        assert_eq!(slot(&mut f, &mut m, 47, &[vp]), 0);
        // This rectangle extends beyond the reduced viewport in two directions,
        // but it remains entirely within the 6x4 target.
        put(&mut m, sr, &clip);
        assert_eq!(slot(&mut f, &mut m, 75, &[sr]), 0);
        for bad in [
            [u32::MAX, 0, 2, 2],
            [1, 2, 1, 3],
            [2, 3, 4, 1],
            [0, 0, 7, 2],
            [0, 0, 2, 5],
        ] {
            put(&mut m, sr, &bad);
            assert_eq!(slot(&mut f, &mut m, 75, &[sr]), D3DERR_INVALIDCALL);
        }
        assert_eq!(slot(&mut f, &mut m, 76, &[sr]), 0);
        assert_eq!(rect_words(&m, sr).unwrap(), [1, 1, 5, 4]);
        let target = f.d3d_devices[&dev].backbuffer.unwrap();
        for y in 0..4 {
            for x in 0..6 {
                assert_eq!(read_i32(&m, f.store[target].row(x, y)).unwrap() as u32, a);
            }
        }
        put(&mut m, areas, &[0, 0, 3, 3, 4, 2, 6, 4]);
        assert_eq!(slot(&mut f, &mut m, 43, &[2, areas, 1, u64::from(b)]), 0);
        for y in 0..4 {
            for x in 0..6 {
                let expected = if (x == 2 && (1..=2).contains(&y)) || (x == 4 && y == 2) {
                    b
                } else {
                    a
                };
                assert_eq!(
                    read_i32(&m, f.store[target].row(x, y)).unwrap() as u32,
                    expected
                );
            }
        }
        put(&mut m, sr, &[0, 3, 1, 4]);
        assert_eq!(slot(&mut f, &mut m, 75, &[sr]), 0);
        assert_eq!(slot(&mut f, &mut m, 43, &[0, 0, 1, 0]), 0);
        assert_eq!(read_i32(&m, f.store[target].row(2, 1)).unwrap() as u32, b);
        assert_eq!(slot(&mut f, &mut m, 38, &[0, out]), 0);
        let back = read_u64(&m, out).unwrap();
        assert_eq!(slot(&mut f, &mut m, 37, &[0, back]), 0);
        assert_eq!(slot(&mut f, &mut m, 76, &[sr]), 0);
        assert_eq!(rect_words(&m, sr).unwrap(), full);
        assert_eq!(slot(&mut f, &mut m, 58, &[174, out]), 0);
        assert_eq!(read_i32(&m, out).unwrap(), 1);
        assert_eq!(
            f.dispatch(FrontCall::SurfRelease, &mut m, &args(&[back]))
                .unwrap(),
            0
        );
        put(&mut m, pp, &[4, 2]);
        assert_eq!(slot(&mut f, &mut m, 16, &[pp]), 0);
        assert_eq!(slot(&mut f, &mut m, 76, &[sr]), 0);
        assert_eq!(rect_words(&m, sr).unwrap(), [0, 0, 4, 2]);
        assert_eq!(slot(&mut f, &mut m, 58, &[174, out]), 0);
        assert_eq!(read_i32(&m, out).unwrap(), 0);
        put(&mut m, 0x2ffc, &[0x1234_5678]);
        assert_eq!(slot(&mut f, &mut m, 76, &[0x2ffc]), D3DERR_INVALIDCALL);
        assert_eq!(read_i32(&m, 0x2ffc).unwrap() as u32, 0x1234_5678);
    }

    // spec: DEV-FRAME-20
    #[test]
    fn window_dc_and_paint_lifetimes_release_surfaces_and_messages() {
        let (mut m, mut f) = fronts();
        m.map_zeroed(
            0x2000,
            PAGE,
            Permissions {
                read: true,
                write: true,
                execute: false,
            },
        )
        .unwrap();
        let hwnd = f
            .create_window(&mut m, &args(&[0, 0, 0, 0, 0, 0, 17, 13]))
            .unwrap();
        let other = f
            .create_window(&mut m, &args(&[0, 0, 0, 0, 0, 0, 9, 9]))
            .unwrap();
        let surface = f.windows[&hwnd].surface;
        let other_surface = f.windows[&other].surface;
        assert_eq!(
            f.dispatch(FrontCall::UserShowWindow, &mut m, &args(&[hwnd, 1]))
                .unwrap(),
            0
        );
        assert_eq!(
            f.dispatch(FrontCall::UserShowWindow, &mut m, &args(&[hwnd, 1]))
                .unwrap(),
            1
        );
        let dc = f
            .dispatch(FrontCall::UserGetDc, &mut m, &args(&[hwnd]))
            .unwrap();
        assert_eq!(f.dcs[&dc].surface, surface);
        assert_eq!(
            f.dispatch(FrontCall::UserReleaseDc, &mut m, &args(&[other, dc]))
                .unwrap(),
            0
        );
        assert_eq!(
            f.dispatch(FrontCall::GdiDeleteObject, &mut m, &args(&[dc]))
                .unwrap(),
            0
        );
        assert_eq!(
            f.dispatch(FrontCall::UserReleaseDc, &mut m, &args(&[hwnd, dc]))
                .unwrap(),
            1
        );
        assert!(!f.dcs.contains_key(&dc));
        assert!(f.store.get(surface).is_some());
        assert_eq!(
            f.dispatch(FrontCall::UserReleaseDc, &mut m, &args(&[hwnd, dc]))
                .unwrap(),
            0
        );
        let paint = 0x2100;
        let p = f
            .dispatch(FrontCall::UserBeginPaint, &mut m, &args(&[hwnd, paint]))
            .unwrap();
        assert_ne!(p, 0);
        assert_eq!(read_u64(&m, paint).unwrap(), p);
        assert_eq!(rect_words(&m, paint + 12).unwrap(), [0, 0, 17, 13]);
        assert_eq!(
            f.dispatch(FrontCall::UserBeginPaint, &mut m, &args(&[hwnd, paint]))
                .unwrap(),
            0
        );
        assert_eq!(
            f.dispatch(FrontCall::UserReleaseDc, &mut m, &args(&[hwnd, p]))
                .unwrap(),
            0
        );
        assert_eq!(
            f.dispatch(FrontCall::UserEndPaint, &mut m, &args(&[hwnd, paint + 80]))
                .unwrap(),
            0
        );
        assert_eq!(
            f.dispatch(FrontCall::UserEndPaint, &mut m, &args(&[hwnd, paint]))
                .unwrap(),
            1
        );
        assert!(!f.dcs.contains_key(&p));
        let p = f
            .dispatch(FrontCall::UserBeginPaint, &mut m, &args(&[hwnd, paint]))
            .unwrap();
        assert_eq!(rect_words(&m, paint + 12).unwrap(), [0, 0, 0, 0]);
        let ordinary = f
            .dispatch(FrontCall::UserGetDc, &mut m, &args(&[hwnd]))
            .unwrap();
        assert_eq!(
            f.dispatch(
                FrontCall::UserPostMessage,
                &mut m,
                &args(&[hwnd, 0x401, 1, 2])
            )
            .unwrap(),
            1
        );
        assert_eq!(
            f.dispatch(FrontCall::UserDestroyWindow, &mut m, &args(&[hwnd]))
                .unwrap(),
            1
        );
        assert!(!f.dcs.contains_key(&p));
        assert!(!f.dcs.contains_key(&ordinary));
        assert!(f.store.get(surface).is_none());
        assert!(f.store.get(other_surface).is_some());
        assert!(!f.posted.iter().any(|message| message.hwnd == hwnd));
        assert_eq!(
            f.dispatch(FrontCall::UserDestroyWindow, &mut m, &args(&[hwnd]))
                .unwrap(),
            0
        );
        assert_eq!(
            f.dispatch(FrontCall::UserGetDc, &mut m, &args(&[hwnd]))
                .unwrap(),
            0
        );
    }

    // spec: DEV-FRAME-19
    #[test]
    fn gdi_stock_brushes_select_real_colors_and_clip_signed_rectangles() {
        let (mut m, mut f) = fronts();
        m.map_zeroed(
            0x2000,
            PAGE,
            Permissions {
                read: true,
                write: true,
                execute: false,
            },
        )
        .unwrap();
        let dc = f.create_dc(&mut m, 0).unwrap();
        let surface = f.dcs[&dc].surface;
        let white = f
            .dispatch(FrontCall::GdiGetStockObject, &mut m, &args(&[0]))
            .unwrap();
        let gray = f
            .dispatch(FrontCall::GdiGetStockObject, &mut m, &args(&[2]))
            .unwrap();
        let black = f
            .dispatch(FrontCall::GdiGetStockObject, &mut m, &args(&[4]))
            .unwrap();
        let null = f
            .dispatch(FrontCall::GdiGetStockObject, &mut m, &args(&[5]))
            .unwrap();
        assert_ne!(white, black);
        assert_ne!(white, null);
        assert_eq!(
            f.dispatch(FrontCall::GdiSelectObject, &mut m, &args(&[dc, black]))
                .unwrap(),
            white
        );
        let pixels = |m: &GuestAddressSpace, f: &Fronts, x, y| {
            let mut bytes = [0; 4];
            m.read(f.store[surface].row(x, y), &mut bytes).unwrap();
            u32::from_le_bytes(bytes)
        };
        assert_eq!(
            f.dispatch(
                FrontCall::GdiPatBlt,
                &mut m,
                &args(&[dc, (-2i32) as u64, (-1i32) as u64, 4, 3, PATCOPY as u64])
            )
            .unwrap(),
            1
        );
        assert_eq!(pixels(&m, &f, 0, 0), 0xff00_0000);
        assert_eq!(pixels(&m, &f, 1, 1), 0xff00_0000);
        assert_eq!(pixels(&m, &f, 2, 1), 0);
        let rect = 0x2100;
        for (i, value) in [-1i32, 1, 3, 3].into_iter().enumerate() {
            m.write(rect + i as u64 * 4, &value.to_le_bytes()).unwrap();
        }
        assert_eq!(
            f.dispatch(FrontCall::GdiFillRect, &mut m, &args(&[dc, rect, gray]))
                .unwrap(),
            1
        );
        assert_eq!(pixels(&m, &f, 0, 1), 0xff80_8080);
        assert_eq!(pixels(&m, &f, 2, 2), 0xff80_8080);
        assert_eq!(pixels(&m, &f, 3, 2), 0);
        assert_eq!(f.dcs[&dc].selected_brush, black);
        assert_eq!(
            f.dispatch(FrontCall::GdiSelectObject, &mut m, &args(&[dc, null]))
                .unwrap(),
            black
        );
        assert_eq!(
            f.dispatch(
                FrontCall::GdiPatBlt,
                &mut m,
                &args(&[dc, 0, 1, 3, 2, PATCOPY as u64])
            )
            .unwrap(),
            1
        );
        assert_eq!(pixels(&m, &f, 0, 1), 0xff80_8080);
        assert_eq!(
            f.dispatch(
                FrontCall::GdiPatBlt,
                &mut m,
                &args(&[dc, 0, 1, 1, 1, WHITENESS as u64])
            )
            .unwrap(),
            1
        );
        assert_eq!(pixels(&m, &f, 0, 1), 0xffff_ffff);
        assert_eq!(
            f.dispatch(FrontCall::GdiPatBlt, &mut m, &args(&[dc, 0, 1, 1, 1, 0]))
                .unwrap(),
            0
        );
        assert_eq!(pixels(&m, &f, 0, 1), 0xffff_ffff);
        assert_eq!(
            f.dispatch(FrontCall::GdiDeleteObject, &mut m, &args(&[gray]))
                .unwrap(),
            1
        );
        assert_eq!(
            f.dispatch(FrontCall::GdiGetStockObject, &mut m, &args(&[2]))
                .unwrap(),
            gray
        );
    }

    // spec: EXEC-AMD64-61
    #[test]
    fn gdi_memory_dc_selects_and_restores_actual_bitmap_pixels() {
        let (mut m, mut f) = fronts();
        let bitmap = f.create_bitmap(&mut m, 700, 20).unwrap();
        let id = f.dibs[&bitmap];
        assert_eq!((f.store[id].width, f.store[id].height), (700, 20));
        let a = f.create_dc(&mut m, 0).unwrap();
        let b = f.create_dc(&mut m, 0).unwrap();
        let initial = f.dcs[&a].surface;
        let old = f
            .dispatch(FrontCall::GdiSelectObject, &mut m, &args(&[a, bitmap]))
            .unwrap();
        assert_ne!(old, 0);
        assert_eq!(f.dcs[&a].surface, id);
        assert_eq!(
            f.dispatch(FrontCall::GdiSelectObject, &mut m, &args(&[b, bitmap]))
                .unwrap(),
            0
        );
        assert_eq!(
            f.dispatch(FrontCall::GdiDeleteObject, &mut m, &args(&[bitmap]))
                .unwrap(),
            0
        );
        f.dispatch(
            FrontCall::GdiPatBlt,
            &mut m,
            &args(&[a, 699, 19, 1, 1, PATCOPY as u64]),
        )
        .unwrap();
        let mut pixel = [0; 4];
        m.read(f.store[id].row(699, 19), &mut pixel).unwrap();
        assert_eq!(pixel, 0xffff_ffffu32.to_le_bytes());
        assert_eq!(
            f.dispatch(FrontCall::GdiSelectObject, &mut m, &args(&[a, old]))
                .unwrap(),
            bitmap
        );
        assert_eq!(f.dcs[&a].surface, initial);
        let b_old = f
            .dispatch(FrontCall::GdiSelectObject, &mut m, &args(&[b, bitmap]))
            .unwrap();
        assert_ne!(b_old, 0);
        assert_eq!(
            f.dispatch(FrontCall::GdiDeleteObject, &mut m, &args(&[b]))
                .unwrap(),
            1
        );
        assert!(!f.dibs.contains_key(&b_old));
        assert!(f.store.get(id).is_some());
        assert_eq!(
            f.dispatch(FrontCall::GdiDeleteObject, &mut m, &args(&[bitmap]))
                .unwrap(),
            1
        );
        assert!(f.store.get(id).is_none());
        assert_eq!(
            f.dispatch(FrontCall::GdiSelectObject, &mut m, &args(&[a, bitmap]))
                .unwrap(),
            0
        );
    }

    // spec: EXEC-AMD64-61
    #[test]
    fn gdi_copy_keeps_source_and_destination_offsets_when_clipped() {
        let (mut m, mut f) = fronts();
        let src = f.create_dc(&mut m, 0).unwrap();
        let dst = f.create_dc(&mut m, 0).unwrap();
        let (s, d) = (f.dcs[&src].surface, f.dcs[&dst].surface);
        for x in 0..6 {
            f.store
                .fill_raw(
                    s,
                    Rect {
                        x,
                        y: 2,
                        w: 1,
                        h: 1,
                    },
                    0xff000010 + x,
                    &mut guest_memory(&mut m),
                )
                .unwrap();
        }
        // Source (1,2) translated to destination (-1,4); the first column is clipped.
        assert_eq!(
            f.dispatch(
                FrontCall::GdiBitBlt,
                &mut m,
                &args(&[dst, (-1i32) as u64, 4, 4, 1, src, 1, 2])
            )
            .unwrap(),
            1
        );
        for (x, expected) in [0xff000012u32, 0xff000013, 0xff000014, 0]
            .into_iter()
            .enumerate()
        {
            let mut pixel = [0; 4];
            m.read(f.store[d].row(x as u32, 4), &mut pixel).unwrap();
            assert_eq!(u32::from_le_bytes(pixel), expected);
        }
        let mut pixel = [0; 4];
        m.read(f.store[d].row(0, 0), &mut pixel).unwrap();
        assert_eq!(pixel, [0; 4]);
        assert_eq!(
            f.dispatch(
                FrontCall::GdiBitBlt,
                &mut m,
                &args(&[dst, 0, 0, 1, 1, 12345])
            )
            .unwrap(),
            0
        );
    }

    // spec: EXEC-AMD64-65
    #[test]
    fn process_dpi_uses_the_wine_context_encoding_and_is_set_once() {
        let (_, mut a) = fronts();
        let (_, mut b) = fronts();
        assert_eq!(a.process_dpi(0), 0x6010);
        // User32's public -2 is not the encoding accepted by NtUser.
        assert!(!a.set_process_dpi((-2i32) as u32));
        assert!(!a.set_process_dpi(0x7211));
        assert_eq!(a.process_dpi(u64::MAX), 0x6010);
        assert!(a.set_process_dpi(0x6011));
        assert!(!a.set_process_dpi(0x6011));
        assert!(!a.set_process_dpi(0x22));
        assert_eq!(a.process_dpi(u64::MAX), 0x6011);
        assert_eq!(a.process_dpi(123), 0x6010);
        assert_eq!(b.process_dpi(0), 0x6010);
        assert!(b.set_process_dpi(0x22));
        assert_eq!(b.process_dpi(0), 0x22);
    }

    // spec: EXEC-AMD64-61
    #[test]
    fn posted_window_messages_are_filtered_and_only_removed_on_request() {
        let (mut memory, mut f) = fronts();
        memory
            .map_zeroed(
                0x2000,
                PAGE,
                Permissions {
                    read: true,
                    write: true,
                    execute: false,
                },
            )
            .unwrap();
        let h = f
            .create_window(&mut memory, &args(&[0, 0, 0, 0, 0, 0, 3, 2]))
            .unwrap();
        let out = 0x2020;
        for (hwnd, msg) in [(h, 0x401), (0, 0x402), (h, 0x403), (0, WM_QUIT)] {
            assert_eq!(
                f.dispatch(
                    FrontCall::UserPostMessage,
                    &mut memory,
                    &args(&[hwnd, msg.into(), 0x1234_5678_9abc, 0xfedc_ba98_7654])
                )
                .unwrap(),
                1
            );
        }
        assert_eq!(
            f.dispatch(
                FrontCall::UserPeekMessage,
                &mut memory,
                &args(&[out, h, 0x403, 0x403, 0])
            )
            .unwrap(),
            1
        );
        assert_eq!(read_i32(&memory, out + 8).unwrap(), 0x403);
        assert_eq!(f.posted.len(), 4);
        assert_eq!(
            f.dispatch(
                FrontCall::UserGetMessage,
                &mut memory,
                &args(&[out, h, 0, 0])
            )
            .unwrap(),
            1
        );
        assert_eq!(read_i32(&memory, out + 8).unwrap(), 0x401);
        assert_eq!(read_u64(&memory, out).unwrap(), h);
        assert_eq!(read_u64(&memory, out + 16).unwrap(), 0x1234_5678_9abc);
        assert_eq!(read_u64(&memory, out + 24).unwrap(), 0xfedc_ba98_7654);
        assert_eq!(
            f.dispatch(
                FrontCall::UserPeekMessage,
                &mut memory,
                &args(&[out, u64::MAX, 0, 0, 1])
            )
            .unwrap(),
            1
        );
        assert_eq!(read_i32(&memory, out + 8).unwrap(), 0x402);
        assert_eq!(
            f.dispatch(
                FrontCall::UserGetMessage,
                &mut memory,
                &args(&[out, u64::MAX, 0x800, 0x800])
            )
            .unwrap(),
            0
        );
        assert_eq!(read_i32(&memory, out + 8).unwrap(), WM_QUIT as i32);
        // The unrelated window message is retained; an empty peek does not write MSG.
        assert_eq!(
            f.dispatch(
                FrontCall::UserPeekMessage,
                &mut memory,
                &args(&[out, u64::MAX, 0, 0, 1])
            )
            .unwrap(),
            0
        );
        assert_eq!(read_i32(&memory, out + 8).unwrap(), WM_QUIT as i32);
        assert_eq!(f.posted.len(), 1);
        assert!(
            f.dispatch(
                FrontCall::UserGetMessage,
                &mut memory,
                &args(&[out, u64::MAX, 0, 0])
            )
            .is_err()
        );
        assert_eq!(f.posted.len(), 1);
    }

    // spec: EXEC-AMD64-61
    #[test]
    fn d3d9_factory_reports_existing_virtual_mode_and_owns_references() {
        let (mut m, mut f) = fronts();
        m.map_zeroed(
            0x2000,
            PAGE,
            Permissions {
                read: true,
                write: true,
                execute: false,
            },
        )
        .unwrap();
        let factory = f
            .dispatch(FrontCall::D3dCreate9, &mut m, &args(&[32]))
            .unwrap();
        assert_ne!(factory, 0);
        assert_eq!(
            f.dispatch(FrontCall::D3dCreate9, &mut m, &args(&[0]))
                .unwrap(),
            0
        );
        let mode = 0x2100;
        assert_eq!(
            f.dispatch(D3D_VTBL[4], &mut m, &args(&[factory])).unwrap(),
            1
        );
        assert_eq!(
            f.dispatch(D3D_VTBL[6], &mut m, &args(&[factory, 0, 22]))
                .unwrap(),
            1
        );
        assert_eq!(
            f.dispatch(D3D_VTBL[6], &mut m, &args(&[factory, 1, 22]))
                .unwrap(),
            0
        );
        assert_eq!(
            f.dispatch(D3D_VTBL[6], &mut m, &args(&[factory, 0, 21]))
                .unwrap(),
            0
        );
        assert_eq!(
            f.dispatch(D3D_VTBL[8], &mut m, &args(&[factory, 0, mode]))
                .unwrap(),
            0
        );
        let mut got = [0; 16];
        m.read(mode, &mut got).unwrap();
        let expected: Vec<_> = [640u32, 480, 60, 22]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        assert_eq!(&got, expected.as_slice());
        m.write(mode, &[0; 16]).unwrap();
        assert_eq!(
            f.dispatch(D3D_VTBL[7], &mut m, &args(&[factory, 0, 22, 0, mode]))
                .unwrap(),
            0
        );
        m.read(mode, &mut got).unwrap();
        assert_eq!(&got, expected.as_slice());
        assert_eq!(
            f.dispatch(D3D_VTBL[7], &mut m, &args(&[factory, 0, 22, 1, mode]))
                .unwrap(),
            D3DERR_INVALIDCALL
        );
        m.read(mode, &mut got).unwrap();
        assert_eq!(&got, expected.as_slice());
        let iid = 0x2140;
        let out = 0x2180;
        let pp = 0x2200;
        m.write(
            iid,
            &[
                0xca, 0xcb, 0xbd, 0x81, 0xd4, 0x64, 0x6d, 0x42, 0xae, 0x8d, 0xad, 1, 0x47, 0xf4,
                0x27, 0x5c,
            ],
        )
        .unwrap();
        assert_eq!(
            f.dispatch(D3D_VTBL[0], &mut m, &args(&[factory, iid, out]))
                .unwrap(),
            0
        );
        assert_eq!(read_u64(&m, out).unwrap(), factory);
        assert_eq!(
            f.dispatch(D3D_VTBL[2], &mut m, &args(&[factory])).unwrap(),
            1
        );
        m.write(iid, &[0xff; 16]).unwrap();
        assert_eq!(
            f.dispatch(D3D_VTBL[0], &mut m, &args(&[factory, iid, out]))
                .unwrap(),
            0x8000_4002
        );
        assert_eq!(read_u64(&m, out).unwrap(), 0);
        m.write(pp, &20u32.to_le_bytes()).unwrap();
        m.write(pp + 4, &20u32.to_le_bytes()).unwrap();
        m.write(pp + 40, &1u32.to_le_bytes()).unwrap();
        assert_eq!(
            f.dispatch(D3D_VTBL[16], &mut m, &args(&[factory, 0, 1, 0, 0, pp, out]))
                .unwrap(),
            0
        );
        let device = read_u64(&m, out).unwrap();
        assert_eq!(
            f.dispatch(D3D_VTBL[2], &mut m, &args(&[factory])).unwrap(),
            1
        );
        assert_eq!(
            f.dispatch(DEV_VTBL[2], &mut m, &args(&[device])).unwrap(),
            0
        );
        assert_eq!(
            f.dispatch(D3D_VTBL[4], &mut m, &args(&[factory])).unwrap(),
            0
        );
    }

    // spec: EXEC-AMD64-61
    #[test]
    fn d3d9_factory_checks_match_the_implemented_graphics_operations() {
        let (mut m, mut f) = fronts();
        m.map_zeroed(
            0x2000,
            PAGE,
            Permissions {
                read: true,
                write: true,
                execute: false,
            },
        )
        .unwrap();
        let factory = f
            .dispatch(FrontCall::D3dCreate9, &mut m, &args(&[32]))
            .unwrap();
        let vtable = read_u64(&m, factory).unwrap();
        for (index, call) in [
            FrontCall::D3dCheckDeviceType,
            FrontCall::D3dCheckDeviceFormat,
            FrontCall::D3dCheckDeviceMultiSampleType,
            FrontCall::D3dCheckDepthStencilMatch,
            FrontCall::D3dCheckDeviceFormatConversion,
        ]
        .into_iter()
        .enumerate()
        {
            let slot = index + 9;
            assert_eq!(D3D_VTBL[slot], call);
            assert_eq!(
                read_u64(&m, vtable + slot as u64 * 8).unwrap(),
                f.thunks[&call]
            );
        }

        let quality = 0x2100;
        m.write(quality, &77u32.to_le_bytes()).unwrap();
        for (slot, extra, expected) in [
            (11, &[22, 1, 4, quality][..], D3DERR_NOTAVAILABLE),
            (11, &[22, 1, 17, quality], D3DERR_INVALIDCALL),
            (11, &[22, 0, 0, quality], D3DERR_NOTAVAILABLE),
        ] {
            let mut arguments = args(&[factory, 0, 1]);
            arguments[3..3 + extra.len()].copy_from_slice(extra);
            assert_eq!(
                f.dispatch(D3D_VTBL[slot], &mut m, &arguments).unwrap(),
                expected
            );
            assert_eq!(read_i32(&m, quality).unwrap(), 77);
        }
        for (slot, extra, expected) in [
            (9, &[22, 0, 1][..], 0),
            (9, &[22, 21, 1], 0),
            (9, &[22, 21, 0], D3DERR_NOTAVAILABLE),
            (9, &[22, 23, 1], D3DERR_NOTAVAILABLE),
            (9, &[21, 22, 1], D3DERR_NOTAVAILABLE),
            (10, &[22, 0, 1, 21], 0),
            (10, &[22, 0, 1, 22], 0),
            (10, &[22, 0, 1, 23], 0),
            (10, &[22, 0, 1, 24], D3DERR_NOTAVAILABLE),
            (10, &[22, 1, 1, 23], 0),
            (10, &[22, 0, 3, 21], 0),
            (10, &[22, 1, 1, 21], 0),
            (10, &[22, 2, 1, 75], D3DERR_NOTAVAILABLE),
            (10, &[22, 0, 1, 0], D3DERR_INVALIDCALL),
            (11, &[22, 1, 0, quality], 0),
            (11, &[21, 1, 0, 0], 0),
            (12, &[22, 22, 75], D3DERR_NOTAVAILABLE),
            (13, &[22, 22], 0),
            (13, &[23, 23], 0),
            (13, &[23, 22], 0),
            (13, &[22, 23], 0),
            (13, &[23, 21], D3DERR_NOTAVAILABLE),
            (13, &[21, 22], D3DERR_NOTAVAILABLE),
        ] {
            let mut arguments = args(&[factory, 0, 1]);
            arguments[3..3 + extra.len()].copy_from_slice(extra);
            assert_eq!(
                f.dispatch(D3D_VTBL[slot], &mut m, &arguments).unwrap(),
                expected,
                "slot {slot}, args {extra:?}",
            );
        }
        assert_eq!(read_i32(&m, quality).unwrap(), 1);
        assert_eq!(
            f.dispatch(D3D_VTBL[9], &mut m, &args(&[factory, 1, 1, 22, 22, 1]))
                .unwrap(),
            D3DERR_INVALIDCALL
        );
        assert_eq!(
            f.dispatch(
                D3D_VTBL[11],
                &mut m,
                &args(&[factory, 0, 2, 22, 1, 0, quality])
            )
            .unwrap(),
            D3DERR_INVALIDDEVICE
        );

        // Exercise the advertised windowed backbuffer and plain surface paths.
        let pp = 0x2200;
        let out = 0x2280;
        for (offset, value) in [(0, 20u32), (4, 20), (8, D3DFMT_A8R8G8B8), (40, 1)] {
            m.write(pp + offset, &value.to_le_bytes()).unwrap();
        }
        assert_eq!(
            f.dispatch(D3D_VTBL[16], &mut m, &args(&[factory, 0, 1, 0, 0, pp, out]))
                .unwrap(),
            0
        );
        let device = read_u64(&m, out).unwrap();
        assert!(f.d3d_devices[&device].windowed);
        assert_eq!(f.d3d_devices[&device].color_format, D3DFMT_A8R8G8B8);
        assert_eq!(
            f.dispatch(
                FrontCall::DevCreateOffscreen,
                &mut m,
                &args(&[device, 20, 20, 22, 2, out, 0])
            )
            .unwrap(),
            0
        );
        assert!(f.d3d_surfaces.contains_key(&read_u64(&m, out).unwrap()));
        assert_eq!(
            f.dispatch(
                FrontCall::DevCreateOffscreen,
                &mut m,
                &args(&[device, 20, 20, 24, 2, out, 0])
            )
            .unwrap(),
            D3DERR_INVALIDCALL
        );
        assert_eq!(read_u64(&m, out).unwrap(), 0);
    }

    // spec: EXEC-AMD64-61
    #[test]
    fn d3d9_rgb565_plain_surfaces_upload_fill_and_copy_real_packed_pixels() {
        use d3d9_surface::VTABLE as SURF_VTBL;

        let (mut m, mut f) = fronts();
        let page = 0x2000;
        m.map_zeroed(
            page,
            PAGE,
            Permissions {
                read: true,
                write: true,
                execute: false,
            },
        )
        .unwrap();
        let factory = f
            .dispatch(FrontCall::D3dCreate9, &mut m, &args(&[32]))
            .unwrap();
        let pp = page;
        let out = page + 0x80;
        for (offset, value) in [(0, 6u32), (4, 3), (40, 1)] {
            m.write(pp + offset, &value.to_le_bytes()).unwrap();
        }
        assert_eq!(
            f.dispatch(D3D_VTBL[16], &mut m, &args(&[factory, 0, 1, 0, 0, pp, out]))
                .unwrap(),
            0
        );
        let dev = read_u64(&m, out).unwrap();

        let fmt = u64::from(D3DFMT_R5G6B5);
        let [upload, stage, final_surface] = [2u64, 0, 0].map(|pool| {
            assert_eq!(
                f.dispatch(DEV_VTBL[36], &mut m, &args(&[dev, 3, 2, fmt, pool, out, 0]))
                    .unwrap(),
                0
            );
            read_u64(&m, out).unwrap()
        });
        assert_eq!(
            f.dispatch(SURF_VTBL[12], &mut m, &args(&[final_surface, out]))
                .unwrap(),
            0
        );
        for (i, field) in [D3DFMT_R5G6B5, 1, 0, 0, 0, 0, 3, 2].into_iter().enumerate() {
            assert_eq!(read_i32(&m, out + i as u64 * 4).unwrap() as u32, field);
        }

        assert_eq!(
            f.dispatch(SURF_VTBL[13], &mut m, &args(&[upload, out, 0, 0]))
                .unwrap(),
            0
        );
        assert_eq!(read_i32(&m, out).unwrap(), 8); // Three 16-bit pixels + DWORD alignment.
        let pixels = read_u64(&m, out + 8).unwrap();
        let input = [
            0x0123u16, 0x7bef, 0xbeef, 0xcafe, 0xf800, 0x07e0, 0x001f, 0xfeed,
        ];
        let raw: Vec<_> = input.iter().flat_map(|n| n.to_le_bytes()).collect();
        m.write(pixels, &raw).unwrap();
        assert_eq!(
            f.dispatch(SURF_VTBL[14], &mut m, &args(&[upload])).unwrap(),
            0
        );
        assert_eq!(
            f.dispatch(DEV_VTBL[30], &mut m, &args(&[dev, upload, 0, stage, 0]))
                .unwrap(),
            0
        );

        // ARGB green becomes 0x07e0 in the middle column, not its low 16 bits.
        let rect = page + 0xc0;
        for (i, coordinate) in [1u32, 0, 2, 2].into_iter().enumerate() {
            m.write(rect + i as u64 * 4, &coordinate.to_le_bytes())
                .unwrap();
        }
        assert_eq!(
            f.dispatch(
                DEV_VTBL[35],
                &mut m,
                &args(&[dev, stage, rect, 0xff00_ff00])
            )
            .unwrap(),
            0
        );
        assert_eq!(
            f.dispatch(
                DEV_VTBL[34],
                &mut m,
                &args(&[dev, stage, 0, final_surface, 0, 1]),
            )
            .unwrap(),
            0
        );
        assert_eq!(
            f.dispatch(SURF_VTBL[13], &mut m, &args(&[final_surface, out, 0, 0x10]))
                .unwrap(),
            0
        );
        assert_eq!(read_i32(&m, out).unwrap(), 8);
        let mut bytes = [0; 16];
        m.read(read_u64(&m, out + 8).unwrap(), &mut bytes).unwrap();
        let actual: Vec<_> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        assert_eq!(
            actual,
            [0x0123, 0x07e0, 0xbeef, 0, 0xf800, 0x07e0, 0x001f, 0]
        );
        assert_eq!(
            f.dispatch(SURF_VTBL[14], &mut m, &args(&[final_surface]))
                .unwrap(),
            0
        );

        assert_eq!(
            f.dispatch(DEV_VTBL[18], &mut m, &args(&[dev, 0, 0, 0, out]))
                .unwrap(),
            0
        );
        let backbuffer = read_u64(&m, out).unwrap();
        let fill = 0xff12_3455u32;
        assert_eq!(
            f.dispatch(
                DEV_VTBL[43],
                &mut m,
                &args(&[dev, 0, 0, 1, u64::from(fill)])
            )
            .unwrap(),
            0
        );
        let dest_rect = rect + 16;
        for (i, v) in [0u32, 0, 2, 2, 1, 0, 5, 2].into_iter().enumerate() {
            m.write(rect + i as u64 * 4, &v.to_le_bytes()).unwrap();
        }
        let stretch =
            |f: &mut Fronts, m: &mut GuestAddressSpace, src: u64, dst: u64, filter: u64| {
                f.dispatch(
                    DEV_VTBL[34],
                    m,
                    &args(&[dev, src, rect, dst, dest_rect, filter]),
                )
                .unwrap()
            };
        // Wrong pool and unsupported cross-format linear must not touch the target.
        assert_eq!(
            stretch(&mut f, &mut m, upload, backbuffer, 1),
            D3DERR_INVALIDCALL
        );
        assert_eq!(
            stretch(&mut f, &mut m, stage, backbuffer, 2),
            D3DERR_INVALIDCALL
        );
        assert_eq!(
            f.dispatch(SURF_VTBL[13], &mut m, &args(&[stage, out, 0, 0x10]))
                .unwrap(),
            0
        );
        assert_eq!(
            stretch(&mut f, &mut m, stage, backbuffer, 1),
            D3DERR_INVALIDCALL
        );
        assert_eq!(
            f.dispatch(SURF_VTBL[14], &mut m, &args(&[stage])).unwrap(),
            0
        );
        let back_id = f.d3d_devices[&dev].backbuffer.unwrap();
        assert_eq!(
            read_i32(&m, f.store[back_id].row(1, 0)).unwrap() as u32,
            fill
        );
        // Source rectangle 2x2 maps to destination 4x2; 0x0123 has G=9/63 and B=3/31.
        assert_eq!(stretch(&mut f, &mut m, stage, backbuffer, 1), 0);
        let create = |f: &mut Fronts, m: &mut GuestAddressSpace, format, pool| {
            assert_eq!(
                f.dispatch(DEV_VTBL[36], m, &args(&[dev, 6, 3, format, pool, out, 0]))
                    .unwrap(),
                0
            );
            read_u64(m, out).unwrap()
        };
        let sys32 = create(&mut f, &mut m, 22, 2);
        let alpha = create(&mut f, &mut m, 21, 0);
        assert_eq!(stretch(&mut f, &mut m, stage, alpha, 1), D3DERR_INVALIDCALL);
        assert_eq!(
            f.dispatch(
                DEV_VTBL[30],
                &mut m,
                &args(&[dev, upload, rect, backbuffer, 0])
            )
            .unwrap(),
            D3DERR_INVALIDCALL
        );
        assert_eq!(
            f.dispatch(DEV_VTBL[32], &mut m, &args(&[dev, backbuffer, sys32]))
                .unwrap(),
            0
        );
        assert_eq!(
            f.dispatch(SURF_VTBL[13], &mut m, &args(&[sys32, out, 0, 0x10]))
                .unwrap(),
            0
        );
        let pitch = read_i32(&m, out).unwrap() as u64;
        let bits = read_u64(&m, out + 8).unwrap();
        for y in 0..3 {
            for x in 0..6 {
                let got = read_i32(&m, bits + x * 4 + y * pitch).unwrap() as u32;
                let expected = match (x, y) {
                    (1 | 2, 0) => 0x002418,
                    (1 | 2, 1) => 0xff0000,
                    (3 | 4, 0 | 1) => 0x00ff00,
                    _ => {
                        assert_eq!(got, fill);
                        continue;
                    }
                };
                assert_eq!(got & 0x00ff_ffff, expected);
            }
        }
        assert_eq!(
            f.dispatch(SURF_VTBL[14], &mut m, &args(&[sys32])).unwrap(),
            0
        );
        assert_eq!(
            f.dispatch(DEV_VTBL[32], &mut m, &args(&[dev, stage, upload]))
                .unwrap(),
            D3DERR_INVALIDCALL
        );
        for surface in [sys32, alpha, backbuffer, final_surface, stage, upload] {
            assert_eq!(
                f.dispatch(SURF_VTBL[2], &mut m, &args(&[surface])).unwrap(),
                0
            );
        }
        assert_eq!(f.dispatch(DEV_VTBL[2], &mut m, &args(&[dev])).unwrap(), 0);
        assert!(f.d3d_surfaces.is_empty() && f.d3d_devices.is_empty());
    }

    // spec: EXEC-AMD64-61
    #[test]
    fn stretch_packs_high_rgb_bits_into_plain_565_without_touching_padding() {
        use d3d9_surface::VTABLE as SURF;
        let (mut m, mut f) = fronts();
        m.map_zeroed(
            0x2000,
            PAGE,
            Permissions {
                read: true,
                write: true,
                execute: false,
            },
        )
        .unwrap();
        let (pp, out, from, to) = (0x2100, 0x2180, 0x2200, 0x2210);
        let call = |f: &mut Fronts, m: &mut GuestAddressSpace, c, a: &[u64]| {
            f.dispatch(c, m, &args(a)).unwrap()
        };
        let put = |m: &mut GuestAddressSpace, at: u64, words: &[u32]| {
            for (i, v) in words.iter().enumerate() {
                m.write(at + 4 * i as u64, &v.to_le_bytes()).unwrap();
            }
        };
        let factory = call(&mut f, &mut m, FrontCall::D3dCreate9, &[32]);
        put(&mut m, pp, &[5, 2, 22, 1, 0, 0, 1]);
        put(&mut m, pp + 40, &[1]);
        assert_eq!(
            call(
                &mut f,
                &mut m,
                D3D_VTBL[16],
                &[factory, 0, 1, 0, 0, pp, out]
            ),
            0
        );
        let dev = read_u64(&m, out).unwrap();
        let create = |f: &mut Fronts, m: &mut GuestAddressSpace, fmt, pool| {
            assert_eq!(call(f, m, DEV_VTBL[36], &[dev, 5, 2, fmt, pool, out, 0]), 0);
            read_u64(m, out).unwrap()
        };
        let src = create(&mut f, &mut m, 22, 0);
        let dst = create(&mut f, &mut m, 23, 0);
        let alpha = create(&mut f, &mut m, 21, 0);
        let sysx = create(&mut f, &mut m, 22, 2);
        assert_eq!(call(&mut f, &mut m, SURF[13], &[src, out, 0, 0]), 0);
        let p = read_u64(&m, out + 8).unwrap();
        let stride = read_i32(&m, out).unwrap() as u64;
        put(&mut m, p + 4, &[0x7f808080, 0x00070307, 0x00808080]);
        put(
            &mut m,
            p + stride + 4,
            &[0x12e1aa33, 0x56ffffff, 0x0000ffff],
        );
        assert_eq!(call(&mut f, &mut m, SURF[14], &[src]), 0);
        assert_eq!(
            call(&mut f, &mut m, DEV_VTBL[35], &[dev, dst, 0, 0xff808080]),
            0
        );
        assert_eq!(call(&mut f, &mut m, SURF[13], &[dst, out, 0, 0]), 0);
        let dest = read_u64(&m, out + 8).unwrap();
        let pitch = read_i32(&m, out).unwrap() as u64;
        assert_eq!(pitch, 12);
        m.write(dest + 10, &[0xab, 0xcd]).unwrap();
        m.write(dest + pitch + 10, &[0xde, 0x12]).unwrap();
        put(&mut m, from, &[1, 0, 4, 2]);
        put(&mut m, to, &[2, 0, 5, 2]);
        let copy = |f: &mut Fronts, m: &mut GuestAddressSpace, s, filter| {
            call(f, m, DEV_VTBL[34], &[dev, s, from, dst, to, filter])
        };
        assert_eq!(copy(&mut f, &mut m, src, 1), D3DERR_INVALIDCALL);
        assert_eq!(call(&mut f, &mut m, SURF[14], &[dst]), 0);
        for (s, filter) in [(src, 2), (alpha, 0), (sysx, 0)] {
            assert_eq!(copy(&mut f, &mut m, s, filter), D3DERR_INVALIDCALL);
        }
        assert_eq!(
            call(&mut f, &mut m, DEV_VTBL[30], &[dev, sysx, 0, dst, 0]),
            D3DERR_INVALIDCALL
        );
        put(&mut m, to, &[2, 0, 4, 2]); // scaled plain destination is not supported
        assert_eq!(copy(&mut f, &mut m, src, 1), D3DERR_INVALIDCALL);
        put(&mut m, to, &[2, 0, 5, 2]);
        for filter in [0, 1] {
            assert_eq!(copy(&mut f, &mut m, src, filter), 0);
            assert_eq!(call(&mut f, &mut m, SURF[13], &[dst, out, 0, 0x10]), 0);
            let mut bytes = [0; 24];
            m.read(read_u64(&m, out + 8).unwrap(), &mut bytes).unwrap();
            let words: Vec<_> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            // X is ignored. 0x808080 is 16/32/16, not the 15/31/15 of a normalized GDI encoder.
            assert_eq!(
                words,
                [
                    0x8410, 0x8410, 0x8410, 0, 0x8410, 0xcdab, 0x8410, 0x8410, 0xe546, 0xffff,
                    0x07ff, 0x12de
                ]
            );
            assert_eq!(call(&mut f, &mut m, SURF[14], &[dst]), 0);
        }
        for s in [src, dst, alpha, sysx] {
            assert_eq!(call(&mut f, &mut m, SURF[2], &[s]), 0);
        }
        assert_eq!(call(&mut f, &mut m, DEV_VTBL[2], &[dev]), 0);
        assert_eq!(call(&mut f, &mut m, D3D_VTBL[2], &[factory]), 0);
    }

    // spec: EXEC-AMD64-61
    #[test]
    fn d3d9_caps_write_the_shared_abi_layout_without_unimplemented_features() {
        let (mut m, mut f) = fronts();
        let page = 0x1_0020_0000;
        m.map_zeroed(
            page,
            PAGE,
            Permissions {
                read: true,
                write: true,
                execute: false,
            },
        )
        .unwrap();
        m.map_zeroed(
            page + PAGE,
            PAGE,
            Permissions {
                read: true,
                write: false,
                execute: false,
            },
        )
        .unwrap();

        let factory = f
            .dispatch(FrontCall::D3dCreate9, &mut m, &args(&[32]))
            .unwrap();
        let pp = page;
        let device_out = page + 0x48;
        for (offset, value) in [(0, 20u32), (4, 20), (40, 1)] {
            m.write(pp + offset, &value.to_le_bytes()).unwrap();
        }
        assert_eq!(
            f.dispatch(
                D3D_VTBL[16],
                &mut m,
                &args(&[factory, 0, 1, 0, 0, pp, device_out])
            )
            .unwrap(),
            0
        );
        let device = read_u64(&m, device_out).unwrap();
        for (object, slot, call) in [
            (factory, 14, FrontCall::D3dGetDeviceCaps),
            (device, 7, FrontCall::DevGetDeviceCaps),
        ] {
            let vtbl = read_u64(&m, object).unwrap();
            assert_eq!(read_u64(&m, vtbl + slot * 8).unwrap(), f.thunks[&call]);
        }

        let caps0 = page + 0x100;
        let caps1 = page + 0x300;
        let mut expected = [0u8; 304];
        {
            use std::mem::offset_of;
            for (offset, value) in [
                (offset_of!(D3DCAPS9, DeviceType), 1u32),
                (offset_of!(D3DCAPS9, Caps2), 0x2000_0000),
                (offset_of!(D3DCAPS9, PresentationIntervals), 0x8000_0001),
                (
                    offset_of!(D3DCAPS9, DevCaps),
                    0x0001_0000 | 0x0000_0040 | 0x0000_0800,
                ),
                (
                    offset_of!(D3DCAPS9, PrimitiveMiscCaps),
                    0x0000_0010 | 0x0000_0020 | 0x0000_0040,
                ),
                (offset_of!(D3DCAPS9, RasterCaps), 0x0100_0000),
                (offset_of!(D3DCAPS9, SrcBlendCaps), 0x0000_1fff),
                (offset_of!(D3DCAPS9, DestBlendCaps), 0x0000_1fff),
                (offset_of!(D3DCAPS9, AlphaCmpCaps), 0x0000_00ff),
                (
                    offset_of!(D3DCAPS9, TextureCaps),
                    0x0000_0001 | 0x0000_0002 | 0x0000_0004 | 0x0000_0040,
                ),
                (offset_of!(D3DCAPS9, TextureFilterCaps), 0x0303_0300),
                (offset_of!(D3DCAPS9, TextureAddressCaps), 0x0000_003f),
                (offset_of!(D3DCAPS9, MaxTextureWidth), 4096),
                (offset_of!(D3DCAPS9, MaxTextureHeight), 4096),
                (offset_of!(D3DCAPS9, MaxTextureRepeat), 4096),
                (offset_of!(D3DCAPS9, MaxTextureAspectRatio), 4096),
                (offset_of!(D3DCAPS9, MaxAnisotropy), 1),
                (offset_of!(D3DCAPS9, MaxTextureBlendStages), 8),
                (offset_of!(D3DCAPS9, MaxSimultaneousTextures), 8),
                (offset_of!(D3DCAPS9, MaxActiveLights), 8),
                (offset_of!(D3DCAPS9, MaxVertexBlendMatrices), 4),
                (offset_of!(D3DCAPS9, MaxPrimitiveCount), 65535),
                (offset_of!(D3DCAPS9, MaxVertexIndex), 65535),
                (offset_of!(D3DCAPS9, MaxStreams), 4),
                (offset_of!(D3DCAPS9, MaxStreamStride), 256),
                (offset_of!(D3DCAPS9, VertexShaderVersion), 0xfffe_0200),
                (offset_of!(D3DCAPS9, MaxVertexShaderConst), 256),
                (offset_of!(D3DCAPS9, PixelShaderVersion), 0xffff_0200),
                (offset_of!(D3DCAPS9, NumberOfAdaptersInGroup), 1),
                (offset_of!(D3DCAPS9, NumSimultaneousRTs), 1),
                (offset_of!(D3DCAPS9, StretchRectFilterCaps), 0x0100_0100),
            ] {
                expected[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            }
        }
        for (slot, arguments, out) in [
            (D3D_VTBL[14], args(&[factory, 0, 1, caps0]), caps0),
            (DEV_VTBL[7], args(&[device, caps1]), caps1),
        ] {
            m.write(out - 1, &[0xa5; 306]).unwrap();
            assert_eq!(f.dispatch(slot, &mut m, &arguments).unwrap(), 0);
            let mut actual = [0; 306];
            m.read(out - 1, &mut actual).unwrap();
            assert_eq!(actual[0], 0xa5);
            assert_eq!(actual[1..305], expected);
            assert_eq!(actual[305], 0xa5);
        }

        let short = page + PAGE - 12;
        m.write(short, &[0x5a; 12]).unwrap();
        for (slot, arguments) in [
            (D3D_VTBL[14], args(&[factory, 0, 1, 0])),
            (D3D_VTBL[14], args(&[factory, 1, 1, caps0])),
            (D3D_VTBL[14], args(&[factory, 0, 2, caps0])),
            (D3D_VTBL[14], args(&[0, 0, 1, caps0])),
            (D3D_VTBL[14], args(&[factory, 0, 1, short])),
            (DEV_VTBL[7], args(&[device, short])),
            (DEV_VTBL[7], args(&[device, page + PAGE])),
            (DEV_VTBL[7], args(&[device, u64::MAX - 15])),
            (DEV_VTBL[7], args(&[0, caps1])),
        ] {
            assert_eq!(
                f.dispatch(slot, &mut m, &arguments).unwrap(),
                D3DERR_INVALIDCALL
            );
        }
        let mut actual = [0; 12];
        m.read(short, &mut actual).unwrap();
        assert_eq!(actual, [0x5a; 12]);
        for out in [caps0, caps1] {
            let mut actual = [0; 304];
            m.read(out, &mut actual).unwrap();
            assert_eq!(actual, expected);
        }
    }

    // spec: EXEC-AMD64-61
    #[test]
    fn d3d9_device_metadata_matches_creation_and_virtual_adapter() {
        let (mut m, mut f) = fronts();
        m.map_zeroed(
            0x2000,
            PAGE,
            Permissions {
                read: true,
                write: true,
                execute: false,
            },
        )
        .unwrap();
        let (pp, out, mode, params) = (0x2100, 0x2180, 0x2200, 0x2300);
        let factory = f
            .dispatch(FrontCall::D3dCreate9, &mut m, &args(&[32]))
            .unwrap();
        let focus = 0x1234_5678_9abc_u64;
        for (off, word) in [(0, 31u32), (4, 19), (24, 1), (40, 1)] {
            m.write(pp + off, &word.to_le_bytes()).unwrap();
        }
        assert_eq!(
            f.dispatch(
                FrontCall::D3dCreateDevice,
                &mut m,
                &args(&[factory, 0, 1, focus, 0x20, pp, out])
            )
            .unwrap(),
            0
        );
        let device = read_u64(&m, out).unwrap();
        assert_eq!(f.d3d_factories[&factory], 2);
        assert_eq!(
            f.dispatch(DEV_VTBL[6], &mut m, &args(&[device, 0]))
                .unwrap(),
            D3DERR_INVALIDCALL
        );
        assert_eq!(f.d3d_factories[&factory], 2);
        assert_eq!(
            f.dispatch(DEV_VTBL[6], &mut m, &args(&[device, out]))
                .unwrap(),
            0
        );
        assert_eq!(read_u64(&m, out).unwrap(), factory);
        assert_eq!(f.d3d_factories[&factory], 3);
        assert_eq!(
            f.dispatch(DEV_VTBL[9], &mut m, &args(&[device, params]))
                .unwrap(),
            0
        );
        assert_eq!(read_i32(&m, params).unwrap(), 0);
        assert_eq!(read_i32(&m, params + 4).unwrap(), 1);
        assert_eq!(read_u64(&m, params + 8).unwrap(), focus);
        assert_eq!(read_i32(&m, params + 16).unwrap(), 0x20);
        m.write(params + 24, &[0xa5; 4]).unwrap();
        assert_eq!(
            f.dispatch(DEV_VTBL[9], &mut m, &args(&[device, params]))
                .unwrap(),
            0
        );
        assert_eq!(read_i32(&m, params + 24).unwrap() as u32, 0xa5a5a5a5);
        assert_eq!(
            f.dispatch(
                DEV_VTBL[8],
                &mut m,
                &args(&[device, 0xdead_beef_0000_0000, mode])
            )
            .unwrap(),
            0
        );
        assert_eq!(
            f.dispatch(D3D_VTBL[8], &mut m, &args(&[factory, 0, mode + 16]))
                .unwrap(),
            0
        );
        let mut both = [0; 32];
        m.read(mode, &mut both).unwrap();
        assert_eq!(both[..16], both[16..]);
        assert_eq!(read_i32(&m, mode).unwrap(), 640);
        assert_eq!(read_i32(&m, mode + 4).unwrap(), 480);
        assert_eq!(
            f.dispatch(DEV_VTBL[8], &mut m, &args(&[device, 1, mode]))
                .unwrap(),
            D3DERR_INVALIDCALL
        );
        assert_eq!(
            f.dispatch(DEV_VTBL[2], &mut m, &args(&[device])).unwrap(),
            0
        );
        assert_eq!(
            f.dispatch(DEV_VTBL[6], &mut m, &args(&[device, out]))
                .unwrap(),
            D3DERR_INVALIDCALL
        );
        assert_eq!(
            f.dispatch(D3D_VTBL[2], &mut m, &args(&[factory])).unwrap(),
            1
        );
        assert_eq!(
            f.dispatch(D3D_VTBL[2], &mut m, &args(&[factory])).unwrap(),
            0
        );
    }

    // spec: EXEC-AMD64-61 DEV-FRAME-18
    #[test]
    fn d3d9_copy_present_composes_translated_regions_in_the_window_extent() {
        let (mut m, mut f) = fronts();
        m.map_zeroed(
            0x2000,
            PAGE,
            Permissions {
                read: true,
                write: true,
                execute: false,
            },
        )
        .unwrap();
        let hwnd = f
            .create_window(&mut m, &args(&[0, 0, 0, 0, 0, 0, 9, 7]))
            .unwrap();
        let window = f.windows[&hwnd].surface;
        let factory = f
            .dispatch(FrontCall::D3dCreate9, &mut m, &args(&[32]))
            .unwrap();
        let pp = 0x2100;
        let out = 0x2180;
        let sr = 0x2200;
        let dr = 0x2240;
        for (off, value) in [(0, 5u32), (4, 4), (8, 22), (12, 1), (24, 3), (40, 1)] {
            m.write(pp + off, &value.to_le_bytes()).unwrap();
        }
        assert_eq!(
            f.dispatch(
                FrontCall::D3dCreateDevice,
                &mut m,
                &args(&[factory, 0, 1, hwnd, 0, pp, out])
            )
            .unwrap(),
            0
        );
        let device = read_u64(&m, out).unwrap();
        let rect = |m: &mut GuestAddressSpace, at: u64, edges: [i32; 4]| {
            for (i, v) in edges.into_iter().enumerate() {
                m.write(at + i as u64 * 4, &v.to_le_bytes()).unwrap();
            }
        };
        let pixel = |m: &GuestAddressSpace, f: &Fronts, x, y| {
            let mut p = [0; 4];
            m.read(f.store[window].row(x, y), &mut p).unwrap();
            u32::from_le_bytes(p)
        };
        f.dispatch(
            FrontCall::DevClear,
            &mut m,
            &args(&[device, 0, 0, 1, 0xff112233]),
        )
        .unwrap();
        rect(&mut m, sr, [0, 0, 3, 2]);
        rect(&mut m, dr, [2, 1, 5, 3]);
        assert_eq!(
            f.dispatch(FrontCall::DevPresent, &mut m, &args(&[device, sr, dr]))
                .unwrap(),
            0
        );
        assert_eq!((f.store.presenter.width, f.store.presenter.height), (9, 7));
        assert_eq!(pixel(&m, &f, 2, 1), 0xff112233);
        assert_eq!(pixel(&m, &f, 4, 2), 0xff112233);
        assert_eq!(pixel(&m, &f, 5, 2), 0);
        f.dispatch(
            FrontCall::DevClear,
            &mut m,
            &args(&[device, 0, 0, 1, 0xff445566]),
        )
        .unwrap();
        // A negative source origin clips the corresponding destination pixels.
        rect(&mut m, sr, [-1, 0, 2, 2]);
        rect(&mut m, dr, [0, 4, 3, 6]);
        assert_eq!(
            f.dispatch(FrontCall::DevPresent, &mut m, &args(&[device, sr, dr]))
                .unwrap(),
            0
        );
        assert_eq!(pixel(&m, &f, 0, 4), 0);
        assert_eq!(pixel(&m, &f, 1, 4), 0xff445566);
        assert_eq!(pixel(&m, &f, 2, 5), 0xff445566);
        assert_eq!(pixel(&m, &f, 2, 1), 0xff112233);
        rect(&mut m, dr, [1, 1, 1, 2]);
        let before = f.presented();
        assert_eq!(
            f.dispatch(FrontCall::DevPresent, &mut m, &args(&[device, sr, dr]))
                .unwrap(),
            D3DERR_INVALIDCALL
        );
        assert_eq!(f.presented(), before);
        #[cfg(not(feature = "gpu"))]
        assert_eq!(
            f.dispatch(FrontCall::DevPresent, &mut m, &args(&[device]))
                .unwrap(),
            D3DERR_INVALIDCALL
        );
        #[cfg(feature = "gpu")]
        {
            assert_eq!(
                f.dispatch(FrontCall::DevPresent, &mut m, &args(&[device]))
                    .unwrap(),
                0
            );
            assert_eq!(pixel(&m, &f, 8, 6), 0xff445566);
        }
        // A reset may switch back to the copy swap effect with the same window.
        assert_eq!(
            f.dispatch(FrontCall::DevReset, &mut m, &args(&[device, pp]))
                .unwrap(),
            0
        );
        assert!(f.d3d_devices[&device].copy_swap);
    }

    // spec: DEV-FRAME-15 EXEC-AMD64-61
    #[test]
    fn win64_d3d9_clear_and_present_preserve_device_extent_and_pixels() {
        let (mut memory, mut fronts) = fronts();
        memory
            .map_zeroed(
                0x2000,
                PAGE,
                Permissions {
                    read: true,
                    write: true,
                    execute: false,
                },
            )
            .unwrap();
        let hwnd = fronts
            .create_window(&mut memory, &args(&[0, 0, 0, 0, 0, 0, 701, 73]))
            .unwrap();
        let pp = 0x2100;
        // Width from the client area, height from the presentation parameters.
        memory.write(pp + 4, &47u32.to_le_bytes()).unwrap();
        write_u64(&mut memory, pp + 32, hwnd).unwrap();
        memory.write(pp + 40, &1u32.to_le_bytes()).unwrap();
        let out = 0x2200;
        let d3d = fronts
            .dispatch(FrontCall::D3dCreate9, &mut memory, &args(&[32]))
            .unwrap();
        let code = fronts
            .dispatch(
                FrontCall::D3dCreateDevice,
                &mut memory,
                &args(&[d3d, 0, 1, hwnd, 0, pp, out]),
            )
            .unwrap();
        assert_eq!(code, 0);
        let device = read_u64(&memory, out).unwrap();
        assert_ne!(device, 0);
        let surface = fronts.d3d_devices[&device].backbuffer.unwrap();
        assert_eq!(
            (fronts.store[surface].width, fronts.store[surface].height),
            (701, 47)
        );
        for color in [0xff123456u32, 0xffabcdef] {
            let old = fronts.presented();
            assert_eq!(
                fronts
                    .dispatch(
                        FrontCall::DevClear,
                        &mut memory,
                        &args(&[device, 0, 0, 1, color.into()])
                    )
                    .unwrap(),
                0
            );
            assert_eq!(fronts.presented(), old);
            assert_eq!(
                fronts
                    .dispatch(FrontCall::DevPresent, &mut memory, &args(&[device]))
                    .unwrap(),
                0
            );
            assert!(fronts.presented() > old);
            assert_eq!(fronts.store.base_source(), Some(surface));
            // The host must receive the presented backbuffer, even when the
            // window's drawing surface has a different height.
            let (width, height, pixels) = fronts.read_primary_bgra(&memory).unwrap();
            assert_eq!((width, height), (701, 47));
            assert_eq!(&pixels[pixels.len() - 4..], &color.to_le_bytes());
            let last = fronts.store[surface].pixels
                + 46 * u64::from(fronts.store[surface].pitch)
                + 700 * 4;
            let mut pixel = [0u8; 4];
            memory.read(last, &mut pixel).unwrap();
            assert_eq!(pixel, color.to_le_bytes());
            #[cfg(not(feature = "gpu"))]
            {
                let snap = &fronts.store.presenter;
                assert_eq!((snap.width, snap.height), (701, 47));
                assert_eq!(&snap.bgra[(701 * 47 - 1) * 4..], &color.to_le_bytes());
            }
        }
        assert_eq!(DEV_VTBL[47], FrontCall::DevSetViewport);
        assert_eq!(DEV_VTBL[48], FrontCall::DevGetViewport);
        let vp = 0x2300;
        let rectangles = 0x2340;
        let write_words = |m: &mut GuestAddressSpace, at: u64, words: &[u32]| {
            for (i, w) in words.iter().enumerate() {
                m.write(at + i as u64 * 4, &w.to_le_bytes()).unwrap();
            }
        };
        let want = [2, 3, 8, 7, 0.25f32.to_bits(), 0.75f32.to_bits()];
        write_words(&mut memory, vp, &want);
        let set = |fronts: &mut Fronts, m: &mut GuestAddressSpace, call, p| {
            fronts.dispatch(call, m, &args(&[device, p])).unwrap()
        };
        assert_eq!(set(&mut fronts, &mut memory, DEV_VTBL[47], vp), 0);
        // Rejected out-of-bounds viewports do not disturb the active viewport.
        write_words(&mut memory, vp, &[700, 40, 8, 8, 0, 1.0f32.to_bits()]);
        assert_eq!(
            set(&mut fronts, &mut memory, DEV_VTBL[47], vp),
            D3DERR_INVALIDCALL
        );
        assert_eq!(set(&mut fronts, &mut memory, DEV_VTBL[48], vp), 0);
        for (i, w) in want.iter().enumerate() {
            assert_eq!(read_i32(&memory, vp + i as u64 * 4).unwrap() as u32, *w);
        }
        let viewport_color = 0xffaabbccu32;
        let patch_color = 0xff112233u32;
        assert_eq!(
            fronts
                .dispatch(
                    FrontCall::DevClear,
                    &mut memory,
                    &args(&[device, 0, 0, 1, viewport_color.into()])
                )
                .unwrap(),
            0
        );
        write_words(
            &mut memory,
            rectangles,
            &[(-3i32) as u32, 0, 5, 6, 7, 8, 100, 100],
        );
        assert_eq!(
            fronts
                .dispatch(
                    FrontCall::DevClear,
                    &mut memory,
                    &args(&[device, 2, rectangles, 1, patch_color.into()])
                )
                .unwrap(),
            0
        );
        assert_eq!(
            fronts
                .dispatch(FrontCall::DevPresent, &mut memory, &args(&[device]))
                .unwrap(),
            0
        );
        let pixels = fronts.store[surface].pixels;
        let pitch = u64::from(fronts.store[surface].pitch);
        for (x, y, color) in [
            (1, 3, 0xffabcdef),
            (2, 3, patch_color),
            (5, 6, viewport_color),
            (9, 9, patch_color),
            (10, 9, 0xffabcdef),
        ] {
            let mut pixel = [0; 4];
            memory.read(pixels + y * pitch + x * 4, &mut pixel).unwrap();
            assert_eq!(u32::from_le_bytes(pixel), color, "at ({x},{y})");
        }
        assert_eq!(
            fronts
                .dispatch(FrontCall::DevRelease, &mut memory, &args(&[device]))
                .unwrap(),
            0
        );
        assert!(fronts.store.get(surface).is_none());
    }

    // spec: DEV-FRAME-15
    #[test]
    fn win64_d3d9_windowed_reset_resizes_and_recovers() {
        let (mut m, mut f) = fronts();
        m.map_zeroed(
            0x2000,
            PAGE,
            Permissions {
                read: true,
                write: true,
                execute: false,
            },
        )
        .unwrap();
        let hwnd = f
            .create_window(&mut m, &args(&[0, 0, 0, 0, 0, 0, 41, 29]))
            .unwrap();
        let pp = 0x2200;
        let out = 0x2300;
        let params = |m: &mut GuestAddressSpace, w: u32, h: u32| {
            m.write(pp, &[0; 64]).unwrap();
            for (off, value) in [(0, w), (4, h), (8, 21), (12, 1), (24, 1), (40, 1)] {
                m.write(pp + off, &value.to_le_bytes()).unwrap();
            }
        };
        params(&mut m, 17, 19);
        let factory = f
            .dispatch(FrontCall::D3dCreate9, &mut m, &args(&[32]))
            .unwrap();
        assert_eq!(
            f.dispatch(
                FrontCall::D3dCreateDevice,
                &mut m,
                &args(&[factory, 0, 1, hwnd, 0, pp, out])
            )
            .unwrap(),
            0
        );
        let device = read_u64(&m, out).unwrap();
        assert_eq!(DEV_VTBL[16], FrontCall::DevReset);
        let old = f.d3d_devices[&device].backbuffer.unwrap();
        params(&mut m, 99_999, 19);
        assert_eq!(
            f.dispatch(DEV_VTBL[16], &mut m, &args(&[device, pp]))
                .unwrap(),
            D3DERR_INVALIDCALL
        );
        assert!(f.store.get(old).is_none());
        assert_eq!(
            f.dispatch(DEV_VTBL[3], &mut m, &args(&[device])).unwrap(),
            D3DERR_DEVICENOTRESET
        );
        assert_eq!(
            f.dispatch(FrontCall::DevPresent, &mut m, &args(&[device]))
                .unwrap(),
            D3DERR_DEVICELOST
        );
        params(&mut m, 0, 33);
        assert_eq!(
            f.dispatch(DEV_VTBL[16], &mut m, &args(&[device, pp]))
                .unwrap(),
            0
        );
        assert_eq!(read_u64(&m, pp).unwrap(), 0);
        assert_eq!(read_u64(&m, pp + 8).unwrap(), 0);
        assert_eq!(
            f.dispatch(DEV_VTBL[3], &mut m, &args(&[device])).unwrap(),
            0
        );
        let d = &f.d3d_devices[&device];
        let id = d.backbuffer.unwrap();
        assert_eq!(
            d.viewport,
            Rect {
                x: 0,
                y: 0,
                w: 41,
                h: 33
            }
        );
        assert_eq!(
            f.dispatch(
                FrontCall::DevClear,
                &mut m,
                &args(&[device, 0, 0, 1, 0xff39a517])
            )
            .unwrap(),
            0
        );
        assert_eq!(
            f.dispatch(FrontCall::DevPresent, &mut m, &args(&[device]))
                .unwrap(),
            0
        );
        assert_eq!(f.store.base_source(), Some(id));
        let last = f.store[id].pixels + u64::from(f.store[id].pitch) * 32 + 40 * 4;
        assert_eq!(read_i32(&m, last).unwrap() as u32, 0xff39a517);
    }

    // spec: DEV-FRAME-16
    #[test]
    fn win64_ddraw_lock_addresses_rect_and_rejects_busy_operations() {
        let (mut m, mut f) = fronts();
        m.map_zeroed(
            0x2000,
            PAGE,
            Permissions {
                read: true,
                write: true,
                execute: false,
            },
        )
        .unwrap();
        let desc = 0x2100;
        let out = 0x2200;
        let rectp = 0x2300;
        let words = |m: &mut GuestAddressSpace, addr: u64, ls: &[u32]| {
            for (i, n) in ls.iter().enumerate() {
                m.write(addr + i as u64 * 4, &n.to_le_bytes()).unwrap();
            }
        };
        words(&mut m, desc, &[120, 0x1007, 4, 7]);
        assert_eq!(
            f.dispatch(FrontCall::DdCreateSurface, &mut m, &args(&[0, desc, out]))
                .unwrap(),
            0
        );
        let object = read_u64(&m, out).unwrap();
        let id = f.dd_surface_id(&m, object).unwrap();
        let surface = f.store[id].pixels;
        let pitch = u64::from(f.store[id].pitch);
        assert_eq!(DDS_VTBL[22], FrontCall::DdGetSurfaceDesc);
        words(&mut m, desc, &[136]);
        m.write(desc + 136, &[0xa5; 4]).unwrap();
        assert_eq!(
            f.dispatch(DDS_VTBL[22], &mut m, &args(&[object, desc]))
                .unwrap(),
            0
        );
        assert_eq!(read_u64(&m, desc + 40).unwrap(), 0);
        for (off, n) in [
            (0, 136),
            (8, 4),
            (12, 7),
            (16, pitch as u32),
            (80, 32),
            (92, 32),
            (136, 0xa5a5a5a5),
        ] {
            assert_eq!(read_i32(&m, desc + off).unwrap() as u32, n);
        }
        words(&mut m, rectp, &[2, 1, 5, 3]);
        assert_eq!(
            f.dispatch(DDS_VTBL[25], &mut m, &args(&[object, rectp, desc, 1, 0]))
                .unwrap(),
            0
        );
        let pixels = read_u64(&m, desc + 40).unwrap();
        assert_eq!(pixels, surface + pitch + 8);
        words(&mut m, pixels, &[0xff123456]);
        words(&mut m, pixels + pitch + 8, &[0xff56789a]);
        assert_eq!(
            f.dispatch(DDS_VTBL[25], &mut m, &args(&[object, 0, desc, 1, 0]))
                .unwrap(),
            0x8876_01ae
        );
        assert_eq!(
            f.dispatch(DDS_VTBL[5], &mut m, &args(&[object, 0, object, 0, 0, 0]))
                .unwrap(),
            0x8876_01ae
        );
        assert_ne!(
            f.dispatch(DDS_VTBL[32], &mut m, &args(&[object, rectp + 12]))
                .unwrap(),
            0
        );
        assert!(f.store[id].locked.is_some());
        let before = f.store[id].version;
        assert_eq!(
            f.dispatch(DDS_VTBL[32], &mut m, &args(&[object, pixels]))
                .unwrap(),
            0
        );
        assert_eq!(f.store[id].version, before + 1);
        assert_eq!(
            f.dispatch(DDS_VTBL[32], &mut m, &args(&[object, 0]))
                .unwrap(),
            0x8876_0248
        );
        assert_eq!(read_i32(&m, surface + pitch + 4).unwrap(), 0);
        assert_eq!(
            read_i32(&m, surface + pitch + 8).unwrap() as u32,
            0xff123456
        );
        assert_eq!(
            read_i32(&m, surface + 2 * pitch + 16).unwrap() as u32,
            0xff56789a
        );
        assert_eq!(
            f.dispatch(DDS_VTBL[25], &mut m, &args(&[object, rectp, desc, 0x10, 0]))
                .unwrap(),
            0
        );
        assert_eq!(
            f.dispatch(DDS_VTBL[32], &mut m, &args(&[object, rectp]))
                .unwrap(),
            0
        );
        assert_eq!(f.store[id].version, before + 1);
    }

    // spec: DEV-AUDIO-1 DEV-AUDIO-11 DEV-AUDIO-12 DEV-AUDIO-13
    #[test]
    fn win64_directsound_commits_locked_stereo_samples_to_the_shared_mixer() {
        let (mut m, mut f) = fronts();
        m.map_zeroed(
            0x2000,
            PAGE,
            Permissions {
                read: true,
                write: true,
                execute: false,
            },
        )
        .unwrap();
        // Pull numeric frames from the ordinary device reader, not physical audio.
        f.audio_out = AudioControl::new(false);
        let desc = 0x2100;
        let fmt = 0x2140;
        let out = 0x2180;
        for (i, n) in [40u32, 0xe0, 1024, 0].into_iter().enumerate() {
            m.write(desc + i as u64 * 4, &n.to_le_bytes()).unwrap();
        }
        write_u64(&mut m, desc + 16, fmt).unwrap();
        m.write(
            fmt,
            &[
                1, 0, 2, 0, 0x44, 0xac, 0, 0, 0x10, 0xb1, 2, 0, 4, 0, 16, 0, 0, 0,
            ],
        )
        .unwrap();
        assert_eq!(
            f.dispatch(FrontCall::DsCreate, &mut m, &args(&[0, out, 0]))
                .unwrap(),
            0
        );
        let sound = read_u64(&m, out).unwrap();
        assert_eq!(
            f.dispatch(DS_VTBL[3], &mut m, &args(&[sound, desc, out, 0]))
                .unwrap(),
            0
        );
        let id = read_u64(&m, out).unwrap();
        let (p, n, q, k) = (0x2200, 0x2210, 0x2220, 0x2230);
        assert_eq!(
            f.dispatch(DSBUF_VTBL[11], &mut m, &args(&[id, 0, 0, p, n, q, k, 2]))
                .unwrap(),
            0
        );
        let data = read_u64(&m, p).unwrap();
        let bytes = read_i32(&m, n).unwrap();
        assert!(data > u32::MAX.into());
        assert_eq!(bytes, 1024);
        assert_eq!(read_u64(&m, q).unwrap(), 0);
        let mut pcm = [0u8; 1024];
        for frame in pcm.as_chunks_mut::<4>().0 {
            frame[..2].copy_from_slice(&8192i16.to_le_bytes());
            frame[2..].copy_from_slice(&(-16384i16).to_le_bytes());
        }
        m.write(data, &pcm).unwrap();
        assert_ne!(
            f.dispatch(DSBUF_VTBL[11], &mut m, &args(&[id, 0, 4, p, n, q, k, 0]))
                .unwrap(),
            0
        );
        assert_ne!(
            f.dispatch(DSBUF_VTBL[19], &mut m, &args(&[id, data + 4, 1024, 0, 0]))
                .unwrap(),
            0
        );
        assert_eq!(
            f.dispatch(DSBUF_VTBL[19], &mut m, &args(&[id, data, 1024, 0, 0]))
                .unwrap(),
            0
        );
        assert_eq!(read_u64(&m, p).unwrap(), 0);
        assert_eq!(read_i32(&m, n).unwrap(), 0);
        // The ring wraps in two correctly sized pieces, never two independent buffers.
        assert_eq!(
            f.dispatch(DSBUF_VTBL[11], &mut m, &args(&[id, 1020, 8, p, n, q, k, 0]))
                .unwrap(),
            0
        );
        assert_eq!(
            (
                read_u64(&m, p).unwrap(),
                read_i32(&m, n).unwrap(),
                read_u64(&m, q).unwrap(),
                read_i32(&m, k).unwrap()
            ),
            (data + 1020, 4, data, 4)
        );
        assert_eq!(
            f.dispatch(
                DSBUF_VTBL[19],
                &mut m,
                &args(&[id, data + 1020, 4, data, 4])
            )
            .unwrap(),
            0
        );
        assert_eq!(
            f.dispatch(DSBUF_VTBL[12], &mut m, &args(&[id, 0, 0, 1]))
                .unwrap(),
            0
        );
        let mut reader = f.audio_out.stream().device_reader(44100, 2).unwrap();
        let mut samples = vec![0.0; 1024];
        reader.read(&mut samples, 0);
        assert!(
            samples
                .as_chunks::<2>()
                .0
                .iter()
                .any(|frame| frame[0] > 0.05 && frame[1] < -0.1),
            "committed stereo channel values must reach the device reader"
        );
        assert_eq!(
            f.dispatch(DSBUF_VTBL[9], &mut m, &args(&[id, out]))
                .unwrap(),
            0
        );
        assert_eq!(read_i32(&m, out).unwrap() & 5, 5);
        for (set, get, value) in [
            (15, 6, (-300i32) as u32),
            (16, 7, 1250u32),
            (17, 8, 22050u32),
        ] {
            assert_eq!(
                f.dispatch(DSBUF_VTBL[set], &mut m, &args(&[id, u64::from(value)]))
                    .unwrap(),
                0
            );
            assert_eq!(
                f.dispatch(DSBUF_VTBL[get], &mut m, &args(&[id, out]))
                    .unwrap(),
                0
            );
            assert_eq!(read_i32(&m, out).unwrap() as u32, value);
        }
        assert_eq!(f.dispatch(DSBUF_VTBL[18], &mut m, &args(&[id])).unwrap(), 0);
        assert_eq!(
            f.dispatch(DSBUF_VTBL[13], &mut m, &args(&[id, 13]))
                .unwrap(),
            0
        );
        assert_eq!(
            f.dispatch(DSBUF_VTBL[4], &mut m, &args(&[id, n, k]))
                .unwrap(),
            0
        );
        assert_eq!(
            (read_i32(&m, n).unwrap(), read_i32(&m, k).unwrap()),
            (12, 12)
        );
        assert_eq!(f.dispatch(DSBUF_VTBL[2], &mut m, &args(&[id])).unwrap(), 0);
        assert!(f.sound_buffers.is_empty());
    }

    // spec: DEV-FRAME-17
    #[test]
    fn win64_d3d9_uploads_a_source_region_to_the_presented_frame() {
        let (mut m, mut f) = fronts();
        m.map_zeroed(
            0x2000,
            PAGE,
            Permissions {
                read: true,
                write: true,
                execute: false,
            },
        )
        .unwrap();
        let pp = 0x2100;
        let out = 0x2200;
        let locked = 0x2300;
        let src_rect = 0x2320;
        let dst_pt = 0x2330;
        let words = |m: &mut GuestAddressSpace, at: u64, ns: &[u32]| {
            for (i, n) in ns.iter().enumerate() {
                m.write(at + i as u64 * 4, &n.to_le_bytes()).unwrap();
            }
        };
        words(&mut m, pp, &[8, 5, 22, 1, 0, 0, 1]);
        words(&mut m, pp + 40, &[1]);
        let factory = f
            .dispatch(FrontCall::D3dCreate9, &mut m, &args(&[32]))
            .unwrap();
        assert_eq!(
            f.dispatch(
                FrontCall::D3dCreateDevice,
                &mut m,
                &args(&[factory, 0, 1, 0, 0, pp, out])
            )
            .unwrap(),
            0
        );
        let device = read_u64(&m, out).unwrap();
        assert_eq!(
            f.dispatch(DEV_VTBL[18], &mut m, &args(&[device, 0, 0, 0, out]))
                .unwrap(),
            0
        );
        let back = read_u64(&m, out).unwrap();
        // External backbuffer references are not invalidated out from under their owners.
        assert_eq!(
            f.dispatch(DEV_VTBL[16], &mut m, &args(&[device, pp]))
                .unwrap(),
            D3DERR_INVALIDCALL
        );
        assert_eq!(
            f.dispatch(DEV_VTBL[18], &mut m, &args(&[device, 0, 0, 0, out]))
                .unwrap(),
            0
        );
        assert_eq!(read_u64(&m, out).unwrap(), back);
        let vt = d3d9_surface::VTABLE;
        assert_eq!(f.dispatch(vt[2], &mut m, &args(&[back])).unwrap(), 1);
        assert_eq!(f.dispatch(vt[12], &mut m, &args(&[back, out])).unwrap(), 0);
        assert_eq!(read_i32(&m, out).unwrap(), 22);
        assert_eq!(read_i32(&m, out + 8).unwrap(), 1);
        assert_eq!(read_i32(&m, out + 24).unwrap(), 8);
        let mut make = |w, h| {
            assert_eq!(
                f.dispatch(DEV_VTBL[36], &mut m, &args(&[device, w, h, 22, 2, out, 0]))
                    .unwrap(),
                0
            );
            read_u64(&m, out).unwrap()
        };
        let src = make(3, 2);
        let readback = make(8, 5);
        assert_eq!(
            f.dispatch(vt[13], &mut m, &args(&[src, locked, 0, 0]))
                .unwrap(),
            0
        );
        let pitch = read_i32(&m, locked).unwrap() as u64;
        let pixels = read_u64(&m, locked + 8).unwrap();
        words(&mut m, pixels, &[0xff001122, 0xff003344, 0xff005566]);
        words(
            &mut m,
            pixels + pitch,
            &[0xff007788, 0xff0099aa, 0xff00bbcc],
        );
        assert_eq!(
            f.dispatch(DEV_VTBL[30], &mut m, &args(&[device, src, 0, back, 0]))
                .unwrap(),
            D3DERR_INVALIDCALL
        );
        assert_eq!(f.dispatch(vt[14], &mut m, &args(&[src])).unwrap(), 0);
        assert_eq!(
            f.dispatch(DEV_VTBL[43], &mut m, &args(&[device, 0, 0, 1, 0xff010203]))
                .unwrap(),
            0
        );
        words(&mut m, src_rect, &[1, 0, 3, 2]);
        words(&mut m, dst_pt, &[4, 2]);
        assert_eq!(
            f.dispatch(
                DEV_VTBL[30],
                &mut m,
                &args(&[device, src, src_rect, back, dst_pt])
            )
            .unwrap(),
            0
        );
        words(&mut m, dst_pt, &[7, 4]);
        assert_eq!(
            f.dispatch(
                DEV_VTBL[30],
                &mut m,
                &args(&[device, src, src_rect, back, dst_pt])
            )
            .unwrap(),
            D3DERR_INVALIDCALL
        );
        assert_eq!(
            f.dispatch(DEV_VTBL[32], &mut m, &args(&[device, back, readback]))
                .unwrap(),
            0
        );
        assert_eq!(
            f.dispatch(vt[13], &mut m, &args(&[readback, locked, 0, 0x10]))
                .unwrap(),
            0
        );
        let ptr = read_u64(&m, locked + 8).unwrap();
        let stride = read_i32(&m, locked).unwrap() as u64;
        assert_eq!(
            f.dispatch(DEV_VTBL[17], &mut m, &args(&[device])).unwrap(),
            0
        );
        for y in 0..5 {
            for x in 0..8 {
                let expected = match (x, y) {
                    (4, 2) => 0xff003344,
                    (5, 2) => 0xff005566,
                    (4, 3) => 0xff0099aa,
                    (5, 3) => 0xff00bbcc,
                    _ => 0xff010203u32,
                };
                assert_eq!(
                    read_i32(&m, ptr + y * stride + x * 4).unwrap() as u32,
                    expected
                );
                #[cfg(not(feature = "gpu"))]
                assert_eq!(
                    &f.store.presenter.bgra
                        [((y * 8 + x) * 4) as usize..((y * 8 + x) * 4 + 4) as usize],
                    &expected.to_le_bytes()
                );
            }
        }
        assert_eq!(f.dispatch(vt[14], &mut m, &args(&[readback])).unwrap(), 0);
        assert_eq!(
            f.dispatch(DEV_VTBL[36], &mut m, &args(&[device, 3, 2, 22, 0, out, 0]))
                .unwrap(),
            0
        );
        let scene = read_u64(&m, out).unwrap();
        assert_eq!(
            f.dispatch(DEV_VTBL[30], &mut m, &args(&[device, src, 0, scene, 0]))
                .unwrap(),
            0
        );
        assert_eq!(
            f.dispatch(DEV_VTBL[35], &mut m, &args(&[device, back, 0, 0xff102030]))
                .unwrap(),
            0
        );
        words(&mut m, dst_pt, &[2, 1, 6, 5]); // reuse as RECT for StretchRect
        assert_eq!(
            f.dispatch(
                DEV_VTBL[34],
                &mut m,
                &args(&[device, scene, src_rect, back, dst_pt, 1])
            )
            .unwrap(),
            0
        );
        assert_eq!(
            f.dispatch(DEV_VTBL[34], &mut m, &args(&[device, scene, 0, back, 0, 3]))
                .unwrap(),
            D3DERR_INVALIDCALL
        );
        assert_eq!(
            f.dispatch(DEV_VTBL[32], &mut m, &args(&[device, back, readback]))
                .unwrap(),
            0
        );
        assert_eq!(
            f.dispatch(vt[13], &mut m, &args(&[readback, locked, 0, 0x10]))
                .unwrap(),
            0
        );
        let ptr = read_u64(&m, locked + 8).unwrap();
        for y in 0..5 {
            for x in 0..8 {
                let exp = match (x, y) {
                    (2 | 3, 1 | 2) => 0xff003344,
                    (4 | 5, 1 | 2) => 0xff005566,
                    (2 | 3, 3 | 4) => 0xff0099aa,
                    (4 | 5, 3 | 4) => 0xff00bbcc,
                    _ => 0xff102030u32,
                };
                assert_eq!(
                    read_i32(&m, ptr + y * stride + x * 4).unwrap() as u32,
                    exp,
                    "scaled ({x},{y})"
                );
            }
        }
        assert_eq!(f.dispatch(vt[14], &mut m, &args(&[readback])).unwrap(), 0);
        assert_eq!(
            f.dispatch(DEV_VTBL[17], &mut m, &args(&[device])).unwrap(),
            0
        );
        // Exact-size LINEAR copies do not require filtering. A true resize
        // must interpolate both axes or report that the sampler is unavailable.
        words(&mut m, dst_pt, &[0, 0, 3, 2]);
        assert_eq!(
            f.dispatch(
                DEV_VTBL[34],
                &mut m,
                &args(&[device, scene, 0, back, dst_pt, 2])
            )
            .unwrap(),
            0
        );
        for y in 0..2 {
            for x in 0..3 {
                words(&mut m, src_rect, &[x, y, x + 1, y + 1]);
                let color = 0xff00_0011 | ((x * 80) << 16) | ((y * 128) << 8);
                assert_eq!(
                    f.dispatch(
                        DEV_VTBL[35],
                        &mut m,
                        &args(&[device, scene, src_rect, u64::from(color)])
                    )
                    .unwrap(),
                    0
                );
            }
        }
        words(&mut m, dst_pt, &[2, 1, 7, 4]);
        let linear = args(&[device, scene, 0, back, dst_pt, 2]);
        for pass in 0..2 {
            assert_eq!(
                f.dispatch(DEV_VTBL[35], &mut m, &args(&[device, back, 0, 0xffa1_b2c3]))
                    .unwrap(),
                0
            );
            if pass == 1 {
                assert_eq!(
                    f.dispatch(
                        DEV_VTBL[35],
                        &mut m,
                        &args(&[device, scene, 0, 0xff38_6374])
                    )
                    .unwrap(),
                    0
                );
            }
            let status = f.dispatch(DEV_VTBL[34], &mut m, &linear).unwrap();
            assert_eq!(
                status,
                if cfg!(feature = "gpu") {
                    0
                } else {
                    D3DERR_INVALIDCALL
                }
            );
            assert_eq!(
                f.dispatch(DEV_VTBL[32], &mut m, &args(&[device, back, readback]))
                    .unwrap(),
                0
            );
            assert_eq!(
                f.dispatch(vt[13], &mut m, &args(&[readback, locked, 0, 0x10]))
                    .unwrap(),
                0
            );
            let ptr = read_u64(&m, locked + 8).unwrap();
            for y in 0..5 {
                for x in 0..8 {
                    let expected =
                        if !cfg!(feature = "gpu") || !(2..7).contains(&x) || !(1..4).contains(&y) {
                            0xffa1_b2c3
                        } else if pass == 1 {
                            0xff38_6374
                        } else {
                            // Full-axis enlargement uses the Windows HAL phase pinned
                            // in adv-dx/d3d9/stretch/tests.rs: (src-1)/(dst-1)
                            // at pixel centres, then minus half a texel.
                            let red = [0, 20, 60, 100, 140][(x - 2) as usize];
                            let green = [0, 32, 96][(y - 1) as usize];
                            0xff00_0011 | (red << 16) | (green << 8)
                        };
                    assert_eq!(
                        read_i32(&m, ptr + y * stride + x * 4).unwrap() as u32,
                        expected,
                        "linear pass={pass}, ({x},{y})"
                    );
                }
            }
            assert_eq!(f.dispatch(vt[14], &mut m, &args(&[readback])).unwrap(), 0);
        }
        assert_eq!(f.dispatch(vt[2], &mut m, &args(&[scene])).unwrap(), 0);
        assert_eq!(f.dispatch(vt[2], &mut m, &args(&[back])).unwrap(), 0);
        assert_eq!(
            f.dispatch(DEV_VTBL[16], &mut m, &args(&[device, pp]))
                .unwrap(),
            0
        );
        assert_eq!(
            f.dispatch(DEV_VTBL[2], &mut m, &args(&[device])).unwrap(),
            2
        );
        for obj in [readback, src] {
            assert_eq!(f.dispatch(vt[2], &mut m, &args(&[obj])).unwrap(), 0);
        }
        assert!(f.d3d_surfaces.is_empty() && f.d3d_devices.is_empty());
    }

    // spec: DEV-FRAME-15 DEV-FRAME-16
    #[test]
    fn win64_directdraw_blt_uses_source_region_and_fill_color() {
        let (mut memory, mut f) = fronts();
        memory
            .map_zeroed(
                0x2000,
                PAGE,
                Permissions {
                    read: true,
                    write: true,
                    execute: false,
                },
            )
            .unwrap();
        let desc = 0x2100;
        let out = 0x2200;
        let dst_rect = 0x2300;
        let src_rect = 0x2340;
        let fx = 0x2400;
        let words = |m: &mut GuestAddressSpace, ptr: u64, ls: &[u32]| {
            for (i, v) in ls.iter().enumerate() {
                m.write(ptr + i as u64 * 4, &v.to_le_bytes()).unwrap();
            }
        };
        let mut create = |w, h| {
            words(&mut memory, desc + 8, &[h, w]);
            assert_eq!(
                f.dispatch(
                    FrontCall::DdCreateSurface,
                    &mut memory,
                    &args(&[0, desc, out])
                )
                .unwrap(),
                0
            );
            read_u64(&memory, out).unwrap()
        };
        let src = create(3, 2);
        let dst = create(701, 4);
        let src_id = read_u64(&memory, src + 8).unwrap() as u32;
        let dst_id = read_u64(&memory, dst + 8).unwrap() as u32;
        let source = f.store[src_id].pixels;
        words(
            &mut memory,
            source,
            &[
                0xff000011, 0xff000022, 0xff000033, 0xff000044, 0xff000055, 0xff000066,
            ],
        );
        let dest = f.store[dst_id].pixels;
        let pitch = u64::from(f.store[dst_id].pitch);
        words(&mut memory, fx, &[128]);
        words(&mut memory, fx + 104, &[0xffeeddcc]);
        assert_eq!(
            f.dispatch(
                FrontCall::DdBlt,
                &mut memory,
                &args(&[dst, 0, 0, 0, 0x400, fx])
            )
            .unwrap(),
            0
        );
        words(&mut memory, src_rect, &[1, 1, 3, 2]);
        words(&mut memory, dst_rect, &[696, 2, 700, 3]);
        assert_eq!(
            f.dispatch(
                FrontCall::DdBlt,
                &mut memory,
                &args(&[dst, dst_rect, src, src_rect, 0x0100_0000, 0])
            )
            .unwrap(),
            0
        );
        for (x, c) in [
            (695, 0xffeeddccu32),
            (696, 0xff000055),
            (699, 0xff000066),
            (700, 0xffeeddcc),
        ] {
            assert_eq!(
                read_i32(&memory, dest + 2 * pitch + x * 4).unwrap() as u32,
                c
            );
        }
        let rc = f
            .dispatch(
                FrontCall::DdBlt,
                &mut memory,
                &args(&[dst, 0, src, 0, 0x8000, 0]),
            )
            .unwrap();
        assert_ne!(rc, 0);
        words(&mut memory, src_rect, &[1, 1, 4, 2]);
        assert_eq!(
            f.dispatch(
                FrontCall::DdBlt,
                &mut memory,
                &args(&[dst, 0, src, src_rect, 0, 0])
            )
            .unwrap(),
            0x8876_0096
        );
        assert_eq!(
            read_i32(&memory, dest + 2 * pitch + 696 * 4).unwrap() as u32,
            0xff000055
        );
    }

    // spec: DEV-FRAME-15 EXEC-AMD64-61
    #[test]
    fn win64_fronts_draw_mix_and_read_input_through_the_shared_store() {
        let (mut memory, mut fronts) = fronts();
        memory
            .map_zeroed(
                0x2000,
                0x2000,
                Permissions {
                    read: true,
                    write: true,
                    execute: false,
                },
            )
            .unwrap();
        let dc = fronts
            .dispatch(FrontCall::GdiCreateCompatibleDc, &mut memory, &args(&[]))
            .unwrap();
        fronts
            .dispatch(
                FrontCall::GdiPatBlt,
                &mut memory,
                &args(&[dc, 0, 0, 8, 8, PATCOPY as u64]),
            )
            .unwrap();
        let surface = fronts.dcs.get(&dc).unwrap().surface;
        let pixels = fronts.store[surface].pixels;
        assert!(pixels >= 0x1_0000_0000);
        let memory_view = guest_memory(&mut memory);
        let sample = memory_view.read(pixels, 4).unwrap();
        assert_eq!(&sample[..3], &[0xff, 0xff, 0xff]);

        let object = fronts
            .dispatch(FrontCall::DdCreate, &mut memory, &args(&[0, 0x2100, 0]))
            .unwrap();
        assert_eq!(object, 0);
        let mut ptr = [0u8; 8];
        memory.read(0x2100, &mut ptr).unwrap();
        let ddraw = u64::from_le_bytes(ptr);
        assert_ne!(ddraw, 0);
        fronts
            .dispatch(
                FrontCall::DdCreateSurface,
                &mut memory,
                &args(&[ddraw, 0, 0x2110]),
            )
            .unwrap();
        memory.read(0x2110, &mut ptr).unwrap();
        let surface_obj = u64::from_le_bytes(ptr);
        memory.write(0x2200, &120u32.to_le_bytes()).unwrap();
        fronts
            .dispatch(
                FrontCall::DdLock,
                &mut memory,
                &args(&[surface_obj, 0, 0x2200]),
            )
            .unwrap();

        let d3d = fronts
            .dispatch(FrontCall::D3dCreate9, &mut memory, &args(&[32]))
            .unwrap();
        assert_ne!(d3d, 0);
        assert_eq!(
            fronts
                .dispatch(FrontCall::DevClear, &mut memory, &args(&[0]))
                .unwrap(),
            D3DERR_INVALIDCALL
        );

        fronts
            .dispatch(FrontCall::DsCreate, &mut memory, &args(&[0, 0x2300, 0]))
            .unwrap();
        assert_ne!(
            fronts
                .dispatch(FrontCall::DsBufPlay, &mut memory, &args(&[0]))
                .unwrap(),
            0
        );

        fronts
            .dispatch(
                FrontCall::CoCreateInstance,
                &mut memory,
                &args(&[0, 0, 0, 0, 0x2400]),
            )
            .unwrap();
        memory.read(0x2400, &mut ptr).unwrap();
        assert_ne!(u64::from_le_bytes(ptr), 0);

        fronts
            .dispatch(
                FrontCall::UserGetKeyboardState,
                &mut memory,
                &args(&[0x2500]),
            )
            .unwrap();
        let mut keys = [1u8; 4];
        memory.read(0x2500, &mut keys).unwrap();
        assert_eq!(keys, [0, 0, 0, 0]);
    }

    // spec: EXEC-AMD64-61
    #[test]
    fn d3d9ex_factory_and_device_creation_expose_ex_methods() {
        let (mut m, mut f) = fronts();
        m.map_zeroed(
            0x2000,
            PAGE,
            adv_cpu::amd64::Permissions {
                read: true,
                write: true,
                execute: false,
            },
        )
        .unwrap();
        let out_factory = 0x2000;
        let out_mode = 0x2020;
        let out_luid = 0x2060;
        let pp = 0x2100;
        let out_dev = 0x2200;

        assert_eq!(
            f.dispatch(FrontCall::D3dCreate9Ex, &mut m, &args(&[32, out_factory]))
                .unwrap(),
            0
        );
        let factory = read_u64(&m, out_factory).unwrap();
        assert_ne!(factory, 0);

        assert_eq!(
            f.dispatch(
                FrontCall::D3dAdapterDisplayModeEx,
                &mut m,
                &args(&[factory, 0, out_mode, 0])
            )
            .unwrap(),
            0
        );
        let mut mode = [0u8; 24];
        m.read(out_mode, &mut mode).unwrap();
        assert_eq!(u32::from_le_bytes(mode[0..4].try_into().unwrap()), 24);
        assert_eq!(
            u32::from_le_bytes(mode[4..8].try_into().unwrap()),
            f.store.width
        );
        assert_eq!(
            u32::from_le_bytes(mode[8..12].try_into().unwrap()),
            f.store.height
        );

        assert_eq!(
            f.dispatch(
                FrontCall::D3dGetAdapterLuid,
                &mut m,
                &args(&[factory, 0, out_luid])
            )
            .unwrap(),
            0
        );
        assert_eq!(read_u64(&m, out_luid).unwrap(), 1);

        for (off, word) in [(0, 4u32), (4, 3), (24, 1), (40, 1)] {
            m.write(pp + off, &word.to_le_bytes()).unwrap();
        }
        assert_eq!(
            f.dispatch(
                FrontCall::D3dCreateDeviceEx,
                &mut m,
                &args(&[factory, 0, 1, 0, 0, pp, 0, out_dev])
            )
            .unwrap(),
            0
        );
        let dev = read_u64(&m, out_dev).unwrap();
        assert_ne!(dev, 0);
        let vtbl = read_u64(&m, dev).unwrap();
        assert_eq!(
            read_u64(&m, vtbl + 121 * 8).unwrap(),
            f.thunks[&FrontCall::DevPresent]
        );
        assert_eq!(
            read_u64(&m, vtbl + 132 * 8).unwrap(),
            f.thunks[&FrontCall::DevReset]
        );
    }
}
