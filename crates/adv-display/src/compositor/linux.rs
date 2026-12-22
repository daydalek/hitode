//! Linux Vulkan swapchain compositor over [`adv_gpu::LinuxSurface`].

use super::{AcquiredImage, Compositor, Error, LayerId, Presented, Released, Wake};
use crate::plan::{CompositorCaps, HostLayer, Layer, Layers, Tiles};
use adv_gpu::{Image, LinuxSurface, Rect, SwapchainLayer, queue::Fence};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::time::Instant;

struct ShownLayer {
    serial: u64,
    layer: LayerId,
    image: Image,
}

/// Presents `adv-display` layers onto a Linux Wayland/X11 Vulkan swapchain.
pub struct SwapchainCompositor {
    surface: LinuxSurface,
    caps: CompositorCaps,
    view_size: Arc<AtomicU64>,
    wake: Option<Wake>,
    showing: Vec<ShownLayer>,
    presented: Vec<Presented>,
    released: Vec<Released>,
}

impl SwapchainCompositor {
    pub fn new(surface: LinuxSurface, caps: CompositorCaps, view_size: Arc<AtomicU64>) -> Self {
        Self {
            surface,
            caps,
            view_size,
            wake: None,
            showing: Vec::new(),
            presented: Vec::new(),
            released: Vec::new(),
        }
    }

    pub fn pack_extent(width: u32, height: u32) -> u64 {
        (u64::from(width) << 32) | u64::from(height)
    }

    fn current_extent(&self) -> (u32, u32) {
        let packed = self.view_size.load(Ordering::Acquire);
        ((packed >> 32) as u32, packed as u32)
    }

    fn blit_layer<'a>(
        showing: &'a [ShownLayer],
        id: LayerId,
        layer: &Layer,
    ) -> Option<SwapchainLayer<'a>> {
        let entry = showing.iter().find(|s| s.layer == id)?;
        let size = entry.image.desc().size;
        let src = if let Some([x, y, w, h]) = layer.source_uv {
            Rect {
                x: (x * size.width as f32).round().max(0.0) as u32,
                y: (y * size.height as f32).round().max(0.0) as u32,
                w: (w * size.width as f32).round().max(0.0) as u32,
                h: (h * size.height as f32).round().max(0.0) as u32,
            }
        } else {
            layer.crop.into()
        };
        Some(SwapchainLayer {
            image: &entry.image,
            src,
            dst: layer.dst.into(),
            linear: !layer.nearest,
        })
    }
}

impl Compositor for SwapchainCompositor {
    fn set_waker(&mut self, wake: Wake) {
        self.wake = Some(wake);
    }

    fn detach(&mut self) -> Option<Fence> {
        self.showing.clear();
        self.presented.clear();
        self.released.clear();
        None
    }

    fn caps(&self) -> CompositorCaps {
        self.caps.clone()
    }

    fn present(
        &mut self,
        layers: &Layers,
        _damage: &Tiles,
        images: &mut [AcquiredImage],
        serial: u64,
        _at: Instant,
    ) -> Result<(), Error> {
        // Track updated layers; remember replaced ones so we release them only
        // after the swapchain present succeeds.
        let mut newly_released = Vec::new();
        let mut next_showing = std::mem::take(&mut self.showing);
        for acquired in images.iter() {
            let entry = ShownLayer {
                serial,
                layer: acquired.layer,
                image: acquired.image.image().clone(),
            };
            match next_showing.iter_mut().find(|s| s.layer == acquired.layer) {
                Some(old) => {
                    let prev = std::mem::replace(old, entry);
                    newly_released.push(Released {
                        serial: prev.serial,
                        layer: prev.layer,
                        fence: None,
                    });
                }
                None => next_showing.push(entry),
            }
        }
        let gone = next_showing.extract_if(.., |s| {
            matches!(s.layer, LayerId::Video(v) if !layers.video.iter().any(|(id, _)| *id == v))
                || matches!(s.layer, LayerId::Window(w) if !layers.windows.iter().any(|(id, _)| *id == w))
                || matches!(s.layer, LayerId::Host(HostLayer::Damage) if !layers.host.contains(&HostLayer::Damage))
        });
        newly_released.extend(gone.map(|s| Released {
            serial: s.serial,
            layer: s.layer,
            fence: None,
        }));

        let mut blits = Vec::with_capacity(1 + layers.video.len() + layers.windows.len() + 1);
        if let Some(base) = Self::blit_layer(&next_showing, LayerId::Base, &layers.base) {
            blits.push(base);
        }
        for (id, layer) in &layers.video {
            if let Some(blit) = Self::blit_layer(&next_showing, LayerId::Video(*id), layer) {
                blits.push(blit);
            }
        }
        for (id, layer) in &layers.windows {
            if let Some(blit) = Self::blit_layer(&next_showing, LayerId::Window(*id), layer) {
                blits.push(blit);
            }
        }
        if layers.host.contains(&HostLayer::Damage)
            && let Some(entry) = next_showing
                .iter()
                .find(|s| s.layer == LayerId::Host(HostLayer::Damage))
        {
            let size = entry.image.desc().size;
            let damage_layer = crate::damage::layer((size.width, size.height));
            if let Some(blit) = Self::blit_layer(
                &next_showing,
                LayerId::Host(HostLayer::Damage),
                &damage_layer,
            ) {
                blits.push(blit);
            }
        }

        let extent = self.current_extent();
        let result = self.surface.present(layers.background, extent, &blits);
        match result {
            Ok(queued) => {
                self.showing = next_showing;
                self.released.extend(newly_released);
                self.presented.push(present_result(serial, queued));
                if let Some(wake) = &self.wake {
                    wake();
                }
                Ok(())
            }
            Err(adv_gpu::Error::DeviceLost(message)) => Err(Error::DeviceLost(message)),
            Err(_) => Err(Error::SurfaceLost),
        }
    }

    fn drain(&mut self, presented: &mut Vec<Presented>, released: &mut Vec<Released>) {
        presented.append(&mut self.presented);
        released.append(&mut self.released);
    }
}

fn present_result(serial: u64, queued: bool) -> Presented {
    Presented {
        serial,
        latched: queued.then(Instant::now),
        // WSI accepted the present; no actual panel timestamp was requested.
        shown: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // spec: HOST-VIEW-11
    #[test]
    fn skipped_serial_is_acknowledged_without_being_reported_as_displayed() {
        let skipped = present_result(17, false);
        assert_eq!(skipped.serial, 17);
        assert_eq!((skipped.latched, skipped.shown), (None, None));
        let submitted = present_result(18, true);
        assert!(submitted.latched.is_some());
        assert_eq!(submitted.shown, None);
    }
}
