//! Linux Vulkan presentable buffers and WSI swapchain presentation.
//!
//! Presentable pools allocate ordinary GPU images (`Bgra8Unorm`) so `adv-display`
//! can render, upscale, and composite through the same pool contract as Apple
//! and Android. [`LinuxSurface`] acquires a `VK_KHR_swapchain` image on Wayland
//! or X11, clears the background, blits each active layer in order on the
//! device's graphics queue, and presents it.

use super::*;
use raw_window_handle::{RawDisplayHandle, RawWindowHandle};

const FRAMES_IN_FLIGHT: usize = 2;

pub(crate) struct PresentBuffer;

impl PresentBuffer {
    pub(crate) fn new(device: &Device, desc: &PoolDesc) -> Result<(crate::Image, Self)> {
        let mut usage = Usage::COLOR | Usage::SAMPLED | Usage::COPY_SRC | Usage::COPY_DST;
        if desc.storage {
            usage |= Usage::STORAGE;
        }
        let image = device.create_image(&ImageDesc {
            dimension: Dimension::D2,
            size: Extent {
                width: desc.width,
                height: desc.height,
                depth_or_layers: 1,
            },
            format: desc.format,
            mips: 1,
            samples: 1,
            usage,
            view_formats: &[],
            label: desc.label,
        })?;
        Ok((image, Self))
    }

    pub(crate) fn write(&self, _f: impl FnOnce(&mut [PlaneMut<'_>])) {
        unreachable!("Linux swapchain presentation does not use CPU YUV presentable buffers")
    }

    pub(crate) fn export(&self) -> Export<'_> {
        Export::None
    }
}

/// One layer to blit onto the Linux swapchain image during [`LinuxSurface::present`].
pub struct SwapchainLayer<'a> {
    pub image: &'a crate::Image,
    /// Source rectangle in texels of `image`.
    pub src: Rect,
    /// Destination rectangle in swapchain physical pixels.
    pub dst: Rect,
    /// `true` for bilinear filtering, `false` for nearest-neighbor.
    pub linear: bool,
}

struct FrameSync {
    command: vk::CommandBuffer,
    image_available: vk::Semaphore,
    in_flight: vk::Fence,
}

#[derive(Default)]
struct SwapchainGeneration {
    extent: (u32, u32),
    // A WSI surface may require a fixed size or clamp the request.
    ready_for: Option<(u32, u32)>,
}

impl SwapchainGeneration {
    fn installed(requested: (u32, u32), extent: vk::Extent2D) -> Self {
        Self {
            extent: (extent.width, extent.height),
            ready_for: Some(requested),
        }
    }

    fn needs_rebuild(&self, requested: (u32, u32)) -> bool {
        self.ready_for != Some(requested)
    }

    fn acquired(
        &mut self,
        result: std::result::Result<(u32, bool), vk::Result>,
    ) -> Result<Option<(u32, bool)>> {
        match result {
            Ok(image) => Ok(Some(image)),
            Err(vk::Result::ERROR_OUT_OF_DATE_KHR) => {
                self.ready_for = None;
                Ok(None)
            }
            Err(error) => Err(vk_error_at(error, "acquire_next_image")),
        }
    }
}

/// A Vulkan WSI surface and swapchain for presenting `adv-display` layers on
/// Wayland or X11.
pub struct LinuxSurface {
    device: crate::Device,
    queue: Arc<queue::Shared>,
    surface_loader: ash::khr::surface::Instance,
    swapchain_loader: ash::khr::swapchain::Device,
    surface: vk::SurfaceKHR,
    swapchain: vk::SwapchainKHR,
    // Presentation does not signal a submission fence. Reacquiring an image
    // orders reuse of that image's present-wait semaphore.
    images: Vec<(vk::Image, vk::Semaphore)>,
    generation: SwapchainGeneration,
    pool: vk::CommandPool,
    frames: Vec<FrameSync>,
    frame_index: usize,
}

// SAFETY: `LinuxSurface` owns its VkSurfaceKHR, VkSwapchainKHR, command pool,
// and sync primitives exclusively; queue submissions synchronize through
// `Context::queue`'s state mutex.
unsafe impl Send for LinuxSurface {}

impl LinuxSurface {
    /// Creates a Vulkan WSI surface from raw Wayland or X11 handles.
    ///
    /// # Safety
    /// `display` and `window` must remain valid until this `LinuxSurface` is
    /// dropped.
    pub unsafe fn new(
        device: crate::Device,
        display: RawDisplayHandle,
        window: RawWindowHandle,
        extent: (u32, u32),
    ) -> Result<Self> {
        let ctx = &device.inner.0;
        if !ctx.has_swapchain {
            return Err(Error::Unavailable(
                "Vulkan device does not support VK_KHR_swapchain".into(),
            ));
        }
        let queue = ctx
            .queue
            .get()
            .and_then(Weak::upgrade)
            .ok_or_else(|| Error::DeviceLost("Vulkan queue has been dropped".into()))?;
        let surface = unsafe { create_surface(&ctx.entry, &ctx.instance, display, window)? };
        let surface_loader = ash::khr::surface::Instance::new(&ctx.entry, &ctx.instance);
        let supported = unsafe {
            surface_loader
                .get_physical_device_surface_support(ctx.physical, ctx.family, surface)
                .map_err(|e| vk_error_at(e, "get_physical_device_surface_support"))?
        };
        if !supported {
            unsafe { surface_loader.destroy_surface(surface, None) };
            return Err(Error::Unavailable(
                "Vulkan graphics queue family cannot present to this window surface".into(),
            ));
        }
        let swapchain_loader = ash::khr::swapchain::Device::new(&ctx.instance, &ctx.device);

        let pool = unsafe {
            ctx.device
                .create_command_pool(
                    &vk::CommandPoolCreateInfo::default()
                        .flags(vk::CommandPoolCreateFlags::RESET_COMMAND_BUFFER)
                        .queue_family_index(ctx.family),
                    None,
                )
                .map_err(|e| {
                    surface_loader.destroy_surface(surface, None);
                    vk_error_at(e, "create_command_pool")
                })?
        };
        let buffers = unsafe {
            ctx.device
                .allocate_command_buffers(
                    &vk::CommandBufferAllocateInfo::default()
                        .command_pool(pool)
                        .level(vk::CommandBufferLevel::PRIMARY)
                        .command_buffer_count(FRAMES_IN_FLIGHT as u32),
                )
                .map_err(|e| {
                    ctx.device.destroy_command_pool(pool, None);
                    surface_loader.destroy_surface(surface, None);
                    vk_error_at(e, "allocate_command_buffers")
                })?
        };
        let mut frames = Vec::with_capacity(FRAMES_IN_FLIGHT);
        for command in buffers {
            let sem_info = vk::SemaphoreCreateInfo::default();
            let fence_info = vk::FenceCreateInfo::default().flags(vk::FenceCreateFlags::SIGNALED);
            let created = unsafe {
                (|| -> std::result::Result<FrameSync, vk::Result> {
                    let image_available = ctx.device.create_semaphore(&sem_info, None)?;
                    let in_flight = match ctx.device.create_fence(&fence_info, None) {
                        Ok(f) => f,
                        Err(e) => {
                            ctx.device.destroy_semaphore(image_available, None);
                            return Err(e);
                        }
                    };
                    Ok(FrameSync {
                        command,
                        image_available,
                        in_flight,
                    })
                })()
            };
            match created {
                Ok(frame) => frames.push(frame),
                Err(e) => {
                    unsafe {
                        for f in frames {
                            ctx.device.destroy_fence(f.in_flight, None);
                            ctx.device.destroy_semaphore(f.image_available, None);
                        }
                        ctx.device.destroy_command_pool(pool, None);
                        surface_loader.destroy_surface(surface, None);
                    }
                    return Err(vk_error_at(e, "create_sync_objects"));
                }
            }
        }

        let mut this = Self {
            device,
            queue,
            surface_loader,
            swapchain_loader,
            surface,
            swapchain: vk::SwapchainKHR::null(),
            images: Vec::new(),
            generation: SwapchainGeneration::default(),
            pool,
            frames,
            frame_index: 0,
        };
        if extent.0 > 0 && extent.1 > 0 {
            this.recreate_swapchain(extent)?;
        }
        Ok(this)
    }

    pub fn extent(&self) -> (u32, u32) {
        self.generation.extent
    }

    /// Marks the swapchain dirty so the next present rebuilds it for `extent`.
    pub fn resize(&mut self, extent: (u32, u32)) {
        if self.generation.needs_rebuild(extent) {
            self.generation.ready_for = None;
        }
    }

    fn recreate_swapchain(&mut self, requested: (u32, u32)) -> Result<()> {
        let ctx = &self.device.inner.0;
        let caps = unsafe {
            self.surface_loader
                .get_physical_device_surface_capabilities(ctx.physical, self.surface)
                .map_err(|e| vk_error_at(e, "get_physical_device_surface_capabilities"))?
        };
        let formats = unsafe {
            self.surface_loader
                .get_physical_device_surface_formats(ctx.physical, self.surface)
                .map_err(|e| vk_error_at(e, "get_physical_device_surface_formats"))?
        };
        if formats.is_empty() {
            return Err(Error::Unavailable(
                "Vulkan surface reported no formats".into(),
            ));
        }
        let surface_format = formats
            .iter()
            .copied()
            .find(|f| {
                f.format == vk::Format::B8G8R8A8_UNORM
                    && f.color_space == vk::ColorSpaceKHR::SRGB_NONLINEAR
            })
            .or_else(|| {
                formats.iter().copied().find(|f| {
                    f.format == vk::Format::R8G8B8A8_UNORM
                        && f.color_space == vk::ColorSpaceKHR::SRGB_NONLINEAR
                })
            })
            .or_else(|| {
                formats.iter().copied().find(|f| {
                    matches!(
                        f.format,
                        vk::Format::B8G8R8A8_UNORM | vk::Format::R8G8B8A8_UNORM
                    )
                })
            })
            .unwrap_or(formats[0]);

        let extent = swapchain_extent(&caps, requested);
        if extent.width == 0 || extent.height == 0 {
            self.generation = SwapchainGeneration::default();
            return Ok(());
        }

        let mut min_images = caps.min_image_count.max(2);
        if caps.max_image_count != 0 {
            min_images = min_images.min(caps.max_image_count);
        }

        let mut usage = vk::ImageUsageFlags::TRANSFER_DST;
        if caps
            .supported_usage_flags
            .contains(vk::ImageUsageFlags::COLOR_ATTACHMENT)
        {
            usage |= vk::ImageUsageFlags::COLOR_ATTACHMENT;
        }
        if !caps
            .supported_usage_flags
            .contains(vk::ImageUsageFlags::TRANSFER_DST)
        {
            return Err(Error::Unavailable(
                "Vulkan swapchain does not support TRANSFER_DST".into(),
            ));
        }

        let composite_alpha = if caps
            .supported_composite_alpha
            .contains(vk::CompositeAlphaFlagsKHR::OPAQUE)
        {
            vk::CompositeAlphaFlagsKHR::OPAQUE
        } else if caps
            .supported_composite_alpha
            .contains(vk::CompositeAlphaFlagsKHR::PRE_MULTIPLIED)
        {
            vk::CompositeAlphaFlagsKHR::PRE_MULTIPLIED
        } else if caps
            .supported_composite_alpha
            .contains(vk::CompositeAlphaFlagsKHR::POST_MULTIPLIED)
        {
            vk::CompositeAlphaFlagsKHR::POST_MULTIPLIED
        } else {
            vk::CompositeAlphaFlagsKHR::INHERIT
        };

        let old = self.swapchain;
        if old != vk::SwapchainKHR::null() {
            // Only on retirement, never per frame. Without maintenance present
            // fences, idle is not a portable proof of display-engine completion.
            self.queue.drain_device()?;
        }

        let info = vk::SwapchainCreateInfoKHR::default()
            .surface(self.surface)
            .min_image_count(min_images)
            .image_format(surface_format.format)
            .image_color_space(surface_format.color_space)
            .image_extent(extent)
            .image_array_layers(1)
            .image_usage(usage)
            .image_sharing_mode(vk::SharingMode::EXCLUSIVE)
            .pre_transform(caps.current_transform)
            .composite_alpha(composite_alpha)
            .present_mode(vk::PresentModeKHR::FIFO)
            .clipped(true)
            .old_swapchain(old);
        // Vulkan retires oldSwapchain even if creation fails. No subsequent
        // attempt may acquire from it or pass it as oldSwapchain again.
        let created = unsafe { self.swapchain_loader.create_swapchain(&info, None) };
        self.swapchain = vk::SwapchainKHR::null();
        self.generation = SwapchainGeneration::default();
        if old != vk::SwapchainKHR::null() {
            unsafe { self.swapchain_loader.destroy_swapchain(old, None) };
        }
        // Keep even a partly initialized generation owned for retry or drop.
        for (_, finished) in self.images.drain(..) {
            unsafe { ctx.device.destroy_semaphore(finished, None) };
        }
        self.swapchain = created.map_err(|e| vk_error_at(e, "create_swapchain"))?;
        let images = unsafe { self.swapchain_loader.get_swapchain_images(self.swapchain) }
            .map_err(|e| vk_error_at(e, "get_swapchain_images"))?;
        for image in images {
            let finished = unsafe {
                ctx.device
                    .create_semaphore(&vk::SemaphoreCreateInfo::default(), None)
            }
            .map_err(|e| vk_error_at(e, "create_present_semaphore"))?;
            self.images.push((image, finished));
        }
        self.generation = SwapchainGeneration::installed(requested, extent);
        Ok(())
    }

    fn acquire(&mut self, image_available: vk::Semaphore) -> Result<Option<(u32, bool)>> {
        let result = unsafe {
            self.swapchain_loader.acquire_next_image(
                self.swapchain,
                u64::MAX,
                image_available,
                vk::Fence::null(),
            )
        };
        self.generation.acquired(result)
    }

    /// Acquires a swapchain image, clears `background`, blits `layers` in order,
    /// and presents. Returns `Ok(false)` if no presentation was queued (zero
    /// extent or an out-of-date swapchain).
    pub fn present(
        &mut self,
        background: [f32; 3],
        target_extent: (u32, u32),
        layers: &[SwapchainLayer<'_>],
    ) -> Result<bool> {
        if target_extent.0 == 0 || target_extent.1 == 0 {
            return Ok(false);
        }
        let ctx = Arc::clone(&self.device.inner.0);
        ctx.check()?;

        if self.generation.needs_rebuild(target_extent) {
            self.recreate_swapchain(target_extent)?;
            if self.generation.ready_for.is_none() {
                return Ok(false);
            }
        }

        let slot = self.frame_index;
        let frame_fence = self.frames[slot].in_flight;
        let image_available = self.frames[slot].image_available;
        let cmd = self.frames[slot].command;

        unsafe {
            ctx.device
                .wait_for_fences(&[frame_fence], true, u64::MAX)
                .map_err(|e| vk_error_at(e, "wait_for_fences"))?;
        }

        // A resize can invalidate even the fresh swapchain. Bound recovery to
        // one rebuild per acquire, leave it dirty and skip a second miss.
        let (image_index, suboptimal) = if let Some(image) = self.acquire(image_available)? {
            image
        } else {
            self.recreate_swapchain(target_extent)?;
            if self.generation.ready_for.is_none() {
                return Ok(false);
            }
            let Some(image) = self.acquire(image_available)? else {
                return Ok(false);
            };
            image
        };

        let (dst_image, render_finished) = self.images[image_index as usize];
        let (dst_w, dst_h) = self.generation.extent;

        // Serialize command recording & submission against `Queue` so every
        // `ImageCore::states` entry stays consistent and `vkQueueSubmit` /
        // `vkQueuePresentKHR` observe external synchronization on `handle`.
        let _queue_lock = self.queue.state.lock().unwrap();

        unsafe {
            ctx.device
                .reset_fences(&[frame_fence])
                .map_err(|e| vk_error_at(e, "reset_fences"))?;
            ctx.device
                .reset_command_buffer(cmd, vk::CommandBufferResetFlags::empty())
                .map_err(|e| vk_error_at(e, "reset_command_buffer"))?;
            ctx.device
                .begin_command_buffer(
                    cmd,
                    &vk::CommandBufferBeginInfo::default()
                        .flags(vk::CommandBufferUsageFlags::ONE_TIME_SUBMIT),
                )
                .map_err(|e| vk_error_at(e, "begin_command_buffer"))?;
        }

        let subresource_range = vk::ImageSubresourceRange {
            aspect_mask: vk::ImageAspectFlags::COLOR,
            base_mip_level: 0,
            level_count: 1,
            base_array_layer: 0,
            layer_count: 1,
        };
        let subresource_layers = vk::ImageSubresourceLayers {
            aspect_mask: vk::ImageAspectFlags::COLOR,
            mip_level: 0,
            base_array_layer: 0,
            layer_count: 1,
        };

        // Transition swapchain image UNDEFINED -> TRANSFER_DST_OPTIMAL.
        unsafe {
            ctx.device.cmd_pipeline_barrier(
                cmd,
                vk::PipelineStageFlags::TOP_OF_PIPE,
                vk::PipelineStageFlags::TRANSFER,
                vk::DependencyFlags::empty(),
                &[],
                &[],
                &[vk::ImageMemoryBarrier::default()
                    .src_access_mask(vk::AccessFlags::empty())
                    .dst_access_mask(vk::AccessFlags::TRANSFER_WRITE)
                    .old_layout(vk::ImageLayout::UNDEFINED)
                    .new_layout(vk::ImageLayout::TRANSFER_DST_OPTIMAL)
                    .src_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
                    .dst_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
                    .image(dst_image)
                    .subresource_range(subresource_range)],
            );
            ctx.device.cmd_clear_color_image(
                cmd,
                dst_image,
                vk::ImageLayout::TRANSFER_DST_OPTIMAL,
                &vk::ClearColorValue {
                    float32: [background[0], background[1], background[2], 1.0],
                },
                &[subresource_range],
            );
        }

        // Blit each active layer in order and restore its tracked layout.
        for layer in layers {
            let core = &layer.image.inner.core;
            let src_size = core.desc.size;
            let src_x0 = layer.src.x.min(src_size.width) as i32;
            let src_y0 = layer.src.y.min(src_size.height) as i32;
            let src_x1 = layer.src.x.saturating_add(layer.src.w).min(src_size.width) as i32;
            let src_y1 = layer.src.y.saturating_add(layer.src.h).min(src_size.height) as i32;
            let dst_x0 = layer.dst.x.min(dst_w) as i32;
            let dst_y0 = layer.dst.y.min(dst_h) as i32;
            let dst_x1 = layer.dst.x.saturating_add(layer.dst.w).min(dst_w) as i32;
            let dst_y1 = layer.dst.y.saturating_add(layer.dst.h).min(dst_h) as i32;
            if src_x1 <= src_x0 || src_y1 <= src_y0 || dst_x1 <= dst_x0 || dst_y1 <= dst_y0 {
                continue;
            }
            let prev_layout = core.states.lock().unwrap()[0].layout;
            if prev_layout == vk::ImageLayout::UNDEFINED {
                continue;
            }
            let blit = vk::ImageBlit {
                src_subresource: subresource_layers,
                src_offsets: [
                    vk::Offset3D {
                        x: src_x0,
                        y: src_y0,
                        z: 0,
                    },
                    vk::Offset3D {
                        x: src_x1,
                        y: src_y1,
                        z: 1,
                    },
                ],
                dst_subresource: subresource_layers,
                dst_offsets: [
                    vk::Offset3D {
                        x: dst_x0,
                        y: dst_y0,
                        z: 0,
                    },
                    vk::Offset3D {
                        x: dst_x1,
                        y: dst_y1,
                        z: 1,
                    },
                ],
            };
            unsafe {
                ctx.device.cmd_pipeline_barrier(
                    cmd,
                    vk::PipelineStageFlags::ALL_COMMANDS,
                    vk::PipelineStageFlags::TRANSFER,
                    vk::DependencyFlags::empty(),
                    &[],
                    &[],
                    &[vk::ImageMemoryBarrier::default()
                        .src_access_mask(vk::AccessFlags::MEMORY_WRITE)
                        .dst_access_mask(vk::AccessFlags::TRANSFER_READ)
                        .old_layout(prev_layout)
                        .new_layout(vk::ImageLayout::TRANSFER_SRC_OPTIMAL)
                        .src_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
                        .dst_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
                        .image(core.handle)
                        .subresource_range(subresource_range)],
                );
                ctx.device.cmd_blit_image(
                    cmd,
                    core.handle,
                    vk::ImageLayout::TRANSFER_SRC_OPTIMAL,
                    dst_image,
                    vk::ImageLayout::TRANSFER_DST_OPTIMAL,
                    &[blit],
                    if layer.linear {
                        vk::Filter::LINEAR
                    } else {
                        vk::Filter::NEAREST
                    },
                );
                ctx.device.cmd_pipeline_barrier(
                    cmd,
                    vk::PipelineStageFlags::TRANSFER,
                    vk::PipelineStageFlags::ALL_COMMANDS,
                    vk::DependencyFlags::empty(),
                    &[],
                    &[],
                    &[vk::ImageMemoryBarrier::default()
                        .src_access_mask(vk::AccessFlags::TRANSFER_READ)
                        .dst_access_mask(
                            vk::AccessFlags::MEMORY_READ | vk::AccessFlags::MEMORY_WRITE,
                        )
                        .old_layout(vk::ImageLayout::TRANSFER_SRC_OPTIMAL)
                        .new_layout(prev_layout)
                        .src_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
                        .dst_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
                        .image(core.handle)
                        .subresource_range(subresource_range)],
                );
            }
        }

        // Transition swapchain image TRANSFER_DST_OPTIMAL -> PRESENT_SRC_KHR.
        unsafe {
            ctx.device.cmd_pipeline_barrier(
                cmd,
                vk::PipelineStageFlags::TRANSFER,
                vk::PipelineStageFlags::BOTTOM_OF_PIPE,
                vk::DependencyFlags::empty(),
                &[],
                &[],
                &[vk::ImageMemoryBarrier::default()
                    .src_access_mask(vk::AccessFlags::TRANSFER_WRITE)
                    .dst_access_mask(vk::AccessFlags::empty())
                    .old_layout(vk::ImageLayout::TRANSFER_DST_OPTIMAL)
                    .new_layout(vk::ImageLayout::PRESENT_SRC_KHR)
                    .src_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
                    .dst_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
                    .image(dst_image)
                    .subresource_range(subresource_range)],
            );
            ctx.device
                .end_command_buffer(cmd)
                .map_err(|e| vk_error_at(e, "end_command_buffer"))?;
        }

        let wait_semaphores = [image_available];
        let wait_stages = [vk::PipelineStageFlags::TRANSFER];
        let command_buffers = [cmd];
        let signal_semaphores = [render_finished];
        let submit = vk::SubmitInfo::default()
            .wait_semaphores(&wait_semaphores)
            .wait_dst_stage_mask(&wait_stages)
            .command_buffers(&command_buffers)
            .signal_semaphores(&signal_semaphores);

        unsafe {
            ctx.device
                .queue_submit(self.queue.handle, &[submit], frame_fence)
                .map_err(|e| vk_error_at(e, "queue_submit"))?;
        }

        let swapchains = [self.swapchain];
        let indices = [image_index];
        let present_info = vk::PresentInfoKHR::default()
            .wait_semaphores(&signal_semaphores)
            .swapchains(&swapchains)
            .image_indices(&indices);
        let queued = match unsafe {
            self.swapchain_loader
                .queue_present(self.queue.handle, &present_info)
        } {
            Ok(present_suboptimal) => {
                if suboptimal || present_suboptimal {
                    self.generation.ready_for = None;
                }
                true
            }
            Err(vk::Result::ERROR_OUT_OF_DATE_KHR) => {
                self.generation.ready_for = None;
                false
            }
            Err(error) => return Err(vk_error_at(error, "queue_present")),
        };

        self.frame_index = (self.frame_index + 1) % self.frames.len();
        Ok(queued)
    }
}

impl Drop for LinuxSurface {
    fn drop(&mut self) {
        let ctx = &self.device.inner.0;
        let _ = self.queue.drain_device();
        unsafe {
            for (_, finished) in self.images.drain(..) {
                ctx.device.destroy_semaphore(finished, None);
            }
            if self.swapchain != vk::SwapchainKHR::null() {
                self.swapchain_loader
                    .destroy_swapchain(self.swapchain, None);
            }
            for f in &self.frames {
                ctx.device.destroy_fence(f.in_flight, None);
                ctx.device.destroy_semaphore(f.image_available, None);
            }
            ctx.device.destroy_command_pool(self.pool, None);
            self.surface_loader.destroy_surface(self.surface, None);
        }
    }
}

fn swapchain_extent(caps: &vk::SurfaceCapabilitiesKHR, requested: (u32, u32)) -> vk::Extent2D {
    if caps.current_extent.width != u32::MAX && caps.current_extent.height != u32::MAX {
        caps.current_extent
    } else {
        vk::Extent2D {
            width: requested
                .0
                .clamp(caps.min_image_extent.width, caps.max_image_extent.width),
            height: requested
                .1
                .clamp(caps.min_image_extent.height, caps.max_image_extent.height),
        }
    }
}

unsafe fn create_surface(
    entry: &ash::Entry,
    instance: &ash::Instance,
    display: RawDisplayHandle,
    window: RawWindowHandle,
) -> Result<vk::SurfaceKHR> {
    match (display, window) {
        (RawDisplayHandle::Wayland(d), RawWindowHandle::Wayland(w)) => {
            let loader = ash::khr::wayland_surface::Instance::new(entry, instance);
            let info = vk::WaylandSurfaceCreateInfoKHR::default()
                .display(d.display.as_ptr())
                .surface(w.surface.as_ptr());
            unsafe {
                loader
                    .create_wayland_surface(&info, None)
                    .map_err(|e| vk_error_at(e, "create_wayland_surface"))
            }
        }
        (RawDisplayHandle::Xcb(d), RawWindowHandle::Xcb(w)) => {
            let Some(connection) = d.connection else {
                return Err(Error::Unavailable("missing XCB connection".into()));
            };
            let loader = ash::khr::xcb_surface::Instance::new(entry, instance);
            let info = vk::XcbSurfaceCreateInfoKHR::default()
                .connection(connection.as_ptr())
                .window(w.window.get());
            unsafe {
                loader
                    .create_xcb_surface(&info, None)
                    .map_err(|e| vk_error_at(e, "create_xcb_surface"))
            }
        }
        (RawDisplayHandle::Xlib(d), RawWindowHandle::Xlib(w)) => {
            let Some(dpy) = d.display else {
                return Err(Error::Unavailable("missing Xlib display".into()));
            };
            let loader = ash::khr::xlib_surface::Instance::new(entry, instance);
            let info = vk::XlibSurfaceCreateInfoKHR::default()
                .dpy(dpy.as_ptr().cast())
                .window(w.window);
            unsafe {
                loader
                    .create_xlib_surface(&info, None)
                    .map_err(|e| vk_error_at(e, "create_xlib_surface"))
            }
        }
        _ => Err(Error::Unavailable(
            "unsupported Linux display/window handle combination".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // spec: HOST-VIEW-11
    #[test]
    fn stable_request_matches_the_generation_even_if_wsi_selected_a_different_size() {
        let requested = (1920, 1080);
        for current in [
            vk::Extent2D {
                width: 640,
                height: 480,
            },
            vk::Extent2D {
                width: u32::MAX,
                height: u32::MAX,
            },
        ] {
            let caps = vk::SurfaceCapabilitiesKHR::default()
                .current_extent(current)
                .max_image_extent(vk::Extent2D {
                    width: 800,
                    height: 600,
                });
            let size =
                SwapchainGeneration::installed(requested, swapchain_extent(&caps, requested));
            assert_ne!(size.extent, requested);
            assert!(!size.needs_rebuild(requested));
            assert!(size.needs_rebuild((1024, 768)));
        }
    }

    // spec: HOST-VIEW-11
    #[test]
    fn stale_acquire_on_replacement_skips_again_without_hiding_surface_loss() {
        let mut size = SwapchainGeneration::default();
        for _ in 0..2 {
            size.ready_for = Some((640, 480));
            assert_eq!(
                size.acquired(Err(vk::Result::ERROR_OUT_OF_DATE_KHR))
                    .unwrap(),
                None
            );
            assert_eq!(size.ready_for, None);
        }
        assert!(
            size.acquired(Err(vk::Result::ERROR_SURFACE_LOST_KHR))
                .is_err()
        );
        assert_eq!(size.acquired(Ok((2, true))).unwrap(), Some((2, true)));
    }

    // spec: HOST-VIEW-11
    #[test]
    fn fixed_or_ranged_minimized_surfaces_do_not_create_a_one_pixel_swapchain() {
        let size = |width, height| vk::Extent2D { width, height };
        let mut caps = vk::SurfaceCapabilitiesKHR::default()
            .current_extent(size(0, 0))
            .max_image_extent(size(1920, 1080));
        assert_eq!(swapchain_extent(&caps, (800, 600)), size(0, 0));
        caps.current_extent = size(640, 480);
        assert_eq!(swapchain_extent(&caps, (800, 600)), size(640, 480));
        caps.current_extent = size(u32::MAX, u32::MAX);
        caps.max_image_extent = size(0, 0);
        assert_eq!(swapchain_extent(&caps, (800, 600)), size(0, 0));
        caps.min_image_extent = size(16, 16);
        caps.max_image_extent = size(800, 600);
        assert_eq!(swapchain_extent(&caps, (1920, 1)), size(800, 16));
    }
}
