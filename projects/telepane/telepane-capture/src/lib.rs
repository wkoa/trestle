//! Telepane Capture: platform-agnostic screen capture traits, zero-copy-ready
//! [`VideoFrame`] metadata, and a deterministic [`SyntheticCapturer`] backend
//! for headless CI testing.

use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use telepane_proto::DisplayDescriptor;
use thiserror::Error;

/// Pixel layout of a captured video surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PixelFormat {
    /// 32-bit packed blue-green-red-alpha pixels (4 bytes per pixel).
    Bgra8,
    /// Semi-planar 4:2:0 YUV (full-res Y plane followed by interleaved UV plane).
    Nv12,
    /// Planar 4:2:0 YUV (Y, U, and V planes stored contiguously).
    I420,
}

impl PixelFormat {
    /// Minimum row stride in bytes required for `width` pixels.
    pub fn min_stride(self, width: u32) -> Option<u32> {
        match self {
            Self::Bgra8 => width.checked_mul(4),
            Self::Nv12 | Self::I420 => Some(width),
        }
    }

    /// Expected minimum buffer length in bytes for the given dimensions and row stride.
    pub fn expected_buffer_len(self, width: u32, height: u32, stride: u32) -> Option<usize> {
        let min_stride = self.min_stride(width)?;
        if width == 0 || height == 0 || stride < min_stride {
            return None;
        }
        let y_bytes = u64::from(stride).checked_mul(u64::from(height))?;
        let total_bytes = match self {
            Self::Bgra8 => y_bytes,
            Self::Nv12 => {
                let chroma_rows = u64::from(height.div_ceil(2));
                let chroma_bytes = u64::from(stride).checked_mul(chroma_rows)?;
                y_bytes.checked_add(chroma_bytes)?
            }
            Self::I420 => {
                let chroma_rows = u64::from(height.div_ceil(2));
                let chroma_stride = u64::from(stride.div_ceil(2));
                let plane_bytes = chroma_stride.checked_mul(chroma_rows)?;
                let uv_bytes = plane_bytes.checked_mul(2)?;
                y_bytes.checked_add(uv_bytes)?
            }
        };
        usize::try_from(total_bytes).ok()
    }
}

/// Axis-aligned region within a captured frame that changed since the previous frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DirtyRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl DirtyRect {
    /// Returns `true` if this rectangle lies completely inside `frame_width x frame_height`.
    pub fn is_within_bounds(&self, frame_width: u32, frame_height: u32) -> bool {
        let right_ok = self
            .x
            .checked_add(self.width)
            .is_some_and(|right| right <= frame_width);
        let bottom_ok = self
            .y
            .checked_add(self.height)
            .is_some_and(|bottom| bottom <= frame_height);
        right_ok && bottom_ok
    }
}

/// Captured display frame backed by a reference-counted byte buffer for zero-copy fan-out.
#[derive(Clone, PartialEq, Eq)]
pub struct VideoFrame {
    pub display_id: u32,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub format: PixelFormat,
    pub timestamp_us: u64,
    pub data: Arc<[u8]>,
    pub dirty_rects: Vec<DirtyRect>,
}

impl fmt::Debug for VideoFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VideoFrame")
            .field("display_id", &self.display_id)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("stride", &self.stride)
            .field("format", &self.format)
            .field("timestamp_us", &self.timestamp_us)
            .field("data_len", &self.data.len())
            .field("dirty_rects", &self.dirty_rects)
            .finish()
    }
}

impl VideoFrame {
    /// Validates buffer length, stride alignment, and dirty rectangle bounds.
    pub fn is_valid(&self) -> bool {
        let expected = self
            .format
            .expected_buffer_len(self.width, self.height, self.stride);
        let min_len = match expected {
            Some(len) => len,
            None => return false,
        };
        if self.data.len() < min_len {
            return false;
        }
        self.dirty_rects
            .iter()
            .all(|rect| rect.is_within_bounds(self.width, self.height))
    }
}

/// Errors produced by a [`CaptureBackend`] implementation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CaptureError {
    #[error("screen capture permission denied")]
    PermissionDenied,
    #[error("active desktop context switched; capturer must reattach")]
    DesktopSwitched,
    #[error("target display is no longer available")]
    DisplayLost,
    #[error("capture backend error: {0}")]
    Backend(String),
}

/// Platform-independent screen capture abstraction.
pub trait CaptureBackend: Send + Sync {
    /// Enumerates currently attached host displays.
    fn displays(&self) -> Result<Vec<DisplayDescriptor>, CaptureError>;

    /// Captures the next frame for `display_id`.
    fn capture_frame(&self, display_id: u32) -> Result<VideoFrame, CaptureError>;
}

/// Deterministic in-memory [`CaptureBackend`] for headless CI and protocol tests.
#[derive(Debug)]
pub struct SyntheticCapturer {
    displays: Vec<DisplayDescriptor>,
    format: PixelFormat,
    frame_counter: AtomicU64,
    permission_denied: AtomicBool,
    pending_desktop_switch: AtomicBool,
}

impl SyntheticCapturer {
    /// Creates a synthetic capturer exposing the provided displays and pixel format.
    pub fn new(displays: Vec<DisplayDescriptor>, format: PixelFormat) -> Self {
        Self {
            displays,
            format,
            frame_counter: AtomicU64::new(0),
            permission_denied: AtomicBool::new(false),
            pending_desktop_switch: AtomicBool::new(false),
        }
    }

    /// Creates a single-display synthetic capturer with a `1.0` scale factor.
    pub fn single_display(width: u32, height: u32, format: PixelFormat) -> Self {
        let primary = DisplayDescriptor {
            id: 0,
            width,
            height,
            scale_factor: 1.0,
            is_primary: true,
        };
        Self::new(vec![primary], format)
    }

    /// Toggles simulated OS capture permission denial.
    pub fn set_permission_denied(&self, denied: bool) {
        self.permission_denied.store(denied, Ordering::SeqCst);
    }

    /// Arms a one-shot [`CaptureError::DesktopSwitched`] error on the next capture call.
    pub fn trigger_desktop_switch(&self) {
        self.pending_desktop_switch.store(true, Ordering::SeqCst);
    }
}

impl CaptureBackend for SyntheticCapturer {
    fn displays(&self) -> Result<Vec<DisplayDescriptor>, CaptureError> {
        if self.permission_denied.load(Ordering::SeqCst) {
            return Err(CaptureError::PermissionDenied);
        }
        Ok(self.displays.clone())
    }

    fn capture_frame(&self, display_id: u32) -> Result<VideoFrame, CaptureError> {
        if self.permission_denied.load(Ordering::SeqCst) {
            return Err(CaptureError::PermissionDenied);
        }
        if self.pending_desktop_switch.swap(false, Ordering::SeqCst) {
            return Err(CaptureError::DesktopSwitched);
        }
        let display = self
            .displays
            .iter()
            .find(|d| d.id == display_id)
            .copied()
            .ok_or(CaptureError::DisplayLost)?;

        let stride = self
            .format
            .min_stride(display.width)
            .ok_or_else(|| CaptureError::Backend("width overflow".into()))?;
        let buffer_len = self
            .format
            .expected_buffer_len(display.width, display.height, stride)
            .ok_or_else(|| CaptureError::Backend("buffer overflow".into()))?;

        let frame_idx = self.frame_counter.fetch_add(1, Ordering::SeqCst);
        let seed = (frame_idx.wrapping_mul(31) ^ u64::from(display_id)) as u8;
        let mut pixels = vec![0_u8; buffer_len];
        for (idx, byte) in pixels.iter_mut().enumerate() {
            *byte = seed.wrapping_add((idx % 251) as u8);
        }

        let dirty = if frame_idx == 0 {
            DirtyRect {
                x: 0,
                y: 0,
                width: display.width,
                height: display.height,
            }
        } else {
            let tile_w = display.width.min(64);
            let tile_h = display.height.min(64);
            let span_x = display.width.saturating_sub(tile_w).saturating_add(1);
            let span_y = display.height.saturating_sub(tile_h).saturating_add(1);
            let idx_u32 = frame_idx as u32;
            DirtyRect {
                x: idx_u32 % span_x,
                y: idx_u32 % span_y,
                width: tile_w,
                height: tile_h,
            }
        };

        Ok(VideoFrame {
            display_id,
            width: display.width,
            height: display.height,
            stride,
            format: self.format,
            timestamp_us: frame_idx.saturating_mul(16_666),
            data: Arc::from(pixels),
            dirty_rects: vec![dirty],
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_capturer_generates_deterministic_frames_across_formats() {
        for format in [PixelFormat::Bgra8, PixelFormat::Nv12, PixelFormat::I420] {
            let cap_a = SyntheticCapturer::single_display(64, 48, format);
            let cap_b = SyntheticCapturer::single_display(64, 48, format);

            let frame_a0 = cap_a.capture_frame(0).unwrap();
            let frame_b0 = cap_b.capture_frame(0).unwrap();
            assert!(frame_a0.is_valid());
            assert_eq!(frame_a0, frame_b0);
            assert_eq!(frame_a0.timestamp_us, 0);
            assert_eq!(frame_a0.dirty_rects.len(), 1);

            let frame_a1 = cap_a.capture_frame(0).unwrap();
            assert!(frame_a1.is_valid());
            assert_eq!(frame_a1.timestamp_us, 16_666);
            assert_ne!(frame_a0.data, frame_a1.data);
        }
    }

    #[test]
    fn video_frame_clone_is_zero_copy_arc_share() {
        let cap = SyntheticCapturer::single_display(32, 24, PixelFormat::Bgra8);
        let original = cap.capture_frame(0).unwrap();
        let cloned = original.clone();
        assert!(Arc::ptr_eq(&original.data, &cloned.data));
        let dbg = format!("{original:?}");
        assert!(dbg.contains("data_len"));
    }

    #[test]
    fn synthetic_capturer_reports_display_lost_permission_and_desktop_switch() {
        let cap = SyntheticCapturer::single_display(16, 16, PixelFormat::Bgra8);
        assert_eq!(cap.displays().unwrap().len(), 1);
        let lost = cap.capture_frame(99).unwrap_err();
        assert_eq!(lost, CaptureError::DisplayLost);

        cap.set_permission_denied(true);
        let list_err = cap.displays().unwrap_err();
        assert_eq!(list_err, CaptureError::PermissionDenied);
        let cap_err = cap.capture_frame(0).unwrap_err();
        assert_eq!(cap_err, CaptureError::PermissionDenied);
        cap.set_permission_denied(false);

        cap.trigger_desktop_switch();
        let switch_err = cap.capture_frame(0).unwrap_err();
        assert_eq!(switch_err, CaptureError::DesktopSwitched);
        assert!(cap.capture_frame(0).unwrap().is_valid());
    }

    #[test]
    fn dirty_rect_bounds_check_prevents_overflow() {
        let ok = DirtyRect {
            x: 10,
            y: 20,
            width: 30,
            height: 40,
        };
        assert!(ok.is_within_bounds(40, 60));
        assert!(!ok.is_within_bounds(39, 60));

        let overflow = DirtyRect {
            x: u32::MAX,
            y: 0,
            width: 1,
            height: 1,
        };
        assert!(!overflow.is_within_bounds(u32::MAX, u32::MAX));
    }
}
