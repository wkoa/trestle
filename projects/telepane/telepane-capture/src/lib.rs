//! Telepane Capture: platform-agnostic screen capture traits, zero-copy-ready
//! [`VideoFrame`] metadata with validated construction, and a deterministic
//! [`SyntheticCapturer`] backend for headless CI testing.
//!
//! # Example
//!
//! ```
//! use telepane_capture::{CaptureBackend, PixelFormat, SyntheticCapturer};
//! use telepane_proto::DisplayDescriptor;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let displays = vec![DisplayDescriptor {
//!     id: 0,
//!     width: 64,
//!     height: 48,
//!     scale_factor: 1.0,
//!     is_primary: true,
//! }];
//! let capturer = SyntheticCapturer::try_new(displays, PixelFormat::Nv12)?;
//! let frame = capturer.capture_frame(0)?;
//! assert!(frame.is_valid());
//! assert_eq!(frame.width, 64);
//! assert_eq!(frame.height, 48);
//! # Ok(())
//! # }
//! ```

use std::collections::BTreeSet;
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
    ///
    /// For [`PixelFormat::Nv12`], odd widths are rounded up to the next even byte count
    /// so the interleaved UV chroma plane can store `ceil(width / 2)` two-byte pairs.
    pub fn min_stride(self, width: u32) -> Option<u32> {
        match self {
            Self::Bgra8 => width.checked_mul(4),
            Self::Nv12 => width.div_ceil(2).checked_mul(2),
            Self::I420 => Some(width),
        }
    }

    /// Expected minimum buffer length in bytes for the given dimensions and row stride.
    ///
    /// Returns `None` if dimensions are zero, `stride` is below [`Self::min_stride`],
    /// or byte-size arithmetic overflows.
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
    /// Left origin of the damaged region in pixels.
    pub x: u32,
    /// Top origin of the damaged region in pixels.
    pub y: u32,
    /// Width of the damaged region in pixels.
    pub width: u32,
    /// Height of the damaged region in pixels.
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
    /// Display identifier from which this frame was captured.
    pub display_id: u32,
    /// Frame width in pixels.
    pub width: u32,
    /// Frame height in pixels.
    pub height: u32,
    /// Row stride in bytes for the primary plane.
    pub stride: u32,
    /// Pixel memory layout of `data`.
    pub format: PixelFormat,
    /// Capture timestamp in microseconds.
    pub timestamp_us: u64,
    /// Reference-counted raw pixel buffer.
    pub data: Arc<[u8]>,
    /// Regions modified since the preceding frame.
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
    /// Constructs a [`VideoFrame`] after validating dimensions, row stride, buffer length,
    /// and dirty rectangle bounds.
    ///
    /// # Examples
    ///
    /// ```
    /// use telepane_capture::{DirtyRect, PixelFormat, VideoFrame};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let pixels = vec![0_u8; 16 * 8 * 4];
    /// let frame = VideoFrame::new(
    ///     0,
    ///     16,
    ///     8,
    ///     64,
    ///     PixelFormat::Bgra8,
    ///     1_000,
    ///     pixels,
    ///     vec![DirtyRect {
    ///         x: 0,
    ///         y: 0,
    ///         width: 16,
    ///         height: 8,
    ///     }],
    /// )?;
    /// assert!(frame.is_valid());
    /// # Ok(())
    /// # }
    /// ```
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        display_id: u32,
        width: u32,
        height: u32,
        stride: u32,
        format: PixelFormat,
        timestamp_us: u64,
        data: impl Into<Arc<[u8]>>,
        dirty_rects: Vec<DirtyRect>,
    ) -> Result<Self, CaptureError> {
        let frame = Self {
            display_id,
            width,
            height,
            stride,
            format,
            timestamp_us,
            data: data.into(),
            dirty_rects,
        };
        frame.validate()?;
        Ok(frame)
    }

    /// Validates dimensions, stride alignment, buffer size, and dirty rectangle bounds.
    pub fn validate(&self) -> Result<(), CaptureError> {
        if self.width == 0 || self.height == 0 {
            return Err(CaptureError::InvalidFrame(format!(
                "frame dimensions must be non-zero, got {}x{}",
                self.width, self.height
            )));
        }
        let min_stride = self.format.min_stride(self.width).ok_or_else(|| {
            CaptureError::InvalidFrame(format!(
                "width {} overflows row stride for {:?}",
                self.width, self.format
            ))
        })?;
        if self.stride < min_stride {
            return Err(CaptureError::InvalidFrame(format!(
                "stride {} is smaller than minimum {} for width {} ({:?})",
                self.stride, min_stride, self.width, self.format
            )));
        }
        let min_len = self
            .format
            .expected_buffer_len(self.width, self.height, self.stride)
            .ok_or_else(|| {
                CaptureError::InvalidFrame(format!(
                    "buffer length overflow for {}x{} stride {} ({:?})",
                    self.width, self.height, self.stride, self.format
                ))
            })?;
        if self.data.len() < min_len {
            return Err(CaptureError::InvalidFrame(format!(
                "buffer length {} is smaller than required {} bytes for {}x{} stride {} ({:?})",
                self.data.len(),
                min_len,
                self.width,
                self.height,
                self.stride,
                self.format
            )));
        }
        for (idx, rect) in self.dirty_rects.iter().enumerate() {
            if !rect.is_within_bounds(self.width, self.height) {
                return Err(CaptureError::InvalidFrame(format!(
                    "dirty_rects[{idx}] ({rect:?}) exceeds frame bounds {}x{}",
                    self.width, self.height
                )));
            }
        }
        Ok(())
    }

    /// Returns `true` if buffer length, stride alignment, and dirty rectangle bounds are valid.
    pub fn is_valid(&self) -> bool {
        self.validate().is_ok()
    }
}

/// Errors produced by a [`CaptureBackend`] implementation or frame validation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CaptureError {
    /// OS denied screen recording or capture permission.
    #[error("screen capture permission denied")]
    PermissionDenied,
    /// Active desktop context changed (for example, to an elevated secure desktop).
    #[error("active desktop context switched; capturer must reattach")]
    DesktopSwitched,
    /// Target display was disconnected or is not known to the backend.
    #[error("target display is no longer available")]
    DisplayLost,
    /// Constructed or captured frame failed geometric, stride, or buffer validation.
    #[error("invalid video frame: {0}")]
    InvalidFrame(String),
    /// Display list or display descriptor failed validation.
    #[error("invalid display configuration: {0}")]
    InvalidDisplay(String),
    /// Catch-all backend-specific failure.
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
    /// Creates a synthetic capturer exposing the provided displays and pixel format
    /// without upfront validation.
    ///
    /// Prefer [`Self::try_new`] when constructing a capturer from untrusted or
    /// user-supplied display descriptors.
    pub fn new(displays: Vec<DisplayDescriptor>, format: PixelFormat) -> Self {
        Self {
            displays,
            format,
            frame_counter: AtomicU64::new(0),
            permission_denied: AtomicBool::new(false),
            pending_desktop_switch: AtomicBool::new(false),
        }
    }

    /// Validates `displays` (non-empty, unique display IDs, and valid geometry/scale
    /// via [`DisplayDescriptor::validate`]) before creating a [`SyntheticCapturer`].
    ///
    /// # Examples
    ///
    /// ```
    /// use telepane_capture::{CaptureError, PixelFormat, SyntheticCapturer};
    /// use telepane_proto::DisplayDescriptor;
    ///
    /// let empty = SyntheticCapturer::try_new(Vec::new(), PixelFormat::Bgra8);
    /// assert!(matches!(empty, Err(CaptureError::InvalidDisplay(_))));
    ///
    /// let ok = SyntheticCapturer::try_new(
    ///     vec![DisplayDescriptor {
    ///         id: 0,
    ///         width: 1280,
    ///         height: 720,
    ///         scale_factor: 1.0,
    ///         is_primary: true,
    ///     }],
    ///     PixelFormat::I420,
    /// );
    /// assert!(ok.is_ok());
    /// ```
    pub fn try_new(
        displays: Vec<DisplayDescriptor>,
        format: PixelFormat,
    ) -> Result<Self, CaptureError> {
        if displays.is_empty() {
            return Err(CaptureError::InvalidDisplay(
                "capturer requires at least one display".into(),
            ));
        }
        let mut seen = BTreeSet::new();
        for display in &displays {
            display
                .validate()
                .map_err(|err| CaptureError::InvalidDisplay(err.to_string()))?;
            if !seen.insert(display.id) {
                return Err(CaptureError::InvalidDisplay(format!(
                    "duplicate display id {}",
                    display.id
                )));
            }
        }
        Ok(Self::new(displays, format))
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

        if display.width == 0 || display.height == 0 {
            return Err(CaptureError::InvalidFrame(format!(
                "display {display_id} has zero dimensions {}x{}",
                display.width, display.height
            )));
        }

        let stride = self
            .format
            .min_stride(display.width)
            .ok_or_else(|| CaptureError::InvalidFrame("width overflow".into()))?;
        let buffer_len = self
            .format
            .expected_buffer_len(display.width, display.height, stride)
            .ok_or_else(|| CaptureError::InvalidFrame("buffer overflow".into()))?;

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

        VideoFrame::new(
            display_id,
            display.width,
            display.height,
            stride,
            self.format,
            frame_idx.saturating_mul(16_666),
            pixels,
            vec![dirty],
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn sample_display(id: u32, width: u32, height: u32) -> DisplayDescriptor {
        DisplayDescriptor {
            id,
            width,
            height,
            scale_factor: 1.0,
            is_primary: id == 0,
        }
    }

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
    fn video_frame_new_validates_dimensions_stride_buffer_and_dirty_rects() {
        // Valid padded BGRA8 frame (stride 80 > min_stride 64).
        let ok = VideoFrame::new(
            0,
            16,
            8,
            80,
            PixelFormat::Bgra8,
            100,
            vec![0_u8; 80 * 8],
            vec![DirtyRect {
                x: 4,
                y: 2,
                width: 12,
                height: 6,
            }],
        );
        assert!(ok.is_ok());

        // Zero width / height rejected.
        let zero_w = VideoFrame::new(0, 0, 8, 64, PixelFormat::Bgra8, 0, vec![0_u8; 512], vec![]);
        assert!(matches!(zero_w, Err(CaptureError::InvalidFrame(_))));

        let zero_h = VideoFrame::new(0, 16, 0, 64, PixelFormat::Bgra8, 0, vec![0_u8; 512], vec![]);
        assert!(matches!(zero_h, Err(CaptureError::InvalidFrame(_))));

        // Stride smaller than minimum rejected.
        let short_stride = VideoFrame::new(
            0,
            16,
            8,
            60,
            PixelFormat::Bgra8,
            0,
            vec![0_u8; 1024],
            vec![],
        );
        assert!(matches!(short_stride, Err(CaptureError::InvalidFrame(_))));

        // Buffer shorter than expected rejected.
        let short_buf = VideoFrame::new(
            0,
            16,
            8,
            64,
            PixelFormat::Bgra8,
            0,
            vec![0_u8; 64 * 8 - 1],
            vec![],
        );
        assert!(matches!(short_buf, Err(CaptureError::InvalidFrame(_))));

        // Out-of-bounds dirty rect rejected.
        let bad_rect = VideoFrame::new(
            0,
            16,
            8,
            64,
            PixelFormat::Bgra8,
            0,
            vec![0_u8; 64 * 8],
            vec![DirtyRect {
                x: 10,
                y: 0,
                width: 7,
                height: 4,
            }],
        );
        assert!(matches!(bad_rect, Err(CaptureError::InvalidFrame(_))));
    }

    #[test]
    fn odd_yuv_dimensions_enforce_safe_chroma_stride_and_buffer_lengths() {
        // NV12 with odd width=5, height=5 needs min_stride=6 to fit 3 interleaved UV pairs.
        assert_eq!(PixelFormat::Nv12.min_stride(5), Some(6));
        assert_eq!(PixelFormat::Nv12.expected_buffer_len(5, 5, 5), None);
        assert_eq!(PixelFormat::Nv12.expected_buffer_len(5, 5, 6), Some(48));

        let nv12_too_narrow =
            VideoFrame::new(0, 5, 5, 5, PixelFormat::Nv12, 0, vec![0_u8; 64], vec![]);
        assert!(matches!(
            nv12_too_narrow,
            Err(CaptureError::InvalidFrame(_))
        ));

        let nv12_ok = VideoFrame::new(
            0,
            5,
            5,
            6,
            PixelFormat::Nv12,
            0,
            vec![0_u8; 48],
            vec![DirtyRect {
                x: 0,
                y: 0,
                width: 5,
                height: 5,
            }],
        );
        assert!(nv12_ok.unwrap().is_valid());

        // I420 with odd width=5, height=5, stride=5 -> Y=25 + U=3*3 + V=3*3 = 43 bytes.
        assert_eq!(PixelFormat::I420.min_stride(5), Some(5));
        assert_eq!(PixelFormat::I420.expected_buffer_len(5, 5, 5), Some(43));

        let i420_short = VideoFrame::new(0, 5, 5, 5, PixelFormat::I420, 0, vec![0_u8; 42], vec![]);
        assert!(matches!(i420_short, Err(CaptureError::InvalidFrame(_))));

        let i420_ok = VideoFrame::new(0, 5, 5, 5, PixelFormat::I420, 0, vec![0_u8; 43], vec![]);
        assert!(i420_ok.unwrap().is_valid());

        // SyntheticCapturer handles odd dimensions across both YUV formats.
        for format in [PixelFormat::Nv12, PixelFormat::I420] {
            let cap = SyntheticCapturer::try_new(vec![sample_display(0, 63, 47)], format).unwrap();
            let frame = cap.capture_frame(0).unwrap();
            assert!(frame.is_valid());
        }
    }

    #[test]
    fn synthetic_capturer_try_new_validates_displays() {
        let empty = SyntheticCapturer::try_new(Vec::new(), PixelFormat::Bgra8);
        assert!(matches!(empty, Err(CaptureError::InvalidDisplay(_))));

        let dup = SyntheticCapturer::try_new(
            vec![sample_display(1, 800, 600), sample_display(1, 1024, 768)],
            PixelFormat::Bgra8,
        );
        assert!(matches!(dup, Err(CaptureError::InvalidDisplay(_))));

        let bad_dims =
            SyntheticCapturer::try_new(vec![sample_display(0, 0, 1080)], PixelFormat::Bgra8);
        assert!(matches!(bad_dims, Err(CaptureError::InvalidDisplay(_))));

        let bad_scale = SyntheticCapturer::try_new(
            vec![DisplayDescriptor {
                scale_factor: f32::NAN,
                ..sample_display(0, 1920, 1080)
            }],
            PixelFormat::Bgra8,
        );
        assert!(matches!(bad_scale, Err(CaptureError::InvalidDisplay(_))));

        let valid = SyntheticCapturer::try_new(
            vec![sample_display(0, 1920, 1080), sample_display(1, 1280, 720)],
            PixelFormat::Bgra8,
        )
        .unwrap();
        assert_eq!(valid.displays().unwrap().len(), 2);
        assert!(valid.capture_frame(1).unwrap().is_valid());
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
