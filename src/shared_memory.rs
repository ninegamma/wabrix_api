//! Raw layouts exchanged through the shared Wasm mailbox.
//!
//! This module contains data layout only. Pointer arithmetic, packet parsing,
//! and other behavior remain in `wpdu_impl`, `packet`, and `mailbox_api`.

use crate::headers::HeaderKind;

/// Maximum number of packet descriptors in one mailbox batch.
pub const MAX_BATCH_SIZE: usize = 768;

/// Number of headers represented by [`HeaderStack`].
pub const MAX_HEADERS: usize = 5;

/// Location of one packed field in the per-packet metadata cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetadataFieldBinding {
    /// Byte offset in the 16-byte metadata payload.
    pub byte_offset: u8,
    /// Bit position in the 16-bit validity mask.
    pub validity_bit: u8,
}

/// Parsed-header metadata stored at the start of every packet descriptor.
#[repr(C)]
#[derive(Clone, Debug)]
pub struct HeaderStack {
    /// Offsets relative to the start of the packet data.
    pub offsets: [u16; MAX_HEADERS],
    /// Header kinds corresponding to `offsets`.
    pub kinds: [HeaderKind; MAX_HEADERS],
    /// Number of valid entries in the arrays above.
    pub hc: u8,
}

/// Generic packet metadata cached directly in [`PduCore`].
///
/// The payload has a fixed 16-byte capacity. `valid_mask` identifies which
/// configured metadata fields have been populated; field-to-bit assignments
/// are supplied by the pipeline configuration. Field bytes are packed in
/// pipeline declaration order without padding and use little-endian encoding.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct PduMetadataCache {
    /// One validity bit per configured metadata field.
    pub valid_mask: u16,
    /// Packed field values, laid out according to the pipeline configuration.
    pub payload: [u8; 16],
}

impl PduMetadataCache {
    #[inline(always)]
    fn is_valid(&self, binding: MetadataFieldBinding) -> bool {
        binding.validity_bit < 16
            && self.valid_mask & (1u16 << binding.validity_bit) != 0
    }

    #[inline(always)]
    fn mark_valid(&mut self, binding: MetadataFieldBinding) -> bool {
        if binding.validity_bit >= 16 {
            return false;
        }
        self.valid_mask |= 1u16 << binding.validity_bit;
        true
    }

    #[inline(always)]
    pub fn get_u8(&self, binding: MetadataFieldBinding) -> Option<u8> {
        if !self.is_valid(binding) {
            return None;
        }
        self.payload.get(binding.byte_offset as usize).copied()
    }

    #[inline(always)]
    pub fn set_u8(&mut self, binding: MetadataFieldBinding, value: u8) -> bool {
        if binding.validity_bit >= 16 {
            return false;
        }
        let Some(byte) = self.payload.get_mut(binding.byte_offset as usize) else {
            return false;
        };
        *byte = value;
        self.mark_valid(binding)
    }

    #[inline(always)]
    pub fn get_u16(&self, binding: MetadataFieldBinding) -> Option<u16> {
        if !self.is_valid(binding) {
            return None;
        }
        let start = binding.byte_offset as usize;
        let bytes: [u8; 2] = self.payload.get(start..start + 2)?.try_into().ok()?;
        Some(u16::from_le_bytes(bytes))
    }

    #[inline(always)]
    pub fn set_u16(&mut self, binding: MetadataFieldBinding, value: u16) -> bool {
        if binding.validity_bit >= 16 {
            return false;
        }
        let start = binding.byte_offset as usize;
        let Some(bytes) = self.payload.get_mut(start..start.saturating_add(2)) else {
            return false;
        };
        bytes.copy_from_slice(&value.to_le_bytes());
        self.mark_valid(binding)
    }

    #[inline(always)]
    pub fn get_u32(&self, binding: MetadataFieldBinding) -> Option<u32> {
        if !self.is_valid(binding) {
            return None;
        }
        let start = binding.byte_offset as usize;
        let bytes: [u8; 4] = self.payload.get(start..start + 4)?.try_into().ok()?;
        Some(u32::from_le_bytes(bytes))
    }

    #[inline(always)]
    pub fn set_u32(&mut self, binding: MetadataFieldBinding, value: u32) -> bool {
        if binding.validity_bit >= 16 {
            return false;
        }
        let start = binding.byte_offset as usize;
        let Some(bytes) = self.payload.get_mut(start..start.saturating_add(4)) else {
            return false;
        };
        bytes.copy_from_slice(&value.to_le_bytes());
        self.mark_valid(binding)
    }

    #[inline(always)]
    pub fn get_u64(&self, binding: MetadataFieldBinding) -> Option<u64> {
        if !self.is_valid(binding) {
            return None;
        }
        let start = binding.byte_offset as usize;
        let bytes: [u8; 8] = self.payload.get(start..start + 8)?.try_into().ok()?;
        Some(u64::from_le_bytes(bytes))
    }

    #[inline(always)]
    pub fn set_u64(&mut self, binding: MetadataFieldBinding, value: u64) -> bool {
        if binding.validity_bit >= 16 {
            return false;
        }
        let start = binding.byte_offset as usize;
        let Some(bytes) = self.payload.get_mut(start..start.saturating_add(8)) else {
            return false;
        };
        bytes.copy_from_slice(&value.to_le_bytes());
        self.mark_valid(binding)
    }
}

/// The 18-byte metadata region, with a temporary view for existing SDK users.
///
/// The legacy view preserves timer-kind and timestamp accessors while the host
/// migrates those values. The views overlap: cache writes can change legacy
/// flags, timer kind, or timestamps when they use the same bytes.
#[repr(C)]
#[derive(Clone, Copy)]
pub union PduMetadata {
    /// Generic metadata cache: 16-bit validity mask followed by 16 payload bytes.
    pub cache: PduMetadataCache,
    pub(crate) legacy: LegacyPduMetadata,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct LegacyPduMetadata {
    _flags: u8,
    timer_kind: u8,
    rx_timestamp: [u8; 8],
    timestamp: [u8; 8],
}

impl Default for PduMetadata {
    fn default() -> Self {
        Self {
            legacy: LegacyPduMetadata::default(),
        }
    }
}

impl PduMetadata {
    #[inline(always)]
    pub(crate) fn legacy_timer_kind(&self) -> u8 {
        // SAFETY: The legacy member contains only byte-aligned integer fields,
        // and every possible byte value is valid for those fields.
        unsafe { self.legacy.timer_kind }
    }

    #[inline(always)]
    pub(crate) fn set_legacy_timer_kind(&mut self, kind: u8) {
        self.legacy.timer_kind = kind;
    }

    #[inline(always)]
    pub(crate) fn legacy_rx_timestamp(&self) -> u64 {
        // SAFETY: The legacy member contains byte arrays, for which every bit
        // pattern is valid; conversion does not impose alignment requirements.
        u64::from_ne_bytes(unsafe { self.legacy.rx_timestamp })
    }

    #[inline(always)]
    pub(crate) fn set_legacy_rx_timestamp(&mut self, timestamp: u64) {
        self.legacy.rx_timestamp = timestamp.to_ne_bytes();
    }

    #[inline(always)]
    pub(crate) fn legacy_timestamp(&self) -> u64 {
        // SAFETY: The legacy member contains byte arrays, for which every bit
        // pattern is valid; conversion does not impose alignment requirements.
        u64::from_ne_bytes(unsafe { self.legacy.timestamp })
    }

    #[inline(always)]
    pub(crate) fn set_legacy_timestamp(&mut self, timestamp: u64) {
        self.legacy.timestamp = timestamp.to_ne_bytes();
    }
}

impl core::fmt::Debug for PduMetadata {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SAFETY: Every byte pattern in PduMetadataCache is valid for its u16
        // and u8 fields, regardless of which union view was most recently used.
        let cache = unsafe { self.cache };
        formatter
            .debug_struct("PduMetadata")
            .field("cache", &cache)
            .finish()
    }
}

/// The 56-byte portable packet descriptor exchanged between host and guest.
#[repr(C)]
#[derive(Clone, Debug)]
pub struct PduCore {
    /// Parsed header metadata.
    pub header_stack: HeaderStack,
    /// UMEM-relative packet-data offset.
    pub desc_addr: u64,
    /// Packet-data length.
    pub desc_len: u32,
    /// AF_XDP descriptor options.
    pub desc_options: u32,
    /// UMEM group containing the frame described by `desc_addr`.
    pub(crate) umem_group_id: u32,
    /// Base-2 logarithm of the frame size.
    pub frame_size_log2: u8,
    /// Worker that owns this frame.
    pub(crate) worker_id: u8,
    /// Metadata cache and transitional legacy metadata view.
    pub metadata: PduMetadata,
}

/// A 64-byte mailbox descriptor slot.
#[repr(C, align(64))]
pub struct SharedPdu {
    /// Portable packet state visible to the guest.
    pub w: PduCore,
    /// Opaque host-only state. Guests must never read or modify it.
    _do_not_touch_padding: u64,
}

/// Shared metadata mailbox for one Wasm instance.
#[repr(C)]
pub struct BatchMetadata {
    /// Packet descriptors written by the host and updated by the guest.
    pub pdus: [SharedPdu; MAX_BATCH_SIZE],
    /// Routing actions written by the guest.
    pub actions: [u32; MAX_BATCH_SIZE],
}

/// Explicit ABI names for consumers that do not use the historical Rust names.
pub type SharedMailbox = BatchMetadata;

const _: () = assert!(core::mem::size_of::<HeaderStack>() == 16);
const _: () = assert!(core::mem::size_of::<PduMetadataCache>() == 18);
const _: () = assert!(core::mem::size_of::<LegacyPduMetadata>() == 18);
const _: () = assert!(core::mem::size_of::<PduMetadata>() == 18);
const _: () = assert!(core::mem::size_of::<PduCore>() == 56);
const _: () = assert!(core::mem::size_of::<SharedPdu>() == 64);
const _: () = assert!(core::mem::align_of::<SharedPdu>() == 64);
const _: () = assert!(
    core::mem::size_of::<BatchMetadata>()
        == MAX_BATCH_SIZE * core::mem::size_of::<SharedPdu>()
            + MAX_BATCH_SIZE * core::mem::size_of::<u32>()
);

const _: () = {
    assert!(core::mem::offset_of!(HeaderStack, offsets) == 0);
    assert!(core::mem::offset_of!(HeaderStack, kinds) == 10);
    assert!(core::mem::offset_of!(HeaderStack, hc) == 15);
    assert!(core::mem::offset_of!(PduCore, header_stack) == 0);
    assert!(core::mem::offset_of!(PduCore, desc_addr) == 16);
    assert!(core::mem::offset_of!(PduCore, desc_len) == 24);
    assert!(core::mem::offset_of!(PduCore, desc_options) == 28);
    assert!(core::mem::offset_of!(PduCore, umem_group_id) == 32);
    assert!(core::mem::offset_of!(PduCore, frame_size_log2) == 36);
    assert!(core::mem::offset_of!(PduCore, worker_id) == 37);
    assert!(core::mem::offset_of!(PduCore, metadata) == 38);
    assert!(core::mem::offset_of!(PduMetadataCache, valid_mask) == 0);
    assert!(core::mem::offset_of!(PduMetadataCache, payload) == 2);
    assert!(core::mem::offset_of!(LegacyPduMetadata, timer_kind) == 1);
    assert!(core::mem::offset_of!(LegacyPduMetadata, rx_timestamp) == 2);
    assert!(core::mem::offset_of!(LegacyPduMetadata, timestamp) == 10);
    assert!(core::mem::offset_of!(SharedPdu, w) == 0);
    assert!(core::mem::offset_of!(SharedPdu, _do_not_touch_padding) == 56);
    assert!(core::mem::offset_of!(BatchMetadata, pdus) == 0);
    assert!(
        core::mem::offset_of!(BatchMetadata, actions)
            == MAX_BATCH_SIZE * core::mem::size_of::<SharedPdu>()
    );
};
