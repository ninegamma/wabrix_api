//! Raw layouts exchanged through the shared Wasm mailbox.
//!
//! This module contains data layout only. Pointer arithmetic, packet parsing,
//! and other behavior remain in `wpdu_impl`, `packet`, and `mailbox_api`.

use crate::headers::HeaderKind;

/// Maximum number of packet descriptors in one mailbox batch.
pub const MAX_BATCH_SIZE: usize = 768;

/// Number of headers represented by [`HeaderStack`].
pub const MAX_HEADERS: usize = 5;

/// Byte capacity of the per-packet metadata cache payload.
pub const METADATA_CACHE_PAYLOAD_SIZE: usize = 18;

/// Location of one packed field in the per-packet metadata cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetadataFieldBinding {
    /// Byte offset in the metadata cache payload.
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
/// The payload has a fixed 18-byte capacity. `valid_mask` identifies which
/// configured metadata fields have been populated; field-to-bit assignments
/// are supplied by the pipeline configuration. Field bytes are packed in
/// pipeline declaration order without padding and use little-endian encoding.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct PduMetadataCache {
    /// One validity bit per configured metadata field.
    pub valid_mask: u16,
    /// Packed field values, laid out according to the pipeline configuration.
    pub payload: [u8; METADATA_CACHE_PAYLOAD_SIZE],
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

/// The 20-byte generic metadata cache stored in `PduCore`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct PduMetadata {
    /// 16-bit validity mask followed by 18 payload bytes.
    pub cache: PduMetadataCache,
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
    pub(crate) umem_group_id: u8,
    /// Base-2 logarithm of the frame size.
    pub frame_size_log2: u8,
    /// Worker that owns this frame.
    pub(crate) worker_id: u8,
    /// Host/plugin timer classification, independent of the metadata cache.
    pub(crate) timer_kind: u8,
    /// Generic metadata cache.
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
const _: () = assert!(core::mem::size_of::<PduMetadataCache>() == 20);
const _: () = assert!(core::mem::size_of::<PduMetadata>() == 20);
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
    assert!(core::mem::offset_of!(PduCore, frame_size_log2) == 33);
    assert!(core::mem::offset_of!(PduCore, worker_id) == 34);
    assert!(core::mem::offset_of!(PduCore, timer_kind) == 35);
    assert!(core::mem::offset_of!(PduCore, metadata) == 36);
    assert!(core::mem::offset_of!(PduMetadataCache, valid_mask) == 0);
    assert!(core::mem::offset_of!(PduMetadataCache, payload) == 2);
    assert!(core::mem::offset_of!(PduMetadata, cache) == 0);
    assert!(core::mem::offset_of!(SharedPdu, w) == 0);
    assert!(core::mem::offset_of!(SharedPdu, _do_not_touch_padding) == 56);
    assert!(core::mem::offset_of!(BatchMetadata, pdus) == 0);
    assert!(
        core::mem::offset_of!(BatchMetadata, actions)
            == MAX_BATCH_SIZE * core::mem::size_of::<SharedPdu>()
    );
};
