//! Raw layouts exchanged through the shared Wasm mailbox.
//!
//! This module contains data layout only. Pointer arithmetic, packet parsing,
//! and other behavior remain in `wpdu_impl`, `packet`, and `mailbox_api`.

use crate::headers::HeaderKind;
use zerocopy::FromBytes;

/// Maximum number of packet descriptors in one mailbox batch.
pub const MAX_BATCH_SIZE: usize = 768;

/// Number of headers represented by [`HeaderStack`].
pub const MAX_HEADERS: usize = 5;

/// Byte capacity of the per-packet metadata cache payload.
pub const METADATA_CACHE_PAYLOAD_SIZE: usize = 18;

/// Byte offset of the metadata payload from the start of `PduCore`.
///
/// This offset is part of the alignment contract used when assigning typed
/// metadata bindings. `SharedPdu` begins at a 64-byte-aligned address, and
/// `PduCore` begins at the start of each `SharedPdu`.
pub const METADATA_CACHE_PAYLOAD_OFFSET_IN_PDU_CORE: usize = 38;

/// A bit position in the 16-bit metadata validity mask.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValidityBit {
    B0 = 0,
    B1 = 1,
    B2 = 2,
    B3 = 3,
    B4 = 4,
    B5 = 5,
    B6 = 6,
    B7 = 7,
    B8 = 8,
    B9 = 9,
    B10 = 10,
    B11 = 11,
    B12 = 12,
    B13 = 13,
    B14 = 14,
    B15 = 15,
}

impl ValidityBit {
    /// Returns this bit's index in the 16-bit validity mask.
    #[inline(always)]
    pub const fn index(self) -> u8 {
        self as u8
    }

    #[inline(always)]
    const fn mask(self) -> u16 {
        1u16 << (self as u32)
    }
}

impl TryFrom<u8> for ValidityBit {
    type Error = u8;

    fn try_from(index: u8) -> Result<Self, Self::Error> {
        match index {
            0 => Ok(Self::B0),
            1 => Ok(Self::B1),
            2 => Ok(Self::B2),
            3 => Ok(Self::B3),
            4 => Ok(Self::B4),
            5 => Ok(Self::B5),
            6 => Ok(Self::B6),
            7 => Ok(Self::B7),
            8 => Ok(Self::B8),
            9 => Ok(Self::B9),
            10 => Ok(Self::B10),
            11 => Ok(Self::B11),
            12 => Ok(Self::B12),
            13 => Ok(Self::B13),
            14 => Ok(Self::B14),
            15 => Ok(Self::B15),
            other => Err(other),
        }
    }
}

/// A metadata payload offset validated for a specific field width.
///
/// The inner value is private so the only safe way to construct an offset is
/// through `TryFrom`, which checks both payload bounds and the alignment
/// contract relative to `PduCore`.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetadataOffset<const WIDTH: usize>(u8);

impl<const WIDTH: usize> MetadataOffset<WIDTH> {
    /// Returns the byte position in the metadata payload.
    #[inline(always)]
    pub const fn byte_offset(self) -> u8 {
        self.0
    }

    #[inline(always)]
    const fn index(self) -> usize {
        self.0 as usize
    }
}

impl<const WIDTH: usize> TryFrom<u8> for MetadataOffset<WIDTH> {
    type Error = u8;

    fn try_from(byte_offset: u8) -> Result<Self, Self::Error> {
        let aligned_width = matches!(WIDTH, 1 | 2 | 4 | 8)
            && (METADATA_CACHE_PAYLOAD_OFFSET_IN_PDU_CORE + byte_offset as usize) % WIDTH == 0;
        let fits = (byte_offset as usize)
            .checked_add(WIDTH)
            .is_some_and(|end| end <= METADATA_CACHE_PAYLOAD_SIZE);
        if aligned_width && fits {
            Ok(Self(byte_offset))
        } else {
            Err(byte_offset)
        }
    }
}

/// Metadata offset type for a `u8` field.
pub type MetadataOffsetU8 = MetadataOffset<1>;
/// Metadata offset type for a `u16` field.
pub type MetadataOffsetU16 = MetadataOffset<2>;
/// Metadata offset type for a `u32` field.
pub type MetadataOffsetU32 = MetadataOffset<4>;
/// Metadata offset type for a `u64` field.
pub type MetadataOffsetU64 = MetadataOffset<8>;

/// A typed metadata field binding containing its payload offset and validity bit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetadataBinding<const WIDTH: usize> {
    /// Width-validated byte offset in the metadata cache payload.
    pub byte_offset: MetadataOffset<WIDTH>,
    /// Validated bit position in the 16-bit validity mask, always from 0 to 15.
    pub validity_bit: ValidityBit,
}

/// Binding type for a `u8` metadata field.
pub type MetadataU8Binding = MetadataBinding<1>;
/// Binding type for a `u16` metadata field.
pub type MetadataU16Binding = MetadataBinding<2>;
/// Binding type for a `u32` metadata field.
pub type MetadataU32Binding = MetadataBinding<4>;
/// Binding type for a `u64` metadata field.
pub type MetadataU64Binding = MetadataBinding<8>;

/// Width-tagged binding used while collecting and assigning configured fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetadataFieldBinding {
    U8(MetadataU8Binding),
    U16(MetadataU16Binding),
    U32(MetadataU32Binding),
    U64(MetadataU64Binding),
}

impl MetadataFieldBinding {
    /// Returns the payload offset independent of the field width.
    #[inline(always)]
    pub const fn byte_offset(self) -> u8 {
        match self {
            Self::U8(binding) => binding.byte_offset.byte_offset(),
            Self::U16(binding) => binding.byte_offset.byte_offset(),
            Self::U32(binding) => binding.byte_offset.byte_offset(),
            Self::U64(binding) => binding.byte_offset.byte_offset(),
        }
    }

    /// Returns the validity bit independent of the field width.
    #[inline(always)]
    pub const fn validity_bit(self) -> ValidityBit {
        match self {
            Self::U8(binding) => binding.validity_bit,
            Self::U16(binding) => binding.validity_bit,
            Self::U32(binding) => binding.validity_bit,
            Self::U64(binding) => binding.validity_bit,
        }
    }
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
/// are supplied by the pipeline configuration. Multi-byte field offsets are
/// aligned against the payload's address within `PduCore`; field bytes use
/// little-endian encoding.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct GenericMetadata {
    /// One validity bit per configured metadata field.
    pub valid_mask: u16,
    /// Packed field values laid out according to the pipeline configuration.
    pub payload: [u8; METADATA_CACHE_PAYLOAD_SIZE],
}

impl GenericMetadata {
    /// Returns the metadata payload bytes.
    #[inline(always)]
    pub fn payload_bytes(&self) -> &[u8; METADATA_CACHE_PAYLOAD_SIZE] {
        &self.payload
    }

    #[inline(always)]
    fn payload_bytes_mut(&mut self) -> &mut [u8; METADATA_CACHE_PAYLOAD_SIZE] {
        &mut self.payload
    }

    #[inline(always)]
    fn payload_field<const WIDTH: usize>(
        &self,
        offset: MetadataOffset<WIDTH>,
    ) -> &[u8; WIDTH] {
        // SAFETY: `MetadataOffset<WIDTH>` can only be constructed by its
        // checked `TryFrom<u8>` implementation. That constructor guarantees
        // that this exact-width range is within the 18-byte payload. The
        // resulting byte array has alignment one.
        unsafe {
            &*self
                .payload_bytes()
                .as_ptr()
                .add(offset.index())
                .cast::<[u8; WIDTH]>()
        }
    }

    #[inline(always)]
    fn payload_field_mut<const WIDTH: usize>(
        &mut self,
        offset: MetadataOffset<WIDTH>,
    ) -> &mut [u8; WIDTH] {
        // SAFETY: `MetadataOffset<WIDTH>` can only be constructed by its
        // checked `TryFrom<u8>` implementation. That constructor guarantees
        // that this exact-width range is within the 18-byte payload. The
        // mutable borrow guarantees exclusive access to the returned bytes.
        unsafe {
            &mut *self
                .payload_bytes_mut()
                .as_mut_ptr()
                .add(offset.index())
                .cast::<[u8; WIDTH]>()
        }
    }

    #[inline(always)]
    fn is_valid(&self, validity_bit: ValidityBit) -> bool {
        self.valid_mask & validity_bit.mask() != 0
    }

    #[inline(always)]
    fn mark_valid(&mut self, validity_bit: ValidityBit) {
        self.valid_mask |= validity_bit.mask();
    }

    #[inline(always)]
    pub fn get_u8(&self, binding: MetadataU8Binding) -> Option<u8> {
        if !self.is_valid(binding.validity_bit) {
            return None;
        }
        Some(self.payload_field(binding.byte_offset)[0])
    }

    #[inline(always)]
    pub fn set_u8(&mut self, binding: MetadataU8Binding, value: u8) -> bool {
        self.payload_field_mut(binding.byte_offset)[0] = value;
        self.mark_valid(binding.validity_bit);
        true
    }

    #[inline(always)]
    pub fn get_u16(&self, binding: MetadataU16Binding) -> Option<u16> {
        if !self.is_valid(binding.validity_bit) {
            return None;
        }
        let bytes = self.payload_field(binding.byte_offset);
        Some(match u16::ref_from_bytes(bytes) {
            Ok(value) => u16::from_le(*value),
            Err(_) => u16::from_le_bytes(*bytes),
        })
    }

    #[inline(always)]
    pub fn set_u16(&mut self, binding: MetadataU16Binding, value: u16) -> bool {
        let bytes = self.payload_field_mut(binding.byte_offset);
        bytes.copy_from_slice(&value.to_le_bytes());
        self.mark_valid(binding.validity_bit);
        true
    }

    #[inline(always)]
    pub fn get_u32(&self, binding: MetadataU32Binding) -> Option<u32> {
        if !self.is_valid(binding.validity_bit) {
            return None;
        }
        let bytes = self.payload_field(binding.byte_offset);
        Some(match u32::ref_from_bytes(bytes) {
            Ok(value) => u32::from_le(*value),
            Err(_) => u32::from_le_bytes(*bytes),
        })
    }

    #[inline(always)]
    pub fn set_u32(&mut self, binding: MetadataU32Binding, value: u32) -> bool {
        let bytes = self.payload_field_mut(binding.byte_offset);
        bytes.copy_from_slice(&value.to_le_bytes());
        self.mark_valid(binding.validity_bit);
        true
    }

    #[inline(always)]
    pub fn get_u64(&self, binding: MetadataU64Binding) -> Option<u64> {
        if !self.is_valid(binding.validity_bit) {
            return None;
        }
        let bytes = self.payload_field(binding.byte_offset);
        Some(match u64::ref_from_bytes(bytes) {
            Ok(value) => u64::from_le(*value),
            Err(_) => u64::from_le_bytes(*bytes),
        })
    }

    #[inline(always)]
    pub fn set_u64(&mut self, binding: MetadataU64Binding, value: u64) -> bool {
        let bytes = self.payload_field_mut(binding.byte_offset);
        bytes.copy_from_slice(&value.to_le_bytes());
        self.mark_valid(binding.validity_bit);
        true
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
    /// Packed field: [timer_kind (8) | worker_id (8) | frame_size_log2 (8) | umem_group_id (8)].
    /// Handled as a structured u32 for performance reasons, see also PduPackedMetadata
    pub packed_metadata: u32,
    /// Generic metadata cache.
    pub metadata: GenericMetadata,
}

/// Decoded view of the four bytes stored in [`PduCore::packed_metadata`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PduPackedMetadata {
    /// UMEM group containing the frame described by `desc_addr`.
    pub umem_group_id: u8,
    /// Base-2 logarithm of the frame size.
    pub frame_size_log2: u8,
    /// Worker that owns this frame.
    pub worker_id: u8,
    /// Host/plugin timer classification.
    pub timer_kind: u8,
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
const _: () = assert!(core::mem::size_of::<ValidityBit>() == 1);
const _: () = assert!(core::mem::size_of::<GenericMetadata>() == 20);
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
    assert!(core::mem::offset_of!(PduCore, packed_metadata) == 32);
    assert!(core::mem::offset_of!(PduCore, metadata) == 36);
    assert!(core::mem::offset_of!(GenericMetadata, valid_mask) == 0);
    assert!(core::mem::offset_of!(GenericMetadata, payload) == 2);
    assert!(
        METADATA_CACHE_PAYLOAD_OFFSET_IN_PDU_CORE
            == core::mem::offset_of!(PduCore, metadata)
                + core::mem::offset_of!(GenericMetadata, payload)
    );
    assert!((METADATA_CACHE_PAYLOAD_OFFSET_IN_PDU_CORE + 2) % 8 == 0);
    assert!((METADATA_CACHE_PAYLOAD_OFFSET_IN_PDU_CORE + 10) % 8 == 0);
    assert!(core::mem::offset_of!(SharedPdu, w) == 0);
    assert!(core::mem::offset_of!(SharedPdu, _do_not_touch_padding) == 56);
    assert!(core::mem::offset_of!(BatchMetadata, pdus) == 0);
    assert!(
        core::mem::offset_of!(BatchMetadata, actions)
            == MAX_BATCH_SIZE * core::mem::size_of::<SharedPdu>()
    );
};
