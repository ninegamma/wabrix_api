//! Bindings and offsets for configured packet metadata.

/// Byte capacity of the per-packet metadata payload.
pub const METADATA_CACHE_PAYLOAD_SIZE: usize = 20;

/// Byte offset of the metadata payload from the start of `PduCore`.
///
/// This offset is part of the alignment contract used when assigning typed
/// metadata bindings. `SharedPdu` begins at a 64-byte-aligned address, and
/// `PduCore` begins at the start of each `SharedPdu`.
pub const METADATA_CACHE_PAYLOAD_OFFSET_IN_PDU_CORE: usize = 36;

/// A metadata payload offset validated for a specific field width.
///
/// The inner value is private so the only safe way to construct an offset is
/// through `TryFrom`, which checks both payload bounds and the alignment
/// contract relative to the packet descriptor.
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
    pub(crate) const fn index(self) -> usize {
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

/// A typed metadata field binding containing its validated payload offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetadataBinding<const WIDTH: usize> {
    /// Width-validated byte offset in the metadata cache payload.
    pub byte_offset: MetadataOffset<WIDTH>,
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
}
