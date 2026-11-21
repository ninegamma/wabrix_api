//! Raw layouts exchanged through the shared Wasm mailbox.
//!
//! This module contains data layout only. Pointer arithmetic, packet parsing,
//! and other behavior remain in `wpdu_impl`, `packet`, and `mailbox_api`.

use crate::headers::HeaderKind;
use crate::metadata::{
    METADATA_CACHE_PAYLOAD_OFFSET_IN_PDU_CORE, METADATA_CACHE_PAYLOAD_SIZE,
};

/// Maximum number of packet descriptors in one mailbox batch.
pub const MAX_BATCH_SIZE: usize = 768;

/// Number of headers represented by [`HeaderStack`].
pub const MAX_HEADERS: usize = 5;

/// Version of the shared-memory descriptor layout.
pub const SHARED_MEMORY_ABI_VERSION: usize = 3;

/// Parsed-header metadata stored at the start of every packet descriptor.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct HeaderStack {
    /// Offsets relative to the start of the packet data.
    pub offsets: [u16; MAX_HEADERS],
    /// Header kinds corresponding to `offsets`.
    pub kinds: [HeaderKind; MAX_HEADERS],
    /// Number of valid entries in the arrays above.
    pub hc: u8,
}

/// The 56-byte portable packet descriptor exchanged between host and guest.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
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
    /// Configurable packet metadata payload, laid out by the pipeline config.
    pub metadata: [u8; METADATA_CACHE_PAYLOAD_SIZE],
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
#[derive(Debug)]
#[repr(C, align(64))]
pub struct SharedPdu {
    /// Portable packet state visible to the guest.
    pub w: PduCore,
    /// Opaque host-only state. Guests must never read or modify it.
    _do_not_touch_padding: u64,
}

/// Shared metadata mailbox for one Wasm instance.
#[repr(C, align(64))]
pub struct BatchMetadata {
    /// Packet descriptors written by the host and updated by the guest.
    pub pdus: [SharedPdu; MAX_BATCH_SIZE],
    /// Routing actions written by the guest.
    pub actions: [u32; MAX_BATCH_SIZE],
}

/// Explicit ABI names for consumers that do not use the historical Rust names.
pub type SharedMailbox = BatchMetadata;

const _: () = assert!(core::mem::size_of::<HeaderStack>() == 16);
const _: () = assert!(core::mem::size_of::<[u8; METADATA_CACHE_PAYLOAD_SIZE]>() == 20);
const _: () = assert!(core::mem::size_of::<PduCore>() == 56);
const _: () = assert!(core::mem::align_of::<PduCore>() >= 8);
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
    assert!(METADATA_CACHE_PAYLOAD_OFFSET_IN_PDU_CORE == core::mem::offset_of!(PduCore, metadata));
    assert!((METADATA_CACHE_PAYLOAD_OFFSET_IN_PDU_CORE + 4) % 8 == 0);
    assert!((METADATA_CACHE_PAYLOAD_OFFSET_IN_PDU_CORE + 12) % 8 == 0);
    assert!(core::mem::offset_of!(SharedPdu, w) == 0);
    assert!(core::mem::offset_of!(SharedPdu, _do_not_touch_padding) == 56);
    assert!(core::mem::offset_of!(BatchMetadata, pdus) == 0);
    assert!(
        core::mem::offset_of!(BatchMetadata, actions)
            == MAX_BATCH_SIZE * core::mem::size_of::<SharedPdu>()
    );
};
