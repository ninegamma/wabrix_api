//! Guest-local behavior for the shared-memory packet layouts.


use crate::metadata::{
    MetadataOffset, MetadataU16Binding, MetadataU32Binding, MetadataU64Binding, MetadataU8Binding,
    METADATA_CACHE_PAYLOAD_SIZE,
};
use crate::shared_memory::{HeaderStack, PduCore, PduPackedMetadata, SharedPdu};
use core::ptr;
use zerocopy::FromBytes;
use network_types::arp::ArpHdr;
use network_types::eth::EthHdr;
use network_types::icmp::{Icmpv4Hdr, Icmpv6Hdr};
use network_types::ip::{Ipv4Hdr, Ipv6Hdr};
use network_types::tcp::TcpHdr;
use network_types::udp::UdpHdr;
use crate::headers::{EndOffset, Header, HeaderKind, ETH_HDR_SIZE};
// Adjust imports as needed

impl PduCore {
    // Keep construction inline across the SDK boundary to avoid per-packet
    // calls and copies through a temporary host descriptor.
    #[inline]
    pub fn new(
        desc_addr: u64,
        desc_len: u32,
        desc_options: u32,
        umem_group_id: u32,
        frame_size_log2: u8,
        worker_id: u8,
    ) -> PduCore {
        let umem_group_id =
            u8::try_from(umem_group_id).expect("UMEM group ID must fit in PduCore's u8 field");
        let packed_metadata = u32::from(umem_group_id)
            | (u32::from(frame_size_log2) << 8)
            | (u32::from(worker_id) << 16);
        PduCore {
            header_stack: HeaderStack::new(),
            desc_addr,
            desc_len,
            desc_options,
            packed_metadata,
            ..Default::default()
        }
    }
}

impl Default for PduCore {
    // `new` uses this initializer; both must be available for cross-crate inlining.
    #[inline]
    fn default() -> Self {
        PduCore {
            header_stack: HeaderStack::new(),
            desc_addr: 0,
            desc_len: 0,
            desc_options: 0,
            packed_metadata: 11u32 << 8, // 2^11 = 2048 (common default frame size)
            metadata: [0; METADATA_CACHE_PAYLOAD_SIZE],
        }
    }
}

impl PduCore {
    /// Helper: Get the frame size in bytes
    #[inline(always)]
    pub(crate) fn frame_size(&self) -> usize {
        1usize << self.frame_size_log2()
    }

    /// Calculates the byte offset of the frame's start relative to the UMEM base.
    /// Returns a byte count (e.g., 0, 2048, 4096), NOT an array index.
    #[inline(always)]
    pub fn local_frame_offset(&self) -> usize {
        (self.desc_addr & !((1u64 << self.frame_size_log2()) - 1)) as usize
    }
    #[inline(always)]
    fn local_frame_idx(&self) -> u32 {
        (self.desc_addr >> self.frame_size_log2()) as u32
    }

    /// Accessors for logic compatibility
    #[inline]
    pub fn data_len(&self) -> u32 {
        self.desc_len
    }

    /// Reads all four values from the packed metadata word in one access.
    #[inline(always)]
    pub fn get_packed_metadata(&self) -> PduPackedMetadata {
        let packed = self.packed_metadata;
        PduPackedMetadata {
            umem_group_id: packed as u8,
            frame_size_log2: (packed >> 8) as u8,
            worker_id: (packed >> 16) as u8,
            timer_kind: (packed >> 24) as u8,
        }
    }

    /// Updates the selected packed values with one read and one write.
    /// `None` preserves the current byte; `Some(0)` explicitly clears it.
    #[inline(always)]
    pub fn set_packed_metadata(
        &mut self,
        umem_group_id: Option<u8>,
        frame_size_log2: Option<u8>,
        worker_id: Option<u8>,
        timer_kind: Option<u8>,
    ) {
        let mut val = self.packed_metadata;
        if let Some(v) = umem_group_id {
            val = (val & !0x0000_00FF) | (v as u32);
        }
        if let Some(v) = frame_size_log2 {
            val = (val & !0x0000_FF00) | ((v as u32) << 8);
        }
        if let Some(v) = worker_id {
            val = (val & !0x00FF_0000) | ((v as u32) << 16);
        }
        if let Some(v) = timer_kind {
            val = (val & !0xFF00_0000) | ((v as u32) << 24);
        }
        self.packed_metadata = val;
    }

    #[inline(always)]
    pub fn umem_group_id(&self) -> u32 {
        self.packed_metadata as u8 as u32
    }

    #[inline(always)]
    pub fn set_umem_group_id(&mut self, umem_group_id: u8) {
        self.packed_metadata = (self.packed_metadata & !0x0000_00ff) | u32::from(umem_group_id);
    }

    #[inline(always)]
    pub fn frame_size_log2(&self) -> u8 {
        (self.packed_metadata >> 8) as u8
    }

    #[inline(always)]
    pub fn set_frame_size_log2(&mut self, frame_size_log2: u8) {
        self.packed_metadata =
            (self.packed_metadata & !0x0000_ff00) | (u32::from(frame_size_log2) << 8);
    }

    /// Returns the UMEM-local index of the frame containing `desc_addr`.
    #[inline]
    pub fn frame_index(&self) -> u32 {
        self.local_frame_idx()
    }

    #[inline(always)]
    pub fn worker_id(&self) -> usize {
        (self.packed_metadata >> 16) as u8 as usize
    }

    #[inline(always)]
    pub fn set_worker_id(&mut self, worker_id: u8) {
        self.packed_metadata =
            (self.packed_metadata & !0x00ff_0000) | (u32::from(worker_id) << 16);
    }

    #[inline(always)]
    fn metadata_field_ptr<const WIDTH: usize>(
        &self,
        offset: MetadataOffset<WIDTH>,
    ) -> *const u8 {
        // SAFETY: MetadataOffset is constructed only after validating that this
        // field's complete byte range fits in the metadata payload.
        unsafe { self.metadata.as_ptr().add(offset.index()) }
    }

    #[inline(always)]
    fn metadata_field_mut_ptr<const WIDTH: usize>(
        &mut self,
        offset: MetadataOffset<WIDTH>,
    ) -> *mut u8 {
        // SAFETY: MetadataOffset is constructed only after validating that this
        // field's complete byte range fits in the metadata payload. The mutable
        // borrow guarantees exclusive access to the returned bytes.
        unsafe { self.metadata.as_mut_ptr().add(offset.index()) }
    }

    /// Reads a declared `u8` metadata field.
    #[inline(always)]
    pub fn get_metadata_u8(&self, binding: MetadataU8Binding) -> u8 {
        // SAFETY: The binding guarantees that this byte is in the payload.
        unsafe { self.metadata_field_ptr(binding.byte_offset).read() }
    }

    /// Writes a declared `u8` metadata field.
    #[inline(always)]
    pub fn set_metadata_u8(&mut self, binding: MetadataU8Binding, value: u8) {
        // SAFETY: The binding guarantees that this byte is in the payload.
        unsafe { self.metadata_field_mut_ptr(binding.byte_offset).write(value) }
    }

    /// Reads a declared little-endian `u16` metadata field.
    #[inline(always)]
    pub fn get_metadata_u16(&self, binding: MetadataU16Binding) -> u16 {
        let ptr = self
            .metadata_field_ptr(binding.byte_offset)
            .cast::<u16>();
        // SAFETY: PduCore is at least 8-byte aligned, and the validated u16
        // offset aligns this address. The binding also keeps the full value in
        // bounds; every u16 bit pattern is valid.
        u16::from_le(unsafe { ptr.read() })
    }

    /// Writes a declared little-endian `u16` metadata field.
    #[inline(always)]
    pub fn set_metadata_u16(&mut self, binding: MetadataU16Binding, value: u16) {
        let ptr = self
            .metadata_field_mut_ptr(binding.byte_offset)
            .cast::<u16>();
        // SAFETY: PduCore is at least 8-byte aligned, and the validated u16
        // offset aligns this address. The binding keeps the full value in
        // bounds, and the mutable borrow is exclusive.
        unsafe { ptr.write(value.to_le()) }
    }

    /// Reads a declared little-endian `u32` metadata field.
    #[inline(always)]
    pub fn get_metadata_u32(&self, binding: MetadataU32Binding) -> u32 {
        let ptr = self
            .metadata_field_ptr(binding.byte_offset)
            .cast::<u32>();
        // SAFETY: PduCore is at least 8-byte aligned, and the validated u32
        // offset aligns this address. The binding also keeps the full value in
        // bounds; every u32 bit pattern is valid.
        u32::from_le(unsafe { ptr.read() })
    }

    /// Writes a declared little-endian `u32` metadata field.
    #[inline(always)]
    pub fn set_metadata_u32(&mut self, binding: MetadataU32Binding, value: u32) {
        let ptr = self
            .metadata_field_mut_ptr(binding.byte_offset)
            .cast::<u32>();
        // SAFETY: PduCore is at least 8-byte aligned, and the validated u32
        // offset aligns this address. The binding keeps the full value in
        // bounds, and the mutable borrow is exclusive.
        unsafe { ptr.write(value.to_le()) }
    }

    /// Reads a declared little-endian `u64` metadata field.
    #[inline(always)]
    pub fn get_metadata_u64(&self, binding: MetadataU64Binding) -> u64 {
        let ptr = self
            .metadata_field_ptr(binding.byte_offset)
            .cast::<u64>();
        // SAFETY: PduCore is at least 8-byte aligned, and the validated u64
        // offset aligns this address. The binding also keeps the full value in
        // bounds; every u64 bit pattern is valid.
        u64::from_le(unsafe { ptr.read() })
    }

    /// Writes a declared little-endian `u64` metadata field.
    #[inline(always)]
    pub fn set_metadata_u64(&mut self, binding: MetadataU64Binding, value: u64) {
        let ptr = self
            .metadata_field_mut_ptr(binding.byte_offset)
            .cast::<u64>();
        // SAFETY: PduCore is at least 8-byte aligned, and the validated u64
        // offset aligns this address. The binding keeps the full value in
        // bounds, and the mutable borrow is exclusive.
        unsafe { ptr.write(value.to_le()) }
    }

    /// Clears the configurable metadata bytes. Packed frame metadata is unchanged.
    #[inline(always)]
    pub fn clear_metadata(&mut self) {
        self.metadata = [0; METADATA_CACHE_PAYLOAD_SIZE];
    }

    /// Returns the host/plugin timer classification.
    #[inline(always)]
    pub fn timer_kind(&self) -> u8 {
        (self.packed_metadata >> 24) as u8
    }

    /// Sets the host/plugin timer classification.
    #[inline(always)]
    pub fn set_timer_kind(&mut self, kind: u8) {
        self.packed_metadata = (self.packed_metadata & 0x00ff_ffff) | (u32::from(kind) << 24);
    }

    #[inline]
    pub fn headroom(&self) -> usize {
        (self.desc_addr - self.local_frame_offset() as u64) as usize
    }

    /// Returns a pointer to the start of the packet data in the frame.
    #[inline]
    pub fn data_ptr(&self, umem_addr: usize) -> *mut u8 {
        self.data_address(umem_addr, 0)
    }

    /// Sets the packet data length.
    /// Use this when you've written data into the frame and need to update the length.
    #[inline]
    pub fn set_data_length(&mut self, length: u32) {
        self.desc_len = length;
    }

    /// Returns a mutable pointer to the start of the packet data plus the offset argument.
    #[inline(always)]
    pub fn data_address(&self, umem_addr: usize, offset: usize) -> *mut u8 {
        // Add offset to the virtual memory pointer of the frame
        (umem_addr + self.desc_addr as usize + offset) as *mut u8
    }
    #[inline(always)]
    pub fn base_ptr(&self, umem_addr: usize) -> *mut u8 {
        (umem_addr + self.local_frame_offset()) as *mut u8
    }
    #[inline(always)]
    pub fn base_addr(&self, umem_addr: usize) -> usize {
        umem_addr + self.local_frame_offset()
    }
    #[inline(always)]
    pub fn is_a_tick(&self, umem_addr: usize) -> bool {
        // 1. Safety Guard: Ensure the frame is long enough to have an EtherType
        if self.desc_len < 14 {
            return false;
        }
        // SAFETY: The `desc_len < 14` guard above ensures at least 14 bytes are accessible.
        // `data_ptr` returns a pointer into valid WASM linear memory; offsets 12 and 13 are
        // within the checked bounds and do not alias any live reference.
        let ethertype = unsafe {
            u16::from_be_bytes([
                *self.data_ptr(umem_addr).add(12),
                *self.data_ptr(umem_addr).add(13),
            ])
        };
        // check for "Local Experimental EtherType (0x88B5)"
        ethertype == 0x88B5
    }
    #[inline]
    pub fn headers(&self) -> &HeaderStack {
        &self.header_stack
    }

    #[inline]
    pub fn headers_mut(&mut self) -> &mut HeaderStack {
        &mut self.header_stack
    }

    pub fn get_header_kind(&self, which: usize) -> HeaderKind {
        if which < self.header_stack.count() {
            self.header_stack.kinds[which]
        } else {
            HeaderKind::Null
        }
    }

    /// Assumes an Ethernet frame and parses up to L4
    #[inline]
    pub fn parse(&mut self, umem_addr: usize) -> usize {
        // Clear any existing headers before parsing
        self.header_stack.clear();

        let l = self.data_len() as usize;
        if l < EthHdr::LEN {
            return 0;
        };

        let hdr_ptr = self.data_address(umem_addr, 0);
        // SAFETY: The packet-length check above ensures `EthHdr::LEN` bytes are accessible.
        let hdr_bytes = unsafe { core::slice::from_raw_parts_mut(hdr_ptr, EthHdr::LEN) };
        let Ok(eth) = EthHdr::mut_from_bytes(hdr_bytes) else {
            return 0;
        };
        let etype = u16::from_be_bytes(eth.ether_type);
        let offset = eth.offset();
        self.header_stack
            .push(self.base_addr(umem_addr), Header::Eth(eth));

        match etype {
            0x0800 if l >= offset + Ipv4Hdr::LEN => {
                self.parse_ipv4(umem_addr, offset);
            }
            0x86DD if l >= offset + Ipv6Hdr::LEN => {
                self.parse_ipv6(umem_addr, offset);
            }
            0x0806 if l >= offset + ArpHdr::LEN => {
                self.parse_arp(umem_addr, offset);
            }
            _ => {}
        }
        self.header_stack.count()
    }

    /// The fixed Fast Parser
    /// Supports: IPv4, IPv6, ARP, TCP, UDP, ICMP, ICMPv6, SCTP
    /// Returns the number of headers parsed
    #[inline]
    pub fn parse_fast(&mut self, umem_addr: usize) -> usize {
        // Publish only the final count on each path, avoiding the initial clear
        // and intermediate Ethernet count stores when parsing IP or ARP.
        // Every early exit below also sets the count, so reparsing a shorter
        // packet cannot expose stale headers from the preceding parse.
        let l = self.data_len();
        if l < ETH_HDR_SIZE as u32 {
            self.header_stack.hc = 0;
            return 0;
        }

        // Fetch headroom once to shift all our manual offsets
        let hr = self.headroom() as u16;

        self.header_stack.kinds[0] = HeaderKind::Eth;
        self.header_stack.offsets[0] = hr;

        let eth_ptr = self.data_address(umem_addr, 0);
        // SAFETY: The packet-length check above ensures `EthHdr::LEN` bytes are accessible.
        let eth_bytes = unsafe { core::slice::from_raw_parts(eth_ptr, EthHdr::LEN) };
        let Ok(eth) = EthHdr::ref_from_bytes(eth_bytes) else {
            self.header_stack.hc = 1;
            return 0;
        };
        let etype = u16::from_be_bytes(eth.ether_type);

        match etype {
            0x0800 => {
                // IPv4
                if l < 14 + 20 {
                    self.header_stack.hc = 1;
                    return 1;
                } // Minimum IPv4 header size

                self.header_stack.kinds[1] = HeaderKind::Ip;
                self.header_stack.offsets[1] = hr + 14;

                let ip_ptr = self.data_address(umem_addr, 14);
                // SAFETY: `l >= 14 + Ipv4Hdr::LEN` was checked above.
                let ip_bytes = unsafe { core::slice::from_raw_parts(ip_ptr, Ipv4Hdr::LEN) };
                let Ok(ip) = Ipv4Hdr::ref_from_bytes(ip_bytes) else {
                    self.header_stack.hc = 1;
                    return 1;
                };
                let (l4_proto, ip_len) = (ip.proto, ip.offset() as u16);

                let l4_offset = 14 + ip_len;

                match l4_proto {
                    1 if l >= (l4_offset + Icmpv4Hdr::LEN as u16) as u32 => {
                        // ICMP
                        self.header_stack.kinds[2] = HeaderKind::Icmpv4;
                        self.header_stack.offsets[2] = hr + l4_offset;
                        self.header_stack.hc = 3;
                    }
                    6 if l >= (l4_offset + TcpHdr::LEN as u16) as u32 => {
                        // TCP
                        self.header_stack.kinds[2] = HeaderKind::Tcp;
                        self.header_stack.offsets[2] = hr + l4_offset;
                        self.header_stack.hc = 3;
                    }
                    17 if l >= (l4_offset + 8) as u32 => {
                        // UDP
                        self.header_stack.kinds[2] = HeaderKind::Udp;
                        self.header_stack.offsets[2] = hr + l4_offset;
                        self.header_stack.hc = 3;
                    }
                    // SCTP (132), truncated packets, and unknown protocols drop here
                    _ => {
                        self.header_stack.hc = 2;
                    }
                }
            }
            0x86DD => {
                // IPv6
                if l < 14 + 40 {
                    self.header_stack.hc = 1;
                    return 1;
                } // IPv6 header is fixed 40 bytes

                self.header_stack.kinds[1] = HeaderKind::Ipv6;
                self.header_stack.offsets[1] = hr + 14;

                let ipv6_ptr = self.data_address(umem_addr, 14) as *const Ipv6Hdr;
                // SAFETY: `l >= 14 + 40` was checked above; the IPv6 fixed header (40 bytes) is
                // fully accessible at offset 14.
                let next_header = unsafe { (*ipv6_ptr).next_hdr };

                let l4_offset = 14 + 40; // IPv6 header is always 40 bytes (no options in base header)

                match next_header {
                    6 if l >= l4_offset + TcpHdr::LEN as u32 => {
                        // TCP
                        self.header_stack.kinds[2] = HeaderKind::Tcp;
                        self.header_stack.offsets[2] = hr + l4_offset as u16;
                        self.header_stack.hc = 3;
                    }
                    17 if l >= l4_offset + 8 => {
                        // UDP
                        self.header_stack.kinds[2] = HeaderKind::Udp;
                        self.header_stack.offsets[2] = hr + l4_offset as u16;
                        self.header_stack.hc = 3;
                    }
                    58 if l >= l4_offset + Icmpv6Hdr::LEN as u32 => {
                        // ICMPv6
                        self.header_stack.kinds[2] = HeaderKind::Icmpv6;
                        self.header_stack.offsets[2] = hr + l4_offset as u16;
                        self.header_stack.hc = 3;
                    }
                    // SCTP (132), truncated packets, and unknown protocols drop here
                    _ => {
                        self.header_stack.hc = 2;
                    }
                }
            }
            0x0806 if l >= 14 + 28 => {
                // ARP (Minimum ARP for IPv4: 28 bytes)
                self.header_stack.kinds[1] = HeaderKind::ArpIpv4;
                self.header_stack.offsets[1] = hr + 14;
                self.header_stack.hc = 2;
            }
            _ => {
                // Unknown EtherType or truncated ARP - just MAC header
                self.header_stack.hc = 1;
            }
        }
        self.header_stack.count()
    }

    #[inline]
    fn parse_ipv4(&mut self, umem_addr: usize, offset: usize) {
        let Some(end) = offset.checked_add(Ipv4Hdr::LEN) else {
            return;
        };
        if end > self.data_len() as usize {
            return;
        }

        let hdr_ptr = self.data_address(umem_addr, offset);
        // SAFETY: The preceding bounds check ensures the base IPv4 header is in the packet.
        let hdr_bytes = unsafe { core::slice::from_raw_parts_mut(hdr_ptr, Ipv4Hdr::LEN) };
        let Ok(ip) = Ipv4Hdr::mut_from_bytes(hdr_bytes) else {
            return;
        };
        let next_offset = offset + ip.offset();
        let protocol = ip.proto;
        self.header_stack
            .push(self.base_addr(umem_addr), Header::Ip(ip));

        match protocol {
            1 => self.parse_icmpv4(umem_addr, next_offset),
            6 => self.parse_tcp(umem_addr, next_offset),
            17 => self.parse_udp(umem_addr, next_offset),
            _ => {}
        }
    }

    #[inline]
    fn parse_tcp(&mut self, umem_addr: usize, offset: usize) {
        let Some(end) = offset.checked_add(TcpHdr::LEN) else {
            return;
        };
        if end > self.data_len() as usize {
            return;
        }
        let hdr_ptr = self.data_address(umem_addr, offset);
        // SAFETY: The preceding bounds check ensures the base TCP header is in the packet.
        let hdr_bytes = unsafe { core::slice::from_raw_parts_mut(hdr_ptr, TcpHdr::LEN) };
        let Ok(hdr) = TcpHdr::mut_from_bytes(hdr_bytes) else {
            return;
        };
        self.header_stack
            .push(self.base_addr(umem_addr), Header::Tcp(hdr));
    }

    #[inline]
    fn parse_udp(&mut self, umem_addr: usize, offset: usize) {
        let hdr = self.data_address(umem_addr, offset) as *mut UdpHdr;
        // SAFETY: All callers check that `data_len >= offset + UdpHdr::size()` before
        // calling, so `hdr` points to at least `size_of::<UdpHdr>()` valid bytes.
        unsafe {
            self.header_stack
                .push(self.base_addr(umem_addr), Header::Udp(&mut *hdr));
        }
    }

    #[inline]
    fn parse_icmpv4(&mut self, umem_addr: usize, offset: usize) {
        let Some(end) = offset.checked_add(Icmpv4Hdr::LEN) else {
            return;
        };
        if end > self.data_len() as usize {
            return;
        }
        let hdr_ptr = self.data_address(umem_addr, offset);
        // SAFETY: The preceding bounds check ensures the header bytes are within this packet.
        let hdr_bytes = unsafe { core::slice::from_raw_parts_mut(hdr_ptr, Icmpv4Hdr::LEN) };
        let Ok(hdr) = Icmpv4Hdr::mut_from_bytes(hdr_bytes) else {
            return;
        };
        self.header_stack
            .push(self.base_addr(umem_addr), Header::Icmpv4(hdr));
    }

    #[inline]
    fn parse_icmpv6(&mut self, umem_addr: usize, offset: usize) {
        let Some(end) = offset.checked_add(Icmpv6Hdr::LEN) else {
            return;
        };
        if end > self.data_len() as usize {
            return;
        }
        let hdr_ptr = self.data_address(umem_addr, offset);
        // SAFETY: The preceding bounds check ensures the header bytes are within this packet.
        let hdr_bytes = unsafe { core::slice::from_raw_parts_mut(hdr_ptr, Icmpv6Hdr::LEN) };
        let Ok(hdr) = Icmpv6Hdr::mut_from_bytes(hdr_bytes) else {
            return;
        };
        self.header_stack
            .push(self.base_addr(umem_addr), Header::Icmpv6(hdr));
    }

    #[inline]
    fn parse_arp(&mut self, umem_addr: usize, offset: usize) {
        //TODO generalize for any protocol type, not only Ipv4
        let Some(end) = offset.checked_add(ArpHdr::LEN) else {
            return;
        };
        if end > self.data_len() as usize {
            return;
        }

        let arp_ptr = self.data_address(umem_addr, offset);
        // SAFETY: The preceding bounds check ensures `arp_ptr` points to `ArpHdr::LEN` bytes
        // within this packet. The mutable packet view is exclusive for the duration of parsing.
        let arp_bytes = unsafe { core::slice::from_raw_parts_mut(arp_ptr, ArpHdr::LEN) };
        let Ok(arp) = ArpHdr::mut_from_bytes(arp_bytes) else {
            return;
        };
        if arp.htype() == 1 && arp.ptype() == 0x0800 {
            self.header_stack
                .push(self.base_addr(umem_addr), Header::ArpIpv4(arp));
        }
    }

    #[inline]
    fn parse_ipv6(&mut self, umem_addr: usize, offset: usize) {
        let hdr = self.data_address(umem_addr, offset) as *mut Ipv6Hdr;
        // SAFETY: The caller checks `l >= offset + Ipv6Hdr::LEN` before calling, so
        // `hdr` points to at least `size_of::<Ipv6Hdr>()` (40) valid bytes.
        unsafe {
            self.header_stack
                .push(self.base_addr(umem_addr), Header::Ipv6(&mut *hdr));
        }
        let next_header;
        // SAFETY: Same bounds as above; reading `next_header` from an already-validated pointer.
        unsafe {
            let ipv6 = &mut *hdr;
            next_header = ipv6.next_hdr;
        }
        match next_header {
            6   // TCP
                if self.data_len() >= (offset + Ipv6Hdr::LEN + TcpHdr::LEN) as u32 => {
                    self.parse_tcp(umem_addr, offset + Ipv6Hdr::LEN);
                }

            17  // UDP
                if self.data_len() >= (offset + Ipv6Hdr::LEN + UdpHdr::size()) as u32 => {
                    self.parse_udp(umem_addr, offset + Ipv6Hdr::LEN);
                }

            58  // ICMPv6
                if self.data_len() >= (offset + Ipv6Hdr::LEN + Icmpv6Hdr::LEN) as u32 => {
                    self.parse_icmpv6(umem_addr, offset + Ipv6Hdr::LEN);
                }

            _ => {}
        }
    }

    /// Adds a new header onto the front of the PDU.
    ///
    /// # Safety
    /// This method assumes there is sufficient **Headroom** available in the
    /// underlying memory buffer before `header_stack.base_ptr`.
    ///
    /// Pushes a new header onto the front of the PDU.
    ///
    /// This consumes headroom, updates the descriptor address/length,
    /// and invalidates the header stack.
    pub fn push_header<T: Copy>(&mut self, umem_addr: usize, header: &T) -> anyhow::Result<()> {
        let header_size = core::mem::size_of::<T>();

        // 1. Calculate Frame Boundaries
        // frame_base is the absolute UMEM index where this frame starts
        let local_frame_base = self.local_frame_offset();

        // 2. Check Headroom
        // desc_addr is the absolute UMEM index where data currently starts.
        // We must ensure that moving back by header_size doesn't cross the frame boundary.
        //trace!("Pdu::push_header: desc_addr = {:#x}, frame_base = {:#x}, header_size = {:#x}", self.desc_addr, frame_base, header_size);
        if self.desc_addr < local_frame_base as u64 + header_size as u64 {
            return Err(anyhow::anyhow!("Insufficient headroom to push header"));
        }

        // 3. Calculate New Absolute Address
        let new_desc_addr = self.desc_addr - header_size as u64;

        // SAFETY: The headroom check above (`desc_addr >= local_frame_base + header_size`) proves
        // there are at least `header_size` writable bytes before the current data start within
        // the frame. `header` is a valid `&T` reference on the caller's stack; casting to
        // `*const u8` and copying `size_of::<T>()` bytes is sound for any `Copy + Sized` type.
        // Source (stack) and destination (UMEM frame) do not overlap.
        unsafe {
            let dst_addr = umem_addr + new_desc_addr as usize;
            ptr::copy_nonoverlapping(
                header as *const T as *const u8,
                dst_addr as *mut u8,
                header_size,
            );
        }

        // 6. Update PDU State
        self.desc_addr = new_desc_addr;
        self.desc_len += header_size as u32;

        // 7. Invalidate Parsed Headers
        // The offsets in HeaderStack are no longer valid because we changed
        // the structure of the packet.
        self.header_stack.clear();

        Ok(())
    }

    #[inline]
    pub fn is_ipv4(&self) -> bool {
        (0..self.header_stack.count()).any(|i| self.header_stack.kinds[i] == HeaderKind::Ip)
    }

    #[inline]
    pub fn is_tcp(&self) -> bool {
        (0..self.header_stack.count()).any(|i| self.header_stack.kinds[i] == HeaderKind::Tcp)
    }

    #[inline]
    pub fn is_udp(&self) -> bool {
        (0..self.header_stack.count()).any(|i| self.header_stack.kinds[i] == HeaderKind::Udp)
    }

    #[inline]
    pub fn is_icmp(&self) -> bool {
        (0..self.header_stack.count()).any(|i| {
            matches!(
                self.header_stack.kinds[i],
                HeaderKind::Icmpv4 | HeaderKind::Icmpv6
            )
        })
    }

    #[inline]
    pub fn is_arp_ipv4(&self) -> bool {
        (0..self.header_stack.count()).any(|i| self.header_stack.kinds[i] == HeaderKind::ArpIpv4)
    }

    #[inline]
    pub fn is_ipv6(&self) -> bool {
        (0..self.header_stack.count()).any(|i| self.header_stack.kinds[i] == HeaderKind::Ipv6)
    }

    /// Gibt den Typ des obersten (letzten) Headers zurück
    #[inline]
    pub fn top_header_kind(&self) -> HeaderKind {
        let count = self.header_stack.count();
        if count == 0 {
            HeaderKind::Null
        } else {
            self.header_stack.kinds[count - 1]
        }
    }

    /// Get the EtherType from the MAC header (if present)
    #[inline]
    pub fn ether_type(&self, umem_addr: usize) -> u16 {
        let base_addr = self.base_addr(umem_addr);
        for i in 0..self.header_stack.count() {
            if self.header_stack.get(base_addr, i).kind() == HeaderKind::Eth {
                let eth = self.header_stack.get(base_addr, i);
                return u16::from_be_bytes(eth.as_eth().unwrap().ether_type);
            }
        }
        0 // Return 0 if no MAC header found
    }

    /// Get the IPv4 source address (if present)
    #[inline]
    pub fn ipv4_src(&self, umem_addr: usize) -> Option<u32> {
        for i in 0..self.header_stack.count() {
            if self.header_stack.kinds[i] == HeaderKind::Ip {
                let frame_offset = self.header_stack.offsets[i] as usize;
                let packet_offset = frame_offset.checked_sub(self.headroom())?;
                let end = packet_offset.checked_add(Ipv4Hdr::LEN)?;
                if end > self.data_len() as usize {
                    return None;
                }

                let ip_ptr = self.data_address(umem_addr, packet_offset);
                // SAFETY: The offset checks above ensure the base IPv4 header is in the packet.
                let ip_bytes = unsafe { core::slice::from_raw_parts(ip_ptr, Ipv4Hdr::LEN) };
                let ip = Ipv4Hdr::ref_from_bytes(ip_bytes).ok()?;
                return Some(u32::from(ip.src_addr()));
            }
        }
        None
    }
    #[inline]
    fn payload_bounds(&self, umem_addr: usize) -> Option<(usize, usize)> {
        let count = self.header_stack.count();
        if count == 0 {
            return None; // No headers parsed, so the payload boundary is unknown
        }

        let base_addr = self.base_addr(umem_addr);
        let last_idx = count - 1;

        // Retrieve the last parsed header
        let last_header = self.header_stack.get(base_addr, last_idx);

        // Determine the byte size of the last header using the offset trait/method.
        let last_header_size = last_header.offset().unwrap_or(0);

        // Calculate absolute bounds relative to base_addr
        let last_offset = self.header_stack.offsets[last_idx] as usize;
        let payload_start = last_offset + last_header_size;

        // Data boundaries
        let data_end_offset = self.headroom() + self.desc_len as usize;

        // Bounds check to ensure the payload doesn't exceed the frame data
        if payload_start <= data_end_offset {
            let payload_len = data_end_offset - payload_start;
            Some((payload_start, payload_len))
        } else {
            None
        }
    }

    /// Returns a slice to the payload data following the last parsed header.
    #[inline]
    pub fn payload(&self, umem_addr: usize) -> Option<&[u8]> {
        let base_addr = self.base_addr(umem_addr);
        if let Some((payload_start, payload_len)) = self.payload_bounds(umem_addr) {
            let payload_ptr = (base_addr + payload_start) as *const u8;

            // SAFETY: payload_start and payload_len are bounds-checked against the PDU's
            // verified total data length (desc_len) and headroom.
            Some(unsafe { core::slice::from_raw_parts(payload_ptr, payload_len) })
        } else {
            None
        }
    }

    /// Returns a mutable slice to the payload data following the last parsed header.
    #[inline]
    pub fn payload_mut(&mut self, umem_addr: usize) -> Option<&mut [u8]> {
        let base_addr = self.base_addr(umem_addr);
        if let Some((payload_start, payload_len)) = self.payload_bounds(umem_addr) {
            let payload_ptr = (base_addr + payload_start) as *mut u8;

            // SAFETY: Bounds are verified against the PDU data boundaries.
            // Exclusive mutable access is guaranteed by taking `&mut self`.
            Some(unsafe { core::slice::from_raw_parts_mut(payload_ptr, payload_len) })
        } else {
            None
        }
    }
}

// This lets you call `packet.parse_fast()` directly on SharedPdu in Wasm!
impl core::ops::Deref for SharedPdu {
    type Target = PduCore;
    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        &self.w
    }
}

impl core::ops::DerefMut for SharedPdu {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.w
    }
}

impl Drop for SharedPdu {
    fn drop(&mut self) {
        // If a Wasm developer lets a SharedPdu fall out of scope, the plugin will
        // instantly trap and print this exact error to the Host logs!
        panic!(
            "FATAL: SharedPdu dropped inside Wasm! \
            All packets must be explicitly pushed to a WBatch and returned to the Host."
        );
    }
}
/*
impl SharedPdu {
    #[inline]
    pub fn slice_from_bytes(bytes: &mut [u8]) -> &mut [Self] {
        let count = bytes.len() / core::mem::size_of::<Self>();
        // SAFETY: `bytes` is an exclusively-held `&mut [u8]`, so the pointer is valid and
        // uniquely owned. `count` is rounded down to whole `SharedPdu` structs, so we never read
        // past the slice end. `SharedPdu` is `#[repr(C, align(64))]`; the caller must ensure the
        // buffer is 64-byte aligned (guaranteed by the host WASM ABI).
        unsafe { core::slice::from_raw_parts_mut(bytes.as_mut_ptr() as *mut Self, count) }
    }

    /// Returns a mutable slice to the packet data.
    /// `offset` is the positive UMEM offset provided by the host.
    ///
    /// # Safety
    /// The caller must ensure `offset` is the exact `umem_offset` received from the host
    /// ABI (i.e., `umem_base = offset`). The resulting slice covers the
    /// full frame (`frame_size()` bytes) starting at `desc_addr`; the caller must not create
    /// overlapping mutable slices into the same frame.
    #[inline(always)]
    pub unsafe fn data_mut(&mut self, offset: u32) -> &mut [u8] {
        let umem_addr = offset as usize;
        let ptr = self.w.data_ptr(umem_addr);
        // SAFETY: `ptr` is `umem_base + desc_addr` — a valid address within the WASM linear
        // memory region for this frame. `frame_size()` is the pre-allocated frame capacity;
        // the contract from `data_mut`'s caller guarantees no aliasing mutable reference.
        core::slice::from_raw_parts_mut(ptr, self.frame_size())
    }

    /// Serializes fully formed MAC, IPv4, and TCP headers into Wasm linear memory.
    /// Returns the total length of the written headers.
    #[inline(always)]
    pub fn write_tcp_ipv4_headers(
        &mut self,
        mac: &EthHdr,
        ip: &Ipv4Hdr,
        tcp: &TcpHdr,
        umem_offset: u32,
    ) -> u32 {
        // SAFETY: `umem_offset` comes directly from the host ABI; `data_mut` is called
        // once and its result is used exclusively within this function — no other reference
        // to the same frame is live concurrently.
        let data = unsafe { self.data_mut(umem_offset) };

        let mac_len = EthHdr::LEN;
        let ip_len = Ipv4Hdr::LEN;
        let tcp_len = TcpHdr::LEN;

        // SAFETY: `mac`, `ip`, and `tcp` are valid references to `#[repr(C)]` Copy types on
        // the caller's stack. Casting to `*const u8` and reading `size_of::<T>()` bytes is
        // sound because all bit patterns are valid for byte slices. Source (stack) and
        // destination (WASM linear memory) do not overlap.
        unsafe {
            let mac_bytes = core::slice::from_raw_parts(mac as *const _ as *const u8, mac_len);
            let ip_bytes = core::slice::from_raw_parts(ip as *const _ as *const u8, ip_len);
            let tcp_bytes = core::slice::from_raw_parts(tcp as *const _ as *const u8, tcp_len);

            data[0..mac_len].copy_from_slice(mac_bytes);
            data[mac_len..mac_len + ip_len].copy_from_slice(ip_bytes);
            data[mac_len + ip_len..mac_len + ip_len + tcp_len].copy_from_slice(tcp_bytes);
        }

        (mac_len + ip_len + tcp_len) as u32
    }
}
*/
const _: () = assert!(size_of::<SharedPdu>() == 64);

#[cfg(test)]
mod tests {
    use super::{HeaderKind, PduCore};

    fn fixture(ether_type: u16, headroom: u16) -> ([u8; 4096], PduCore) {
        let mut umem = [0u8; 4096];
        // Use the second frame so a UMEM-relative descriptor address cannot be
        // mistaken for a frame-relative header offset. Odd headroom is valid.
        let address = 2048 + usize::from(headroom);
        umem[address + 12..address + 14].copy_from_slice(&ether_type.to_be_bytes());
        let mut pdu = PduCore::new(address as u64, 0, 0, 0, 11, 0);
        pdu.header_stack.kinds.fill(HeaderKind::Icmpv6);
        pdu.header_stack.offsets.fill(0xface);
        pdu.header_stack.hc = 5;
        (umem, pdu)
    }

    fn check_parse(pdu: &mut PduCore, umem: &[u8], expected: &[(HeaderKind, u16)]) {
        let old_kinds = pdu.header_stack.kinds;
        let old_offsets = pdu.header_stack.offsets;
        assert_eq!(pdu.parse_fast(umem.as_ptr() as usize), expected.len());
        let stack = &pdu.header_stack;
        assert_eq!(stack.count(), expected.len());
        for (index, &(kind, offset)) in expected.iter().enumerate() {
            assert_eq!(stack.kinds[index], kind);
            assert_eq!(stack.offsets[index], offset);
        }
        let fingerprint = expected
            .iter()
            .enumerate()
            .fold(0, |value, (index, &(kind, _))| {
                value | ((kind as u32) << (index * 4))
            });
        assert_eq!(stack.fingerprint(), fingerprint);
        assert_eq!(stack.kinds[expected.len()..], old_kinds[expected.len()..]);
        assert_eq!(
            stack.offsets[expected.len()..],
            old_offsets[expected.len()..]
        );
    }

    #[test]
    fn parse_fast_reparses_every_ipv4_truncation_with_options_and_headroom() {
        use HeaderKind::{Eth, Icmpv4, Ip, Null, Tcp, Udp};

        for (protocol, transport, size) in [
            (1, Icmpv4, 8),
            (6, Tcp, 20),
            (17, Udp, 8),
            (58, Null, 0),
            (132, Null, 0),
        ] {
            // IHL values below five retain the existing fast-parser behavior;
            // this optimization does not introduce new packet validation.
            for ihl in [0u8, 4, 5, 6, 15] {
                for hr in [0, 1, 128, 1900] {
                    let (mut umem, mut pdu) = fixture(0x0800, hr);
                    let address = pdu.desc_addr as usize;
                    umem[address + 14] = 0x40 | ihl;
                    umem[address + 23] = protocol;
                    let l4_offset = 14 + u16::from(ihl) * 4;
                    let headers = [(Eth, hr), (Ip, hr + 14), (transport, hr + l4_offset)];
                    // Repeatedly shorten a previously parsed packet: an early
                    // return must not leave the preceding larger header count.
                    for len in (0..=100).rev() {
                        pdu.desc_len = len;
                        let count = if len < 14 {
                            0
                        } else if len < 34 {
                            1
                        } else if transport != Null && len >= u32::from(l4_offset) + size {
                            3
                        } else {
                            2
                        };
                        check_parse(&mut pdu, &umem, &headers[..count]);
                    }
                }
            }
        }
    }

    #[test]
    fn parse_fast_reparses_every_ipv6_truncation_and_stops_at_extensions() {
        use HeaderKind::{Eth, Icmpv6, Ipv6, Null, Tcp, Udp};

        for (protocol, transport, size) in [
            (6, Tcp, 20),
            (17, Udp, 8),
            (58, Icmpv6, 8),
            (1, Null, 0),
            (0, Null, 0),
            (43, Null, 0),
            (44, Null, 0),
            (132, Null, 0),
        ] {
            for hr in [0, 1, 128, 1900] {
                let (mut umem, mut pdu) = fixture(0x86dd, hr);
                umem[pdu.desc_addr as usize + 20] = protocol;
                let headers = [(Eth, hr), (Ipv6, hr + 14), (transport, hr + 54)];
                for len in (0..=100).rev() {
                    pdu.desc_len = len;
                    let count = if len < 14 {
                        0
                    } else if len < 54 {
                        1
                    } else if transport != Null && len >= 54 + size {
                        3
                    } else {
                        2
                    };
                    check_parse(&mut pdu, &umem, &headers[..count]);
                }
            }
        }
    }

    #[test]
    fn parse_fast_preserves_arp_and_unsupported_ethertype_behavior() {
        use HeaderKind::{ArpIpv4, Eth};

        for ether_type in [0x0806, 0x8100, 0x88a8, 0x88b5, 0xffff] {
            for hr in [0, 1, 128, 1900] {
                let (umem, mut pdu) = fixture(ether_type, hr);
                let headers = [(Eth, hr), (ArpIpv4, hr + 14)];
                for len in (0..=64).rev() {
                    pdu.desc_len = len;
                    let count = if len < 14 {
                        0
                    } else if ether_type == 0x0806 && len >= 42 {
                        2
                    } else {
                        1
                    };
                    check_parse(&mut pdu, &umem, &headers[..count]);
                }
            }
        }
    }

    #[test]
    fn parse_fast_classifies_only_the_supported_transport_protocols() {
        use HeaderKind::{Eth, Icmpv4, Icmpv6, Ip, Ipv6, Null, Tcp, Udp};

        for protocol in 0..=u8::MAX {
            for (ether_type, network, protocol_offset, l4_offset) in
                [(0x0800, Ip, 23, 34), (0x86dd, Ipv6, 20, 54)]
            {
                let (mut umem, mut pdu) = fixture(ether_type, 128);
                let address = pdu.desc_addr as usize;
                umem[address + 14] = if network == Ip { 0x45 } else { 0x60 };
                umem[address + protocol_offset] = protocol;
                pdu.desc_len = 100;
                let kind = match (network, protocol) {
                    (_, 6) => Tcp,
                    (_, 17) => Udp,
                    (Ip, 1) => Icmpv4,
                    (Ipv6, 58) => Icmpv6,
                    _ => Null,
                };
                let headers = [(Eth, 128), (network, 142), (kind, 128 + l4_offset)];
                check_parse(
                    &mut pdu,
                    &umem,
                    &headers[..if kind == Null { 2 } else { 3 }],
                );
            }
        }
    }
}
