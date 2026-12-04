//! Bounded Ethernet replies for an explicit policy Block, never for fallback/Drop.
//! Addresses are reversed from the observed packet, not from normalized API tuples.

extern crate alloc;
use alloc::vec::Vec;
use firewallx_policy::packet;

const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMPV4: u8 = 1;
const ICMPV6: u8 = 58;
const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_ACK: u8 = 0x10;
const IPV4_HEADER: usize = 20;
const IPV4_DONT_FRAGMENT: u16 = 0x4000;
const IPV6_HEADER: usize = 40;
const TCP_HEADER: usize = 20;
const UDP_HEADER: usize = 8;
const ICMP_HEADER: usize = 8;
const IPV4_MIN_MTU: usize = 576;
const IPV6_MIN_MTU: usize = 1280;
const IPV6_QUOTE: usize = IPV6_MIN_MTU - IPV6_HEADER - ICMP_HEADER;
// Two VLAN tags plus the largest quoted prefix; storage is allocated, not on stack.
pub(crate) const SNAPSHOT: usize = 22 + IPV6_QUOTE;

pub(crate) struct Response {
    pub(crate) bytes: Vec<u8>,
    pub(crate) ipv6: bool,
    pub(crate) tcp: bool,
    pub(crate) target_v4: [u8; 4],
}

fn be16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([bytes[offset], bytes[offset + 1]])
}
fn be32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap())
}
fn sum(bytes: &[u8]) -> u32 {
    let (words, remainder) = bytes.as_chunks::<2>();
    let mut sum = words
        .iter()
        .fold(0u32, |sum, word| sum + u32::from(u16::from_be_bytes(*word)));
    if let Some(&last) = remainder.first() {
        sum += u32::from(last) << 8;
    }
    sum
}
fn checksum(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
fn unicast_v4(address: &[u8]) -> bool {
    address[0] != 0 && address[0] != 127 && address[0] < 224
}
fn unicast_v6(address: &[u8]) -> bool {
    address[0] != 0xff
        && address.iter().any(|&b| b != 0)
        && address != [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
}
fn ipv4_options_supported(ip: &[u8], header: usize) -> bool {
    let mut cursor = IPV4_HEADER;
    while cursor < header {
        match ip[cursor] {
            0 => return true,
            1 => cursor += 1,
            // Do not reverse a source-routed packet into an unrelated endpoint.
            131 | 137 => return false,
            _ => {
                if cursor + 2 > header {
                    return false;
                }
                let len = usize::from(ip[cursor + 1]);
                if len < 2 || len > header - cursor {
                    return false;
                }
                cursor += len;
            }
        }
    }
    true
}

/// The prefix may omit payload, but all headers used for a reply must be present.
/// UDP quotes only ordinary unfragmented datagrams. TCP offload is safe with ACK:
/// its reset sequence comes from SEG.ACK, not a guessed logical segment length.
pub(crate) fn build(frame: &[u8], frame_len: usize, offload: bool) -> Option<Response> {
    let prefix = &frame[..frame.len().min(packet::SNAPSHOT)];
    let parsed = packet::parse(prefix, prefix.len(), frame_len, offload).ok()??;
    let flow = parsed.flow;
    let l2 = usize::from(flow.l2_len);
    if frame[0] & 1 != 0
        || frame[6] & 1 != 0
        || frame[..6].iter().all(|&b| b == 0)
        || frame[6..12].iter().all(|&b| b == 0)
        || !matches!(flow.protocol, TCP | UDP)
    {
        return None;
    }
    let ip = frame.get(l2..)?;
    let ip_len = parsed.payload_len as usize;
    let ipv6 = flow.ipv6;
    let transport = if ipv6 {
        if !unicast_v6(&flow.source) || !unicast_v6(&flow.destination) {
            return None;
        }
        let mut next = ip[6];
        let mut offset = IPV6_HEADER;
        let mut steps = 0;
        // Do not manufacture responses to fragments, IPsec or routing headers.
        while matches!(next, 0 | 60) {
            steps += 1;
            let extension = ip.get(offset..offset.checked_add(2)?)?;
            let len = (usize::from(extension[1]) + 1) * 8;
            let end = offset.checked_add(len)?;
            if steps > 8 || end > ip_len || end > ip.len() {
                return None;
            }
            next = extension[0];
            offset = end;
        }
        if next != flow.protocol {
            return None;
        }
        offset
    } else {
        let header = usize::from(ip[0] & 15) * 4;
        if !unicast_v4(&flow.source[..4])
            || !unicast_v4(&flow.destination[..4])
            || be16(ip, 6) & 0xbfff != 0
            || !ipv4_options_supported(ip, header)
        {
            return None;
        }
        header
    };
    let tcp = flow.protocol == TCP;
    if transport + if tcp { TCP_HEADER } else { UDP_HEADER } > prefix.len() - l2 {
        return None;
    }
    let (body_len, quote) = if tcp {
        let header = ip.get(transport..transport.checked_add(TCP_HEADER)?)?;
        let tcp_len = usize::from(header[12] >> 4) * 4;
        if header[13] & TCP_RST != 0
            || tcp_len < TCP_HEADER
            || transport.checked_add(tcp_len)? > ip_len
            || transport + tcp_len > ip.len()
            || offload && header[13] & TCP_ACK == 0
        {
            return None;
        }
        (TCP_HEADER, 0)
    } else {
        if offload || !parsed.cacheable {
            return None;
        }
        let max_quote = if ipv6 {
            IPV6_QUOTE
        } else {
            IPV4_MIN_MTU - IPV4_HEADER - ICMP_HEADER
        };
        let quote = ip_len.min(max_quote);
        if ip.len() < quote {
            return None;
        }
        (ICMP_HEADER + quote, quote)
    };
    let header_len = if ipv6 { IPV6_HEADER } else { IPV4_HEADER };
    let total = header_len + body_len;
    let mut bytes = alloc::vec![0; (l2 + total).max(60)];
    bytes[..l2].copy_from_slice(&frame[..l2]);
    bytes[..6].copy_from_slice(&frame[6..12]);
    bytes[6..12].copy_from_slice(&frame[..6]);
    let protocol = if tcp {
        TCP
    } else if ipv6 {
        ICMPV6
    } else {
        ICMPV4
    };
    let out = &mut bytes[l2..l2 + total];
    let pseudo = if ipv6 {
        out[0] = 0x60;
        out[4..6].copy_from_slice(&(body_len as u16).to_be_bytes());
        out[6] = protocol;
        out[7] = 64;
        out[8..24].copy_from_slice(&flow.destination);
        out[24..40].copy_from_slice(&flow.source);
        sum(&out[8..40]) + body_len as u32 + u32::from(protocol)
    } else {
        out[0] = 0x45;
        out[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        // Atomic IPv4 datagrams may use ID=0 (RFC 6864); never reuse a
        // constant ID for packets that downstream routers could fragment.
        out[6..8].copy_from_slice(&IPV4_DONT_FRAGMENT.to_be_bytes());
        out[8] = 64;
        out[9] = protocol;
        out[12..16].copy_from_slice(&flow.destination[..4]);
        out[16..20].copy_from_slice(&flow.source[..4]);
        let check = checksum(sum(&out[..IPV4_HEADER]));
        out[10..12].copy_from_slice(&check.to_be_bytes());
        sum(&out[12..20]) + body_len as u32 + u32::from(protocol)
    };
    let body = &mut out[header_len..];
    if tcp {
        body[..2].copy_from_slice(&flow.destination_port.to_be_bytes());
        body[2..4].copy_from_slice(&flow.source_port.to_be_bytes());
        body[12] = (TCP_HEADER as u8 / 4) << 4;
        let incoming = &ip[transport..];
        if incoming[13] & TCP_ACK != 0 {
            body[4..8].copy_from_slice(&incoming[8..12]);
            body[13] = TCP_RST;
        } else {
            let sequence_len = (ip_len - transport - usize::from(incoming[12] >> 4) * 4) as u32
                + u32::from(incoming[13] & TCP_SYN != 0)
                + u32::from(incoming[13] & TCP_FIN != 0);
            let ack = be32(incoming, 4).wrapping_add(sequence_len);
            body[8..12].copy_from_slice(&ack.to_be_bytes());
            body[13] = TCP_RST | TCP_ACK;
        }
        let check = checksum(pseudo + sum(body));
        body[16..18].copy_from_slice(&check.to_be_bytes());
    } else {
        // RFC 792 destination-unreachable/port; RFC 4443 destination-unreachable/port.
        body[0] = if ipv6 { 1 } else { 3 };
        body[1] = if ipv6 { 4 } else { 3 };
        body[ICMP_HEADER..].copy_from_slice(&ip[..quote]);
        let check = checksum(sum(body) + if ipv6 { pseudo } else { 0 });
        body[2..4].copy_from_slice(&check.to_be_bytes());
    }
    Some(Response {
        bytes,
        ipv6,
        tcp,
        target_v4: flow.source[..4].try_into().unwrap(),
    })
}

#[cfg(test)]
#[path = "reject_packet_tests.rs"]
pub(crate) mod tests;
