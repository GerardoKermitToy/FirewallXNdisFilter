extern crate std;
use super::*;
use std::vec;

pub(crate) fn frame(ipv6: bool, tcp: bool, payload: usize) -> Vec<u8> {
    let ip_header = if ipv6 { 40 } else { 20 };
    let transport_header = if tcp { 20 } else { 8 };
    let mut b = vec![0; 14 + ip_header + transport_header + payload];
    b[..6].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
    b[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
    b[12..14].copy_from_slice(&(if ipv6 { 0x86ddu16 } else { 0x0800 }).to_be_bytes());
    let proto = if tcp { TCP } else { UDP };
    if ipv6 {
        b[14] = 0x60;
        b[18..20].copy_from_slice(&((transport_header + payload) as u16).to_be_bytes());
        b[20] = proto;
        b[21] = 31;
        b[22..26].copy_from_slice(&[0x20, 1, 0xd, 0xb8]);
        b[37] = 1;
        b[38..42].copy_from_slice(&[0x20, 1, 0xd, 0xb8]);
        b[53] = 2;
    } else {
        b[14] = 0x45;
        b[16..18].copy_from_slice(&((ip_header + transport_header + payload) as u16).to_be_bytes());
        b[22] = 31;
        b[23] = proto;
        b[26..30].copy_from_slice(&[192, 0, 2, 1]);
        b[30..34].copy_from_slice(&[192, 0, 2, 2]);
        let check = checksum(sum(&b[14..34]));
        b[24..26].copy_from_slice(&check.to_be_bytes());
    }
    let t = 14 + ip_header;
    b[t..t + 2].copy_from_slice(&12345u16.to_be_bytes());
    b[t + 2..t + 4].copy_from_slice(&443u16.to_be_bytes());
    if tcp {
        b[t + 4..t + 8].copy_from_slice(&0xffff_fffeu32.to_be_bytes());
        b[t + 8..t + 12].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        b[t + 12] = 0x50;
        b[t + 13] = TCP_SYN;
    } else {
        b[t + 4..t + 6].copy_from_slice(&((8 + payload) as u16).to_be_bytes());
    }
    for (i, byte) in b[t + transport_header..].iter_mut().enumerate() {
        *byte = i as u8;
    }
    b
}

fn verify(response: &Response, original: &[u8], l2: usize) {
    let b = &response.bytes;
    assert_eq!(&b[..6], &original[6..12]);
    assert_eq!(&b[6..12], &original[..6]);
    assert_eq!(&b[12..l2], &original[12..l2]);
    let ip = &b[l2..];
    let (offset, len, pseudo) = if response.ipv6 {
        let len = usize::from(be16(ip, 4));
        assert_eq!(&ip[8..24], &original[l2 + 24..l2 + 40]);
        assert_eq!(&ip[24..40], &original[l2 + 8..l2 + 24]);
        (40, len, sum(&ip[8..40]) + len as u32 + u32::from(ip[6]))
    } else {
        assert_eq!(checksum(sum(&ip[..20])), 0);
        assert_eq!(&ip[12..16], &original[l2 + 16..l2 + 20]);
        assert_eq!(&ip[16..20], &original[l2 + 12..l2 + 16]);
        let len = usize::from(be16(ip, 2)) - 20;
        (20, len, sum(&ip[12..20]) + len as u32 + u32::from(ip[9]))
    };
    let body = &ip[offset..offset + len];
    assert_eq!(
        checksum(
            sum(body)
                + if response.tcp || response.ipv6 {
                    pseudo
                } else {
                    0
                }
        ),
        0
    );
    assert!(ip[offset + len..].iter().all(|&b| b == 0));
    assert!(b.len() >= 60);
    if !response.ipv6 {
        assert_eq!(be16(ip, 4), 0);
        assert_eq!(be16(ip, 6), IPV4_DONT_FRAGMENT);
    }
}

#[test]
fn udp_unreachable_has_standard_codes_quote_and_checksums() {
    for ipv6 in [false, true] {
        for payload in [0, 1, 100, 2000] {
            let mut source = frame(ipv6, false, payload);
            let length = source.len();
            source.extend_from_slice(&[0xab; 32]); // Ethernet padding is not quoted.
            let response =
                build(&source[..source.len().min(SNAPSHOT)], source.len(), false).unwrap();
            verify(&response, &source, 14);
            assert!(!response.tcp);
            let header = if ipv6 { 40 } else { 20 };
            let max_quote = if ipv6 { 1232 } else { 548 };
            let quote = (length - 14).min(max_quote);
            let body = &response.bytes[14 + header..14 + header + 8 + quote];
            assert_eq!(&body[..2], if ipv6 { &[1, 4] } else { &[3, 3] });
            assert_eq!(&body[4..8], &[0; 4]);
            assert_eq!(&body[8..], &source[14..14 + quote]);
            assert!(response.bytes.len() - 14 <= if ipv6 { 1280 } else { 576 });
        }
    }
}

#[test]
fn tcp_resets_follow_ack_and_sequence_space_rules() {
    for ipv6 in [false, true] {
        for (flags, payload, expected_ack) in [
            (TCP_SYN, 0, 0xffff_ffff),
            (TCP_SYN, 5, 4),
            (TCP_FIN, 5, 4),
            (0, 5, 3),
        ] {
            let mut source = frame(ipv6, true, payload);
            let offset = 14 + if ipv6 { 40 } else { 20 };
            source[offset + 13] = flags;
            let response = build(&source, source.len(), false).unwrap();
            verify(&response, &source, 14);
            let tcp = &response.bytes[offset..offset + 20];
            assert_eq!(be16(tcp, 0), 443);
            assert_eq!(be16(tcp, 2), 12345);
            assert_eq!(be32(tcp, 4), 0);
            assert_eq!(be32(tcp, 8), expected_ack);
            assert_eq!(tcp[13], TCP_RST | TCP_ACK);
        }
        let mut source = frame(ipv6, true, 100);
        let offset = 14 + if ipv6 { 40 } else { 20 };
        source[offset + 13] = TCP_ACK | TCP_FIN;
        for offload in [false, true] {
            let response = build(&source, source.len(), offload).unwrap();
            verify(&response, &source, 14);
            let tcp = &response.bytes[offset..offset + 20];
            assert_eq!(be32(tcp, 4), 0x1234_5678);
            assert_eq!(be32(tcp, 8), 0);
            assert_eq!(tcp[13], TCP_RST);
        }
        source[offset + 13] |= TCP_RST;
        assert!(build(&source, source.len(), false).is_none());
    }
}

#[test]
fn vlan_tags_ipv4_options_and_ipv6_destination_options_are_preserved_in_quotes() {
    for ipv6 in [false, true] {
        let mut source = frame(ipv6, false, 11);
        if ipv6 {
            source.splice(54..54, [UDP, 0, 1, 4, 0, 0, 0, 0]);
            source[20] = 60;
            let payload = be16(&source, 18) + 8;
            source[18..20].copy_from_slice(&payload.to_be_bytes());
        } else {
            source.splice(34..34, [1, 1, 1, 0]);
            source[14] = 0x46;
            let total = be16(&source, 16) + 4;
            source[16..18].copy_from_slice(&total.to_be_bytes());
        }
        for tags in 0..=2 {
            let mut tagged = source.clone();
            for _ in 0..tags {
                tagged.splice(12..12, [0x81, 0, 0x12, 0x34]);
            }
            let l2 = 14 + tags * 4;
            let response = build(&tagged, tagged.len(), false).unwrap();
            verify(&response, &tagged, l2);
            let header = if ipv6 { 40 } else { 20 };
            assert_eq!(
                &response.bytes[l2 + header + 8..l2 + header + 8 + tagged.len() - l2],
                &tagged[l2..]
            );
        }
    }
}

#[test]
fn unsafe_or_incomplete_inputs_do_not_generate_errors() {
    for ipv6 in [false, true] {
        for tcp in [false, true] {
            let source = frame(ipv6, tcp, 50);
            let transport = 14 + if ipv6 { 40 } else { 20 };
            for prefix in 0..transport + if tcp { 20 } else { 8 } {
                assert!(build(&source[..prefix], source.len(), false).is_none());
            }
            let mut bad = source.clone();
            bad[0] |= 1;
            assert!(build(&bad, bad.len(), false).is_none());
            bad = source.clone();
            bad[6] |= 1;
            assert!(build(&bad, bad.len(), false).is_none());
            bad = source.clone();
            if ipv6 {
                bad[22..38].fill(0);
            } else {
                bad[26] = 0;
            }
            assert!(build(&bad, bad.len(), false).is_none());
            bad = source.clone();
            if ipv6 {
                bad[38] = 0xff;
            } else {
                bad[30] = 224;
            }
            assert!(build(&bad, bad.len(), false).is_none());
            bad = source.clone();
            if ipv6 {
                bad[20] = 44;
            } else {
                bad[20] = 0x20;
            }
            assert!(build(&bad, bad.len(), false).is_none());
            assert!(build(&source, source.len(), true).is_none()); // UDP offload or SYN without ACK.
        }
    }
}

#[test]
fn reply_transport_must_fit_the_classifiers_bounded_prefix() {
    for tcp in [false, true] {
        let mut source = frame(true, tcp, 0);
        // One valid, long destination-options header: the transport exists in
        // storage but not in the ordinary classifier's 320-byte prefix.
        let mut extension = vec![0; 280];
        extension[0] = if tcp { TCP } else { UDP };
        extension[1] = 34;
        source.splice(54..54, extension);
        source[20] = 60;
        let len = be16(&source, 18) + 280;
        source[18..20].copy_from_slice(&len.to_be_bytes());
        assert!(build(&source, source.len(), false).is_none());
        assert!(build(&source, source.len(), true).is_none());
    }
}

#[test]
fn tcp_options_and_large_ack_offloads_do_not_guess_segment_sequence_lengths() {
    for ipv6 in [false, true] {
        let transport = 14 + if ipv6 { 40 } else { 20 };
        let mut source = frame(ipv6, true, 5);
        source.splice(transport + 20..transport + 20, [1, 1, 1, 0]);
        source[transport + 12] = 0x60;
        let length_field = if ipv6 { 18 } else { 16 };
        let len = be16(&source, length_field) + 4;
        source[length_field..length_field + 2].copy_from_slice(&len.to_be_bytes());
        let response = build(&source, source.len(), false).unwrap();
        verify(&response, &source, 14);
        assert_eq!(be32(&response.bytes, transport + 8), 4);

        let mut large = frame(
            ipv6,
            true,
            firewallx_protocol::MAX_PAYLOAD - if ipv6 { 60 } else { 40 },
        );
        large[transport + 13] = TCP_ACK;
        let response = build(&large[..SNAPSHOT], large.len(), true).unwrap();
        verify(&response, &large, 14);
        assert_eq!(be32(&response.bytes, transport + 4), 0x1234_5678);
        assert_eq!(response.bytes[transport + 13], TCP_RST);
    }
}

#[test]
fn source_routing_ipsec_and_empty_ethernet_addresses_never_get_replies() {
    for tcp in [false, true] {
        for ipv6 in [false, true] {
            let source = frame(ipv6, tcp, 0);
            for mac in [0..6, 6..12] {
                let mut invalid = source.clone();
                invalid[mac].fill(0);
                assert!(build(&invalid, invalid.len(), false).is_none());
            }
            if ipv6 {
                for kind in [43, 44, 50, 51] {
                    let mut invalid = source.clone();
                    invalid.splice(54..54, [if tcp { TCP } else { UDP }, 0, 0, 0, 0, 0, 0, 0]);
                    invalid[20] = kind;
                    let len = be16(&invalid, 18) + 8;
                    invalid[18..20].copy_from_slice(&len.to_be_bytes());
                    assert!(build(&invalid, invalid.len(), false).is_none());
                }
            } else {
                for kind in [131, 137] {
                    let mut invalid = source.clone();
                    invalid.splice(34..34, [kind, 3, 4, 0]);
                    invalid[14] = 0x46;
                    let len = be16(&invalid, 16) + 4;
                    invalid[16..18].copy_from_slice(&len.to_be_bytes());
                    assert!(build(&invalid, invalid.len(), false).is_none());
                }
            }
        }
    }
}

#[test]
fn every_header_byte_mutation_is_bounded() {
    for ipv6 in [false, true] {
        for tcp in [false, true] {
            let source = frame(ipv6, tcp, 100);
            for offset in 12..source.len().min(90) {
                for value in [0, 1, 0x3f, 0x80, 0xff] {
                    let mut mutated = source.clone();
                    mutated[offset] = value;
                    if let Some(response) = build(&mutated, mutated.len(), false) {
                        assert!(response.bytes.len() <= 1302);
                    }
                }
            }
        }
    }
}
