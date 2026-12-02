//! Regression tests: malformed packets from the wire must yield errors, never panics.
use adns_proto::{Packet, PacketParseError};

fn header(qd: u16, ar: u16) -> Vec<u8> {
    let mut v = vec![0x12, 0x34, 0x00, 0x00];
    v.extend(qd.to_be_bytes());
    v.extend(0u16.to_be_bytes());
    v.extend(0u16.to_be_bytes());
    v.extend(ar.to_be_bytes());
    v
}

#[test]
fn name_longer_than_255_bytes_is_an_error() {
    let mut p = header(1, 0);
    for _ in 0..5 {
        p.push(63);
        p.extend([b'a'; 63]);
    }
    p.push(0);
    p.extend([0, 1, 0, 1]);
    assert!(matches!(
        Packet::parse(&p),
        Err(PacketParseError::CorruptName)
    ));
}

#[test]
fn trailing_tsig_with_garbage_rdata_is_an_error() {
    let mut p = header(0, 1);
    p.push(0); // root
    p.extend(250u16.to_be_bytes()); // TSIG
    p.extend(255u16.to_be_bytes()); // ANY
    p.extend(0u32.to_be_bytes());
    p.extend(1u16.to_be_bytes());
    p.push(0xff);
    assert!(matches!(
        Packet::parse(&p),
        Err(PacketParseError::CorruptRecord)
    ));
}

#[test]
fn huge_header_counts_do_not_preallocate() {
    // 12-byte packet claiming 65535 of everything: must fail fast, not allocate.
    let mut p = vec![0x12, 0x34, 0x00, 0x00];
    for _ in 0..4 {
        p.extend(u16::MAX.to_be_bytes());
    }
    assert!(Packet::parse(&p).is_err());
}

#[test]
fn serialize_with_tiny_max_size_keeps_header() {
    let mut p = header(1, 0);
    p.extend([1, b'a', 0, 0, 1, 0, 1]);
    let (pkt, _) = Packet::parse(&p).unwrap();
    let out = pkt.serialize(5);
    assert!(out.len() >= 12);
}

#[test]
fn long_txt_is_split_into_character_strings() {
    use adns_proto::{Record, TypeData};
    let long = "v=DKIM1; k=rsa; p=".to_string() + &"A".repeat(400);
    let mut pkt = Packet::default();
    pkt.answers.push(Record::new(
        "x._domainkey.rq.fo".parse().unwrap(),
        300,
        TypeData::TXT(smallvec::smallvec![long.clone()]),
    ));
    let bytes = pkt.serialize(65535);
    let (back, _) = Packet::parse(&bytes).unwrap();
    match &back.answers[0].data {
        TypeData::TXT(parts) => assert_eq!(parts.concat(), long),
        other => panic!("unexpected {other:?}"),
    }
}
