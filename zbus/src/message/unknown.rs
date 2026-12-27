//! Messages with header fields and flags that zbus doesn't know, which the D-Bus specification asks
//! to be ignored (RUSTSEC-2026-0724).

use super::*;
use test_log::test;
use zvariant::serialized::Context;

/// The bytes of a method call to `/` of member `m` from `:1.7`, with `flags`, and with `extra` as
/// the bytes of a field between those zbus knows.
fn call(big: bool, flags: u8, extra: &[u8]) -> Vec<u8> {
    let u32_bytes = |n: usize| match big {
        true => (n as u32).to_be_bytes(),
        false => (n as u32).to_le_bytes(),
    };
    let pad = |bytes: &mut Vec<u8>| bytes.resize(bytes.len().next_multiple_of(8), 0);
    let text = |code: u8, signature: u8, value: &str| {
        let mut field = vec![code, 1, signature, 0];
        field.extend(u32_bytes(value.len()));
        field.extend(value.as_bytes());
        field.push(0);
        field
    };
    let mut fields = vec![];
    for field in [
        text(1, b'o', "/"),
        extra.to_vec(),
        text(3, b's', "m"),
        text(7, b's', ":1.7"),
    ] {
        pad(&mut fields);
        fields.extend(field);
    }
    let mut bytes = vec![if big { b'B' } else { b'l' }, 1, flags, 1];
    bytes.extend(u32_bytes(0));
    bytes.extend(u32_bytes(1));
    bytes.extend(u32_bytes(fields.len()));
    bytes.extend(fields);
    pad(&mut bytes);
    bytes
}

fn read(big: bool, flags: u8, extra: &[u8]) -> Result<Message> {
    let endian = if big { Endian::Big } else { Endian::Little };
    let data = serialized::Data::new(call(big, flags, extra), Context::new_dbus(endian, 0));
    Message::from_raw_parts(data, 1)
}

fn assert_known_fields(msg: &Message) {
    let header = msg.header();
    assert_eq!(header.path().unwrap(), "/");
    assert_eq!(header.member().unwrap(), "m");
    assert_eq!(header.sender().unwrap(), ":1.7");
}

/// Little-endian fields with an unknown code, of every kind of value.
fn unknown_fields() -> Vec<Vec<u8>> {
    let array_of_u64 = [
        10, 2, b'a', b't', 0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8,
    ];
    vec![
        vec![10, 1, b'y', 0, 1],
        vec![255, 1, b'u', 0, 1, 0, 0, 0],
        vec![10, 1, b's', 0, 1, 0, 0, 0, b'x', 0],
        vec![10, 1, b'g', 0, 1, b'x', 0],
        // A file descriptor that didn't come with the message.
        vec![10, 1, b'h', 0, 9, 0, 0, 0],
        vec![10, 1, b'v', 0, 1, b'y', 0, 7],
        array_of_u64.to_vec(),
        // An empty array: its length doesn't count the padding, which is there all the same.
        vec![10, 2, b'a', b't', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        vec![
            10, 5, b'a', b'{', b's', b'v', b'}', 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
        vec![10, 4, b'(', b'y', b'u', b')', 0, 0, 5, 0, 0, 0, 6, 0, 0, 0],
    ]
}

#[test]
fn unknown_fields_are_ignored() {
    for field in unknown_fields() {
        assert_known_fields(&read(false, 0, &field).unwrap_or_else(|e| panic!("{field:?}: {e}")));
    }
    assert_known_fields(&read(true, 0, &[10, 1, b'u', 0, 0, 0, 0, 1]).unwrap());
}

/// What isn't well-formed is still refused, without a panic.
#[test]
fn malformed_unknown_fields_are_refused() {
    for field in [
        // Code 0 is invalid, not unknown.
        &[0, 1, b'y', 0, 1][..],
        // No signature, two types, no such type.
        &[10, 0, 0, 0],
        &[10, 2, b'y', b'y', 0, 0, 0, 0, 1, 1],
        &[10, 1, b'!', 0, 1],
        // Past the end of the fields.
        &[10, 1, b's', 0, 255, 255, 255, 255, 0],
        &[10, 2, b'a', b'y', 0, 0, 0, 0, 255, 0, 0, 0],
        // Padding that isn't 0.
        &[10, 2, b'a', b'y', 0, 1, 0, 0, 0, 0, 0, 0],
    ] {
        assert!(read(false, 0, field).is_err(), "{field:?}");
    }
    // Variants in variants, past what the specification allows.
    let mut nested = vec![10];
    nested.extend([1, b'v', 0].repeat(200));
    nested.extend([1, b'y', 0, 1]);
    assert!(read(false, 0, &nested).is_err());
}

/// Any changed byte in such a field gives a message or an error, never a panic.
#[test]
fn damaged_messages_never_panic() {
    for field in unknown_fields() {
        let whole = call(false, 0, &field);
        let start = whole.windows(field.len()).position(|w| w == field).unwrap();
        for at in start..start + field.len() {
            for byte in [0, 1, 8, 10, b'(', b'a', b'v', 127, 255] {
                let mut bytes = whole.clone();
                bytes[at] = byte;
                let data = serialized::Data::new(bytes, Context::new_dbus(Endian::Little, 0));
                if let Ok(msg) = Message::from_raw_parts(data, 1) {
                    let _ = format!("{msg:?}");
                }
            }
        }
    }
}

#[test]
fn unknown_flags_are_ignored() {
    let msg = read(false, 0xf8 | Flags::NoAutoStart as u8, &[10, 1, b'y', 0, 1]).unwrap();
    assert_eq!(msg.primary_header().flags(), Flags::NoAutoStart);
    assert_known_fields(&msg);
}

/// The connection reads on after such messages, those with file descriptors waiting too.
#[cfg(all(unix, feature = "async-io"))]
#[test]
fn the_connection_reads_on() {
    use crate::connection::socket::ReadHalf;

    crate::block_on(async {
        let mut fields = unknown_fields();
        fields.push(vec![]);
        let mut stream: Vec<u8> = fields.iter().flat_map(|f| call(false, 0x80, f)).collect();
        let mut no_socket = NoSocket;
        for seq in 1..=fields.len() as u64 {
            let msg = no_socket
                .receive_message(seq, &mut stream, &mut vec![])
                .await
                .unwrap();
            assert_known_fields(&msg);
        }
        assert!(stream.is_empty());
    });

    #[derive(Debug)]
    struct NoSocket;

    #[async_trait::async_trait]
    impl ReadHalf for NoSocket {}
}
