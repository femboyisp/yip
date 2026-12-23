#![no_main]

//! `yip_utls` parses the ServerHello of whatever server the client connects
//! to (or the REALITY destination it captures). Neither parser may panic, and
//! the two share one header walk, so a hello the strict parser accepts must
//! also parse as a shape with the same suite and group.

use libfuzzer_sys::fuzz_target;
use yip_utls::handshake::{parse_server_hello, parse_server_hello_shape};

fn check(msg: &[u8]) {
    let strict = parse_server_hello(msg);
    let shape = parse_server_hello_shape(msg);
    if let Ok(info) = strict {
        let shape = shape.expect("a hello parse_server_hello accepts must parse as a shape");
        assert_eq!(shape.cipher_suite, info.suite);
        assert_eq!(shape.key_share_group, info.group);
    }
}

fuzz_target!(|data: &[u8]| {
    check(data);
    if data.len() <= 0x00FF_FFFF {
        let len = data.len() as u32;
        let mut msg = Vec::with_capacity(4 + data.len());
        msg.push(0x02);
        msg.extend_from_slice(&len.to_be_bytes()[1..]);
        msg.extend_from_slice(data);
        check(&msg);
    }
});
