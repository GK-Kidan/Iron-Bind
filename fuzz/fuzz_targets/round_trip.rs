#![no_main]

use libfuzzer_sys::fuzz_target;
use iron_bind::dns::buffer::PacketBuffer;
use iron_bind::dns::message::Message;

fuzz_target!(|data: &[u8]| {
    let mut buf = PacketBuffer::new(data);
    if let Ok(msg) = Message::parse(&mut buf) {
        let _ = msg.serialise();
    }
});