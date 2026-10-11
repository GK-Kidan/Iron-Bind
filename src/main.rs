mod dns;
mod error;

use dns::buffer::PacketBuffer;
use dns::header::Header;

const QUERY: [u8; 40] = [
    0xab, 0xcd, 0x01, 0x20, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x07, b'e', b'x', b'a',
    b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x29,
    0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut buf = PacketBuffer::new(&QUERY);
    let header = Header::parse(&mut buf)?;
    println!("{:#?}", header);

    let mut tiny = PacketBuffer::new(&[0x01, 0x02, 0x03]);
    println!("{:?}", tiny.read_u32());

    Ok(())
}

// cargo run --bin iron-bind
