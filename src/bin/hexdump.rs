use std::env;
use std::fmt::Write;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = env::args().nth(1).ok_or("usage: hexdump <file>")?;

    let data = std::fs::read(&path)?;
    for (i, set) in data.chunks(16).enumerate() {
        let mut hex = String::new();
        let mut ascii = String::new();

        for &b in set {
            write!(hex, "{:02x} ", b)?;

            let c = if b.is_ascii_graphic() || b == b' ' {
                b as char
            } else {
                '.'
            };
            ascii.push(c);
        }

        println!("{:08x}  {:<48} {}", i * 16, hex, ascii);
    }

    println!("path is {path}");
    Ok(())
}
