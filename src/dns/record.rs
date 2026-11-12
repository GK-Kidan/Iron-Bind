use std::net::{Ipv4Addr, Ipv6Addr};

use crate::dns::buffer::PacketBuffer;
use crate::dns::name::Name;
use crate::dns::writer::PacketWriter;
use crate::error::ParseError;

#[derive(Debug, Clone, PartialEq)]
pub enum Record {
    A {
        name: Name,
        ttl: u32,
        addr: Ipv4Addr,
    },
    Aaaa {
        name: Name,
        ttl: u32,
        addr: Ipv6Addr,
    },
    Cname {
        name: Name,
        ttl: u32,
        target: Name,
    },
    Unknown {
        name: Name,
        ttl: u32,
        rtype: u16,
        class: u16,
        rdata: Vec<u8>,
    },
    Ns {
        name: Name,
        ttl: u32,
        host: Name,
    },
}

impl Record {
    pub fn ttl(r: &Record) -> u32 {
        match r {
            Record::A { ttl, .. } => *ttl,
            Record::Aaaa { ttl, .. } => *ttl,
            Record::Cname { ttl, .. } => *ttl,
            Record::Unknown { ttl, .. } => *ttl,
            Record::Ns { ttl, .. } => *ttl,
        }
    }

    pub fn set_ttl(&mut self, new: u32) {
        match self {
            Record::A { ttl, .. } => *ttl = new,
            Record::Aaaa { ttl, .. } => *ttl = new,
            Record::Cname { ttl, .. } => *ttl = new,
            Record::Unknown { ttl, .. } => *ttl = new,
            Record::Ns { ttl, .. } => *ttl = new,
        }
    }

    pub fn parse(buf: &mut PacketBuffer) -> Result<Record, ParseError> {
        let name = buf.read_name()?;
        let rtype = buf.read_u16()?;
        let class = buf.read_u16()?;
        let ttl = buf.read_u32()?;
        let rdlength = buf.read_u16()? as usize;

        match rtype {
            1 => {
                let addr = Ipv4Addr::from(buf.read_u32()?);
                Ok(Record::A { name, ttl, addr })
            }

            2 => {
                let host = buf.read_name()?;
                Ok(Record::Ns { name, ttl, host })
            }

            28 => {
                let bytes: [u8; 16] = buf
                    .read_bytes(16)?
                    .try_into()
                    .map_err(|_| ParseError::Malformed)?;
                let addr = Ipv6Addr::from(bytes);
                Ok(Record::Aaaa { name, ttl, addr })
            }

            5 => {
                let target = buf.read_name()?;
                Ok(Record::Cname { name, ttl, target })
            }

            _ => {
                let rdata = buf.read_bytes(rdlength)?.to_vec();
                Ok(Record::Unknown {
                    name,
                    ttl,
                    rtype,
                    class,
                    rdata,
                })
            }
        }
    }

    pub fn write(&self, w: &mut PacketWriter) -> Result<(), ParseError> {
        match self {
            Record::A { name, ttl, addr } => {
                name.write(w)?;
                w.write_u16(1);
                w.write_u16(1);
                w.write_u32(*ttl);
                w.write_u16(4);
                w.write_bytes(&addr.octets());
            }

            Record::Aaaa { name, ttl, addr } => {
                name.write(w)?;
                w.write_u16(28);
                w.write_u16(1);
                w.write_u32(*ttl);
                w.write_u16(16);
                w.write_bytes(&addr.octets());
            }

            Record::Cname { name, ttl, target } => {
                name.write(w)?;
                w.write_u16(5);
                w.write_u16(1);
                w.write_u32(*ttl);

                let len_pos = w.len();
                w.write_u16(0);
                let start = w.len();
                target.write(w)?;
                let rdlength = (w.len() - start) as u16;
                w.patch_u16(len_pos, rdlength);
            }

            Record::Unknown {
                name,
                ttl,
                rtype,
                class,
                rdata,
            } => {
                name.write(w)?;
                w.write_u16(*rtype);
                w.write_u16(*class);
                w.write_u32(*ttl);
                if rdata.len() > u16::MAX as usize {
                    return Err(ParseError::Malformed);
                }
                w.write_u16(rdata.len() as u16);
                w.write_bytes(rdata);
            }

            Record::Ns { name, ttl, host } => {
                name.write(w)?;
                w.write_u16(2);
                w.write_u16(1);
                w.write_u32(*ttl);

                let len_pos = w.len();
                w.write_u16(0);
                let start = w.len();
                host.write(w)?;
                let rdlength = (w.len() - start) as u16;
                w.patch_u16(len_pos, rdlength);
            }
        }
        Ok(())
    }
}
