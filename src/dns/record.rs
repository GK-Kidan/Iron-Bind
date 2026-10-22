use std::net::{Ipv4Addr, Ipv6Addr};

use crate::dns::buffer::PacketBuffer;
use crate::dns::name::Name;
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
        rdata: Vec<u8>,
    },
}

impl Record {
    pub fn parse(buf: &mut PacketBuffer) -> Result<Record, ParseError> {
        let name = buf.read_name()?;
        let rtype = buf.read_u16()?;
        let _class = buf.read_u16()?;
        let ttl = buf.read_u32()?;
        let rdlength = buf.read_u16()? as usize;

        match rtype {
            1 => {
                let addr = Ipv4Addr::from(buf.read_u32()?);
                Ok(Record::A { name, ttl, addr })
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
                    rdata,
                })
            }
        }
    }
}
