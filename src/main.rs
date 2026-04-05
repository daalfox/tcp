use std::{collections::HashMap, io, net::Ipv4Addr};

use etherparse::IpNumber;
use tun_tap::Mode;

mod tcp;

#[derive(Debug, Clone, Copy, Hash, Eq, PartialEq)]
struct Quad {
    src: (Ipv4Addr, u16),
    dst: (Ipv4Addr, u16),
}

fn main() -> io::Result<()> {
    let mut connections: HashMap<Quad, tcp::State> = Default::default();

    let nic = tun_tap::Iface::new("tun0", Mode::Tun)?;
    let mut buf = [0u8; 1504];
    loop {
        let nbytes = nic.recv(&mut buf)?;
        let eth_proto = u16::from_be_bytes([buf[2], buf[3]]);
        // not ipv4
        if eth_proto != 0x0800 {
            continue;
        }

        match etherparse::Ipv4HeaderSlice::from_slice(&buf[4..nbytes]) {
            Ok(iph) => {
                // not tcp
                if iph.protocol() != IpNumber::TCP {
                    continue;
                }

                let src = iph.source_addr();
                let dst = iph.destination_addr();

                match etherparse::TcpHeaderSlice::from_slice(&buf[4 + iph.slice().len()..nbytes]) {
                    Ok(tcph) => {
                        let datai = 4 + iph.slice().len() + tcph.slice().len();
                        connections
                            .entry(Quad {
                                src: (src, tcph.source_port()),
                                dst: (dst, tcph.destination_port()),
                            })
                            .or_default()
                            .on_packet(iph, tcph, &buf[datai..nbytes]);
                    }
                    Err(e) => {
                        eprintln!("ignoring weird tcp packet: {e:?}");
                    }
                }
            }
            Err(e) => {
                eprintln!("ignoring weird packet: {e:?}");
            }
        }
    }

    #[allow(unreachable_code)]
    Ok(())
}
