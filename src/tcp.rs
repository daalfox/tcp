use std::io;

use etherparse::{IpNumber, Ipv4HeaderSlice, TcpHeaderSlice};

#[derive(Default)]
pub enum State {
    Closed,
    #[default]
    Listen,
    SynRcvd,
    Estab,
}

#[derive(Default)]
pub struct Connection {
    state: State,
    send: SendSequenceSpace,
    recv: RecvSequenceSpace,
}

impl Connection {
    pub(crate) fn accept(
        nic: &mut tun_tap::Iface,
        iph: Ipv4HeaderSlice<'_>,
        tcph: TcpHeaderSlice<'_>,
        data: &[u8],
    ) -> io::Result<Option<Connection>> {
        let mut buf = [0u8; 1500];
        if !tcph.syn() {
            return Ok(None);
        }

        let iss = 0;
        let c = Connection {
            state: State::SynRcvd,
            send: SendSequenceSpace {
                iss,
                una: iss,
                nxt: iss + 1,
                wnd: 10,
                up: false,

                // TBD
                wl1: 0,
                wl2: 0,
            },
            recv: RecvSequenceSpace {
                nxt: tcph.sequence_number() + 1,
                wnd: tcph.window_size(),
                up: false,
                irs: tcph.sequence_number(),
            },
        };

        let mut syn_ack = etherparse::TcpHeader::new(
            tcph.destination_port(),
            tcph.source_port(),
            c.send.iss,
            c.send.wnd,
        );
        syn_ack.acknowledgment_number = c.recv.nxt;
        syn_ack.syn = true;
        syn_ack.ack = true;

        let ip_header = etherparse::Ipv4Header::new(
            syn_ack.header_len_u16(),
            64,
            IpNumber::TCP,
            iph.destination(),
            iph.source(),
        )
        .unwrap();

        let unwritten = {
            let mut unwritten = &mut buf[..];
            ip_header
                .write(&mut unwritten)
                .expect("failed to write ip header");
            syn_ack
                .write(&mut unwritten)
                .expect("failed to write syn_ack");
            unwritten.len()
        };

        nic.send(&buf[..buf.len() - unwritten])?;

        Ok(Some(c))
    }

    pub(crate) fn on_packet(
        &mut self,
        nic: &mut tun_tap::Iface,
        iph: Ipv4HeaderSlice<'_>,
        tcph: TcpHeaderSlice<'_>,
        data: &[u8],
    ) -> io::Result<()> {
        unimplemented!()
    }
}

/// State of the send sequence space (RFC 793 S3.2 F4)
///
/// ```
///            1         2          3          4
///       ----------|----------|----------|----------
///              SND.UNA    SND.NXT    SND.UNA
///                                   +SND.WND
///
/// 1 - old sequence numbers which have been acknowledged
/// 2 - sequence numbers of unacknowledged data
/// 3 - sequence numbers allowed for new data transmission
/// 4 - future sequence numbers which are not yet allowed
/// ```
#[derive(Default)]
struct SendSequenceSpace {
    /// SND.UNA - send unacknowledged
    una: u32,
    /// SND.NXT - send next
    nxt: u32,
    /// SND.WND - send window
    wnd: u16,
    /// SND.UP - send urgent pointer
    up: bool,
    /// SND.WL1 - segment sequence number used for last window update
    wl1: usize,
    /// SND.WL2 - segment acknowledgment number used for last window update
    wl2: usize,
    /// ISS - initial send sequence number
    iss: u32,
}

/// State of the receive sequence space (RFC 793 S3.2 F5)
///
/// ```
///                 1          2          3
///            ----------|----------|----------
///                   RCV.NXT    RCV.NXT
///                             +RCV.WND
///
/// 1 - old sequence numbers which have been acknowledged
/// 2 - sequence numbers allowed for new reception
/// 3 - future sequence numbers which are not yet allowed
/// ```
#[derive(Default)]
struct RecvSequenceSpace {
    /// RCV.NXT - receive next
    nxt: u32,
    /// RCV.WND - receive window
    wnd: u16,
    /// RCV.UP - receive urgent pointer
    up: bool,
    /// IRS - initial receive sequence number
    irs: u32,
}
