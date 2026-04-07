use std::io::{self, Error};

use etherparse::{IpNumber, Ipv4HeaderSlice, TcpHeaderSlice};

pub enum State {
    SynRcvd,
    Estab,
}

pub struct Connection {
    state: State,
    send: SendSequenceSpace,
    recv: RecvSequenceSpace,
    ip_header: etherparse::Ipv4Header,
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
        let mut c = Connection {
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
            ip_header: etherparse::Ipv4Header::new(
                0,
                64,
                IpNumber::TCP,
                iph.destination(),
                iph.source(),
            )
            .unwrap(),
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
        // 0 is for data which is empty in this case
        c.ip_header
            .set_payload_len(syn_ack.header_len() + 0)
            .expect("failed to set payload len for ip header");

        let unwritten = {
            let mut unwritten = &mut buf[..];
            c.ip_header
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
        if !valid_ack(self.send.una, tcph.acknowledgment_number(), self.send.nxt) {
            return Ok(());
        }

        let seqn = tcph.sequence_number();
        if tcph.syn() || tcph.fin() {
            if !valid_seq(
                self.recv.nxt,
                (seqn, seqn + data.len() as u32),
                self.recv.wnd,
            ) {
                return Ok(());
            }
        }

        if !valid_seq(
            self.recv.nxt,
            (seqn, seqn + data.len() as u32 - 1),
            self.recv.wnd,
        ) {
            return Ok(());
        }

        match self.state {
            State::SynRcvd => {
                // expected ack for our syn
                Ok(())
            }
            State::Estab => todo!(),
        }
    }
}

/// acceptable sequence check
/// RCV.NXT =< SEG.SEQ < RCV.NXT+RCV.WND
/// or
/// RCV.NXT =< SEG.SEQ+SEG.LEN-1 < RCV.NXT+RCV.WND
///
/// first and last sequence numbers can be the same in case of no data
fn valid_seq(nxt: u32, (first_seq, last_seq): (u32, u32), wnd: u16) -> bool {
    if wnd == 0 {
        return first_seq == nxt;
    }
    let first_seq_distance = first_seq.wrapping_sub(nxt);
    let last_seq_distance = last_seq.wrapping_sub(nxt);

    first_seq_distance < wnd.into() || last_seq_distance < wnd.into()
}

/// acceptable ack check
/// SND.UNA < SEG.ACK =< SND.NXT
fn valid_ack(una: u32, ack: u32, nxt: u32) -> bool {
    let ack_distance = ack.wrapping_sub(una);
    let nxt_distance = nxt.wrapping_sub(una);
    // 0 < (ack - una) <= (nxt - una), all mod 2^32
    ack_distance > 0 && ack_distance <= nxt_distance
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
