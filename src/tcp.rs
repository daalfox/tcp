use etherparse::{Ipv4HeaderSlice, TcpHeaderSlice};

pub struct State {}
impl Default for State {
    fn default() -> Self {
        Self {}
    }
}

impl State {
    pub(crate) fn on_packet(
        &self,
        iph: Ipv4HeaderSlice<'_>,
        tcph: TcpHeaderSlice<'_>,
        data: &[u8],
    ) {
        eprintln!(
            "{}:{} → {}:{}  {} bytes of tcp",
            iph.source_addr(),
            tcph.source_port(),
            iph.destination_addr(),
            tcph.destination_port(),
            data.len()
        );
    }
}
