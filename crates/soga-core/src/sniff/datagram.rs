use super::SniffConfig;
use super::quic::{QuicCryptoAssembler, sniff_quic_datagram_into};

/// Detected UDP datagram protocol & optional domain metadata.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DatagramSniffResult {
    pub domain: Option<String>,
    pub protocol: Option<&'static str>,
    pub is_bittorrent: bool,
}

/// BitTorrent UDP / Mainline DHT / BEP-15 UDP Tracker / BEP-29 uTP signature detector.
pub fn is_udp_bittorrent_packet(pkt: &[u8]) -> bool {
    if pkt.len() < 16 {
        return false;
    }

    // 1. BEP-15 BitTorrent UDP Tracker Connect Request magic `0x0000_0417_2710_1980` + action `0` (connect)
    let conn_id = u64::from_be_bytes([
        pkt[0], pkt[1], pkt[2], pkt[3], pkt[4], pkt[5], pkt[6], pkt[7],
    ]);
    let action = u32::from_be_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]);
    if conn_id == 0x0000_0417_2710_1980 && action == 0 {
        return true;
    }

    // 2. Mainline BitTorrent DHT Bencode KRPC dictionary signatures (`d1:ad2:id20:`, `d1:rd2:id20:`, `1:y1:q`, `d1:eli`)
    if pkt[0] == b'd' && pkt.ends_with(b"e") {
        if pkt.starts_with(b"d1:ad2:id20:")
            || pkt.starts_with(b"d1:rd2:id20:")
            || pkt.starts_with(b"d1:eli")
            || (find_subslice(pkt, b"1:y1:q") || find_subslice(pkt, b"1:y1:r"))
                && find_subslice(pkt, b"2:id20:")
        {
            return true;
        }
    }

    // 3. BEP-29 uTP (`ST_SYN = 4`, `version = 1` -> byte 0 == `0x41`, 20-byte header with valid extension <= 4 and non-zero window)
    if pkt.len() == 20 && pkt[0] == 0x41 && pkt[1] <= 4 {
        let wnd_size = u32::from_be_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]);
        let seq_nr = u16::from_be_bytes([pkt[16], pkt[17]]);
        let ack_nr = u16::from_be_bytes([pkt[18], pkt[19]]);
        // uTP ST_SYN always carries `ack_nr == 0`, `wnd_size > 0`, and `seq_nr != 0`.
        if ack_nr == 0 && wnd_size > 0 && seq_nr != 0 {
            return true;
        }
    }

    false
}

#[inline]
fn find_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Stateful per-UDP-session sniffer handling multi-datagram QUIC Initial `CRYPTO` reassembly
/// and UDP BitTorrent / DHT / Tracker / uTP detection.
#[derive(Clone, Debug, Default)]
pub struct UdpSessionSniffer {
    quic_assembler: QuicCryptoAssembler,
    packets_inspected: u8,
    done_quic: bool,
}

impl UdpSessionSniffer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` when at least one partial QUIC Initial `CRYPTO` fragment has been decrypted
    /// into `quic_assembler` and multi-packet `ClientHello` SNI reassembly is still in progress (`< 8` packets).
    #[inline]
    pub fn is_awaiting_quic_fragments(&self, cfg: &SniffConfig) -> bool {
        cfg.quic
            && !self.done_quic
            && self.packets_inspected < 8
            && !self.quic_assembler.is_empty()
    }

    /// Inspects an uplink UDP datagram (up to the first 8 packets of a flow for multi-packet PQ QUIC Initials)
    /// without mutating or consuming any payload bytes.
    pub fn inspect(&mut self, packet: &[u8], cfg: &SniffConfig) -> DatagramSniffResult {
        let mut out = DatagramSniffResult::default();

        if cfg.bt && is_udp_bittorrent_packet(packet) {
            out.protocol = Some("bt");
            out.is_bittorrent = true;
            return out;
        }

        if cfg.quic && !self.done_quic && self.packets_inspected < 8 {
            self.packets_inspected = self.packets_inspected.saturating_add(1);
            if let Some(sni) = sniff_quic_datagram_into(packet, &mut self.quic_assembler) {
                self.done_quic = true;
                out.domain = Some(sni);
                out.protocol = Some("quic");
            }
        }

        out
    }
}

/// Stateless single-datagram inspection helper.
pub fn sniff_datagram(packet: &[u8], cfg: &SniffConfig) -> DatagramSniffResult {
    let mut sniffer = UdpSessionSniffer::new();
    sniffer.inspect(packet, cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_udp_bittorrent_dht_tracker_and_utp_detection() {
        // 1. DHT get_peers query
        let dht = b"d1:ad2:id20:abcdefghij01234567899:info_hash20:mnopqrstuvwxyz123456e1:q9:get_peers1:t2:aa1:y1:qe";
        assert!(is_udp_bittorrent_packet(dht));

        // 2. BEP-15 UDP tracker connect request
        let mut tracker = [0u8; 16];
        tracker[..8].copy_from_slice(&0x0000_0417_2710_1980u64.to_be_bytes());
        tracker[8..12].copy_from_slice(&0u32.to_be_bytes());
        tracker[12..16].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        assert!(is_udp_bittorrent_packet(&tracker));

        // 3. BEP-29 uTP ST_SYN
        let mut utp_syn = [0u8; 20];
        utp_syn[0] = 0x41; // ST_SYN (4) | ver (1)
        utp_syn[1] = 0; // extension none
        utp_syn[12..16].copy_from_slice(&0x0010_0000u32.to_be_bytes()); // wnd_size
        utp_syn[16..18].copy_from_slice(&1u16.to_be_bytes()); // seq_nr
        utp_syn[18..20].copy_from_slice(&0u16.to_be_bytes()); // ack_nr == 0
        assert!(is_udp_bittorrent_packet(&utp_syn));

        // Normal DNS packet must NOT trigger BT detector
        let dns_pkt = [0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, b'w', b'w', b'w', 0x00];
        assert!(!is_udp_bittorrent_packet(&dns_pkt));
    }
}
