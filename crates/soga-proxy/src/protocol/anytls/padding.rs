use std::collections::HashMap;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use bytes::{BufMut, Bytes, BytesMut};
use md5::{Digest, Md5};
use rand::Rng;

use crate::protocol::anytls::session::{CMD_WASTE, FRAME_HEADER_LEN};

pub const DEFAULT_PADDING_SCHEME: &str = "stop=8\n\
0=30-30\n\
1=100-400\n\
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n\
3=9-9,500-1000\n\
4=500-1000\n\
5=500-1000\n\
6=500-1000\n\
7=500-1000";

static DEFAULT_PARSED_SCHEME: LazyLock<Arc<PaddingScheme>> = LazyLock::new(|| {
    Arc::new(
        PaddingScheme::parse(DEFAULT_PADDING_SCHEME.as_bytes())
            .expect("valid built-in AnyTLS default padding scheme"),
    )
});

/// Parsed rule token within a packet-index line (e.g. `400-500,c,500-1000`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaddingRuleToken {
    /// Target TLS record payload length range `[min, max]`.
    Range { min: usize, max: usize },
    /// Check mark (`c`): stop splitting/padding if all queued application bytes have been flushed.
    CheckMark,
}

/// Sampled concrete record instruction for a single write batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaddingSegment {
    /// Emit a record of `usize` bytes (splitting if larger, or appending a `CMD_WASTE` frame if smaller).
    Size(usize),
    /// Stop emitting further segments if remaining queued payload is already empty (`c`).
    Check,
}

/// Configurable packet-number-indexed `PaddingScheme`.
#[derive(Clone, Debug)]
pub struct PaddingScheme {
    raw_bytes: Bytes,
    md5_hex: String,
    stop: u32,
    check_interval: Option<Duration>,
    rules: HashMap<u32, Vec<PaddingRuleToken>>,
}

impl Default for PaddingScheme {
    fn default() -> Self {
        Self::default_scheme().as_ref().clone()
    }
}

impl PaddingScheme {
    /// Returns the shared process-wide default `sing-anytls/0.0.11` padding scheme.
    pub fn default_scheme() -> Arc<Self> {
        Arc::clone(&DEFAULT_PARSED_SCHEME)
    }

    /// Parses a line-oriented `sing-anytls` padding scheme (`stop=8`, `0=30-30`, `checkInterval=30`,...).
    pub fn parse(raw: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(raw)
            .map_err(|_| anyhow!("invalid anytls padding scheme"))?;

        let mut stop: Option<u32> = None;
        let mut check_interval: Option<Duration> = None;
        let mut rules: HashMap<u32, Vec<PaddingRuleToken>> = HashMap::new();

        for raw_line in text.split('\n') {
            let line = raw_line.trim_end_matches('\r').trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("stop") {
                let parsed: u32 = val
                    .parse()
                    .map_err(|_| anyhow!("invalid anytls padding stop value '{val}'"))?;
                stop = Some(parsed);
            } else if key.eq_ignore_ascii_case("checkInterval")
                || key.eq_ignore_ascii_case("check_interval")
            {
                let secs_str = val.trim_end_matches('s');
                if let Ok(secs) = secs_str.parse::<u64>() {
                    if secs > 0 {
                        check_interval = Some(Duration::from_secs(secs));
                    }
                }
            } else if let Ok(pkt_idx) = key.parse::<u32>() {
                let mut tokens = Vec::new();
                for part in val.split(',') {
                    let item = part.trim();
                    if item.eq_ignore_ascii_case("c") {
                        tokens.push(PaddingRuleToken::CheckMark);
                        continue;
                    }
                    if let Some((lo_s, hi_s)) = item.split_once('-') {
                        let Ok(a) = lo_s.trim().parse::<usize>() else {
                            continue;
                        };
                        let Ok(b) = hi_s.trim().parse::<usize>() else {
                            continue;
                        };
                        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
                        if lo > 0 {
                            tokens.push(PaddingRuleToken::Range { min: lo, max: hi });
                        }
                    } else if let Ok(exact) = item.parse::<usize>() {
                        if exact > 0 {
                            tokens.push(PaddingRuleToken::Range {
                                min: exact,
                                max: exact,
                            });
                        }
                    }
                }
                if !tokens.is_empty() {
                    rules.insert(pkt_idx, tokens);
                }
            }
        }

        let Some(stop_val) = stop else {
            bail!("invalid anytls padding scheme");
        };

        let digest = Md5::digest(raw);
        let md5_hex = format!("{digest:x}");

        Ok(Self {
            raw_bytes: Bytes::copy_from_slice(raw),
            md5_hex,
            stop: stop_val,
            check_interval,
            rules,
        })
    }

    #[inline]
    pub fn raw_bytes(&self) -> &[u8] {
        &self.raw_bytes
    }

    #[inline]
    pub fn md5_hex(&self) -> &str {
        &self.md5_hex
    }

    #[inline]
    pub fn stop(&self) -> u32 {
        self.stop
    }

    #[inline]
    pub fn check_interval(&self) -> Option<Duration> {
        self.check_interval
    }

    /// Samples the initial handshake `padding_0` length (`0=...` rule, clamped to `u16::MAX`).
    pub fn sample_initial_padding_len(&self) -> u16 {
        for seg in self.sample_record_sizes(0) {
            if let PaddingSegment::Size(sz) = seg {
                return sz.min(u16::MAX as usize) as u16;
            }
        }
        0
    }

    /// Samples target TLS record sizes for outer write batch `pkt_idx` (`0.. stop`).
    ///
    /// Follows `sing-anytls` half-open `[lo, hi)` sampling when `hi > lo` (and exact `lo` when `lo == hi`).
    pub fn sample_record_sizes(&self, pkt_idx: u32) -> Vec<PaddingSegment> {
        let Some(tokens) = self.rules.get(&pkt_idx) else {
            return Vec::new();
        };
        let mut rng = rand::thread_rng();
        let mut out = Vec::with_capacity(tokens.len());
        for tok in tokens {
            match *tok {
                PaddingRuleToken::CheckMark => out.push(PaddingSegment::Check),
                PaddingRuleToken::Range { min, max } => {
                    let sampled = if min >= max {
                        min
                    } else {
                        rng.gen_range(min..max)
                    };
                    out.push(PaddingSegment::Size(sampled));
                }
            }
        }
        out
    }

    /// Shapes an outgoing frame batch for packet index `pkt_idx` into one or more wire TLS write chunks,
    /// appending `CMD_WASTE (0x00)` frames as needed to match the sampled target lengths.
    pub fn shape_write_batch(&self, pkt_idx: u32, mut data: BytesMut) -> Vec<Bytes> {
        if pkt_idx >= self.stop {
            return if data.is_empty() {
                Vec::new()
            } else {
                vec![data.freeze()]
            };
        }

        let segments = self.sample_record_sizes(pkt_idx);
        if segments.is_empty() {
            return if data.is_empty() {
                Vec::new()
            } else {
                vec![data.freeze()]
            };
        }

        let mut writes = Vec::with_capacity(segments.len() + 1);
        for seg in segments {
            match seg {
                PaddingSegment::Check => {
                    if data.is_empty() {
                        break;
                    }
                }
                PaddingSegment::Size(target_size) => {
                    if data.len() > target_size {
                        let chunk = data.split_to(target_size);
                        writes.push(chunk.freeze());
                    } else if !data.is_empty() {
                        let gap = target_size - data.len();
                        if gap > FRAME_HEADER_LEN {
                            let waste_len = (gap - FRAME_HEADER_LEN).min(u16::MAX as usize);
                            data.reserve(FRAME_HEADER_LEN + waste_len);
                            data.put_u8(CMD_WASTE);
                            data.put_u32(0);
                            data.put_u16(waste_len as u16);
                            data.put_bytes(0, waste_len);
                        }
                        writes.push(data.split().freeze());
                    } else {
                        let waste_len = target_size.min(u16::MAX as usize);
                        let mut pad = BytesMut::with_capacity(FRAME_HEADER_LEN + waste_len);
                        pad.put_u8(CMD_WASTE);
                        pad.put_u32(0);
                        pad.put_u16(waste_len as u16);
                        pad.put_bytes(0, waste_len);
                        writes.push(pad.freeze());
                    }
                }
            }
        }

        if !data.is_empty() {
            writes.push(data.freeze());
        }
        writes
    }
}
