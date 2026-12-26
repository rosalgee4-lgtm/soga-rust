use anyhow::{Result, anyhow, bail};
use rand::RngCore;

/// Maximum total sampled padding bytes allowed by (`< `, i.e., `<= 65535 + 18`).
pub const MAX_VLESS_PADDING_TOTAL: usize = 0x10011;

/// Minimum length of the first unconditional padding burst (: `>= 0x23`).
pub const MIN_FIRST_PADDING_BURST: u32 = 35;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaddingTriplet {
    pub probability_pct: u32,
    pub min_val: u32,
    pub max_val: u32,
}

impl PaddingTriplet {
    /// Parses a strict `prob-min-max` triplet matching (requires exactly two `'-'` separators).
    pub fn parse_str(s: &str) -> Result<Self> {
        let parts: Vec<&str> = s.trim().split('-').collect();
        match parts.as_slice() {
            [p, min_s, max_s] => {
                let prob: u32 = p
                    .parse()
                    .map_err(|_| anyhow!("invalid vless encryption padding"))?;
                let a: u32 = min_s
                    .parse()
                    .map_err(|_| anyhow!("invalid vless encryption padding"))?;
                let b: u32 = max_s
                    .parse()
                    .map_err(|_| anyhow!("invalid vless encryption padding"))?;
                let (min_val, max_val) = if a <= b { (a, b) } else { (b, a) };
                Ok(Self {
                    probability_pct: prob,
                    min_val,
                    max_val,
                })
            }
            _ => bail!("invalid vless encryption padding"),
        }
    }

    /// Samples a value matching (bursts) / (delays):
    /// rolls `r % 100`; if `probability_pct >= r % 100` (with `probability_pct == 0` returning `None`
    /// except exact behavior avoided by treating 0 as disabled), returns uniform in `min..=max`
    /// matching `min + rng % ((max - min) + (min == max))` (note: the implementation uses `min + rng % span`
    /// when `max > min` and `min` when `max == min`).
    pub fn sample(&self) -> Option<u32> {
        if self.probability_pct == 0 {
            return None;
        }
        let mut buf = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut buf);
        let roll = u32::from_le_bytes(buf) % 100;
        if self.probability_pct < 100 && roll >= self.probability_pct {
            return None;
        }
        if self.min_val >= self.max_val {
            Some(self.min_val)
        } else {
            let mut r2 = [0u8; 4];
            rand::thread_rng().fill_bytes(&mut r2);
            let span = self.max_val - self.min_val;
            Some(self.min_val + (u32::from_le_bytes(r2) % span))
        }
    }
}

/// Programmable Padding DSL policy matching.
///
/// Even-indexed `prob-min-max` segments define burst byte lengths and odd-indexed segments define
/// inter-burst delays in milliseconds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaddingPolicy {
    pub bursts: Vec<PaddingTriplet>,
    pub delays_ms: Vec<PaddingTriplet>,
}

impl Default for PaddingPolicy {
    fn default() -> Self {
        Self::default_policy()
    }
}

impl PaddingPolicy {
    /// Default padding policy:
    /// - bursts: `[(100, 111, 1111), (50, 0, 3333)]`
    /// - delays_ms: `[(75, 0, 111)]`
    pub fn default_policy() -> Self {
        Self {
            bursts: vec![
                PaddingTriplet {
                    probability_pct: 100,
                    min_val: 111,
                    max_val: 1111,
                },
                PaddingTriplet {
                    probability_pct: 50,
                    min_val: 0,
                    max_val: 3333,
                },
            ],
            delays_ms: vec![PaddingTriplet {
                probability_pct: 75,
                min_val: 0,
                max_val: 111,
            }],
        }
    }

    /// Parses `.`-separated `prob-min-max` Padding DSL tokens.
    pub fn parse_dsl(dsl: &str) -> Result<Self> {
        let trimmed = dsl.trim();
        if trimmed.is_empty() {
            return Ok(Self::default_policy());
        }
        let raw_tokens: Vec<&str> = trimmed.split('.').collect();
        Self::parse_segments(&raw_tokens)
    }

    pub fn parse_segments(tokens: &[&str]) -> Result<Self> {
        if tokens.is_empty() {
            return Ok(Self::default_policy());
        }

        let mut triplets = Vec::with_capacity(tokens.len());
        for tok in tokens {
            triplets.push(PaddingTriplet::parse_str(tok)?);
        }

        if triplets.is_empty() {
            bail!("invalid vless encryption padding");
        }

        let mut bursts = Vec::new();
        let mut delays_ms = Vec::new();
        for (i, trip) in triplets.into_iter().enumerate() {
            if i % 2 == 0 {
                bursts.push(trip);
            } else {
                delays_ms.push(trip);
            }
        }

        if bursts.is_empty() {
            bail!("invalid vless encryption padding");
        }
        // : bursts[0].prob >= 100, min(bursts[0].min, bursts[0].max) >= 35,
        // and sum of max values across all bursts < (65554).
        if bursts[0].probability_pct < 100 || bursts[0].min_val < MIN_FIRST_PADDING_BURST {
            bail!("invalid vless encryption padding");
        }
        let max_total: u64 = bursts.iter().map(|b| u64::from(b.max_val)).sum();
        if max_total >= (MAX_VLESS_PADDING_TOTAL as u64) + 1 {
            bail!("invalid vless encryption padding");
        }

        Ok(Self { bursts, delays_ms })
    }

    /// Samples a concrete sequence of `(burst_byte_len, delay_after_ms)` steps matching.
    pub fn sample_schedule(&self) -> (Vec<(usize, u64)>, usize) {
        let mut steps = Vec::with_capacity(self.bursts.len());
        let mut total = 0usize;

        for (idx, burst) in self.bursts.iter().enumerate() {
            let sampled_len = if idx == 0 {
                burst
                    .sample()
                    .unwrap_or(burst.min_val)
                    .max(MIN_FIRST_PADDING_BURST) as usize
            } else {
                burst.sample().unwrap_or(0) as usize
            };
            let delay_ms = self
                .delays_ms
                .get(idx)
                .and_then(PaddingTriplet::sample)
                .map(u64::from)
                .unwrap_or(0);
            total += sampled_len;
            steps.push((sampled_len, delay_ms));
        }

        (steps, total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_padding_policy() {
        let def = PaddingPolicy::default_policy();
        assert_eq!(
            def.bursts,
            vec![
                PaddingTriplet {
                    probability_pct: 100,
                    min_val: 111,
                    max_val: 1111,
                },
                PaddingTriplet {
                    probability_pct: 50,
                    min_val: 0,
                    max_val: 3333,
                },
            ]
        );
        assert_eq!(
            def.delays_ms,
            vec![PaddingTriplet {
                probability_pct: 75,
                min_val: 0,
                max_val: 111,
            }]
        );
    }

    #[test]
    fn test_padding_validation_matches_cb0c60() {
        assert!(PaddingPolicy::parse_dsl("100-111-1111.75-0-111.50-0-3333").is_ok());
        assert!(PaddingPolicy::parse_dsl("100-35-35").is_ok());
        // First burst prob < 100 rejected
        assert!(PaddingPolicy::parse_dsl("99-111-222").is_err());
        // First burst min < 35 rejected
        assert!(PaddingPolicy::parse_dsl("100-34-100").is_err());
        // Total max >= (65554) rejected
        assert!(PaddingPolicy::parse_dsl("100-65553-65553").is_ok());
        assert!(PaddingPolicy::parse_dsl("100-65554-65554").is_err());
        // Non-triplet segment rejected by strict parser
        assert!(PaddingPolicy::parse_dsl("100-111-222.75.0-2").is_err());
    }
}
