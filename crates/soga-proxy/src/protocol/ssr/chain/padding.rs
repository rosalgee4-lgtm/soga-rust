use super::super::auth::ssr_unix_now_u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AuthChainVariant {
    ChainA = 0,
    ChainB = 1,
    ChainC = 2,
    ChainD = 3,
    ChainE = 4,
    ChainF = 5,
}

impl AuthChainVariant {
    pub const fn salt_str(self) -> &'static str {
        match self {
            Self::ChainA => "auth_chain_a",
            Self::ChainB => "auth_chain_b",
            Self::ChainC => "auth_chain_c",
            Self::ChainD => "auth_chain_d",
            Self::ChainE => "auth_chain_e",
            Self::ChainF => "auth_chain_f",
        }
    }
}

/// Exact SSR `xorshift128plus` PRNG.
#[derive(Clone, Copy, Debug)]
pub struct XorShift128Plus {
    v0: u64,
    v1: u64,
}

impl XorShift128Plus {
    pub fn from_key_bytes(key: &[u8]) -> Self {
        let mut buf = [0u8; 16];
        let copy_len = key.len().min(16);
        buf[..copy_len].copy_from_slice(&key[..copy_len]);
        Self {
            v0: u64::from_le_bytes(buf[0..8].try_into().unwrap()),
            v1: u64::from_le_bytes(buf[8..16].try_into().unwrap()),
        }
    }

    #[inline]
    pub fn init_from_bin(key: &[u8]) -> Self {
        Self::from_key_bytes(key)
    }

    /// Deterministic per-frame seeding matching:
    /// `v0 = (u64_le(last_hash[0..8]) & !0xFFFF) | (data_len as u64)`, `v1 = u64_le(last_hash[8..16])`,
    /// followed by 4 warm-up iterations.
    pub fn from_hash_and_data_len(last_hash: &[u8; 16], data_len: u16) -> Self {
        let h0 = u64::from_le_bytes(last_hash[0..8].try_into().unwrap());
        let h1 = u64::from_le_bytes(last_hash[8..16].try_into().unwrap());
        let mut rng = Self {
            v0: (h0 & 0xFFFF_FFFF_FFFF_0000) | u64::from(data_len),
            v1: h1,
        };
        for _ in 0..4 {
            let _ = rng.next_u64();
        }
        rng
    }

    #[inline]
    pub fn init_from_bin_len(last_hash: &[u8; 16], data_len: u16) -> Self {
        Self::from_hash_and_data_len(last_hash, data_len)
    }

    pub fn from_hash_only(hash: &[u8; 16]) -> Self {
        Self::from_key_bytes(hash)
    }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.v0;
        let y = self.v1;
        self.v0 = y;
        x ^= x << 23;
        self.v1 = x ^ y ^ (x >> 17) ^ (y >> 26);
        self.v1.wrapping_add(y)
    }
}

/// Precomputed length-shaping table for `auth_chain_a` through `auth_chain_f`.
#[derive(Clone, Debug)]
pub struct ChainPaddingShaper {
    variant: AuthChainVariant,
    overhead: u16,
    list_primary: Vec<u16>,
    list_secondary: Vec<u16>,
}

impl ChainPaddingShaper {
    pub fn new(
        variant: AuthChainVariant,
        node_key: &[u8],
        overhead: u16,
        chain_f_interval_secs: u64,
    ) -> Self {
        let mut seed_key = [0u8; 16];
        let copy_len = node_key.len().min(16);
        seed_key[..copy_len].copy_from_slice(&node_key[..copy_len]);

        if variant == AuthChainVariant::ChainF {
            let interval = chain_f_interval_secs.max(1);
            let bucket_be = (ssr_unix_now_u64() / interval).to_be_bytes();
            for i in 0..8 {
                seed_key[i] ^= bucket_be[i];
            }
        }

        let mut rng = XorShift128Plus::from_key_bytes(&seed_key);
        let mut list_primary = Vec::new();
        let mut list_secondary = Vec::new();

        match variant {
            AuthChainVariant::ChainA => {}
            AuthChainVariant::ChainB => {
                let len1 = ((rng.next_u64() % 8) + 4) as usize;
                for _ in 0..len1 {
                    list_primary.push((rng.next_u64() % 2340 % 2040 % 1440) as u16);
                }
                list_primary.sort_unstable();

                let len2 = ((rng.next_u64() % 16) + 8) as usize;
                for _ in 0..len2 {
                    list_secondary.push((rng.next_u64() % 2340 % 2040 % 1440) as u16);
                }
                list_secondary.sort_unstable();
            }
            AuthChainVariant::ChainC => {
                let len = ((rng.next_u64() % 24) + 12) as usize;
                for _ in 0..len {
                    list_primary.push((rng.next_u64() % 2340 % 2040 % 1440) as u16);
                }
                list_primary.sort_unstable();
            }
            AuthChainVariant::ChainD | AuthChainVariant::ChainE | AuthChainVariant::ChainF => {
                let mut len = ((rng.next_u64() % 24) + 12) as usize;
                for _ in 0..len {
                    list_primary.push((rng.next_u64() % 2340 % 2040 % 1440) as u16);
                }
                list_primary.sort_unstable();
                // ChainD/E/F guarantee the upper table bound reaches >= 1440..4096
                while list_primary.last().copied().unwrap_or(0) < 1300 && len < 64 {
                    list_primary.push((rng.next_u64() % 2340 % 2040 % 1440) as u16);
                    len += 1;
                    list_primary.sort_unstable();
                }
            }
        }

        Self {
            variant,
            overhead,
            list_primary,
            list_secondary,
        }
    }

    fn base_random_len(orig_len: usize, rng: &mut XorShift128Plus) -> usize {
        if orig_len > 1440 {
            0
        } else if orig_len > 1300 {
            (rng.next_u64() % 31) as usize
        } else if orig_len > 900 {
            (rng.next_u64() % 127) as usize
        } else if orig_len > 400 {
            (rng.next_u64() % 521) as usize
        } else {
            (rng.next_u64() % 1021) as usize
        }
    }

    /// Deterministically computes `(total_padding_len, front_padding_len)` for a frame
    /// from `(last_hash, data_len)`. Both sender and receiver compute identical values!
    pub fn compute_frame_padding(&self, last_hash: &[u8; 16], data_len: usize) -> (usize, usize) {
        let mut rng = XorShift128Plus::from_hash_and_data_len(last_hash, data_len as u16);
        let other_len = data_len + usize::from(self.overhead);

        let total_pad = match self.variant {
            AuthChainVariant::ChainA => Self::base_random_len(data_len, &mut rng),
            AuthChainVariant::ChainB => {
                if data_len >= 1440 {
                    0
                } else {
                    let len1 = self.list_primary.len();
                    let pos1 = self
                        .list_primary
                        .partition_point(|&x| usize::from(x) < other_len);
                    let final_pos1 = pos1 + (rng.next_u64() as usize % len1);
                    if final_pos1 < len1 {
                        usize::from(self.list_primary[final_pos1]) - other_len
                    } else {
                        let len2 = self.list_secondary.len();
                        let pos2 = self
                            .list_secondary
                            .partition_point(|&x| usize::from(x) < other_len);
                        let final_pos2 = pos2 + (rng.next_u64() as usize % len2);
                        if final_pos2 < len2 {
                            usize::from(self.list_secondary[final_pos2]) - other_len
                        } else if final_pos2 < pos2 + len2 - 1 {
                            0
                        } else {
                            Self::base_random_len(data_len, &mut rng)
                        }
                    }
                }
            }
            AuthChainVariant::ChainC => {
                if self
                    .list_primary
                    .last()
                    .is_some_and(|&last| other_len < usize::from(last))
                {
                    let pos = self
                        .list_primary
                        .partition_point(|&x| usize::from(x) < other_len);
                    let pick =
                        pos + (rng.next_u64() as usize % (self.list_primary.len() - pos));
                    usize::from(self.list_primary[pick]).saturating_sub(other_len)
                } else if other_len >= 1440 {
                    0
                } else {
                    Self::base_random_len(other_len, &mut rng)
                }
            }
            AuthChainVariant::ChainD => {
                if self
                    .list_primary
                    .last()
                    .is_none_or(|&last| other_len >= usize::from(last))
                {
                    0
                } else {
                    let pos = self
                        .list_primary
                        .partition_point(|&x| usize::from(x) < other_len);
                    let pick =
                        pos + (rng.next_u64() as usize % (self.list_primary.len() - pos));
                    usize::from(self.list_primary[pick]).saturating_sub(other_len)
                }
            }
            AuthChainVariant::ChainE | AuthChainVariant::ChainF => {
                // ChainE & ChainF align deterministically to the first table entry `>= other_len`,
                // returning `0` once `other_len` reaches or exceeds the maximum table entry.
                let pos = self
                    .list_primary
                    .partition_point(|&x| usize::from(x) < other_len);
                if pos < self.list_primary.len() {
                    usize::from(self.list_primary[pos]).saturating_sub(other_len)
                } else {
                    0
                }
            }
        };

        let front_pad = if total_pad > 0 {
            ((rng.next_u64() % 8_589_934_609) % (total_pad as u64)) as usize
        } else {
            0
        };

        (total_pad, front_pad)
    }

    /// Computes UDP padding length (`0..127`) from the 16-byte UDP header MD5.
    pub fn udp_padding_len(md5_hash: &[u8; 16]) -> usize {
        let mut rng = XorShift128Plus::from_key_bytes(md5_hash);
        (rng.next_u64() % 127) as usize
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ssr_chain_c_d_e_f_padding_boundaries_match_original_kernel() {
        let node_key = b"ssr-node-key-16b";
        let last_hash = [0x5Au8; 16];
        let overhead = 4u16;

        // ChainC: `other_len >= 1440` returns 0.
        let tbl_c = ChainPaddingShaper::new(AuthChainVariant::ChainC, node_key, overhead, 0);
        assert_eq!(tbl_c.compute_frame_padding(&last_hash, 1440 - usize::from(overhead)), (0, 0));

        // ChainD: `other_len >= list_primary.last()` strictly returns 0 (`#15`).
        let tbl_d = ChainPaddingShaper::new(AuthChainVariant::ChainD, node_key, overhead, 0);
        let last_d = usize::from(*tbl_d.list_primary.last().unwrap());
        assert_eq!(tbl_d.compute_frame_padding(&last_hash, last_d - usize::from(overhead)), (0, 0));
        assert_eq!(tbl_d.compute_frame_padding(&last_hash, last_d + 16), (0, 0));

        // ChainE & ChainF: `other_len >= list_primary.last()` strictly returns 0 (`#15`).
        for variant in [AuthChainVariant::ChainE, AuthChainVariant::ChainF] {
            let tbl = ChainPaddingShaper::new(variant, node_key, overhead, 86400);
            let last = usize::from(*tbl.list_primary.last().unwrap());
            assert_eq!(tbl.compute_frame_padding(&last_hash, last - usize::from(overhead)), (0, 0));
            assert_eq!(tbl.compute_frame_padding(&last_hash, last + 8), (0, 0));
        }
    }
}
