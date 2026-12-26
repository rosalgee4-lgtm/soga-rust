use std::sync::Arc;

use soga_crypto::aead::hmac_md5;

use crate::ProxyUser;
use crate::protocol::vmess::next_alter_uuid;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Md5AuthMatch {
    pub uid: u32,
    pub base_uuid: [u8; 16],
    pub matched_uuid: [u8; 16],
    pub alter_index: u16,
    pub timestamp: u64,
}

#[derive(Clone, Copy, Debug)]
struct Md5UserSeed {
    uid: u32,
    base_uuid: [u8; 16],
}

/// Low-memory flat sorted `Vec<u64>` MD5 legacy VMess authentication table.
///
/// Each `(user_idx, alter_idx, ts_offset)` tuple across `[start_ts.. end_ts)` occupies **8 bytes**:
/// `entry = ((u32_be(hmac[0..4]) as u64) << 32) | ((u32_be(hmac[4..8]) ^ packed_index) as u64)`.
///
/// Lookup runs in `O(log N)` via binary search over the high 32 bits, unfolds `packed_index` via XOR,
/// re-derives `alter_idx` iterations of `MD5(prev_uuid || "16167dc8-16b6-4e6d-b8bb-65dd68113a81")`
/// on demand, and verifies all 16 bytes of `HMAC-MD5(derived_uuid, timestamp_be)`.
#[derive(Clone, Debug, Default)]
pub struct Md5AuthTable {
    entries: Arc<[u64]>,
    users: Arc<[Md5UserSeed]>,
    start_ts: u64,
    window_secs: u64,
    max_alter_id: u16,
}

impl Md5AuthTable {
    /// Builds a sorted `Vec<u64>` lookup table in parallel across `[start_ts, end_ts)` (`end_ts` exclusive).
    pub fn build(
        proxy_users: &[ProxyUser],
        start_ts: i64,
        end_ts: i64,
        max_alter_id: u16,
    ) -> Self {
        let start_u64 = start_ts.max(0) as u64;
        let end_u64 = end_ts.max(start_ts) as u64;
        let window_secs = end_u64.saturating_sub(start_u64);

        let seeds: Vec<Md5UserSeed> = proxy_users
            .iter()
            .filter_map(|u| {
                let base_uuid = u.credential.parse_uuid_bytes()?;
                Some(Md5UserSeed {
                    uid: u.id,
                    base_uuid,
                })
            })
            .collect();

        let alter_stride = usize::from(max_alter_id) + 1;
        let per_user_slots = alter_stride.saturating_mul(window_secs as usize);
        let total_entries = seeds.len().saturating_mul(per_user_slots);

        if total_entries == 0 || window_secs == 0 || u32::try_from(total_entries).is_err() {
            return Self {
                entries: Arc::from([]),
                users: seeds.into(),
                start_ts: start_u64,
                window_secs,
                max_alter_id,
            };
        }

        let mut table = vec![0u64; total_entries];
        let num_threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(seeds.len().max(1));
        let users_per_chunk = seeds.len().div_ceil(num_threads).max(1);
        let entries_per_chunk = users_per_chunk * per_user_slots;

        std::thread::scope(|scope| {
            for (chunk_idx, (user_chunk, out_chunk)) in seeds
                .chunks(users_per_chunk)
                .zip(table.chunks_mut(entries_per_chunk))
                .enumerate()
            {
                let base_user_idx = chunk_idx * users_per_chunk;
                scope.spawn(move || {
                    fill_user_chunk(
                        user_chunk,
                        base_user_idx,
                        start_u64,
                        window_secs,
                        max_alter_id,
                        out_chunk,
                    );
                });
            }
        });

        table.sort_unstable();

        Self {
            entries: table.into(),
            users: seeds.into(),
            start_ts: start_u64,
            window_secs,
            max_alter_id,
        }
    }

    #[inline]
    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub const fn start_ts(&self) -> u64 {
        self.start_ts
    }

    #[inline]
    pub const fn end_ts(&self) -> u64 {
        self.start_ts.saturating_add(self.window_secs)
    }

    #[inline]
    pub fn covers_timestamp(&self, now_unix: i64, margin_secs: u64) -> bool {
        if self.window_secs == 0 || now_unix < 0 {
            return self.users.is_empty();
        }
        let now = now_unix as u64;
        now >= self.start_ts.saturating_add(margin_secs)
            && now.saturating_add(margin_secs) < self.end_ts()
    }

    /// Searches the flat sorted `Vec<u64>` table in `O(log N)` for a 16-byte client `HMAC-MD5` header.
    pub fn lookup(&self, auth_header: &[u8; 16]) -> Option<Md5AuthMatch> {
        if self.entries.is_empty() || self.window_secs == 0 {
            return None;
        }

        let hi32 = u32::from_be_bytes([
            auth_header[0],
            auth_header[1],
            auth_header[2],
            auth_header[3],
        ]);
        let mid32 = u32::from_be_bytes([
            auth_header[4],
            auth_header[5],
            auth_header[6],
            auth_header[7],
        ]);

        let low_bound = u64::from(hi32) << 32;
        let start_pos = self.entries.partition_point(|&entry| entry < low_bound);

        let alter_stride = u64::from(self.max_alter_id) + 1;
        for &entry in &self.entries[start_pos..] {
            if (entry >> 32) as u32 != hi32 {
                break;
            }

            let packed_index = u64::from((entry as u32) ^ mid32);
            let ts_offset = packed_index % self.window_secs;
            let user_alter = packed_index / self.window_secs;
            let alter_idx = (user_alter % alter_stride) as u16;
            let user_idx = (user_alter / alter_stride) as usize;

            let Some(seed) = self.users.get(user_idx) else {
                continue;
            };

            let mut candidate_uuid = seed.base_uuid;
            for _ in 0..alter_idx {
                candidate_uuid = next_alter_uuid(&candidate_uuid);
            }

            let timestamp = self.start_ts + ts_offset;
            let full_mac = hmac_md5(&candidate_uuid, &timestamp.to_be_bytes());
            if constant_time_eq_16(&full_mac, auth_header) {
                return Some(Md5AuthMatch {
                    uid: seed.uid,
                    base_uuid: seed.base_uuid,
                    matched_uuid: candidate_uuid,
                    alter_index: alter_idx,
                    timestamp,
                });
            }
        }

        None
    }
}

fn fill_user_chunk(
    users: &[Md5UserSeed],
    base_user_idx: usize,
    start_ts: u64,
    window_secs: u64,
    max_alter_id: u16,
    out: &mut [u64],
) {
    let alter_stride = usize::from(max_alter_id) + 1;
    let mut cursor = 0usize;

    for (local_idx, user) in users.iter().enumerate() {
        let user_idx = base_user_idx + local_idx;
        let mut active_uuid = user.base_uuid;

        for alter_idx in 0..alter_stride {
            if alter_idx > 0 {
                active_uuid = next_alter_uuid(&active_uuid);
            }

            let prefix_idx = (user_idx * alter_stride + alter_idx) * (window_secs as usize);
            for ts_offset in 0..(window_secs as usize) {
                let ts = start_ts + (ts_offset as u64);
                let digest = hmac_md5(&active_uuid, &ts.to_be_bytes());
                let hi32 = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
                let mid32 = u32::from_be_bytes([digest[4], digest[5], digest[6], digest[7]]);
                let packed_index = (prefix_idx + ts_offset) as u32;
                out[cursor] = (u64::from(hi32) << 32) | u64::from(mid32 ^ packed_index);
                cursor += 1;
            }
        }
    }
}

#[inline]
fn constant_time_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}
