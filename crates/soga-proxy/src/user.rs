use std::collections::HashMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PanelCredential {
    Uuid(String),
    Password(String),
    UserPass { username: String, password: String },
}

impl PanelCredential {
    pub fn as_secret_str(&self) -> &str {
        match self {
            Self::Uuid(u) => u.as_str(),
            Self::Password(p) => p.as_str(),
            Self::UserPass { password, .. } => password.as_str(),
        }
    }

    pub fn as_username_password(&self) -> Option<(&str, &str)> {
        match self {
            Self::UserPass { username, password } => Some((username.as_str(), password.as_str())),
            Self::Uuid(u) => Some((u.as_str(), u.as_str())),
            Self::Password(p) => Some((p.as_str(), p.as_str())),
        }
    }

    pub fn parse_uuid_bytes(&self) -> Option<[u8; 16]> {
        let s = self.as_secret_str().trim();
        if let Ok(u) = Uuid::parse_str(s) {
            Some(*u.as_bytes())
        } else {
            // V2Ray UUID v5 mapping for arbitrary non-UUID strings (RFC 4122 nil namespace)
            Some(*Uuid::new_v5(&Uuid::nil(), s.as_bytes()).as_bytes())
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyUser {
    pub id: u32,
    pub speed_limit_bps: u64,
    pub device_limit: u32,
    pub tcp_limit: u32,
    pub credential: PanelCredential,
}

#[derive(Clone, Debug, Default)]
pub struct UserSnapshot {
    pub users: Vec<Arc<ProxyUser>>,
    pub by_id: HashMap<u32, Arc<ProxyUser>>,
    pub by_uuid: HashMap<[u8; 16], Arc<ProxyUser>>,
    pub by_secret: HashMap<String, Arc<ProxyUser>>,
    pub by_user_pass: HashMap<(String, String), Arc<ProxyUser>>,
    pub cancel_tokens: HashMap<u32, tokio_util::sync::CancellationToken>,
}

impl UserSnapshot {
    pub fn from_users(list: &[ProxyUser], prev: Option<&UserSnapshot>) -> Self {
        let mut users = Vec::with_capacity(list.len());
        let mut by_id = HashMap::with_capacity(list.len());
        let mut by_uuid = HashMap::with_capacity(list.len());
        let mut by_secret = HashMap::with_capacity(list.len());
        let mut by_user_pass = HashMap::with_capacity(list.len());
        let mut cancel_tokens = HashMap::with_capacity(list.len());

        for item in list {
            let (arc_user, token) = if let Some(prev_snap) = prev {
                if let Some(existing) = prev_snap.by_id.get(&item.id) {
                    let prev_tok = prev_snap
                        .cancel_tokens
                        .get(&item.id)
                        .filter(|_| existing.credential == item.credential && !existing.credential.as_secret_str().is_empty() || existing.credential == item.credential)
                        .cloned()
                        .unwrap_or_default();
                    if existing.as_ref() == item {
                        (Arc::clone(existing), prev_tok)
                    } else {
                        (Arc::new(item.clone()), prev_tok)
                    }
                } else {
                    (
                        Arc::new(item.clone()),
                        tokio_util::sync::CancellationToken::new(),
                    )
                }
            } else {
                (
                    Arc::new(item.clone()),
                    tokio_util::sync::CancellationToken::new(),
                )
            };

            by_id.insert(arc_user.id, Arc::clone(&arc_user));
            cancel_tokens.insert(arc_user.id, token);
            if let Some(uuid_bytes) = arc_user.credential.parse_uuid_bytes() {
                by_uuid.insert(uuid_bytes, Arc::clone(&arc_user));
            }
            by_secret.insert(
                arc_user.credential.as_secret_str().to_string(),
                Arc::clone(&arc_user),
            );
            if let Some((u, p)) = arc_user.credential.as_username_password() {
                by_user_pass.insert((u.to_string(), p.to_string()), Arc::clone(&arc_user));
            }
            users.push(arc_user);
        }

        Self {
            users,
            by_id,
            by_uuid,
            by_secret,
            by_user_pass,
            cancel_tokens,
        }
    }

    pub fn get_by_id(&self, uid: u32) -> Option<&Arc<ProxyUser>> {
        self.by_id.get(&uid)
    }

    pub fn user_cancel_token(&self, uid: u32) -> Option<tokio_util::sync::CancellationToken> {
        self.cancel_tokens.get(&uid).cloned()
    }

    pub fn len(&self) -> usize {
        self.users.len()
    }

    pub fn is_empty(&self) -> bool {
        self.users.is_empty()
    }
}

/// Lock-free `ArcSwap`-backed user store.
#[derive(Debug, Default)]
pub struct UserManager {
    inner: ArcSwap<UserSnapshot>,
}

impl UserManager {
    pub fn new() -> Self {
        Self {
            inner: ArcSwap::from_pointee(UserSnapshot::default()),
        }
    }

    pub fn from_users(users: &[ProxyUser]) -> Self {
        let snap = UserSnapshot::from_users(users, None);
        Self {
            inner: ArcSwap::from_pointee(snap),
        }
    }

    pub fn load(&self) -> arc_swap::Guard<Arc<UserSnapshot>> {
        self.inner.load()
    }

    pub fn load_full(&self) -> Arc<UserSnapshot> {
        self.inner.load_full()
    }

    pub fn user_cancel_token(&self, uid: u32) -> Option<tokio_util::sync::CancellationToken> {
        self.inner.load().user_cancel_token(uid)
    }

    pub fn update(&self, users: &[ProxyUser]) {
        let prev = self.inner.load_full();
        let next = UserSnapshot::from_users(users, Some(&prev));
        self.inner.store(Arc::new(next.clone()));
        for (old_uid, old_user) in &prev.by_id {
            let should_cancel = match next.by_id.get(old_uid) {
                None => true,
                Some(new_user) => new_user.credential != old_user.credential,
            };
            if should_cancel
                && let Some(tok) = prev.cancel_tokens.get(old_uid)
            {
                tok.cancel();
            }
        }
    }
}
