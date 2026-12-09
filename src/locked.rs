use zeroize::Zeroize as _;

const LEN: usize = 4096;

static REGION_LOCK_WORKS: std::sync::OnceLock<bool> =
    std::sync::OnceLock::new();

pub struct Vec {
    data: Box<arrayvec::ArrayVec<u8, LEN>>,
    _lock: Option<region::LockGuard>,
}

impl Default for Vec {
    fn default() -> Self {
        let data = Box::new(arrayvec::ArrayVec::<_, LEN>::new());
        let lock = match REGION_LOCK_WORKS.get() {
            Some(true) => {
                Some(region::lock(data.as_ptr(), data.capacity()).unwrap())
            }
            Some(false) => None,
            None => match region::lock(data.as_ptr(), data.capacity()) {
                Ok(lock) => {
                    let _ = REGION_LOCK_WORKS.set(true);
                    Some(lock)
                }
                Err(e) => {
                    if REGION_LOCK_WORKS.set(false).is_ok() {
                        eprintln!("failed to lock memory region: {e}");
                    }
                    None
                }
            },
        };
        Self { data, _lock: lock }
    }
}

impl Vec {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn data(&self) -> &[u8] {
        self.data.as_slice()
    }

    pub fn data_mut(&mut self) -> &mut [u8] {
        self.data.as_mut_slice()
    }

    pub fn zero(&mut self) {
        self.truncate(0);
        self.data.extend(std::iter::repeat_n(0, LEN));
    }

    pub fn extend(&mut self, it: impl Iterator<Item = u8>) {
        self.data.extend(it);
    }

    pub fn truncate(&mut self, len: usize) {
        self.data.truncate(len);
    }
}

impl Drop for Vec {
    fn drop(&mut self) {
        self.zero();
        self.data.as_mut().zeroize();
    }
}

impl Clone for Vec {
    fn clone(&self) -> Self {
        let mut new_vec = Self::new();
        new_vec.extend(self.data().iter().copied());
        new_vec
    }
}

#[derive(Clone)]
pub struct Password {
    password: Vec,
}

impl Password {
    pub fn new(password: Vec) -> Self {
        Self { password }
    }

    pub fn password(&self) -> &[u8] {
        self.password.data()
    }
}

/// The algorithm of a symmetric key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    /// A 64-byte key: a 32-byte AES-256-CBC key and a 32-byte HMAC-SHA256
    /// key.
    Aes256CbcHmac,
    /// A 32-byte XChaCha20-Poly1305 key from a COSE key.
    XChaCha20Poly1305,
    /// A 32-byte XAES-256-GCM key from a COSE key.
    XAes256Gcm,
    /// A 32-byte AES-256-GCM key from a COSE key.
    Aes256Gcm,
}

#[derive(Clone)]
pub struct Keys {
    keys: Vec,
    kind: KeyKind,
    key_id: Option<std::vec::Vec<u8>>,
}

impl Keys {
    /// Makes an AES-256-CBC-HMAC-SHA256 key from 64 bytes.
    pub fn new(keys: Vec) -> Self {
        Self {
            keys,
            kind: KeyKind::Aes256CbcHmac,
            key_id: None,
        }
    }

    /// Makes a key from the 32 key bytes of a COSE key.
    pub fn new_cose(
        key: Vec,
        kind: KeyKind,
        key_id: std::vec::Vec<u8>,
    ) -> Self {
        Self {
            keys: key,
            kind,
            key_id: Some(key_id),
        }
    }

    pub fn kind(&self) -> KeyKind {
        self.kind
    }

    /// The COSE key ID. A legacy AES-256-CBC-HMAC-SHA256 key has no key ID.
    pub fn key_id(&self) -> Option<&[u8]> {
        self.key_id.as_deref()
    }

    /// The AES-256-CBC key of a legacy key, or the full key of a COSE key.
    pub fn enc_key(&self) -> &[u8] {
        &self.keys.data()[0..32]
    }

    /// The HMAC-SHA256 key of a legacy key. A COSE key has no MAC key.
    pub fn mac_key(&self) -> &[u8] {
        if self.kind == KeyKind::Aes256CbcHmac {
            &self.keys.data()[32..64]
        } else {
            &[]
        }
    }
}

#[derive(Clone)]
pub struct PasswordHash {
    hash: Vec,
}

impl PasswordHash {
    pub fn new(hash: Vec) -> Self {
        Self { hash }
    }

    pub fn hash(&self) -> &[u8] {
        self.hash.data()
    }
}

#[derive(Clone)]
pub struct PrivateKey {
    private_key: Vec,
}

impl PrivateKey {
    pub fn new(private_key: Vec) -> Self {
        Self { private_key }
    }

    pub fn private_key(&self) -> &[u8] {
        self.private_key.data()
    }
}

#[derive(Clone)]
pub struct ApiKey {
    client_id: Password,
    client_secret: Password,
}

impl ApiKey {
    pub fn new(client_id: Password, client_secret: Password) -> Self {
        Self {
            client_id,
            client_secret,
        }
    }

    pub fn client_id(&self) -> &[u8] {
        self.client_id.password()
    }

    pub fn client_secret(&self) -> &[u8] {
        self.client_secret.password()
    }
}
