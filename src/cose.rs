//! Decryption of the COSE-based formats of the official Bitwarden clients:
//! type 7 cipherstrings, COSE keys, and the sealed item data of the new
//! cipher format.
//!
//! The format definitions come from the Bitwarden SDK
//! (<https://github.com/bitwarden/sdk-internal>), in the crates
//! `bitwarden-crypto` (modules `cose`, `enc_string`, `safe::data_envelope`)
//! and `bitwarden-vault` (module `cipher::blob`).
//! This module only decrypts. rbw cannot encrypt in these formats.

use crate::prelude::*;

use aes::cipher::{BlockDecryptMut as _, KeyIvInit as _};
use coset::CborSerializable as _;
use hmac::Mac as _;
use zeroize::Zeroize as _;

// COSE algorithm values. The Bitwarden SDK uses private-use values for the
// algorithms that have no IANA registration.
const XCHACHA20_POLY1305: i64 = -70000;
const XAES_256_GCM: i64 = -70010;
const AES_256_CBC_HMAC_SHA256_AEAD: i64 = -70011;

// Content types in the protected header.
const CONTENT_TYPE_PADDED_UTF8: &str = "application/x.bitwarden.utf8-padded";
const CONTENT_TYPE_PADDED_CBOR: &str = "application/x.bitwarden.cbor-padded";
const CONTENT_TYPE_LEGACY_KEY: &str = "application/x.bitwarden.legacy-key";

// Namespace labels and values in the protected header of a data envelope.
const SAFE_OBJECT_NAMESPACE: i64 = -80002;
const SAFE_CONTENT_NAMESPACE: i64 = -80001;
const DATA_ENVELOPE_OBJECT_NAMESPACE: i128 = 2;
const VAULT_ITEM_CONTENT_NAMESPACE: i128 = 1;

// The format version of a sealed item blob.
const SEALED_BLOB_FORMAT_VERSION: u8 = 1;

// The domain separator at the start of the MAC input of the
// AES-256-CBC-HMAC-SHA256 AEAD construction.
const AEAD_MAC_DOMAIN_SEPARATOR: &[u8] =
    b"bitwarden.aes256-cbc-hmac-sha256-aead.v1";

const LEGACY_KEY_LEN: usize = 64;
const COSE_SYMMETRIC_KEY_LEN: usize = 32;

/// The format of the plaintext in a COSE Encrypt0 object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentFormat {
    /// UTF-8 text. The decryption removes the padding.
    Utf8,
    /// A key in the legacy byte format: 64 bytes, or a padded COSE key.
    LegacyKey,
    /// A COSE key.
    CoseKey,
    /// A PKCS #8 private key.
    Pkcs8,
    /// Padded CBOR. The caller removes the padding.
    PaddedCbor,
    /// A format that rbw does not use.
    Other,
}

fn invalid_cose(reason: impl Into<String>) -> Error {
    Error::InvalidCose {
        reason: reason.into(),
    }
}

fn invalid_blob(reason: impl Into<String>) -> Error {
    Error::InvalidCipherBlob {
        reason: reason.into(),
    }
}

/// Decrypts the bytes of a COSE Encrypt0 object (the content of a type 7
/// cipherstring) and returns the plaintext and its content format.
pub fn decrypt(
    data: &[u8],
    key: &crate::locked::Keys,
) -> Result<(Vec<u8>, ContentFormat)> {
    let msg = coset::CoseEncrypt0::from_slice(data)
        .map_err(|e| invalid_cose(format!("failed to parse: {e}")))?;
    decrypt_message(&msg, key)
}

fn decrypt_message(
    msg: &coset::CoseEncrypt0,
    key: &crate::locked::Keys,
) -> Result<(Vec<u8>, ContentFormat)> {
    let header = &msg.protected.header;
    let alg = header
        .alg
        .as_ref()
        .ok_or_else(|| invalid_cose("the algorithm is missing"))?;
    check_algorithm(alg, key.kind())?;
    if let Some(key_id) = key.key_id() {
        if !header.key_id.is_empty() && header.key_id != key_id {
            return Err(Error::WrongKeyType {
                reason: "the key ID of the key does not match".to_string(),
            });
        }
    }
    let content_format = content_format(header);
    let nonce = msg.unprotected.iv.as_slice();

    let mut plaintext = msg.decrypt_ciphertext(
        &[],
        || invalid_cose("the ciphertext is missing"),
        |ciphertext, aad| aead_decrypt(key, nonce, ciphertext, aad),
    )?;

    if content_format == ContentFormat::Utf8 {
        let len = unpad_len(&plaintext)?;
        plaintext.truncate(len);
    }

    Ok((plaintext, content_format))
}

fn check_algorithm(
    alg: &coset::Algorithm,
    kind: crate::locked::KeyKind,
) -> Result<()> {
    use crate::locked::KeyKind;

    let matches = match kind {
        KeyKind::Aes256CbcHmac => {
            *alg == coset::Algorithm::PrivateUse(AES_256_CBC_HMAC_SHA256_AEAD)
        }
        KeyKind::XChaCha20Poly1305 => {
            *alg == coset::Algorithm::PrivateUse(XCHACHA20_POLY1305)
        }
        KeyKind::XAes256Gcm => {
            *alg == coset::Algorithm::PrivateUse(XAES_256_GCM)
        }
        KeyKind::Aes256Gcm => {
            *alg == coset::Algorithm::Assigned(
                coset::iana::Algorithm::A256GCM,
            )
        }
    };
    if matches {
        Ok(())
    } else {
        Err(Error::WrongKeyType {
            reason: format!(
                "the algorithm {alg:?} does not match a {kind:?} key"
            ),
        })
    }
}

fn content_format(header: &coset::Header) -> ContentFormat {
    match &header.content_type {
        Some(coset::ContentType::Text(text)) => match text.as_str() {
            CONTENT_TYPE_PADDED_UTF8 => ContentFormat::Utf8,
            CONTENT_TYPE_LEGACY_KEY => ContentFormat::LegacyKey,
            CONTENT_TYPE_PADDED_CBOR => ContentFormat::PaddedCbor,
            _ => ContentFormat::Other,
        },
        Some(coset::ContentType::Assigned(
            coset::iana::CoapContentFormat::CoseKey,
        )) => ContentFormat::CoseKey,
        Some(coset::ContentType::Assigned(
            coset::iana::CoapContentFormat::Pkcs8,
        )) => ContentFormat::Pkcs8,
        _ => ContentFormat::Other,
    }
}

fn aead_decrypt(
    key: &crate::locked::Keys,
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    use crate::locked::KeyKind;

    match key.kind() {
        KeyKind::XChaCha20Poly1305 => {
            use chacha20poly1305::aead::{Aead as _, KeyInit as _};

            if nonce.len() != 24 {
                return Err(invalid_cose("the nonce length is not valid"));
            }
            let cipher = chacha20poly1305::XChaCha20Poly1305::new_from_slice(
                key.enc_key(),
            )
            .map_err(|_| invalid_cose("the key length is not valid"))?;
            cipher
                .decrypt(
                    chacha20poly1305::XNonce::from_slice(nonce),
                    chacha20poly1305::aead::Payload {
                        msg: ciphertext,
                        aad,
                    },
                )
                .map_err(|_| Error::AeadDecrypt)
        }
        KeyKind::Aes256Gcm => {
            use aes_gcm::aead::{Aead as _, KeyInit as _};

            if nonce.len() != 12 {
                return Err(invalid_cose("the nonce length is not valid"));
            }
            let cipher = aes_gcm::Aes256Gcm::new_from_slice(key.enc_key())
                .map_err(|_| invalid_cose("the key length is not valid"))?;
            cipher
                .decrypt(
                    aes_gcm::Nonce::from_slice(nonce),
                    aes_gcm::aead::Payload {
                        msg: ciphertext,
                        aad,
                    },
                )
                .map_err(|_| Error::AeadDecrypt)
        }
        KeyKind::XAes256Gcm => {
            use xaes_256_gcm::aead::{Aead as _, KeyInit as _};

            let cipher =
                xaes_256_gcm::Xaes256Gcm::new_from_slice(key.enc_key())
                    .map_err(|_| {
                        invalid_cose("the key length is not valid")
                    })?;
            let nonce = <&xaes_256_gcm::Nonce>::try_from(nonce)
                .map_err(|_| invalid_cose("the nonce length is not valid"))?;
            cipher
                .decrypt(
                    nonce,
                    xaes_256_gcm::aead::Payload {
                        msg: ciphertext,
                        aad,
                    },
                )
                .map_err(|_| Error::AeadDecrypt)
        }
        KeyKind::Aes256CbcHmac => {
            aes256_cbc_hmac_aead_decrypt(key, nonce, ciphertext, aad)
        }
    }
}

// AES-256-CBC with PKCS #7 padding, then HMAC-SHA256 over
// `separator || iv || len(ciphertext) || ciphertext || len(aad) || aad`,
// with the lengths as 8-byte big-endian integers. The MAC follows the
// ciphertext.
fn aes256_cbc_hmac_aead_decrypt(
    key: &crate::locked::Keys,
    iv: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    const MAC_LEN: usize = 32;

    if iv.len() != 16 {
        return Err(invalid_cose("the nonce length is not valid"));
    }
    if ciphertext.len() < MAC_LEN {
        return Err(Error::AeadDecrypt);
    }
    let (data, mac) = ciphertext.split_at(ciphertext.len() - MAC_LEN);

    let mut hmac = hmac::Hmac::<sha2::Sha256>::new_from_slice(key.mac_key())
        .map_err(|source| Error::CreateHmac { source })?;
    hmac.update(AEAD_MAC_DOMAIN_SEPARATOR);
    hmac.update(iv);
    hmac.update(&u64::try_from(data.len()).unwrap().to_be_bytes());
    hmac.update(data);
    hmac.update(&u64::try_from(aad.len()).unwrap().to_be_bytes());
    hmac.update(aad);
    hmac.verify_slice(mac).map_err(|_| Error::AeadDecrypt)?;

    cbc::Decryptor::<aes::Aes256>::new_from_slices(key.enc_key(), iv)
        .map_err(|source| Error::CreateBlockMode { source })?
        .decrypt_padded_vec_mut::<block_padding::Pkcs7>(data)
        .map_err(|source| Error::Decrypt { source })
}

// The Bitwarden padding: the last N bytes all have the value N, with N at
// least 1.
fn unpad_len(padded: &[u8]) -> Result<usize> {
    let pad_len = usize::from(*padded.last().ok_or(Error::Padding)?);
    if pad_len == 0 || pad_len > padded.len() {
        return Err(Error::Padding);
    }
    Ok(padded.len() - pad_len)
}

/// Makes a key from bytes in the legacy key format: 64 bytes for an
/// AES-256-CBC-HMAC-SHA256 key, or a padded COSE key of more than 64 bytes.
pub fn key_from_legacy_bytes(bytes: &[u8]) -> Result<crate::locked::Keys> {
    match bytes.len() {
        LEGACY_KEY_LEN => {
            let mut keys = crate::locked::Vec::new();
            keys.extend(bytes.iter().copied());
            Ok(crate::locked::Keys::new(keys))
        }
        len if len > LEGACY_KEY_LEN => {
            let len = unpad_len(bytes)?;
            key_from_cose_bytes(&bytes[..len])
        }
        len => Err(Error::WrongKeyType {
            reason: format!("rbw does not support keys of {len} bytes"),
        }),
    }
}

/// Makes a key from a serialized COSE key.
pub fn key_from_cose_bytes(bytes: &[u8]) -> Result<crate::locked::Keys> {
    use crate::locked::KeyKind;

    let mut cose_key = coset::CoseKey::from_slice(bytes)
        .map_err(|e| invalid_cose(format!("failed to parse key: {e}")))?;
    let res = (|| {
        let kind = match &cose_key.alg {
            Some(coset::Algorithm::PrivateUse(XCHACHA20_POLY1305)) => {
                KeyKind::XChaCha20Poly1305
            }
            Some(coset::Algorithm::PrivateUse(XAES_256_GCM)) => {
                KeyKind::XAes256Gcm
            }
            Some(coset::Algorithm::Assigned(
                coset::iana::Algorithm::A256GCM,
            )) => KeyKind::Aes256Gcm,
            alg => {
                return Err(Error::WrongKeyType {
                    reason: format!(
                        "rbw does not support COSE keys with algorithm \
                         {alg:?}"
                    ),
                })
            }
        };
        let symmetric_key_label =
            coset::Label::Int(coset::iana::EnumI64::to_i64(
                &coset::iana::SymmetricKeyParameter::K,
            ));
        let key_bytes = cose_key
            .params
            .iter()
            .find_map(|(label, value)| match value {
                ciborium::Value::Bytes(bytes)
                    if *label == symmetric_key_label =>
                {
                    Some(bytes)
                }
                _ => None,
            })
            .ok_or_else(|| invalid_cose("the key bytes are missing"))?;
        if key_bytes.len() != COSE_SYMMETRIC_KEY_LEN {
            return Err(invalid_cose("the key length is not valid"));
        }
        let mut key = crate::locked::Vec::new();
        key.extend(key_bytes.iter().copied());
        Ok(crate::locked::Keys::new_cose(
            key,
            kind,
            cose_key.key_id.clone(),
        ))
    })();
    for (_, value) in &mut cose_key.params {
        if let ciborium::Value::Bytes(bytes) = value {
            bytes.zeroize();
        }
    }
    res
}

/// Decrypts a key in the bytes of a COSE Encrypt0 object.
pub fn decrypt_key(
    data: &[u8],
    wrapping_key: &crate::locked::Keys,
) -> Result<crate::locked::Keys> {
    let (mut plaintext, content_format) = decrypt(data, wrapping_key)?;
    let res = match content_format {
        ContentFormat::LegacyKey => key_from_legacy_bytes(&plaintext),
        ContentFormat::CoseKey => key_from_cose_bytes(&plaintext),
        _ => Err(invalid_cose("the content is not a key")),
    };
    plaintext.zeroize();
    res
}

#[derive(serde::Deserialize)]
struct SealedCipherBlob {
    format_version: u8,
    wrapped_cek: String,
    envelope: String,
}

#[derive(serde::Deserialize)]
struct VersionedCipherBlob {
    version: String,
    content: ItemBlob,
}

/// Decrypts the `data` field of an item in the new cipher format.
/// `item_key` is the item key, or the user or organization key if the item
/// has no item key.
pub fn open_cipher_blob(
    blob: &str,
    item_key: &crate::locked::Keys,
) -> Result<ItemBlob> {
    let sealed: SealedCipherBlob = serde_json::from_str(blob)
        .map_err(|e| invalid_blob(format!("failed to parse: {e}")))?;
    if sealed.format_version != SEALED_BLOB_FORMAT_VERSION {
        return Err(invalid_blob(format!(
            "rbw does not support format version {}",
            sealed.format_version
        )));
    }

    // The content encryption key (CEK) is wrapped with the item key.
    let cek = crate::cipherstring::CipherString::new(&sealed.wrapped_cek)?
        .decrypt_locked_key(item_key)?;
    if cek.kind() == crate::locked::KeyKind::Aes256CbcHmac {
        return Err(Error::WrongKeyType {
            reason: "a data envelope cannot use a legacy key".to_string(),
        });
    }

    let envelope = crate::base64::decode(&sealed.envelope)
        .map_err(|source| Error::InvalidBase64 { source })?;
    let msg = coset::CoseEncrypt0::from_slice(&envelope)
        .map_err(|e| invalid_cose(format!("failed to parse: {e}")))?;
    let header = &msg.protected.header;
    if header_integer(header, SAFE_OBJECT_NAMESPACE)
        != Some(DATA_ENVELOPE_OBJECT_NAMESPACE)
    {
        return Err(invalid_blob("the object is not a data envelope"));
    }
    if header_integer(header, SAFE_CONTENT_NAMESPACE)
        != Some(VAULT_ITEM_CONTENT_NAMESPACE)
    {
        return Err(invalid_blob("the data envelope is not a vault item"));
    }
    if content_format(header) != ContentFormat::PaddedCbor {
        return Err(invalid_blob("the content is not padded CBOR"));
    }

    let (mut plaintext, _) = decrypt_message(&msg, &cek)?;
    let res = unpad_len(&plaintext).and_then(|len| {
        ciborium::from_reader::<VersionedCipherBlob, _>(&plaintext[..len])
            .map_err(|e| invalid_blob(format!("failed to parse: {e}")))
    });
    plaintext.zeroize();
    let versioned = res?;
    if versioned.version != "1" {
        return Err(invalid_blob(format!(
            "rbw does not support item data version {}",
            versioned.version
        )));
    }
    Ok(versioned.content)
}

fn header_integer(header: &coset::Header, label: i64) -> Option<i128> {
    header.rest.iter().find_map(|(l, value)| match value {
        ciborium::Value::Integer(i) if *l == coset::Label::Int(label) => {
            Some((*i).into())
        }
        _ => None,
    })
}

/// The decrypted data of an item in the new cipher format (version 1).
/// The agent sends this data to the client as JSON.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ItemBlob {
    pub name: String,
    #[serde(default)]
    pub notes: Option<String>,
    pub type_data: ItemTypeData,
    #[serde(default)]
    pub fields: Vec<ItemField>,
    #[serde(default)]
    pub password_history: Vec<ItemPasswordHistory>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum ItemTypeData {
    Login(ItemLogin),
    Card(ItemCard),
    Identity(ItemIdentity),
    SecureNote(ItemSecureNote),
    SshKey(ItemSshKey),
    /// A type that rbw does not support, for example a bank account.
    #[serde(other)]
    Other,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ItemLogin {
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub totp: Option<String>,
    #[serde(default)]
    pub uris: Vec<ItemUri>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct ItemUri {
    #[serde(default)]
    pub uri: Option<String>,
    #[serde(rename = "match", default, deserialize_with = "lenient_number")]
    pub match_type: Option<u16>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ItemCard {
    #[serde(default)]
    pub cardholder_name: Option<String>,
    #[serde(default)]
    pub exp_month: Option<String>,
    #[serde(default)]
    pub exp_year: Option<String>,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub brand: Option<String>,
    #[serde(default)]
    pub number: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ItemIdentity {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub first_name: Option<String>,
    #[serde(default)]
    pub middle_name: Option<String>,
    #[serde(default)]
    pub last_name: Option<String>,
    #[serde(default)]
    pub address1: Option<String>,
    #[serde(default)]
    pub address2: Option<String>,
    #[serde(default)]
    pub address3: Option<String>,
    #[serde(default)]
    pub city: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub postal_code: Option<String>,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub phone: Option<String>,
    #[serde(default)]
    pub ssn: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub passport_number: Option<String>,
    #[serde(default)]
    pub license_number: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct ItemSecureNote {}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ItemSshKey {
    #[serde(default)]
    pub private_key: Option<String>,
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ItemField {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(rename = "type", default, deserialize_with = "lenient_number")]
    pub ty: Option<u16>,
    #[serde(default, deserialize_with = "lenient_number")]
    pub linked_id: Option<u16>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ItemPasswordHistory {
    pub password: String,
    #[serde(default)]
    pub last_used_date: String,
}

// Reads an enum value as a number, and reads any other value as None, so
// that a new enum value does not make the whole item unreadable.
fn lenient_number<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<u16>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum NumberOrOther {
        Number(u16),
        Other(serde::de::IgnoredAny),
    }

    Ok(match serde::Deserialize::deserialize(deserializer)? {
        NumberOrOther::Number(n) => Some(n),
        NumberOrOther::Other(_) => None,
    })
}

#[cfg(test)]
mod test {
    use super::*;

    // Test vectors from the Bitwarden SDK (sdk-internal, commit 569e775):
    // crates/bitwarden-crypto/src/cose/symmetric.rs,
    // crates/bitwarden-crypto/src/enc_string/symmetric.rs, and
    // crates/bitwarden-vault/src/cipher/blob/sealed.rs.
    const SDK_KEY_ID: [u8; 16] =
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    const SDK_KEY_DATA: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
        0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
        0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    ];
    const SDK_PLAINTEXT: &[u8] = b"Message test vector";
    const SDK_XCHACHA20_COSE_ENCRYPT0: &[u8] = &[
        131, 88, 28, 163, 1, 58, 0, 1, 17, 111, 3, 24, 42, 4, 80, 0, 1, 2, 3,
        4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 161, 5, 88, 24, 78, 20, 28,
        157, 180, 246, 131, 220, 82, 104, 72, 73, 75, 43, 69, 139, 216, 167,
        145, 220, 67, 168, 144, 173, 88, 35, 127, 234, 194, 83, 189, 172, 65,
        29, 156, 73, 98, 87, 231, 87, 129, 15, 235, 127, 125, 97, 211, 51,
        212, 211, 2, 13, 36, 123, 53, 12, 31, 191, 40, 13, 175,
    ];
    const SDK_AES256_CBC_HMAC_COSE_ENCRYPT0: &[u8] = &[
        131, 88, 28, 163, 1, 58, 0, 1, 17, 122, 3, 24, 42, 4, 80, 172, 78,
        207, 251, 46, 8, 122, 89, 24, 13, 29, 209, 153, 80, 184, 233, 161, 5,
        80, 55, 75, 115, 189, 172, 49, 197, 173, 86, 194, 208, 7, 37, 220,
        26, 141, 88, 64, 126, 139, 170, 11, 45, 71, 157, 51, 11, 88, 143,
        209, 55, 20, 233, 101, 18, 59, 6, 218, 67, 253, 125, 84, 62, 121,
        185, 250, 218, 33, 162, 128, 77, 180, 157, 50, 13, 17, 9, 106, 214,
        220, 241, 165, 121, 26, 202, 211, 185, 2, 17, 180, 133, 229, 38, 180,
        249, 13, 113, 124, 67, 36, 112, 254,
    ];
    const SDK_AES256_CBC_HMAC_COSE_PLAINTEXT: &str =
        "Type 7 AES-256-CBC-HMAC test vector";
    const SDK_AES256_CBC_HMAC_COSE_ENC_STRING: &str = "7.g1g/owE6AAERegN4I2FwcGxpY2F0aW9uL3guYml0d2FyZGVuLnV0ZjgtcGFkZGVkBFCsTs/7Lgh6WRgNHdGZULjpoQVQXYJbsJat2eG+9CcclU7mqVhwKiZITE/+y7LqmpX+A+QS7iZ3Ng/0/+zZnW/TFQ//5t5qnJl6p0GV3t804h4rSfwEGtXvI27//Uaup0KEq+XU8kwx5m4VSq8JarD48spPgxlrmpLncTpFgIh+Z6YDPc300PsAbOj+bHT+dSLFH7cRHA==";
    const SDK_SEALED_BLOB_WRAPPING_KEY: &str = "ytx2yTeNHMbFXIV0Et+PdH12TP6Od/SSJPryvQPqh3xacJI6Z1f3fyRjvNa5mhq/jncIN6KRkv+2j3EaS2D9cA==";
    const SDK_SEALED_BLOB: &str = r#"{"format_version":1,"wrapped_cek":"2.lWM2PaWJINJGmKz4FMN8ew==|bZ5qtkbxjniS1098TVzm63IKQOUgffznGkPP9LqvT5i7Y9wLjlhpxAB2h3icZvgGGtlMBWv5I21GnlcNjG830EBFyC+VaaeJtJoslu0+zpo=|jy4zv45oVDgbBV9N+E38I1KKHgMbZ+agJvGgHH+82Ls=","envelope":"g1hHpQEDA3gjYXBwbGljYXRpb24veC5iaXR3YXJkZW4uY2Jvci1wYWRkZWQEUOsIztihvsPzeLfnHjp76pY6AAE4gQI6AAE4gAGhBUzhTmCubZnEmR36ZJtYcUPFbv7gfSbFKNpQVoO/LB0Rc+xusns6bnK5oX972HnKQ6JRX4lYGrHoXxQFU15WJFqEVFR9QJf3wb3UjdVQ9d0aIGZuPr3H+TGr8rNk0UrEDcPsPrLEoEMkPgXqCwpd9aevAJM/6UqnzsqEK4NSBBTT"}"#;

    fn locked(bytes: &[u8]) -> crate::locked::Vec {
        let mut vec = crate::locked::Vec::new();
        vec.extend(bytes.iter().copied());
        vec
    }

    // The SDK test key with enc_key = 0..32 and mac_key = 32..64.
    fn sdk_legacy_key() -> crate::locked::Keys {
        let bytes: Vec<u8> = (0..64).collect();
        crate::locked::Keys::new(locked(&bytes))
    }

    fn sdk_xchacha20_key() -> crate::locked::Keys {
        crate::locked::Keys::new_cose(
            locked(&SDK_KEY_DATA),
            crate::locked::KeyKind::XChaCha20Poly1305,
            SDK_KEY_ID.to_vec(),
        )
    }

    #[test]
    fn decrypts_sdk_xchacha20_vector() {
        let (plaintext, _) =
            decrypt(SDK_XCHACHA20_COSE_ENCRYPT0, &sdk_xchacha20_key())
                .unwrap();
        assert_eq!(plaintext, SDK_PLAINTEXT);
    }

    #[test]
    fn rejects_xchacha20_vector_with_wrong_key_id() {
        let key = crate::locked::Keys::new_cose(
            locked(&SDK_KEY_DATA),
            crate::locked::KeyKind::XChaCha20Poly1305,
            vec![9; 16],
        );
        assert!(matches!(
            decrypt(SDK_XCHACHA20_COSE_ENCRYPT0, &key),
            Err(Error::WrongKeyType { .. })
        ));
    }

    #[test]
    fn rejects_tampered_xchacha20_vector() {
        let mut data = SDK_XCHACHA20_COSE_ENCRYPT0.to_vec();
        let last = data.len() - 1;
        data[last] ^= 1;
        assert!(matches!(
            decrypt(&data, &sdk_xchacha20_key()),
            Err(Error::AeadDecrypt)
        ));
    }

    #[test]
    fn rejects_algorithm_of_other_key_type() {
        assert!(matches!(
            decrypt(SDK_XCHACHA20_COSE_ENCRYPT0, &sdk_legacy_key()),
            Err(Error::WrongKeyType { .. })
        ));
    }

    #[test]
    fn decrypts_sdk_aes256_cbc_hmac_vector() {
        let (plaintext, _) =
            decrypt(SDK_AES256_CBC_HMAC_COSE_ENCRYPT0, &sdk_legacy_key())
                .unwrap();
        assert_eq!(plaintext, SDK_PLAINTEXT);
    }

    #[test]
    fn decrypts_sdk_type_7_cipherstring_with_legacy_key() {
        let cipherstring = crate::cipherstring::CipherString::new(
            SDK_AES256_CBC_HMAC_COSE_ENC_STRING,
        )
        .unwrap();
        let plaintext = cipherstring
            .decrypt_symmetric(&sdk_legacy_key(), None)
            .unwrap();
        assert_eq!(plaintext, SDK_AES256_CBC_HMAC_COSE_PLAINTEXT.as_bytes());
        assert_eq!(
            cipherstring.to_string(),
            SDK_AES256_CBC_HMAC_COSE_ENC_STRING
        );
    }

    #[test]
    fn opens_sdk_sealed_blob() {
        let wrapping_key = crate::locked::Keys::new(locked(
            &crate::base64::decode(SDK_SEALED_BLOB_WRAPPING_KEY).unwrap(),
        ));
        let item = open_cipher_blob(SDK_SEALED_BLOB, &wrapping_key).unwrap();
        assert_eq!(item.name, "Test Cipher");
        assert_eq!(item.notes.as_deref(), Some("Some notes"));
        assert!(matches!(item.type_data, ItemTypeData::SecureNote(_)));
        assert!(item.fields.is_empty());
    }

    #[test]
    fn rejects_sdk_sealed_blob_with_wrong_key() {
        let wrong_key = crate::locked::Keys::new(locked(&[1; 64]));
        assert!(open_cipher_blob(SDK_SEALED_BLOB, &wrong_key).is_err());
    }

    // The tests below use data that rbw makes, because the SDK has no fixed
    // XAES-256-GCM test vector. They check the full chain of an account with
    // a V2 user key: a type 2 user key that contains a padded COSE key, and
    // type 7 cipherstrings encrypted with that key.

    fn cose_key_bytes(alg: i64, key_id: &[u8], key: &[u8]) -> Vec<u8> {
        let mut cose_key =
            coset::CoseKeyBuilder::new_symmetric_key(key.to_vec())
                .key_id(key_id.to_vec())
                .build();
        cose_key.alg = Some(coset::Algorithm::PrivateUse(alg));
        cose_key.to_vec().unwrap()
    }

    // Pads like the SDK: at least one byte, and at least `min_len` bytes in
    // total.
    fn pad(bytes: &mut Vec<u8>, min_len: usize) {
        let pad_len = min_len.saturating_sub(bytes.len()).max(1);
        bytes.resize(bytes.len() + pad_len, u8::try_from(pad_len).unwrap());
    }

    fn xaes_encrypt0(
        key: &[u8],
        key_id: &[u8],
        content_type: &str,
        plaintext: &[u8],
    ) -> Vec<u8> {
        use xaes_256_gcm::aead::{Aead as _, KeyInit as _};

        let nonce = [5_u8; 24];
        let protected = coset::HeaderBuilder::new()
            .algorithm(coset::iana::Algorithm::A256GCM)
            .content_type(content_type.to_string())
            .key_id(key_id.to_vec())
            .build();
        let mut protected = protected;
        protected.alg = Some(coset::Algorithm::PrivateUse(XAES_256_GCM));
        coset::CoseEncrypt0Builder::new()
            .protected(protected)
            .unprotected(
                coset::HeaderBuilder::new().iv(nonce.to_vec()).build(),
            )
            .create_ciphertext(plaintext, &[], |data, aad| {
                xaes_256_gcm::Xaes256Gcm::new_from_slice(key)
                    .unwrap()
                    .encrypt(
                        <&xaes_256_gcm::Nonce>::try_from(&nonce[..]).unwrap(),
                        xaes_256_gcm::aead::Payload { msg: data, aad },
                    )
                    .unwrap()
            })
            .build()
            .to_vec()
            .unwrap()
    }

    #[test]
    fn decrypts_v2_user_key_and_type_7_cipherstring() {
        let user_key = [3_u8; 32];
        let user_key_id = [4_u8; 16];
        let master_key = crate::locked::Keys::new(locked(&[6; 64]));

        let mut encoded_user_key =
            cose_key_bytes(XAES_256_GCM, &user_key_id, &user_key);
        pad(&mut encoded_user_key, 65);
        let protected_key =
            crate::cipherstring::CipherString::encrypt_symmetric(
                &master_key,
                &encoded_user_key,
            )
            .unwrap()
            .to_string();

        let user_key = crate::cipherstring::CipherString::new(&protected_key)
            .unwrap()
            .decrypt_locked_key(&master_key)
            .unwrap();
        assert_eq!(user_key.kind(), crate::locked::KeyKind::XAes256Gcm);
        assert_eq!(user_key.key_id(), Some(&user_key_id[..]));

        let mut plaintext = b"secret value".to_vec();
        pad(&mut plaintext, 32);
        let cipherstring = format!(
            "7.{}",
            crate::base64::encode(xaes_encrypt0(
                &[3; 32],
                &user_key_id,
                CONTENT_TYPE_PADDED_UTF8,
                &plaintext,
            ))
        );
        let decrypted = crate::cipherstring::CipherString::new(&cipherstring)
            .unwrap()
            .decrypt_symmetric(&user_key, None)
            .unwrap();
        assert_eq!(decrypted, b"secret value");

        // A COSE key cannot decrypt or encrypt a type 2 cipherstring.
        assert!(crate::cipherstring::CipherString::new(&protected_key)
            .unwrap()
            .decrypt_symmetric(&user_key, None)
            .is_err());
        assert!(crate::cipherstring::CipherString::encrypt_symmetric(
            &user_key, b"x"
        )
        .is_err());
    }

    #[test]
    fn type_2_decryption_removes_the_padding() {
        let key = crate::locked::Keys::new(locked(&[6; 64]));
        let cipherstring =
            crate::cipherstring::CipherString::encrypt_symmetric(
                &key,
                b"ten bytes!",
            )
            .unwrap();
        let plaintext = cipherstring.decrypt_locked_symmetric(&key).unwrap();
        assert_eq!(plaintext.data(), b"ten bytes!");
    }

    #[test]
    fn reads_unknown_enum_values_and_item_types() {
        let item: ItemBlob = serde_json::from_str(
            r#"{
                "name": "n",
                "typeData": {"type": "bankAccount", "iban": "x"},
                "fields": [
                    {"name": "a", "value": "b", "type": 1, "linkedId": null},
                    {"name": "c", "value": "d", "type": "new"}
                ]
            }"#,
        )
        .unwrap();
        assert!(matches!(item.type_data, ItemTypeData::Other));
        assert_eq!(item.fields[0].ty, Some(1));
        assert_eq!(item.fields[1].ty, None);
    }
}
