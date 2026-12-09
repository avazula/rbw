use crate::prelude::*;

use std::io::{Read as _, Write as _};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Eq, PartialEq,
)]
pub struct Entry {
    pub id: String,
    pub org_id: Option<String>,
    pub folder: Option<String>,
    pub folder_id: Option<String>,
    pub name: String,
    pub data: EntryData,
    pub fields: Vec<Field>,
    pub notes: Option<String>,
    pub history: Vec<HistoryEntry>,
    pub key: Option<String>,
    pub master_password_reprompt: crate::api::CipherRepromptType,
    /// The encrypted item data of an item in the new cipher format. For such
    /// an item, `name` is empty and `data` is a placeholder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob: Option<String>,
}

/// The item key of an entry that `Entry::with_item_blob` makes.
///
/// The values of such an entry are plaintext, so the client does not send
/// them to the agent for decryption. This value is not a valid cipherstring,
/// and the sync ignores an item with this key.
pub const PLAINTEXT_ENTRY_KEY: &str = "rbw-plaintext-entry";

impl Entry {
    pub fn master_password_reprompt(&self) -> bool {
        self.master_password_reprompt != crate::api::CipherRepromptType::None
    }

    /// Returns a copy of this entry with the decrypted item data in place of
    /// the encrypted values. Keep the result in memory only: never save it
    /// to the local database.
    #[must_use]
    pub fn with_item_blob(&self, item: crate::cose::ItemBlob) -> Self {
        use crate::cose::ItemTypeData;

        let data = match item.type_data {
            ItemTypeData::Login(login) => EntryData::Login {
                username: login.username,
                password: login.password,
                totp: login.totp,
                uris: login
                    .uris
                    .into_iter()
                    .filter_map(|uri| {
                        uri.uri.map(|s| Uri {
                            uri: s,
                            match_type: uri
                                .match_type
                                .and_then(enum_from_number),
                        })
                    })
                    .collect(),
            },
            ItemTypeData::Card(card) => EntryData::Card {
                cardholder_name: card.cardholder_name,
                number: card.number,
                brand: card.brand,
                exp_month: card.exp_month,
                exp_year: card.exp_year,
                code: card.code,
            },
            ItemTypeData::Identity(identity) => EntryData::Identity {
                title: identity.title,
                first_name: identity.first_name,
                middle_name: identity.middle_name,
                last_name: identity.last_name,
                address1: identity.address1,
                address2: identity.address2,
                address3: identity.address3,
                city: identity.city,
                state: identity.state,
                postal_code: identity.postal_code,
                country: identity.country,
                phone: identity.phone,
                email: identity.email,
                ssn: identity.ssn,
                license_number: identity.license_number,
                passport_number: identity.passport_number,
                username: identity.username,
            },
            ItemTypeData::SshKey(ssh_key) => EntryData::SshKey {
                private_key: ssh_key.private_key,
                public_key: ssh_key.public_key,
                fingerprint: ssh_key.fingerprint,
            },
            ItemTypeData::SecureNote(_) | ItemTypeData::Other => {
                EntryData::SecureNote
            }
        };
        let fields = item
            .fields
            .into_iter()
            .map(|field| Field {
                ty: field.ty.and_then(enum_from_number),
                name: field.name,
                value: field.value,
                linked_id: field.linked_id.and_then(enum_from_number),
            })
            .collect();
        let history = item
            .password_history
            .into_iter()
            .map(|history_entry| HistoryEntry {
                last_used_date: history_entry.last_used_date,
                password: history_entry.password,
            })
            .collect();

        Self {
            id: self.id.clone(),
            org_id: self.org_id.clone(),
            folder: self.folder.clone(),
            folder_id: self.folder_id.clone(),
            name: item.name,
            data,
            fields,
            notes: item.notes,
            history,
            key: Some(PLAINTEXT_ENTRY_KEY.to_string()),
            master_password_reprompt: self.master_password_reprompt,
            blob: None,
        }
    }
}

// Converts a number to one of the numeric enums of the API, and returns None
// for an unknown value.
fn enum_from_number<T: serde::de::DeserializeOwned>(n: u16) -> Option<T> {
    serde_json::from_value(serde_json::Value::from(n)).ok()
}

#[derive(serde::Serialize, Debug, Clone, Eq, PartialEq)]
pub struct Uri {
    pub uri: String,
    pub match_type: Option<crate::api::UriMatchType>,
}

// backwards compatibility
impl<'de> serde::Deserialize<'de> for Uri {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct StringOrUri;
        impl<'de> serde::de::Visitor<'de> for StringOrUri {
            type Value = Uri;

            fn expecting(
                &self,
                formatter: &mut std::fmt::Formatter,
            ) -> std::fmt::Result {
                formatter.write_str("uri")
            }

            fn visit_str<E>(
                self,
                value: &str,
            ) -> std::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(Uri {
                    uri: value.to_string(),
                    match_type: None,
                })
            }

            fn visit_map<M>(
                self,
                mut map: M,
            ) -> std::result::Result<Self::Value, M::Error>
            where
                M: serde::de::MapAccess<'de>,
            {
                let mut uri = None;
                let mut match_type = None;
                while let Some(key) = map.next_key()? {
                    match key {
                        "uri" => {
                            if uri.is_some() {
                                return Err(
                                    serde::de::Error::duplicate_field("uri"),
                                );
                            }
                            uri = Some(map.next_value()?);
                        }
                        "match_type" => {
                            if match_type.is_some() {
                                return Err(
                                    serde::de::Error::duplicate_field(
                                        "match_type",
                                    ),
                                );
                            }
                            match_type = map.next_value()?;
                        }
                        _ => {
                            return Err(serde::de::Error::unknown_field(
                                key,
                                &["uri", "match_type"],
                            ))
                        }
                    }
                }

                uri.map_or_else(
                    || Err(serde::de::Error::missing_field("uri")),
                    |uri| Ok(Self::Value { uri, match_type }),
                )
            }
        }

        deserializer.deserialize_any(StringOrUri)
    }
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Eq, PartialEq,
)]
pub enum EntryData {
    Login {
        username: Option<String>,
        password: Option<String>,
        totp: Option<String>,
        uris: Vec<Uri>,
    },
    Card {
        cardholder_name: Option<String>,
        number: Option<String>,
        brand: Option<String>,
        exp_month: Option<String>,
        exp_year: Option<String>,
        code: Option<String>,
    },
    Identity {
        title: Option<String>,
        first_name: Option<String>,
        middle_name: Option<String>,
        last_name: Option<String>,
        address1: Option<String>,
        address2: Option<String>,
        address3: Option<String>,
        city: Option<String>,
        state: Option<String>,
        postal_code: Option<String>,
        country: Option<String>,
        phone: Option<String>,
        email: Option<String>,
        ssn: Option<String>,
        license_number: Option<String>,
        passport_number: Option<String>,
        username: Option<String>,
    },
    SecureNote,
    SshKey {
        private_key: Option<String>,
        public_key: Option<String>,
        fingerprint: Option<String>,
    },
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Eq, PartialEq,
)]
pub struct Field {
    pub ty: Option<crate::api::FieldType>,
    pub name: Option<String>,
    pub value: Option<String>,
    pub linked_id: Option<crate::api::LinkedIdType>,
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Eq, PartialEq,
)]
pub struct HistoryEntry {
    pub last_used_date: String,
    pub password: String,
}

#[derive(serde::Serialize, serde::Deserialize, Default, Debug)]
pub struct Db {
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,

    pub kdf: Option<crate::api::KdfType>,
    pub iterations: Option<u32>,
    pub memory: Option<u32>,
    pub parallelism: Option<u32>,
    pub protected_key: Option<String>,
    pub protected_private_key: Option<String>,
    pub protected_org_keys: std::collections::HashMap<String, String>,

    pub entries: Vec<Entry>,
}

impl Db {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn load(server: &str, email: &str) -> Result<Self> {
        let file = crate::dirs::db_file(server, email);
        let mut fh =
            std::fs::File::open(&file).map_err(|source| Error::LoadDb {
                source,
                file: file.clone(),
            })?;
        let mut json = String::new();
        fh.read_to_string(&mut json)
            .map_err(|source| Error::LoadDb {
                source,
                file: file.clone(),
            })?;
        let slf: Self = serde_json::from_str(&json)
            .map_err(|source| Error::LoadDbJson { source, file })?;
        Ok(slf)
    }

    pub async fn load_async(server: &str, email: &str) -> Result<Self> {
        let file = crate::dirs::db_file(server, email);
        let mut fh =
            tokio::fs::File::open(&file).await.map_err(|source| {
                Error::LoadDbAsync {
                    source,
                    file: file.clone(),
                }
            })?;
        let mut json = String::new();
        fh.read_to_string(&mut json).await.map_err(|source| {
            Error::LoadDbAsync {
                source,
                file: file.clone(),
            }
        })?;
        let slf: Self = serde_json::from_str(&json)
            .map_err(|source| Error::LoadDbJson { source, file })?;
        Ok(slf)
    }

    // XXX need to make this atomic
    pub fn save(&self, server: &str, email: &str) -> Result<()> {
        let file = crate::dirs::db_file(server, email);
        // unwrap is safe here because Self::filename is explicitly
        // constructed as a filename in a directory
        std::fs::create_dir_all(file.parent().unwrap()).map_err(
            |source| Error::SaveDb {
                source,
                file: file.clone(),
            },
        )?;
        let mut fh =
            std::fs::File::create(&file).map_err(|source| Error::SaveDb {
                source,
                file: file.clone(),
            })?;
        fh.write_all(
            serde_json::to_string(self)
                .map_err(|source| Error::SaveDbJson {
                    source,
                    file: file.clone(),
                })?
                .as_bytes(),
        )
        .map_err(|source| Error::SaveDb { source, file })?;
        Ok(())
    }

    // XXX need to make this atomic
    pub async fn save_async(&self, server: &str, email: &str) -> Result<()> {
        let file = crate::dirs::db_file(server, email);
        // unwrap is safe here because Self::filename is explicitly
        // constructed as a filename in a directory
        tokio::fs::create_dir_all(file.parent().unwrap())
            .await
            .map_err(|source| Error::SaveDbAsync {
                source,
                file: file.clone(),
            })?;
        let mut fh =
            tokio::fs::File::create(&file).await.map_err(|source| {
                Error::SaveDbAsync {
                    source,
                    file: file.clone(),
                }
            })?;
        fh.write_all(
            serde_json::to_string(self)
                .map_err(|source| Error::SaveDbJson {
                    source,
                    file: file.clone(),
                })?
                .as_bytes(),
        )
        .await
        .map_err(|source| Error::SaveDbAsync { source, file })?;
        Ok(())
    }

    pub fn remove(server: &str, email: &str) -> Result<()> {
        let file = crate::dirs::db_file(server, email);
        let res = std::fs::remove_file(&file);
        if let Err(e) = &res {
            if e.kind() == std::io::ErrorKind::NotFound {
                return Ok(());
            }
        }
        res.map_err(|source| Error::RemoveDb { source, file })?;
        Ok(())
    }

    pub fn needs_login(&self) -> bool {
        self.access_token.is_none()
            || self.refresh_token.is_none()
            || self.iterations.is_none()
            || self.kdf.is_none()
            || self.protected_key.is_none()
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn with_item_blob_makes_a_plaintext_entry() {
        let entry = Entry {
            id: "id".to_string(),
            org_id: None,
            folder: Some("encrypted folder".to_string()),
            folder_id: Some("folder id".to_string()),
            name: String::new(),
            data: EntryData::SecureNote,
            fields: vec![],
            notes: None,
            history: vec![],
            key: Some("7.encrypted item key".to_string()),
            master_password_reprompt:
                crate::api::CipherRepromptType::Password,
            blob: Some("encrypted item data".to_string()),
        };
        let item: crate::cose::ItemBlob = serde_json::from_str(
            r#"{
                "name": "Login item",
                "notes": "Some notes",
                "typeData": {
                    "type": "login",
                    "username": "user",
                    "password": "hunter2",
                    "uris": [{"uri": "https://example.com", "match": 3}]
                },
                "fields": [{"name": "token", "value": "s3cr3t", "type": 1}],
                "passwordHistory": [
                    {"password": "old", "lastUsedDate": "2026-11-01T10:00:00Z"}
                ]
            }"#,
        )
        .unwrap();

        let plaintext = entry.with_item_blob(item);
        assert_eq!(plaintext.name, "Login item");
        assert_eq!(plaintext.notes.as_deref(), Some("Some notes"));
        assert_eq!(plaintext.key.as_deref(), Some(PLAINTEXT_ENTRY_KEY));
        assert_eq!(plaintext.folder, entry.folder);
        assert_eq!(plaintext.blob, None);
        assert!(plaintext.master_password_reprompt());
        assert_eq!(
            plaintext.data,
            EntryData::Login {
                username: Some("user".to_string()),
                password: Some("hunter2".to_string()),
                totp: None,
                uris: vec![Uri {
                    uri: "https://example.com".to_string(),
                    match_type: Some(crate::api::UriMatchType::Exact),
                }],
            }
        );
        assert_eq!(
            plaintext.fields[0].ty,
            Some(crate::api::FieldType::Hidden)
        );
        assert_eq!(plaintext.history[0].password, "old");
    }
}
