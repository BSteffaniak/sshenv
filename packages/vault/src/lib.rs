//! Vault file I/O, crypto, and recipient operations.
//!
//! A vault is a single file whose body is encrypted with AES-256-SIV under
//! a 32-byte data key. The data key is independently wrapped to one or
//! more SSH public-key recipients via `age`, so any holder of a matching
//! SSH private key can recover the data key and decrypt the body.
//!
//! See [`sshenv_vault_models`] for the on-disk byte layout.

#![allow(clippy::multiple_crate_versions)]

#[cfg(feature = "app-vault")]
pub mod app;
pub mod crypto;
#[cfg(feature = "device-seal")]
pub mod device;
pub mod format;
#[cfg(feature = "hardware-recipient")]
pub mod hardware;
pub mod identity;
mod locked;
#[cfg(feature = "passphrase-factor")]
pub mod passphrase;
pub mod recipient;
#[cfg(feature = "recovery-shares")]
pub mod recovery;
#[cfg(feature = "remote-factor")]
pub mod remote;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use sshenv_vault_models::{
    DATA_KEY_LEN, PAYLOAD_AAD, PROFILE_ENTRY_MISSING_WARNING, ProfileEntry,
    ProfileFactorRequirement, ProfileMap, ProfilePolicy, ProfilePolicyCheck, ProfilePolicyFinding,
    ProfilePolicyFindingCode, ProfilePolicyPreset, ProfilePolicyRepairAction,
    ProfilePolicyRepairApplyResult, ProfilePolicyRepairPlan, ProfilePolicyValidation,
    RecipientEntry, RecipientMetadataV2, UnlockFactorKindV2, UnlockFactorV2, V2_PAYLOAD_AAD,
    V2_PROFILE_KEY_AAD, V2_PROFILE_PAYLOAD_AAD, VERSION, VERSION_V2, VaultHeader, VaultModelsError,
    VaultPolicyMetadataV2,
};
use zeroize::Zeroizing;

pub use locked::{LockedBytes, LockedSecret};
pub use sshenv_vault_models as models;

#[cfg(any(
    feature = "passphrase-factor",
    feature = "device-seal",
    feature = "remote-factor"
))]
use crate::crypto::bind_data_key_to_factor;
use crate::crypto::{decrypt_payload_with_aad, encrypt_payload_with_aad, generate_data_key};
use crate::format::{encode, encode_v2, parse};
use crate::identity::{
    discover_private_key_paths, error_no_identity_unlocked_detailed,
    load_identities_for_vault_from_paths,
};
#[cfg(feature = "remote-factor")]
use crate::remote::RemoteFactorBackend;

/// Shorthand alias for the fixed-size, auto-zeroizing, page-locking data key.
pub type DataKey = LockedSecret<DATA_KEY_LEN>;

/// Configurable embeddable sshenv vault store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshenvStoreConfig {
    pub vault_path: PathBuf,
    pub private_key_paths: Vec<PathBuf>,
}

impl SshenvStoreConfig {
    /// Create a store config for a specific vault path, using default SSH
    /// identity discovery for unlock operations.
    #[must_use]
    pub fn new(vault_path: impl Into<PathBuf>) -> Self {
        Self {
            vault_path: vault_path.into(),
            private_key_paths: discover_private_key_paths(),
        }
    }

    /// Override private-key paths used to unlock the vault.
    #[must_use]
    pub fn with_private_key_paths(mut self, private_key_paths: Vec<PathBuf>) -> Self {
        self.private_key_paths = private_key_paths;
        self
    }
}

impl Default for SshenvStoreConfig {
    fn default() -> Self {
        Self::new(default_vault_path())
    }
}

/// Embeddable encrypted secret store backed by an sshenv vault file.
#[derive(Debug, Clone)]
pub struct SshenvStore {
    config: SshenvStoreConfig,
}

impl SshenvStore {
    /// Create an embeddable store from explicit configuration.
    #[must_use]
    pub const fn new(config: SshenvStoreConfig) -> Self {
        Self { config }
    }

    /// Return this store's configuration.
    #[must_use]
    pub const fn config(&self) -> &SshenvStoreConfig {
        &self.config
    }

    /// Initialize a vault at this store's configured path.
    ///
    /// # Errors
    ///
    /// Returns an error if the recipient public key cannot be parsed or the
    /// vault cannot be written.
    pub fn init(&self, recipient_public_key_line: &str) -> Result<()> {
        let (vault, data_key) = Vault::create(recipient_public_key_line)?;
        vault.save(&self.config.vault_path, &data_key)
    }

    /// Initialize the vault only when it does not already exist. Returns
    /// `true` when a new vault was created.
    ///
    /// # Errors
    ///
    /// Returns an error if initialization fails.
    pub fn init_if_missing(&self, recipient_public_key_line: &str) -> Result<bool> {
        if self.config.vault_path.exists() {
            return Ok(false);
        }
        self.init(recipient_public_key_line)?;
        Ok(true)
    }

    /// Insert a credential only when absent, with optimistic conflict detection.
    ///
    /// All saves through this library reject stale snapshots under the same writer lock.
    ///
    /// # Errors
    /// Returns an error if the credential exists, unlock fails, or another writer commits first.
    pub fn insert_secret_if_absent(
        &self,
        profile: &str,
        var: &str,
        value: Zeroizing<String>,
    ) -> Result<()> {
        let (mut vault, data_key) = self.load_and_unlock_profile(profile)?;
        if vault
            .profiles
            .profiles
            .get(profile)
            .is_some_and(|values| values.contains_key(var))
        {
            anyhow::bail!("credential already exists; import does not overwrite it");
        }
        vault
            .profiles
            .profiles
            .entry(profile.to_owned())
            .or_default()
            .insert(var.to_owned(), value.to_string());
        vault.save(&self.config.vault_path, &data_key)
    }

    pub fn set_secret(&self, profile: &str, var: &str, value: Zeroizing<String>) -> Result<()> {
        let (mut vault, data_key) = self.load_and_unlock_profile(profile)?;
        vault.profiles.set(profile, var, value.as_str().to_string());
        vault.save(&self.config.vault_path, &data_key)
    }

    /// Remove one secret value. Returns `true` when it existed.
    ///
    /// # Errors
    ///
    /// Returns an error if the vault cannot be unlocked or saved.
    pub fn unset_secret(&self, profile: &str, var: &str) -> Result<bool> {
        let (mut vault, data_key) = self.load_and_unlock_profile(profile)?;
        let removed = vault.profiles.unset(profile, var);
        if removed {
            vault.save(&self.config.vault_path, &data_key)?;
        }
        Ok(removed)
    }

    /// Return one secret value, if present.
    ///
    /// # Errors
    ///
    /// Returns an error if the vault cannot be unlocked.
    pub fn get_secret(&self, profile: &str, var: &str) -> Result<Option<Zeroizing<String>>> {
        let (vault, _data_key) = self.load_and_unlock_profile(profile)?;
        Ok(vault
            .profiles
            .get(profile)
            .and_then(|vars| vars.get(var))
            .map(|value| Zeroizing::new(value.clone())))
    }

    /// Return all secrets for one profile.
    ///
    /// # Errors
    ///
    /// Returns an error if the vault cannot be unlocked.
    pub fn get_profile(
        &self,
        profile: &str,
    ) -> Result<Option<BTreeMap<String, Zeroizing<String>>>> {
        let (vault, _data_key) = self.load_and_unlock_profile(profile)?;
        Ok(vault.profiles.get(profile).map(|vars| {
            vars.iter()
                .map(|(key, value)| (key.clone(), Zeroizing::new(value.clone())))
                .collect()
        }))
    }

    /// Unlock and return the full vault plus data key.
    ///
    /// # Errors
    ///
    /// Returns an error if the vault cannot be read or no configured identity
    /// can decrypt it.
    pub fn load_and_unlock(&self) -> Result<(Vault, DataKey)> {
        load_and_unlock_with_private_key_paths(
            &self.config.vault_path,
            &self.config.private_key_paths,
        )
    }

    /// Unlock vault metadata and one selected profile.
    ///
    /// Other encrypted profile entries remain locked, so unavailable factors on
    /// unrelated profiles do not block profile-scoped operations.
    ///
    /// # Errors
    ///
    /// Returns an error if the vault cannot be read, no configured SSH identity
    /// can decrypt it, the outer metadata cannot be decrypted, or the selected
    /// profile's factors cannot be satisfied.
    pub fn load_and_unlock_profile(&self, profile: &str) -> Result<(Vault, DataKey)> {
        load_and_unlock_profile_with_private_key_paths(
            &self.config.vault_path,
            &self.config.private_key_paths,
            profile,
        )
    }

    /// Replace all variables in one profile without needing to decrypt the
    /// previous profile entry.
    ///
    /// This is intended for explicit reset/re-login flows where the caller has
    /// decided that any previous contents of `profile` may be discarded. Other
    /// encrypted profile entries are preserved.
    ///
    /// # Errors
    ///
    /// Returns an error if the vault metadata cannot be unlocked or saved.
    pub fn replace_profile(
        &self,
        profile: &str,
        values: BTreeMap<String, Zeroizing<String>>,
    ) -> Result<()> {
        let (mut vault, data_key) = load_and_unlock_metadata_with_private_key_paths(
            &self.config.vault_path,
            &self.config.private_key_paths,
        )?;
        let values = values
            .into_iter()
            .map(|(key, value)| (key, value.as_str().to_string()))
            .collect();
        vault.profiles.profile_entries.remove(profile);
        vault.profiles.profile_policies.remove(profile);
        vault.profiles.profiles.insert(profile.to_string(), values);
        vault.save(&self.config.vault_path, &data_key)
    }
}

/// Load and unlock a vault using explicit private-key paths.
///
/// # Errors
///
/// Returns an error if the vault cannot be read or no configured identity can
/// decrypt it.
pub fn load_and_unlock_with_private_key_paths(
    vault_path: &Path,
    private_key_paths: &[PathBuf],
) -> Result<(Vault, DataKey)> {
    let ciphertext = Vault::load_ciphertext(vault_path)?;
    let fingerprints = recipient_fingerprints(&ciphertext);
    let identities = load_identities_for_private_key_paths(private_key_paths, &fingerprints)?;
    let data_key = recipient::unwrap_data_key(&ciphertext.recipients, &identities)
        .map_err(|_| error_no_identity_unlocked_detailed(private_key_paths, &fingerprints))?;
    Vault::unlock_with_data_key_and_passphrase(ciphertext, data_key, None)
}

/// Load and unlock a vault's metadata using explicit private-key paths.
///
/// Profile entries remain encrypted. Use this when inspecting or mutating
/// profile metadata without needing every profile's factors to be available.
///
/// # Errors
///
/// Returns an error if the vault cannot be read or no configured identity can
/// decrypt the outer vault metadata.
pub fn load_and_unlock_metadata_with_private_key_paths(
    vault_path: &Path,
    private_key_paths: &[PathBuf],
) -> Result<(Vault, DataKey)> {
    let ciphertext = Vault::load_ciphertext(vault_path)?;
    let fingerprints = recipient_fingerprints(&ciphertext);
    let identities = load_identities_for_private_key_paths(private_key_paths, &fingerprints)?;
    Vault::unlock_metadata_with_passphrase(ciphertext, &identities, None)
        .map_err(|error| preserve_factor_or_identity_error(error, private_key_paths, &fingerprints))
}

/// Load and unlock one profile using explicit private-key paths.
///
/// Other encrypted profile entries remain locked.
///
/// # Errors
///
/// Returns an error if the vault cannot be read, no configured identity can
/// decrypt the outer vault metadata, or the selected profile's factors cannot
/// be satisfied.
pub fn load_and_unlock_profile_with_private_key_paths(
    vault_path: &Path,
    private_key_paths: &[PathBuf],
    profile: &str,
) -> Result<(Vault, DataKey)> {
    let (mut vault, data_key) =
        load_and_unlock_metadata_with_private_key_paths(vault_path, private_key_paths)?;
    if vault.profiles.get(profile).is_none() && vault.profiles.profile_entries.contains_key(profile)
    {
        vault.unlock_profile_with_passphrase(profile, &data_key, None)?;
    }
    Ok((vault, data_key))
}

fn recipient_fingerprints(ciphertext: &CiphertextVault) -> HashSet<String> {
    ciphertext
        .recipients
        .iter()
        .map(|recipient| recipient.fingerprint.clone())
        .collect()
}

fn load_identities_for_private_key_paths(
    private_key_paths: &[PathBuf],
    fingerprints: &HashSet<String>,
) -> Result<Vec<Box<dyn age::Identity>>> {
    let identities = load_identities_for_vault_from_paths(private_key_paths, fingerprints)?;
    if identities.is_empty() {
        return Err(error_no_identity_unlocked_detailed(
            private_key_paths,
            fingerprints,
        ));
    }
    Ok(identities)
}

fn preserve_factor_or_identity_error(
    error: anyhow::Error,
    private_key_paths: &[PathBuf],
    fingerprints: &HashSet<String>,
) -> anyhow::Error {
    let message = error.to_string();
    if message.contains("no identity could unwrap any recipient blob") {
        error_no_identity_unlocked_detailed(private_key_paths, fingerprints)
    } else {
        error
    }
}

/// An in-memory, decrypted vault: header + recipients + profile map.
#[derive(Debug, Clone)]
pub struct Vault {
    pub header: VaultHeader,
    pub policy_metadata: Option<VaultPolicyMetadataV2>,
    pub recipients: Vec<RecipientEntry>,
    pub profiles: ProfileMap,
    payload_key_factors: Vec<PayloadKeyFactor>,
    profile_key_rotations: BTreeSet<String>,
    source_digest: std::cell::Cell<Option<[u8; 32]>>,
    profile_factor_keys: BTreeMap<String, Vec<PayloadKeyFactor>>,
}

#[cfg_attr(
    not(any(
        feature = "passphrase-factor",
        feature = "device-seal",
        feature = "remote-factor"
    )),
    allow(dead_code)
)]
#[derive(Debug, Clone)]
struct PayloadKeyFactor {
    kind: UnlockFactorKindV2,
    key: Zeroizing<[u8; DATA_KEY_LEN]>,
}

impl Vault {
    /// Create a fresh empty vault with a freshly-generated data key, wrapped
    /// for the given SSH recipient public key line.
    ///
    /// Returns the vault and the generated data key.
    ///
    /// # Errors
    ///
    /// Returns an error if the recipient public key cannot be parsed or if
    /// the data key cannot be wrapped.
    pub fn create(recipient_public_key_line: &str) -> Result<(Self, DataKey)> {
        Self::create_with_data_key(recipient_public_key_line, generate_data_key())
    }

    /// Create a vault with a caller-owned key and compile-time selected recipient wrapping.
    ///
    /// Production keys must be fresh and cryptographically random. Simulator builds accept
    /// only synthetic `sim-age:` identities; never provide real secrets to simulation.
    ///
    /// # Errors
    /// Returns recipient validation or wrapping errors.
    pub fn create_with_data_key(
        recipient_public_key_line: &str,
        data_key: DataKey,
    ) -> Result<(Self, DataKey)> {
        let recipient = recipient::build_entry_for_recipient_descriptor(
            recipient_public_key_line,
            data_key.as_slice(),
        )?;

        let vault = Self {
            header: VaultHeader::default(),
            policy_metadata: None,
            recipients: vec![recipient],
            profiles: ProfileMap::default(),
            source_digest: std::cell::Cell::new(None),
            payload_key_factors: Vec::new(),
            profile_key_rotations: BTreeSet::new(),
            profile_factor_keys: BTreeMap::new(),
        };

        Ok((vault, data_key))
    }

    /// Load and decode (but not decrypt) a vault from disk.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read or has an invalid format.
    pub fn load_ciphertext(path: &Path) -> Result<CiphertextVault> {
        let bytes = fs::read(path)
            .with_context(|| format!("failed to read vault file {}", path.display()))?;
        Self::decode_ciphertext(&bytes)
    }

    /// Decode caller-acquired ciphertext without filesystem access.
    ///
    /// Preserves the source digest used by optimistic write-conflict detection. The caller
    /// owns acquisition and its size limits; decoding does not decrypt or establish write authority.
    ///
    /// # Errors
    ///
    /// Returns an error if the bytes have an invalid or unsupported vault format.
    pub fn decode_ciphertext(bytes: &[u8]) -> Result<CiphertextVault> {
        let parsed = parse(bytes)?;
        Ok(CiphertextVault {
            header: parsed.header,
            policy_metadata: parsed.policy_metadata,
            recipients: parsed.recipients,
            payload_ciphertext: parsed.payload,
            source_digest: vault_digest(bytes),
        })
    }

    /// Unwrap a loaded ciphertext vault and decrypt the body using a list
    /// of `age` identities.
    ///
    /// # Errors
    ///
    /// Returns an error if none of the identities can unwrap any recipient,
    /// or if the payload fails to decrypt.
    pub fn unlock(
        ciphertext: CiphertextVault,
        identities: &[Box<dyn age::Identity>],
    ) -> Result<(Self, DataKey)> {
        Self::unlock_with_passphrase(ciphertext, identities, None)
    }

    /// Unwrap and decrypt a vault, optionally satisfying a passphrase factor.
    ///
    /// # Errors
    ///
    /// Returns an error if SSH unwrapping fails, a required passphrase is
    /// missing, or the payload fails to decrypt.
    pub fn unlock_with_passphrase(
        ciphertext: CiphertextVault,
        identities: &[Box<dyn age::Identity>],
        passphrase: Option<&str>,
    ) -> Result<(Self, DataKey)> {
        let data_key = recipient::unwrap_data_key(&ciphertext.recipients, identities)
            .context("no configured SSH identity could unwrap the vault data key")?;
        Self::unlock_with_data_key_and_passphrase(ciphertext, data_key, passphrase)
    }

    /// Unlock using caller-supplied identity strings and the selected wrapping backend.
    ///
    /// Native builds accept SSH private keys; simulation accepts synthetic identities only.
    /// Existing payload and profile factor requirements remain enforced.
    ///
    /// # Errors
    /// Returns unwrap, factor-policy, or payload decryption errors.
    pub fn unlock_with_identity_strings(
        ciphertext: CiphertextVault,
        identities: &[&str],
        passphrase: Option<&str>,
    ) -> Result<(Self, DataKey)> {
        let data_key = recipient::unwrap_data_key_with_strings(&ciphertext.recipients, identities)?;
        Self::unlock_with_data_key_and_passphrase(ciphertext, data_key, passphrase)
    }

    /// Decrypt a vault using a recovered raw data key instead of an SSH
    /// recipient unwrap.
    ///
    /// This is intended for break-glass recovery flows after independently
    /// verifying recovery shares. Any configured payload factors, such as a
    /// vault passphrase factor, are still enforced via `passphrase`.
    ///
    /// # Errors
    ///
    /// Returns an error if a required payload factor is unavailable or if the
    /// payload fails to decrypt with the recovered data key.
    pub fn unlock_with_data_key_and_passphrase(
        ciphertext: CiphertextVault,
        data_key: DataKey,
        passphrase: Option<&str>,
    ) -> Result<(Self, DataKey)> {
        Self::unlock_with_data_key_and_device_factor(
            ciphertext,
            data_key,
            passphrase,
            device_seal_factor_key,
        )
    }

    /// Unlock the real vault payload and profiles with caller-selected device custody.
    ///
    /// The callback must enforce custody for the supplied metadata. Errors propagate without
    /// native device fallback. Passphrase and remote factors retain their existing behavior;
    /// this API alone does not establish control of remote-factor effects.
    ///
    /// # Errors
    /// Returns factor retrieval, payload decoding, or profile decryption errors.
    pub fn unlock_with_data_key_and_device_factor(
        ciphertext: CiphertextVault,
        data_key: DataKey,
        passphrase: Option<&str>,
        mut derive: impl FnMut(&UnlockFactorV2) -> Result<Zeroizing<[u8; DATA_KEY_LEN]>>,
    ) -> Result<(Self, DataKey)> {
        let payload_key_factors = payload_key_factors_for_metadata_with(
            ciphertext.policy_metadata.as_ref(),
            passphrase,
            ciphertext.generation(),
            &mut derive,
        )?;
        let payload_key = payload_key_for_data_key(data_key.as_slice(), &payload_key_factors);

        let aad = payload_aad_for_version(ciphertext.header.version)?;
        let plaintext =
            decrypt_payload_with_aad(payload_key.as_slice(), &ciphertext.payload_ciphertext, aad)
                .context("failed to decrypt vault payload")?;

        let (profiles, profile_factor_keys) = if plaintext.is_empty() {
            (ProfileMap::default(), BTreeMap::new())
        } else {
            decode_profiles_from_payload_with(
                &plaintext,
                payload_key.as_slice(),
                &payload_key_factors,
                passphrase,
                &mut derive,
            )?
        };

        Ok((
            Self {
                header: ciphertext.header,
                policy_metadata: ciphertext.policy_metadata,
                recipients: ciphertext.recipients,
                profiles,
                payload_key_factors,
                profile_key_rotations: BTreeSet::new(),
                profile_factor_keys,
                source_digest: std::cell::Cell::new(Some(ciphertext.source_digest)),
            },
            data_key,
        ))
    }

    /// Unwrap the data key and decrypt only the outer payload metadata/profile
    /// entry container, leaving profile entries encrypted until requested.
    ///
    /// This preserves normal-profile ergonomics when only selected profiles
    /// require extra profile factors.
    ///
    /// # Errors
    ///
    /// Returns an error if SSH unwrapping fails or the outer payload cannot be
    /// decrypted.
    pub fn unlock_metadata_with_passphrase(
        ciphertext: CiphertextVault,
        identities: &[Box<dyn age::Identity>],
        passphrase: Option<&str>,
    ) -> Result<(Self, DataKey)> {
        let data_key = recipient::unwrap_data_key(&ciphertext.recipients, identities)
            .context("no configured SSH identity could unwrap the vault data key")?;
        Self::unlock_metadata_with_data_key_and_device_factor(
            ciphertext,
            data_key,
            passphrase,
            device_seal_factor_key,
        )
    }

    /// Open only outer metadata using an already acquired key and selected device custody.
    ///
    /// Profile entries remain encrypted until explicitly unlocked. The caller must enforce
    /// custody for supplied factor metadata; failures never fall back to native device access.
    /// Passphrase and remote factors retain their existing behavior.
    ///
    /// # Errors
    /// Returns factor retrieval, payload decryption, or metadata decoding errors.
    pub fn unlock_metadata_with_data_key_and_device_factor(
        ciphertext: CiphertextVault,
        data_key: DataKey,
        passphrase: Option<&str>,
        mut derive: impl FnMut(&UnlockFactorV2) -> Result<Zeroizing<[u8; DATA_KEY_LEN]>>,
    ) -> Result<(Self, DataKey)> {
        let payload_key_factors = payload_key_factors_for_metadata_with(
            ciphertext.policy_metadata.as_ref(),
            passphrase,
            ciphertext.generation(),
            &mut derive,
        )?;
        let payload_key = payload_key_for_data_key(data_key.as_slice(), &payload_key_factors);
        let aad = payload_aad_for_version(ciphertext.header.version)?;
        let plaintext =
            decrypt_payload_with_aad(payload_key.as_slice(), &ciphertext.payload_ciphertext, aad)
                .context("failed to decrypt vault payload")?;
        let profiles = if plaintext.is_empty() {
            ProfileMap::default()
        } else {
            serde_json::from_slice(&plaintext)
                .context("decrypted vault payload was not valid JSON")?
        };
        Ok((
            Self {
                header: ciphertext.header,
                policy_metadata: ciphertext.policy_metadata,
                recipients: ciphertext.recipients,
                profiles,
                payload_key_factors,
                profile_key_rotations: BTreeSet::new(),
                profile_factor_keys: BTreeMap::new(),
                source_digest: std::cell::Cell::new(Some(ciphertext.source_digest)),
            },
            data_key,
        ))
    }

    /// Decrypt one profile entry into this vault's profile map.
    ///
    /// # Errors
    ///
    /// Returns an error if the profile is missing, required profile factors are
    /// unavailable, or the profile payload cannot be decrypted.
    pub fn unlock_profile_with_passphrase(
        &mut self,
        profile: &str,
        data_key: &[u8; DATA_KEY_LEN],
        passphrase: Option<&str>,
    ) -> Result<()> {
        self.unlock_profile_with_device_factor(
            profile,
            data_key,
            passphrase,
            device_seal_factor_key,
        )
    }

    /// Unlock a profile using caller-selected device factor retrieval.
    ///
    /// Metadata and factor requirements remain vault-owned. The caller must enforce device
    /// custody for the supplied metadata; errors never fall back to the native backend.
    ///
    /// # Errors
    /// Returns missing profile, unavailable factors, or profile decryption errors.
    pub fn unlock_profile_with_device_factor(
        &mut self,
        profile: &str,
        data_key: &[u8; DATA_KEY_LEN],
        passphrase: Option<&str>,
        mut derive: impl FnMut(&UnlockFactorV2) -> Result<Zeroizing<[u8; DATA_KEY_LEN]>>,
    ) -> Result<()> {
        if self.profiles.profiles.contains_key(profile) {
            return Ok(());
        }
        let entry = self
            .profiles
            .profile_entries
            .get(profile)
            .ok_or_else(|| VaultModelsError::MissingProfile(profile.to_string()))?
            .clone();
        let profile_factor_keys = self.profiles.profile_policies.get(profile).map_or_else(
            || Ok(Vec::new()),
            |policy| profile_factor_keys_for_policy_with(policy, passphrase, &mut derive),
        )?;
        let payload_key = payload_key_for_data_key(data_key.as_slice(), &self.payload_key_factors);
        let vars = decrypt_profile_entry(
            profile,
            &entry,
            payload_key.as_slice(),
            profile_factor_requirements(&self.profiles, profile),
            &self.payload_key_factors,
            profile_factor_keys.as_slice(),
        )?;
        self.profiles.profiles.insert(profile.to_string(), vars);
        self.profile_factor_keys
            .insert(profile.to_string(), profile_factor_keys);
        Ok(())
    }

    /// Add a new SSH recipient to this vault, wrapping the existing data
    /// key for them. Caller must have already unlocked the vault so the
    /// data key is available.
    ///
    /// # Errors
    ///
    /// Returns an error if the recipient key is invalid, if a recipient
    /// with the same fingerprint is already registered, or if wrapping
    /// fails.
    ///
    /// # Panics
    ///
    /// Does not panic in practice: the entry was just inserted into
    /// `self.recipients` so the final `find` is guaranteed to succeed.
    pub fn add_recipient(
        &mut self,
        public_key_line: &str,
        data_key: &[u8; DATA_KEY_LEN],
    ) -> Result<&RecipientEntry> {
        let entry = recipient::build_entry_for_recipient_descriptor(public_key_line, data_key)?;
        if self
            .recipients
            .iter()
            .any(|r| r.fingerprint == entry.fingerprint)
        {
            return Err(VaultModelsError::DuplicateRecipient(entry.fingerprint).into());
        }
        let fp = entry.fingerprint.clone();
        self.recipients.push(entry);
        self.recipients
            .sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
        Ok(self
            .recipients
            .iter()
            .find(|r| r.fingerprint == fp)
            .expect("just inserted"))
    }

    /// Remove a recipient by fingerprint. Returns `true` if a recipient
    /// was removed.
    pub fn remove_recipient(&mut self, fingerprint: &str) -> bool {
        let before = self.recipients.len();
        self.recipients.retain(|r| r.fingerprint != fingerprint);
        self.recipients.len() < before
    }

    /// Generate a new data key and re-wrap it to the same recipient set.
    ///
    /// The current v1 format does not persist public key lines, so callers
    /// must provide the public keys for every current recipient. This keeps
    /// rotation explicit and avoids accidentally changing the vault's
    /// authorized recipient set.
    ///
    /// # Errors
    ///
    /// Returns an error if any provided key is invalid, if the provided keys
    /// contain duplicates, or if their fingerprints do not exactly match the
    /// vault's current recipients.
    #[cfg(feature = "rekey")]
    pub fn rotate_data_key(&mut self, recipient_public_key_lines: &[String]) -> Result<DataKey> {
        let expected: BTreeSet<String> = self
            .recipients
            .iter()
            .map(|recipient| recipient.fingerprint.clone())
            .collect();
        let new_data_key = generate_data_key();
        let mut new_recipients = Vec::with_capacity(recipient_public_key_lines.len());
        let mut provided = BTreeSet::new();

        for public_key_line in recipient_public_key_lines {
            let entry = recipient::build_entry_for_recipient_descriptor(
                public_key_line,
                new_data_key.as_slice(),
            )?;
            if !provided.insert(entry.fingerprint.clone()) {
                return Err(VaultModelsError::DuplicateRecipient(entry.fingerprint).into());
            }
            new_recipients.push(entry);
        }

        if provided != expected {
            let missing: Vec<&String> = expected.difference(&provided).collect();
            let unexpected: Vec<&String> = provided.difference(&expected).collect();
            return Err(anyhow!(
                "recipient keys do not match current vault recipients; missing: {}; unexpected: {}",
                format_fingerprint_list(&missing),
                format_fingerprint_list(&unexpected),
            ));
        }

        new_recipients.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
        self.recipients = new_recipients;
        Ok(new_data_key)
    }

    /// Attach public key lines for all current recipients and mark the vault
    /// for v2 policy-format saving.
    ///
    /// # Errors
    ///
    /// Returns an error if the provided keys do not exactly match current
    /// recipients.
    pub fn migrate_to_v2(&mut self, recipient_public_key_lines: &[String]) -> Result<()> {
        self.attach_recipient_public_key_lines(recipient_public_key_lines)?;
        self.header.version = VERSION_V2;
        self.policy_metadata = Some(policy_metadata_from_recipients(&self.recipients));
        Ok(())
    }

    /// Require a passphrase factor in addition to an SSH recipient for future
    /// payload decrypts.
    ///
    /// The vault must already be migrated to v2. The caller must save the
    /// vault with the original data key after enabling the factor.
    ///
    /// # Errors
    ///
    /// Returns an error if the vault is not v2 or if a passphrase factor is
    /// already configured.
    #[cfg(feature = "passphrase-factor")]
    pub fn enable_passphrase_factor(&mut self, passphrase: &str) -> Result<()> {
        ensure_v2_for_passphrase(self.header.version)?;
        if self.passphrase_factor_enabled() {
            return Err(anyhow!("passphrase factor is already enabled"));
        }
        self.add_or_replace_passphrase_factor(passphrase)
    }

    /// Change the existing passphrase factor to a new passphrase.
    ///
    /// The vault must already be unlocked with the old passphrase.
    ///
    /// # Errors
    ///
    /// Returns an error if the vault is not v2 or no passphrase factor is
    /// enabled.
    #[cfg(feature = "passphrase-factor")]
    pub fn change_passphrase_factor(&mut self, new_passphrase: &str) -> Result<()> {
        ensure_v2_for_passphrase(self.header.version)?;
        if !self.remove_passphrase_factor_metadata() {
            return Err(anyhow!("passphrase factor is not enabled"));
        }
        self.add_or_replace_passphrase_factor(new_passphrase)
    }

    /// Disable the existing passphrase factor.
    ///
    /// The vault must already be unlocked with the current passphrase. The
    /// next save will re-encrypt the payload using only the SSH-unwrapped data
    /// key.
    ///
    /// # Errors
    ///
    /// Returns an error if the vault is not v2 or no passphrase factor is
    /// enabled.
    #[cfg(feature = "passphrase-factor")]
    pub fn disable_passphrase_factor(&mut self) -> Result<()> {
        ensure_v2_for_passphrase(self.header.version)?;
        if !self.remove_passphrase_factor_metadata() {
            return Err(anyhow!("passphrase factor is not enabled"));
        }
        self.payload_key_factors
            .retain(|factor| factor.kind != UnlockFactorKindV2::Passphrase);
        Ok(())
    }

    /// True when this vault metadata requires a passphrase factor.
    #[cfg(feature = "passphrase-factor")]
    #[must_use]
    pub fn passphrase_factor_enabled(&self) -> bool {
        metadata_has_passphrase_factor(self.policy_metadata.as_ref())
    }

    /// Require a passphrase only for one profile.
    ///
    /// The profile's inner payload is bound to a per-profile passphrase factor
    /// on the next save; the outer vault payload remains unchanged.
    ///
    /// # Errors
    ///
    /// Returns an error if this is not a v2 profile-key vault or if the
    /// profile is missing.
    #[cfg(feature = "passphrase-factor")]
    pub fn require_profile_passphrase(&mut self, profile: &str, passphrase: &str) -> Result<()> {
        ensure_v2_for_passphrase(self.header.version)?;
        if !self.profile_keys_enabled() {
            return Err(anyhow!(
                "profile passphrase requirements require profile-key mode; run `sshenv security profile-policy migrate` first"
            ));
        }
        if !self.profiles.profiles.contains_key(profile) {
            return Err(VaultModelsError::MissingProfile(profile.to_string()).into());
        }
        let mut policy = self.profiles.profile_policy(profile).cloned().unwrap_or(
            sshenv_vault_models::ProfilePolicy {
                preset: sshenv_vault_models::ProfilePolicyPreset::Standard,
                required_factors: Vec::new(),
                factor_metadata: Vec::new(),
            },
        );
        let (factor, factor_key) = passphrase::create_factor(passphrase)?;
        policy
            .factor_metadata
            .retain(|factor| factor.kind != UnlockFactorKindV2::Passphrase);
        policy.factor_metadata.push(factor);
        if !policy
            .required_factors
            .contains(&ProfileFactorRequirement::Passphrase)
        {
            policy
                .required_factors
                .push(ProfileFactorRequirement::Passphrase);
        }
        self.profiles.set_profile_policy(profile, policy)?;
        let profile_factors = self
            .profile_factor_keys
            .entry(profile.to_string())
            .or_default();
        profile_factors.retain(|factor| factor.kind != UnlockFactorKindV2::Passphrase);
        profile_factors.push(PayloadKeyFactor {
            kind: UnlockFactorKindV2::Passphrase,
            key: factor_key,
        });
        self.profile_key_rotations.insert(profile.to_string());
        Ok(())
    }

    /// Require a device seal only for one profile.
    ///
    /// # Errors
    ///
    /// Returns an error if this is not a v2 profile-key vault, if the profile
    /// is missing, or if no device-seal backend is available.
    #[cfg(feature = "device-seal")]
    pub fn require_profile_device_seal(&mut self, profile: &str) -> Result<()> {
        self.require_profile_device_seal_with_options(profile, device::DeviceSealOptions::default())
    }

    /// Require a selected device seal only for one profile.
    ///
    /// # Errors
    ///
    /// Returns an error if this is not a v2 profile-key vault, if the profile
    /// is missing, or if no matching device-seal backend is available.
    #[cfg(feature = "device-seal")]
    pub fn require_profile_device_seal_with_options(
        &mut self,
        profile: &str,
        options: device::DeviceSealOptions,
    ) -> Result<()> {
        self.require_profile_device_seal_with(profile, || {
            device::create_factor_with_options(options)
        })
    }

    /// Require a profile device seal using caller-owned factor creation.
    ///
    /// The caller must preserve device custody and supply fresh cryptographic key material.
    /// The effect is called only after profile/version checks. Failure leaves policy unchanged.
    /// Deterministic factors are suitable only for isolated simulation without real secrets.
    ///
    /// # Errors
    /// Returns incompatible vault/profile, factor creation, or invalid factor-kind errors.
    #[cfg(feature = "device-seal")]
    pub fn require_profile_device_seal_with(
        &mut self,
        profile: &str,
        create: impl FnOnce() -> Result<(UnlockFactorV2, Zeroizing<[u8; DATA_KEY_LEN]>)>,
    ) -> Result<()> {
        ensure_v2_for_device_seal(self.header.version)?;
        if !self.profile_keys_enabled() {
            return Err(anyhow!(
                "profile device-seal requirements require profile-key mode; run `sshenv security profile-policy migrate` first"
            ));
        }
        if !self.profiles.profiles.contains_key(profile) {
            return Err(VaultModelsError::MissingProfile(profile.to_string()).into());
        }
        let mut policy = self.profiles.profile_policy(profile).cloned().unwrap_or(
            sshenv_vault_models::ProfilePolicy {
                preset: sshenv_vault_models::ProfilePolicyPreset::Standard,
                required_factors: Vec::new(),
                factor_metadata: Vec::new(),
            },
        );
        let (factor, factor_key) = create()?;
        if factor.kind != UnlockFactorKindV2::DeviceSeal {
            return Err(anyhow!("selected device factor has an invalid kind"));
        }
        policy
            .factor_metadata
            .retain(|factor| factor.kind != UnlockFactorKindV2::DeviceSeal);
        policy.factor_metadata.push(factor);
        if !policy
            .required_factors
            .contains(&ProfileFactorRequirement::DeviceSeal)
        {
            policy
                .required_factors
                .push(ProfileFactorRequirement::DeviceSeal);
        }
        self.profiles.set_profile_policy(profile, policy)?;
        let profile_factors = self
            .profile_factor_keys
            .entry(profile.to_string())
            .or_default();
        profile_factors.retain(|factor| factor.kind != UnlockFactorKindV2::DeviceSeal);
        profile_factors.push(PayloadKeyFactor {
            kind: UnlockFactorKindV2::DeviceSeal,
            key: factor_key,
        });
        self.profile_key_rotations.insert(profile.to_string());
        Ok(())
    }

    #[cfg(feature = "passphrase-factor")]
    fn add_or_replace_passphrase_factor(&mut self, passphrase: &str) -> Result<()> {
        let metadata = self
            .policy_metadata
            .get_or_insert_with(|| policy_metadata_from_recipients(&self.recipients));
        let (factor, factor_key) = passphrase::create_factor(passphrase)?;
        metadata.policies.push(sshenv_vault_models::UnlockPolicyV2 {
            id: "ssh+passphrase".to_string(),
            threshold: None,
            factors: vec![factor],
        });
        self.payload_key_factors
            .retain(|factor| factor.kind != UnlockFactorKindV2::Passphrase);
        self.payload_key_factors.push(PayloadKeyFactor {
            kind: UnlockFactorKindV2::Passphrase,
            key: factor_key,
        });
        Ok(())
    }

    #[cfg(feature = "passphrase-factor")]
    fn remove_passphrase_factor_metadata(&mut self) -> bool {
        let Some(metadata) = &mut self.policy_metadata else {
            return false;
        };
        let mut removed = false;
        for policy in &mut metadata.policies {
            let before = policy.factors.len();
            policy.factors.retain(|factor| {
                let keep = !passphrase::is_passphrase_factor(factor);
                if !keep {
                    removed = true;
                }
                keep
            });
            removed |= policy.factors.len() < before;
        }
        metadata
            .policies
            .retain(|policy| !policy.factors.is_empty());
        removed
    }

    /// Require a device-local seal factor in addition to SSH recipient unlock.
    ///
    /// The vault must already be migrated to v2. The caller must save the
    /// vault with the original data key after enabling the factor.
    ///
    /// # Errors
    ///
    /// Returns an error if the vault is not v2, no device-seal backend is
    /// available, or a device-seal factor is already configured.
    #[cfg(feature = "device-seal")]
    pub fn enable_device_seal_factor(&mut self) -> Result<()> {
        self.enable_device_seal_factor_with_options(device::DeviceSealOptions::default())
    }

    /// Require a selected device-local seal factor in addition to SSH recipient unlock.
    ///
    /// The vault must already be migrated to v2. The caller must save the
    /// vault with the original data key after enabling the factor.
    ///
    /// # Errors
    ///
    /// Returns an error if the vault is not v2, no matching device-seal backend
    /// is available, or a device-seal factor is already configured.
    #[cfg(feature = "device-seal")]
    pub fn enable_device_seal_factor_with_options(
        &mut self,
        options: device::DeviceSealOptions,
    ) -> Result<()> {
        self.enable_device_seal_factor_with(|| device::create_factor_with_options(options))
    }

    /// Enable an outer-payload seal through caller-selected device custody.
    ///
    /// The caller must supply fresh cryptographic key material and enforce device custody.
    /// Deterministic keys are only suitable for isolated simulations without real secrets.
    /// Version and duplicate checks precede creation; failed creation leaves metadata unchanged.
    ///
    /// # Errors
    /// Returns unsupported version, duplicate factor, creation, or invalid factor-kind errors.
    #[cfg(feature = "device-seal")]
    pub fn enable_device_seal_factor_with(
        &mut self,
        create: impl FnOnce() -> Result<(UnlockFactorV2, Zeroizing<[u8; DATA_KEY_LEN]>)>,
    ) -> Result<()> {
        ensure_v2_for_device_seal(self.header.version)?;
        if self.device_seal_factor_enabled() {
            return Err(anyhow!("device-seal factor is already enabled"));
        }
        let (factor, factor_key) = create()?;
        if factor.kind != UnlockFactorKindV2::DeviceSeal {
            return Err(anyhow!("selected device factor has an invalid kind"));
        }
        let metadata = self
            .policy_metadata
            .get_or_insert_with(|| policy_metadata_from_recipients(&self.recipients));
        metadata.policies.push(sshenv_vault_models::UnlockPolicyV2 {
            id: "ssh+device-seal".to_string(),
            threshold: None,
            factors: vec![factor],
        });
        self.payload_key_factors.push(PayloadKeyFactor {
            kind: UnlockFactorKindV2::DeviceSeal,
            key: factor_key,
        });
        Ok(())
    }

    /// Remove the vault-level device-seal factor.
    ///
    /// Returns true when metadata changed. The caller must save the vault with
    /// the original data key so the payload is re-encrypted without the factor.
    #[cfg(feature = "device-seal")]
    pub fn disable_device_seal_factor(&mut self) -> bool {
        let Some(metadata) = &mut self.policy_metadata else {
            return false;
        };
        let mut removed = false;
        for policy in &mut metadata.policies {
            let before = policy.factors.len();
            policy
                .factors
                .retain(|factor| !device::is_device_seal_factor(factor));
            removed |= policy.factors.len() != before;
        }
        metadata
            .policies
            .retain(|policy| !policy.factors.is_empty());
        self.payload_key_factors
            .retain(|factor| factor.kind != UnlockFactorKindV2::DeviceSeal);
        removed
    }

    /// True when this vault metadata requires a device-seal factor.
    #[cfg(feature = "device-seal")]
    #[must_use]
    pub fn device_seal_factor_enabled(&self) -> bool {
        metadata_has_device_seal_factor(self.policy_metadata.as_ref())
    }

    /// Add a command-backed remote/KMS payload factor.
    ///
    /// The remote metadata must include a non-secret `command` parameter. A
    /// fresh factor key is generated, wrapped by the command adapter, and then
    /// required for future payload decrypts via `SSHENV_REMOTE_REQUEST`.
    ///
    /// # Errors
    ///
    /// Returns an error if the vault is not v2, metadata/request validation
    /// fails, or the command adapter cannot wrap the generated factor key.
    #[cfg(feature = "remote-factor")]
    pub fn enable_remote_command_factor(
        &mut self,
        remote_metadata: sshenv_vault_models::RemoteFactorMetadataV2,
        request: &remote::RemoteFactorRequest,
    ) -> Result<()> {
        if self.header.version != VERSION_V2 {
            return Err(anyhow!(
                "remote factors require v2; run `sshenv migrate-vault --to v2` first"
            ));
        }
        let backend = remote::CommandRemoteFactorBackend::from_metadata(remote_metadata.clone())?;
        let generated_factor_key = generate_data_key();
        let factor_key = Zeroizing::new(*generated_factor_key);
        let response = backend.wrap_payload_key(request, factor_key.as_slice())?;
        let mut params = BTreeMap::new();
        params.insert("metadata-id".to_string(), remote_metadata.id.clone());
        params.insert(
            "wrapped-key-hex".to_string(),
            hex::encode(&response.wrapped_key),
        );
        if let Some(audit_id) = response.audit_id {
            params.insert("last-wrap-audit-id".to_string(), audit_id);
        }
        let factor_id = format!("remote-kms:{}", remote_metadata.id);
        let metadata = self
            .policy_metadata
            .get_or_insert_with(|| policy_metadata_from_recipients(&self.recipients));
        metadata
            .remote_factors
            .retain(|factor| factor.id != remote_metadata.id);
        metadata.remote_factors.push(remote_metadata);
        metadata
            .remote_factors
            .sort_by(|left, right| left.id.cmp(&right.id));
        metadata.policies.retain(|policy| {
            !policy
                .factors
                .iter()
                .any(|factor| factor.kind == UnlockFactorKindV2::RemoteKms)
        });
        metadata.policies.push(sshenv_vault_models::UnlockPolicyV2 {
            id: format!("ssh+{factor_id}"),
            threshold: None,
            factors: vec![sshenv_vault_models::UnlockFactorV2 {
                id: factor_id,
                kind: UnlockFactorKindV2::RemoteKms,
                recipient_fingerprint: None,
                params,
            }],
        });
        self.payload_key_factors
            .retain(|factor| factor.kind != UnlockFactorKindV2::RemoteKms);
        self.payload_key_factors.push(PayloadKeyFactor {
            kind: UnlockFactorKindV2::RemoteKms,
            key: factor_key,
        });
        Ok(())
    }

    /// Attach public key lines to existing recipients without changing their
    /// wrapped keys.
    ///
    /// # Errors
    ///
    /// Returns an error if any provided key is invalid, if the provided keys
    /// contain duplicates, or if their fingerprints do not exactly match the
    /// vault's current recipients.
    pub fn attach_recipient_public_key_lines(
        &mut self,
        recipient_public_key_lines: &[String],
    ) -> Result<()> {
        let expected: BTreeSet<String> = self
            .recipients
            .iter()
            .map(|recipient| recipient.fingerprint.clone())
            .collect();
        let mut public_keys_by_fingerprint = BTreeMap::new();

        for public_key_line in recipient_public_key_lines {
            let fingerprint = recipient::fingerprint_from_recipient_descriptor(public_key_line)?;
            if public_keys_by_fingerprint
                .insert(fingerprint.clone(), public_key_line.clone())
                .is_some()
            {
                return Err(VaultModelsError::DuplicateRecipient(fingerprint).into());
            }
        }

        let provided: BTreeSet<String> = public_keys_by_fingerprint.keys().cloned().collect();
        if provided != expected {
            let missing: Vec<&String> = expected.difference(&provided).collect();
            let unexpected: Vec<&String> = provided.difference(&expected).collect();
            return Err(anyhow!(
                "recipient keys do not match current vault recipients; missing: {}; unexpected: {}",
                format_fingerprint_list(&missing),
                format_fingerprint_list(&unexpected),
            ));
        }

        for recipient in &mut self.recipients {
            if let Some(public_key_line) = public_keys_by_fingerprint.get(&recipient.fingerprint) {
                recipient.public_key_line = public_key_line.clone();
            }
        }
        Ok(())
    }

    /// Enable independently encrypted per-profile payload entries for future
    /// saves.
    ///
    /// # Errors
    ///
    /// Returns an error if this vault is not v2.
    pub fn enable_profile_keys(&mut self) -> Result<bool> {
        if self.header.version != VERSION_V2 {
            return Err(anyhow!(
                "profile keys require v2; run `sshenv migrate-vault --to v2` first"
            ));
        }
        let metadata = self
            .policy_metadata
            .get_or_insert_with(|| policy_metadata_from_recipients(&self.recipients));
        if metadata.profile_keys_enabled {
            return Ok(false);
        }
        metadata.profile_keys_enabled = true;
        Ok(true)
    }

    /// Rotate the per-profile data key for one profile on the next save.
    ///
    /// # Errors
    ///
    /// Returns an error if profile-key mode is not enabled or if the profile
    /// does not exist.
    pub fn rotate_profile_key(&mut self, profile: &str) -> Result<()> {
        if !self.profile_keys_enabled() {
            return Err(anyhow!(
                "profile-key mode is not enabled; run `sshenv security profile-policy migrate` first"
            ));
        }
        if !self.profiles.profiles.contains_key(profile) {
            return Err(VaultModelsError::MissingProfile(profile.to_string()).into());
        }
        self.profile_key_rotations.insert(profile.to_string());
        Ok(())
    }

    /// True when future saves will use per-profile encrypted entries.
    #[must_use]
    pub fn profile_keys_enabled(&self) -> bool {
        self.policy_metadata
            .as_ref()
            .is_some_and(|metadata| metadata.profile_keys_enabled)
    }

    /// Validate consistency for one profile's policy metadata.
    #[must_use]
    pub fn validate_profile_policy(&self, profile: &str) -> ProfilePolicyValidation {
        let profile_exists = self.profiles.profiles.contains_key(profile)
            || self.profiles.profile_entries.contains_key(profile);
        let Some(policy) = self.profiles.profile_policy(profile) else {
            return ProfilePolicyValidation {
                profile_exists,
                policy_present: false,
                findings: Vec::new(),
            };
        };

        let mut validation = ProfilePolicyValidation {
            profile_exists,
            policy_present: true,
            findings: Vec::new(),
        };

        if !profile_exists {
            validation.findings.push(ProfilePolicyFinding::warning(
                ProfilePolicyFindingCode::PolicyForMissingProfile,
                "policy metadata exists for a missing profile",
                None,
                None,
            ));
        }
        if !self.profile_keys_enabled()
            && (!policy.required_factors.is_empty() || !policy.factor_metadata.is_empty())
        {
            validation.findings.push(ProfilePolicyFinding::warning(
                ProfilePolicyFindingCode::ProfileFactorsWithoutProfileKeyMode,
                "profile factor requirements or metadata exist but profile-key mode is disabled",
                None,
                None,
            ));
        }
        if self.profile_keys_enabled()
            && profile_exists
            && !self.profiles.profile_entries.contains_key(profile)
        {
            validation.findings.push(ProfilePolicyFinding::warning(
                ProfilePolicyFindingCode::MissingProfileEntry,
                PROFILE_ENTRY_MISSING_WARNING,
                None,
                None,
            ));
        }
        for factor in &policy.factor_metadata {
            if !matches!(
                factor.kind,
                UnlockFactorKindV2::Passphrase | UnlockFactorKindV2::DeviceSeal
            ) {
                validation.findings.push(ProfilePolicyFinding::error(
                    ProfilePolicyFindingCode::UnsupportedFactorMetadata,
                    format!(
                        "unsupported profile factor metadata kind: {:?}",
                        factor.kind
                    ),
                    Some(factor.kind),
                    None,
                ));
            }
        }
        for requirement in &policy.required_factors {
            if !profile_requirement_satisfied(self, policy, *requirement) {
                validation.findings.push(ProfilePolicyFinding::warning(
                    ProfilePolicyFindingCode::UnsatisfiedRequirement,
                    format!(
                        "requirement {} is not satisfied by profile-specific metadata or a vault-level factor",
                        profile_factor_requirement_label(*requirement)
                    ),
                    Some(unlock_factor_kind_for_profile_requirement(*requirement)),
                    Some(*requirement),
                ));
            }
        }
        if policy.preset == ProfilePolicyPreset::Team
            && self
                .policy_metadata
                .as_ref()
                .is_none_or(|metadata| metadata.recovery_share_sets.is_empty())
        {
            validation.findings.push(ProfilePolicyFinding::warning(
                ProfilePolicyFindingCode::TeamRequiresRecoveryMetadata,
                "team preset expects at least one recovery-share metadata set",
                Some(UnlockFactorKindV2::RecoveryShare),
                None,
            ));
        }
        for requirement in profile_preset_expected_requirements(policy.preset) {
            let kind = unlock_factor_kind_for_profile_requirement(requirement);
            if !profile_has_factor_metadata(policy, kind) {
                validation.findings.push(ProfilePolicyFinding::warning(
                    ProfilePolicyFindingCode::MissingPresetBinding,
                    format!(
                        "preset {:?} expects profile-specific {} binding",
                        policy.preset,
                        profile_factor_requirement_label(requirement)
                    ),
                    Some(kind),
                    Some(requirement),
                ));
            }
        }
        validation
    }

    /// Validate consistency across every profile, profile entry, and policy
    /// metadata record.
    #[must_use]
    pub fn validate_profile_policies(&self) -> ProfilePolicyCheck {
        let profiles = profile_policy_names(self)
            .into_iter()
            .map(|profile| {
                let validation = self.validate_profile_policy(&profile);
                (profile, validation)
            })
            .collect::<BTreeMap<_, _>>();
        let warnings = profiles
            .values()
            .map(ProfilePolicyValidation::warning_count)
            .sum();
        let errors = profiles
            .values()
            .map(ProfilePolicyValidation::error_count)
            .sum();

        ProfilePolicyCheck {
            profiles_checked: profiles.len(),
            warnings,
            errors,
            profiles,
        }
    }

    /// Plan profile policy repair actions from validation findings.
    #[must_use]
    pub fn plan_profile_policy_repair(
        &self,
        profile: &str,
        validation: Option<&ProfilePolicyValidation>,
    ) -> ProfilePolicyRepairPlan {
        let validation = validation
            .cloned()
            .unwrap_or_else(|| self.validate_profile_policy(profile));
        let mut actions = Vec::new();
        let mut unrepairable = Vec::new();

        if self.header.version != VERSION_V2 {
            push_profile_policy_repair_action(&mut actions, ProfilePolicyRepairAction::MigrateToV2);
        }
        if !self.profile_keys_enabled() {
            push_profile_policy_repair_action(
                &mut actions,
                ProfilePolicyRepairAction::EnableProfileKeyMode,
            );
        }

        for finding in &validation.findings {
            match finding.code {
                ProfilePolicyFindingCode::PolicyForMissingProfile => {
                    unrepairable.push(format!(
                        "policy metadata exists for missing profile {profile}"
                    ));
                }
                ProfilePolicyFindingCode::ProfileFactorsWithoutProfileKeyMode => {
                    push_profile_policy_repair_action(
                        &mut actions,
                        ProfilePolicyRepairAction::EnableProfileKeyMode,
                    );
                }
                ProfilePolicyFindingCode::MissingProfileEntry => {
                    push_profile_policy_repair_action(
                        &mut actions,
                        ProfilePolicyRepairAction::RegenerateProfileEntry,
                    );
                }
                ProfilePolicyFindingCode::UnsatisfiedRequirement
                | ProfilePolicyFindingCode::MissingPresetBinding => {
                    add_profile_policy_factor_repair_action(
                        &mut actions,
                        &mut unrepairable,
                        finding,
                    );
                }
                ProfilePolicyFindingCode::UnsupportedFactorMetadata
                | ProfilePolicyFindingCode::TeamRequiresRecoveryMetadata => {
                    unrepairable.push(finding.message.clone());
                }
            }
        }

        if actions.iter().any(|action| {
            matches!(
                action,
                ProfilePolicyRepairAction::BindPassphrase
                    | ProfilePolicyRepairAction::BindDeviceSeal
                    | ProfilePolicyRepairAction::RegenerateProfileEntry
            )
        }) {
            push_profile_policy_repair_action(
                &mut actions,
                ProfilePolicyRepairAction::RotateProfileKey,
            );
        }
        let requires_passphrase = actions.contains(&ProfilePolicyRepairAction::BindPassphrase);
        let requires_device_seal = actions.contains(&ProfilePolicyRepairAction::BindDeviceSeal);
        let requires_recipient_key = actions.contains(&ProfilePolicyRepairAction::MigrateToV2);
        let action_labels = actions
            .iter()
            .map(|action| action.label().to_string())
            .collect();
        ProfilePolicyRepairPlan {
            profile: profile.to_string(),
            repairable: unrepairable.is_empty(),
            already_consistent: actions.is_empty() && unrepairable.is_empty(),
            requires_passphrase,
            requires_device_seal,
            requires_recipient_key,
            actions,
            action_labels,
            unrepairable,
            findings: validation.findings,
        }
    }

    /// Apply non-secret profile policy repair actions.
    ///
    /// Secret-bearing actions such as passphrase/device-seal binding and v1
    /// migration recipient-key discovery are returned as remaining actions for
    /// the caller to handle.
    ///
    /// # Errors
    ///
    /// Returns an error if a profile-key operation is requested for a missing
    /// profile or before profile-key mode is available.
    pub fn apply_profile_policy_repair_plan_base(
        &mut self,
        profile: &str,
        plan: &ProfilePolicyRepairPlan,
    ) -> Result<ProfilePolicyRepairApplyResult> {
        let mut changed = false;
        let mut applied_actions = Vec::new();
        let mut remaining_actions = Vec::new();

        for action in &plan.actions {
            match action {
                ProfilePolicyRepairAction::EnableProfileKeyMode => {
                    if self.header.version != VERSION_V2 {
                        push_profile_policy_repair_action(&mut remaining_actions, *action);
                    } else if self.enable_profile_keys()? {
                        changed = true;
                        push_profile_policy_repair_action(&mut applied_actions, *action);
                    }
                }
                ProfilePolicyRepairAction::RegenerateProfileEntry
                | ProfilePolicyRepairAction::RotateProfileKey => {
                    if !self.profile_keys_enabled() {
                        push_profile_policy_repair_action(&mut remaining_actions, *action);
                    } else {
                        self.rotate_profile_key(profile)?;
                        changed = true;
                        push_profile_policy_repair_action(&mut applied_actions, *action);
                    }
                }
                ProfilePolicyRepairAction::MigrateToV2
                | ProfilePolicyRepairAction::BindPassphrase
                | ProfilePolicyRepairAction::BindDeviceSeal => {
                    push_profile_policy_repair_action(&mut remaining_actions, *action);
                }
            }
        }

        Ok(ProfilePolicyRepairApplyResult {
            changed,
            applied_actions,
            remaining_actions,
        })
    }

    /// Return the v2 metadata generation, if present.
    #[must_use]
    pub fn generation(&self) -> Option<u64> {
        self.policy_metadata
            .as_ref()
            .map(|metadata| metadata.generation)
    }

    /// Increment and return the v2 metadata generation, if this is a v2 vault.
    pub fn bump_generation(&mut self) -> Option<u64> {
        if self.header.version != VERSION_V2 {
            return None;
        }
        let metadata = self
            .policy_metadata
            .get_or_insert_with(|| policy_metadata_from_recipients(&self.recipients));
        metadata.generation = metadata.generation.saturating_add(1);
        Some(metadata.generation)
    }

    /// Serialize, encrypt, and atomically write this vault to disk with
    /// mode `0600`.
    ///
    /// # Errors
    ///
    /// Returns an error if encryption fails, the file cannot be written,
    /// or the rename fails.
    pub fn save(&self, path: &Path, data_key: &[u8; DATA_KEY_LEN]) -> Result<()> {
        self.save_with_expected_digest(path, data_key, self.source_digest.get())
    }

    /// Save this vault to a new path without overwriting an existing file.
    ///
    /// After success, ordinary saves track the newly written snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error if the destination exists, encryption fails, or writing fails.
    pub fn save_as_new(&self, path: &Path, data_key: &[u8; DATA_KEY_LEN]) -> Result<()> {
        self.save_with_expected_digest(path, data_key, None)
    }

    fn save_with_expected_digest(
        &self,
        path: &Path,
        data_key: &[u8; DATA_KEY_LEN],
        expected_digest: Option<[u8; 32]>,
    ) -> Result<()> {
        self.save_with_commit(data_key, expected_digest, |encoded, expected| {
            let _writer = lock_vault_writer(path)?;
            let current = match fs::read(path) {
                Ok(bytes) => Some(vault_digest(&bytes)),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.into()),
            };
            if current != expected {
                return Err(VaultWriteConflict.into());
            }
            atomic_write_with_overwrite(path, encoded, 0o600, expected.is_some())
        })
    }

    /// Encrypt and commit through caller-owned storage without native file access here.
    ///
    /// The commit effect must exclusively compare the current ciphertext's SHA-256 digest
    /// with `expected` (`None` means absent), then atomically publish the supplied ciphertext.
    /// It must preserve private-file protection and report conflicts without overwriting.
    /// The vault advances its tracked digest only after the effect reports success.
    /// Encryption may still acquire native entropy for profile-key creation or rotation.
    ///
    /// # Errors
    ///
    /// Returns encoding, encryption, or storage commit errors.
    pub fn save_with_storage(
        &self,
        data_key: &[u8; DATA_KEY_LEN],
        commit: impl FnOnce(&[u8], Option<[u8; 32]>) -> Result<()>,
    ) -> Result<()> {
        self.save_with_commit(data_key, self.source_digest.get(), commit)
    }

    /// Save using caller-selected storage and profile-key generation.
    ///
    /// The commit contract is identical to [`Self::save_with_storage`]. Production callers
    /// must supply cryptographically secure, fresh keys; deterministic sources are only for
    /// isolated simulations, never real credentials. No native entropy is acquired by this save.
    ///
    /// # Errors
    /// Returns key-generation, encoding, encryption, or commit errors.
    pub fn save_with_effects(
        &self,
        data_key: &[u8; DATA_KEY_LEN],
        mut generate_key: impl FnMut() -> Result<DataKey>,
        commit: impl FnOnce(&[u8], Option<[u8; 32]>) -> Result<()>,
    ) -> Result<()> {
        self.save_with_commit_and_keys(
            data_key,
            self.source_digest.get(),
            &mut generate_key,
            commit,
        )
    }

    fn save_with_commit(
        &self,
        data_key: &[u8; DATA_KEY_LEN],
        expected_digest: Option<[u8; 32]>,
        commit: impl FnOnce(&[u8], Option<[u8; 32]>) -> Result<()>,
    ) -> Result<()> {
        self.save_with_commit_and_keys(
            data_key,
            expected_digest,
            &mut || Ok(generate_data_key()),
            commit,
        )
    }

    /// Encrypt this vault to the bytes of its file, without storage.
    ///
    /// For vaults kept somewhere other than a native file, such as one embedded in an
    /// application: [`Vault::decode_ciphertext`] reads the bytes back. Nothing is written
    /// or locked, and the vault doesn't track the bytes as its saved snapshot, so a later
    /// [`Vault::save`] still compares against the file it was loaded from.
    ///
    /// # Errors
    ///
    /// Returns encoding or encryption errors.
    pub fn encrypt(&self, data_key: &[u8; DATA_KEY_LEN]) -> Result<Vec<u8>> {
        self.encrypt_with_keys(data_key, &mut || Ok(generate_data_key()))
    }

    fn save_with_commit_and_keys(
        &self,
        data_key: &[u8; DATA_KEY_LEN],
        expected_digest: Option<[u8; 32]>,
        generate_key: &mut dyn FnMut() -> Result<DataKey>,
        commit: impl FnOnce(&[u8], Option<[u8; 32]>) -> Result<()>,
    ) -> Result<()> {
        let encoded = self.encrypt_with_keys(data_key, generate_key)?;
        commit(&encoded, expected_digest)?;
        self.source_digest.set(Some(vault_digest(&encoded)));
        Ok(())
    }

    fn encrypt_with_keys(
        &self,
        data_key: &[u8; DATA_KEY_LEN],
        generate_key: &mut dyn FnMut() -> Result<DataKey>,
    ) -> Result<Vec<u8>> {
        let payload_key = payload_key_for_data_key(data_key.as_slice(), &self.payload_key_factors);
        let plaintext = encode_profiles_for_payload(
            &self.profiles,
            payload_key.as_slice(),
            self.profile_keys_enabled(),
            &self.profile_key_rotations,
            &self.payload_key_factors,
            &self.profile_factor_keys,
            generate_key,
        )?;
        let plaintext = Zeroizing::new(plaintext);
        let aad = payload_aad_for_version(self.header.version)?;
        let ciphertext =
            encrypt_payload_with_aad(payload_key.as_slice(), plaintext.as_slice(), aad)
                .context("failed to encrypt vault payload")?;

        let encoded = match self.header.version {
            VERSION => encode(self.header, &self.recipients, &ciphertext)?,
            VERSION_V2 => {
                let metadata = self
                    .policy_metadata
                    .clone()
                    .unwrap_or_else(|| policy_metadata_from_recipients(&self.recipients));
                encode_v2(self.header, &metadata, &self.recipients, &ciphertext)?
            }
            version => return Err(VaultModelsError::UnsupportedVersion(version).into()),
        };
        Ok(encoded)
    }
}

/// A concurrent writer changed the encrypted vault after it was loaded.
#[derive(Debug, thiserror::Error)]
#[error("vault changed since it was loaded; reload before retrying")]
pub struct VaultWriteConflict;

fn vault_digest(bytes: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes).into()
}

/// Retained native writer ownership for a bounded read/modify/publish transaction.
///
/// Acquire before loading credentials and retain through any remote rotation and save.
/// Ordinary native saves use the same lock. Never call ordinary `Vault::save` while
/// retaining this owner; use [`Self::save`] to avoid reacquiring the lock.
pub struct VaultWriter {
    path: std::path::PathBuf,
    _lock: WriterLock,
}

impl VaultWriter {
    /// Acquire exclusive ownership of the selected vault's native writer lock.
    ///
    /// # Errors
    /// Returns filesystem or locking errors. Lock acquisition can block.
    pub fn acquire(path: &Path) -> Result<Self> {
        let lock = lock_vault_writer(path)?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .canonicalize()?;
        let name = path
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("vault filename is missing"))?;
        Ok(Self {
            path: parent.join(name),
            _lock: lock,
        })
    }

    /// Load current encrypted bytes under retained writer ownership.
    ///
    /// # Errors
    /// Returns filesystem or vault decoding errors.
    pub fn load_ciphertext(&self) -> Result<CiphertextVault> {
        Vault::load_ciphertext(&self.path)
    }

    /// Atomically save a vault loaded under this owner without reacquiring its lock.
    ///
    /// # Errors
    /// Returns encryption, filesystem, or stale-snapshot conflict errors.
    pub fn save(&self, vault: &Vault, data_key: &[u8; DATA_KEY_LEN]) -> Result<()> {
        vault.save_with_storage(data_key, |encoded, expected| {
            let current = match fs::read(&self.path) {
                Ok(bytes) => Some(vault_digest(&bytes)),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.into()),
            };
            if current != expected {
                return Err(VaultWriteConflict.into());
            }
            atomic_write_with_overwrite(&self.path, encoded, 0o600, expected.is_some())
        })
    }
}

/// A vault's native writer lock: `<vault>.lock`, held locked.
///
/// On Unix the lock file is removed when the lock is released, so it doesn't outlast
/// the write. That's safe because acquiring re-checks the path: a writer that waited on
/// a lock file its holder then removed finds the path gone or replaced, and starts over
/// with the current one, so only one writer ever holds the lock at the path. Elsewhere
/// the file is left in place, as an open file can't be removed there.
struct WriterLock {
    file: std::fs::File,
    #[cfg_attr(not(unix), allow(dead_code))]
    path: std::path::PathBuf,
}

impl Drop for WriterLock {
    fn drop(&mut self) {
        // Removed while still held, so no writer can lock it in between. One that
        // can't be removed is harmless: the next writer reuses it.
        #[cfg(unix)]
        let _ = fs::remove_file(&self.path);
        let _ = self.file.unlock();
    }
}

fn lock_vault_writer(path: &Path) -> Result<WriterLock> {
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let parent = parent.canonicalize()?;
    let name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("vault filename is missing"))?;
    let mut lock_name = name.to_os_string();
    lock_name.push(".lock");
    let lock_path = parent.join(lock_name);
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }

    loop {
        let file = options.open(&lock_path)?;
        file.lock()?;
        if holds_lock_path(&file, &lock_path)? {
            return Ok(WriterLock {
                file,
                path: lock_path,
            });
        }
        // The previous writer removed it while we waited: lock the current one
    }
}

/// Whether the locked `file` is still the one at `path`.
#[cfg(unix)]
fn holds_lock_path(file: &std::fs::File, path: &Path) -> Result<bool> {
    use std::os::unix::fs::MetadataExt as _;

    let held = file.metadata()?;
    match fs::symlink_metadata(path) {
        Ok(current) => Ok(current.dev() == held.dev() && current.ino() == held.ino()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Lock files aren't removed here, so a held one is always the one at its path.
#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
const fn holds_lock_path(_file: &std::fs::File, _path: &Path) -> Result<bool> {
    Ok(true)
}

/// A parsed but still-encrypted vault file.
pub struct CiphertextVault {
    source_digest: [u8; 32],
    pub header: VaultHeader,
    pub policy_metadata: Option<VaultPolicyMetadataV2>,
    pub recipients: Vec<RecipientEntry>,
    pub payload_ciphertext: Vec<u8>,
}

impl CiphertextVault {
    /// Return the v2 metadata generation, if present.
    #[must_use]
    pub fn generation(&self) -> Option<u64> {
        self.policy_metadata
            .as_ref()
            .map(|metadata| metadata.generation)
    }
}

/// Atomically write `bytes` to `path` with the given unix mode (ignored on
/// non-unix).
///
/// Creates the parent directory if necessary.
///
/// # Errors
///
/// Returns an error if any filesystem operation fails.
#[cfg(any(
    feature = "passphrase-factor",
    feature = "device-seal",
    feature = "remote-factor"
))]
fn payload_key_for_data_key(
    data_key: &[u8],
    payload_key_factors: &[PayloadKeyFactor],
) -> Zeroizing<[u8; DATA_KEY_LEN]> {
    let mut current = copy_data_key(data_key);
    for factor in payload_key_factors {
        current = bind_data_key_to_factor(current.as_slice(), factor.key.as_slice());
    }
    current
}

#[cfg(not(any(
    feature = "passphrase-factor",
    feature = "device-seal",
    feature = "remote-factor"
)))]
fn payload_key_for_data_key(
    data_key: &[u8],
    _payload_key_factors: &[PayloadKeyFactor],
) -> Zeroizing<[u8; DATA_KEY_LEN]> {
    copy_data_key(data_key)
}

fn copy_data_key(data_key: &[u8]) -> Zeroizing<[u8; DATA_KEY_LEN]> {
    let mut out = [0_u8; DATA_KEY_LEN];
    out.copy_from_slice(data_key);
    Zeroizing::new(out)
}

fn decode_profiles_from_payload_with(
    payload: &[u8],
    payload_key: &[u8],
    payload_key_factors: &[PayloadKeyFactor],
    passphrase: Option<&str>,
    derive: &mut impl FnMut(&UnlockFactorV2) -> Result<Zeroizing<[u8; DATA_KEY_LEN]>>,
) -> Result<(ProfileMap, BTreeMap<String, Vec<PayloadKeyFactor>>)> {
    let mut profiles: ProfileMap =
        serde_json::from_slice(payload).context("decrypted vault payload was not valid JSON")?;
    let profile_factor_keys = profiles
        .profile_policies
        .iter()
        .map(|(profile, policy)| {
            Ok((
                profile.clone(),
                profile_factor_keys_for_policy_with(policy, passphrase, derive)?,
            ))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    if profiles.profile_entries.is_empty() {
        return Ok((profiles, profile_factor_keys));
    }

    for (profile, entry) in &profiles.profile_entries {
        let profile_key =
            decrypt_payload_with_aad(payload_key, &entry.wrapped_key, V2_PROFILE_KEY_AAD)
                .with_context(|| format!("failed to decrypt profile key for {profile}"))?;
        if profile_key.len() != DATA_KEY_LEN {
            return Err(anyhow!(
                "profile key for {profile} is {} bytes, expected {DATA_KEY_LEN}",
                profile_key.len()
            ));
        }
        let requirements = profile_factor_requirements(&profiles, profile);
        let profile_payload_key = profile_payload_key_for_requirements(
            &profile_key,
            requirements,
            payload_key_factors,
            profile_factor_keys.get(profile).map_or(&[], Vec::as_slice),
        )
        .with_context(|| format!("failed to derive profile payload key for {profile}"))?;
        let profile_plaintext = decrypt_payload_with_aad(
            profile_payload_key.as_slice(),
            &entry.ciphertext,
            V2_PROFILE_PAYLOAD_AAD,
        )
        .with_context(|| format!("failed to decrypt profile payload for {profile}"))?;
        let vars: BTreeMap<String, String> = serde_json::from_slice(&profile_plaintext)
            .with_context(|| format!("profile payload for {profile} was not valid JSON"))?;
        profiles.profiles.insert(profile.clone(), vars);
    }
    Ok((profiles, profile_factor_keys))
}

fn encode_profiles_for_payload(
    profiles: &ProfileMap,
    payload_key: &[u8],
    profile_keys_enabled: bool,
    profile_key_rotations: &BTreeSet<String>,
    payload_key_factors: &[PayloadKeyFactor],
    profile_factor_keys: &BTreeMap<String, Vec<PayloadKeyFactor>>,
    generate_key: &mut dyn FnMut() -> Result<DataKey>,
) -> Result<Vec<u8>> {
    if !profile_keys_enabled {
        let mut encoded = profiles.clone();
        encoded.profile_entries.clear();
        return serde_json::to_vec(&encoded).context("failed to serialize profile map to JSON");
    }

    let mut encoded = profiles.clone();
    encoded.profile_entries.clear();
    for (profile, vars) in &profiles.profiles {
        let requirements = profile_factor_requirements(profiles, profile);
        let reusable_entry = profiles.profile_entries.get(profile).filter(|entry| {
            !profile_key_rotations.contains(profile)
                && profile_entry_matches_vars(
                    entry,
                    payload_key,
                    vars,
                    requirements,
                    payload_key_factors,
                    profile_factor_keys.get(profile).map_or(&[], Vec::as_slice),
                )
                .unwrap_or(false)
        });
        let entry = if let Some(entry) = reusable_entry {
            entry.clone()
        } else {
            encrypt_profile_entry(
                profile,
                vars,
                payload_key,
                requirements,
                payload_key_factors,
                profile_factor_keys.get(profile).map_or(&[], Vec::as_slice),
                generate_key()?,
            )?
        };
        encoded.profile_entries.insert(profile.clone(), entry);
    }
    for (profile, entry) in &profiles.profile_entries {
        if !profiles.profiles.contains_key(profile) {
            encoded
                .profile_entries
                .insert(profile.clone(), entry.clone());
        }
    }
    encoded.profiles.clear();
    serde_json::to_vec(&encoded).context("failed to serialize profile-entry map to JSON")
}

fn encrypt_profile_entry(
    profile: &str,
    vars: &BTreeMap<String, String>,
    payload_key: &[u8],
    requirements: &[ProfileFactorRequirement],
    payload_key_factors: &[PayloadKeyFactor],
    profile_factor_keys: &[PayloadKeyFactor],
    profile_key: DataKey,
) -> Result<ProfileEntry> {
    let profile_payload_key = profile_payload_key_for_requirements(
        profile_key.as_slice(),
        requirements,
        payload_key_factors,
        profile_factor_keys,
    )
    .with_context(|| format!("failed to derive profile payload key for {profile}"))?;
    let profile_plaintext = serde_json::to_vec(vars)
        .with_context(|| format!("failed to serialize profile {profile}"))?;
    let ciphertext = encrypt_payload_with_aad(
        profile_payload_key.as_slice(),
        &profile_plaintext,
        V2_PROFILE_PAYLOAD_AAD,
    )
    .with_context(|| format!("failed to encrypt profile {profile}"))?;
    let wrapped_key =
        encrypt_payload_with_aad(payload_key, profile_key.as_slice(), V2_PROFILE_KEY_AAD)
            .with_context(|| format!("failed to wrap profile key for {profile}"))?;
    Ok(ProfileEntry {
        wrapped_key,
        ciphertext,
    })
}

fn profile_entry_matches_vars(
    entry: &ProfileEntry,
    payload_key: &[u8],
    vars: &BTreeMap<String, String>,
    requirements: &[ProfileFactorRequirement],
    payload_key_factors: &[PayloadKeyFactor],
    profile_factor_keys: &[PayloadKeyFactor],
) -> Result<bool> {
    let profile_key = decrypt_payload_with_aad(payload_key, &entry.wrapped_key, V2_PROFILE_KEY_AAD)
        .context("failed to decrypt existing profile key")?;
    if profile_key.len() != DATA_KEY_LEN {
        return Ok(false);
    }
    let profile_payload_key = profile_payload_key_for_requirements(
        &profile_key,
        requirements,
        payload_key_factors,
        profile_factor_keys,
    )?;
    let profile_plaintext = decrypt_payload_with_aad(
        profile_payload_key.as_slice(),
        &entry.ciphertext,
        V2_PROFILE_PAYLOAD_AAD,
    )
    .context("failed to decrypt existing profile payload")?;
    let previous_vars: BTreeMap<String, String> = serde_json::from_slice(&profile_plaintext)
        .context("existing profile payload was not valid JSON")?;
    Ok(&previous_vars == vars)
}

fn profile_factor_requirements<'a>(
    profiles: &'a ProfileMap,
    profile: &str,
) -> &'a [ProfileFactorRequirement] {
    profiles
        .profile_policies
        .get(profile)
        .map_or(&[], |policy| policy.required_factors.as_slice())
}

fn decrypt_profile_entry(
    profile: &str,
    entry: &ProfileEntry,
    payload_key: &[u8],
    requirements: &[ProfileFactorRequirement],
    payload_key_factors: &[PayloadKeyFactor],
    profile_factor_keys: &[PayloadKeyFactor],
) -> Result<BTreeMap<String, String>> {
    let profile_key = decrypt_payload_with_aad(payload_key, &entry.wrapped_key, V2_PROFILE_KEY_AAD)
        .with_context(|| format!("failed to decrypt profile key for {profile}"))?;
    if profile_key.len() != DATA_KEY_LEN {
        return Err(anyhow!(
            "profile key for {profile} is {} bytes, expected {DATA_KEY_LEN}",
            profile_key.len()
        ));
    }
    let profile_payload_key = profile_payload_key_for_requirements(
        &profile_key,
        requirements,
        payload_key_factors,
        profile_factor_keys,
    )
    .with_context(|| format!("failed to derive profile payload key for {profile}"))?;
    let profile_plaintext = decrypt_payload_with_aad(
        profile_payload_key.as_slice(),
        &entry.ciphertext,
        V2_PROFILE_PAYLOAD_AAD,
    )
    .with_context(|| format!("failed to decrypt profile payload for {profile}"))?;
    serde_json::from_slice(&profile_plaintext)
        .with_context(|| format!("profile payload for {profile} was not valid JSON"))
}

fn profile_factor_keys_for_policy_with(
    policy: &sshenv_vault_models::ProfilePolicy,
    passphrase: Option<&str>,
    derive: &mut impl FnMut(&UnlockFactorV2) -> Result<Zeroizing<[u8; DATA_KEY_LEN]>>,
) -> Result<Vec<PayloadKeyFactor>> {
    policy
        .factor_metadata
        .iter()
        .map(|factor| match factor.kind {
            UnlockFactorKindV2::Passphrase => Ok(PayloadKeyFactor {
                kind: UnlockFactorKindV2::Passphrase,
                key: passphrase_factor_key(factor, passphrase)?,
            }),
            UnlockFactorKindV2::DeviceSeal => Ok(PayloadKeyFactor {
                kind: UnlockFactorKindV2::DeviceSeal,
                key: derive(factor)?,
            }),
            _ => Err(anyhow!(
                "unsupported profile factor kind: {:?}",
                factor.kind
            )),
        })
        .collect()
}

fn profile_payload_key_for_requirements(
    profile_key: &[u8],
    requirements: &[ProfileFactorRequirement],
    payload_key_factors: &[PayloadKeyFactor],
    profile_factor_keys: &[PayloadKeyFactor],
) -> Result<Zeroizing<[u8; DATA_KEY_LEN]>> {
    let mut current = copy_data_key(profile_key);
    for requirement in requirements {
        current = bind_profile_key_to_requirement(
            current.as_slice(),
            *requirement,
            payload_key_factors,
            profile_factor_keys,
        )?;
    }
    Ok(current)
}

#[cfg(any(feature = "passphrase-factor", feature = "device-seal"))]
fn bind_profile_key_to_requirement(
    profile_key: &[u8],
    requirement: ProfileFactorRequirement,
    payload_key_factors: &[PayloadKeyFactor],
    profile_factor_keys: &[PayloadKeyFactor],
) -> Result<Zeroizing<[u8; DATA_KEY_LEN]>> {
    let kind = unlock_factor_kind_for_profile_requirement(requirement);
    let factor = profile_factor_keys
        .iter()
        .chain(payload_key_factors)
        .find(|factor| factor.kind == kind)
        .ok_or_else(|| {
            anyhow!(
                "profile requires {} factor, but that factor is not available",
                profile_factor_requirement_label(requirement)
            )
        })?;
    Ok(bind_data_key_to_factor(profile_key, factor.key.as_slice()))
}

#[cfg(not(any(feature = "passphrase-factor", feature = "device-seal")))]
fn bind_profile_key_to_requirement(
    _profile_key: &[u8],
    requirement: ProfileFactorRequirement,
    _payload_key_factors: &[PayloadKeyFactor],
    _profile_factor_keys: &[PayloadKeyFactor],
) -> Result<Zeroizing<[u8; DATA_KEY_LEN]>> {
    Err(anyhow!(
        "profile requires {} factor, but this sshenv build has no factor support",
        profile_factor_requirement_label(requirement)
    ))
}

const fn unlock_factor_kind_for_profile_requirement(
    requirement: ProfileFactorRequirement,
) -> UnlockFactorKindV2 {
    match requirement {
        ProfileFactorRequirement::Passphrase => UnlockFactorKindV2::Passphrase,
        ProfileFactorRequirement::DeviceSeal => UnlockFactorKindV2::DeviceSeal,
    }
}

const fn profile_factor_requirement_label(requirement: ProfileFactorRequirement) -> &'static str {
    match requirement {
        ProfileFactorRequirement::Passphrase => "passphrase",
        ProfileFactorRequirement::DeviceSeal => "device-seal",
    }
}

fn profile_policy_names(vault: &Vault) -> Vec<String> {
    let mut profiles: Vec<_> = vault
        .profiles
        .profiles
        .keys()
        .chain(vault.profiles.profile_entries.keys())
        .chain(vault.profiles.profile_policies.keys())
        .cloned()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    profiles.sort();
    profiles
}

fn profile_requirement_satisfied(
    vault: &Vault,
    policy: &ProfilePolicy,
    requirement: ProfileFactorRequirement,
) -> bool {
    let kind = unlock_factor_kind_for_profile_requirement(requirement);
    vault_has_factor(vault, kind) || profile_has_factor_metadata(policy, kind)
}

fn profile_has_factor_metadata(policy: &ProfilePolicy, kind: UnlockFactorKindV2) -> bool {
    policy
        .factor_metadata
        .iter()
        .any(|factor| factor.kind == kind)
}

fn vault_has_factor(vault: &Vault, kind: UnlockFactorKindV2) -> bool {
    vault
        .policy_metadata
        .as_ref()
        .into_iter()
        .flat_map(|metadata| &metadata.policies)
        .flat_map(|policy| &policy.factors)
        .any(|factor| factor.kind == kind)
}

fn profile_preset_expected_requirements(
    preset: ProfilePolicyPreset,
) -> Vec<ProfileFactorRequirement> {
    match preset {
        ProfilePolicyPreset::Standard | ProfilePolicyPreset::Team => Vec::new(),
        ProfilePolicyPreset::Portable => vec![ProfileFactorRequirement::Passphrase],
        ProfilePolicyPreset::Recommended => {
            if device_seal_backend_status() == "none" {
                Vec::new()
            } else {
                vec![ProfileFactorRequirement::DeviceSeal]
            }
        }
        ProfilePolicyPreset::Paranoid => {
            let mut requirements = vec![ProfileFactorRequirement::Passphrase];
            if device_seal_backend_status() != "none" {
                requirements.push(ProfileFactorRequirement::DeviceSeal);
            }
            requirements
        }
    }
}

const fn device_seal_backend_status() -> &'static str {
    #[cfg(feature = "device-seal")]
    {
        device::backend_status()
    }
    #[cfg(not(feature = "device-seal"))]
    {
        "none"
    }
}

fn push_profile_policy_repair_action(
    actions: &mut Vec<ProfilePolicyRepairAction>,
    action: ProfilePolicyRepairAction,
) {
    if !actions.contains(&action) {
        actions.push(action);
    }
}

fn add_profile_policy_factor_repair_action(
    actions: &mut Vec<ProfilePolicyRepairAction>,
    unrepairable: &mut Vec<String>,
    finding: &ProfilePolicyFinding,
) {
    match finding.factor {
        Some(UnlockFactorKindV2::Passphrase) => {
            if cfg!(feature = "passphrase-factor") {
                push_profile_policy_repair_action(
                    actions,
                    ProfilePolicyRepairAction::BindPassphrase,
                );
            } else {
                unrepairable.push(
                    "passphrase binding requires a build with passphrase-factor support"
                        .to_string(),
                );
            }
        }
        Some(UnlockFactorKindV2::DeviceSeal) => {
            if device_seal_backend_status() == "none" {
                unrepairable.push(
                    "device-seal binding requires an available device-seal backend".to_string(),
                );
            } else {
                push_profile_policy_repair_action(
                    actions,
                    ProfilePolicyRepairAction::BindDeviceSeal,
                );
            }
        }
        Some(kind) => unrepairable.push(format!("cannot repair unsupported factor kind {kind:?}")),
        None => unrepairable.push(format!(
            "cannot infer repair action for {}",
            finding.message
        )),
    }
}

fn payload_key_factors_for_metadata_with(
    metadata: Option<&VaultPolicyMetadataV2>,
    passphrase: Option<&str>,
    vault_generation: Option<u64>,
    derive: &mut impl FnMut(&UnlockFactorV2) -> Result<Zeroizing<[u8; DATA_KEY_LEN]>>,
) -> Result<Vec<PayloadKeyFactor>> {
    let mut factors = Vec::new();
    let Some(metadata) = metadata else {
        return Ok(factors);
    };

    for factor in metadata.policies.iter().flat_map(|policy| &policy.factors) {
        match factor.kind {
            UnlockFactorKindV2::Passphrase => {
                factors.push(PayloadKeyFactor {
                    kind: UnlockFactorKindV2::Passphrase,
                    key: passphrase_factor_key(factor, passphrase)?,
                });
            }
            UnlockFactorKindV2::DeviceSeal => factors.push(PayloadKeyFactor {
                kind: UnlockFactorKindV2::DeviceSeal,
                key: derive(factor)?,
            }),
            UnlockFactorKindV2::RemoteKms => factors.push(PayloadKeyFactor {
                kind: UnlockFactorKindV2::RemoteKms,
                key: remote_factor_key(metadata, factor, vault_generation)?,
            }),
            _ => {}
        }
    }
    Ok(factors)
}

#[cfg(feature = "passphrase-factor")]
fn passphrase_factor_key(
    factor: &sshenv_vault_models::UnlockFactorV2,
    passphrase: Option<&str>,
) -> Result<Zeroizing<[u8; DATA_KEY_LEN]>> {
    let Some(passphrase) = passphrase else {
        return Err(anyhow!("vault requires a passphrase factor"));
    };
    passphrase::derive_factor_from_metadata(factor, passphrase)
}

#[cfg(not(feature = "passphrase-factor"))]
fn passphrase_factor_key(
    _factor: &sshenv_vault_models::UnlockFactorV2,
    _passphrase: Option<&str>,
) -> Result<Zeroizing<[u8; DATA_KEY_LEN]>> {
    Err(anyhow!(
        "vault requires a passphrase factor, but this sshenv build was compiled without passphrase support"
    ))
}

#[cfg(feature = "device-seal")]
fn device_seal_factor_key(
    factor: &sshenv_vault_models::UnlockFactorV2,
) -> Result<Zeroizing<[u8; DATA_KEY_LEN]>> {
    device::derive_factor_from_metadata(factor)
}

#[cfg(not(feature = "device-seal"))]
fn device_seal_factor_key(
    _factor: &sshenv_vault_models::UnlockFactorV2,
) -> Result<Zeroizing<[u8; DATA_KEY_LEN]>> {
    Err(anyhow!(
        "vault requires a device-seal factor, but this sshenv build was compiled without device-seal support"
    ))
}

#[cfg(feature = "remote-factor")]
fn remote_factor_key(
    metadata: &VaultPolicyMetadataV2,
    factor: &sshenv_vault_models::UnlockFactorV2,
    vault_generation: Option<u64>,
) -> Result<Zeroizing<[u8; DATA_KEY_LEN]>> {
    let metadata_id = factor
        .params
        .get("metadata-id")
        .context("remote factor is missing metadata-id")?;
    let wrapped_key = factor
        .params
        .get("wrapped-key-hex")
        .context("remote factor is missing wrapped-key-hex")
        .and_then(|value| hex::decode(value).context("remote factor wrapped-key-hex is invalid"))?;
    let request_path = std::env::var(remote::REMOTE_REQUEST_ENV).with_context(|| {
        format!(
            "vault requires a remote/KMS factor; set {} to a fresh remote request JSON file",
            remote::REMOTE_REQUEST_ENV
        )
    })?;
    let request_content = fs::read_to_string(&request_path)
        .with_context(|| format!("failed to read remote request {request_path}"))?;
    let request: remote::RemoteFactorRequest = serde_json::from_str(&request_content)
        .with_context(|| format!("failed to parse remote request {request_path}"))?;
    if let Some(vault_generation) = vault_generation {
        let request_generation = request
            .context
            .get("generation")
            .context("remote factor request is missing generation context")?
            .parse::<u64>()
            .context("remote factor request generation context must be an unsigned integer")?;
        if request_generation != vault_generation {
            anyhow::bail!(
                "remote factor request generation {request_generation} does not match vault generation {vault_generation}"
            );
        }
    }
    let remote_metadata = metadata
        .remote_factors
        .iter()
        .find(|remote| remote.id == *metadata_id)
        .with_context(|| format!("remote factor metadata '{metadata_id}' is not configured"))?
        .clone();
    let backend = remote::CommandRemoteFactorBackend::from_metadata(remote_metadata)?;
    let factor_key = backend.unwrap_payload_key(&request, &wrapped_key)?;
    let factor_key: [u8; DATA_KEY_LEN] = factor_key.try_into().map_err(|value: Vec<u8>| {
        anyhow!(
            "remote factor key is {} bytes, expected {DATA_KEY_LEN}",
            value.len()
        )
    })?;
    Ok(Zeroizing::new(factor_key))
}

#[cfg(not(feature = "remote-factor"))]
fn remote_factor_key(
    _metadata: &VaultPolicyMetadataV2,
    _factor: &sshenv_vault_models::UnlockFactorV2,
    _vault_generation: Option<u64>,
) -> Result<Zeroizing<[u8; DATA_KEY_LEN]>> {
    Err(anyhow!(
        "vault requires a remote/KMS factor, but this sshenv build was compiled without remote-factor support"
    ))
}

#[cfg(feature = "passphrase-factor")]
fn metadata_has_passphrase_factor(metadata: Option<&VaultPolicyMetadataV2>) -> bool {
    metadata
        .into_iter()
        .flat_map(|metadata| &metadata.policies)
        .flat_map(|policy| &policy.factors)
        .any(passphrase::is_passphrase_factor)
}

#[cfg(feature = "device-seal")]
fn metadata_has_device_seal_factor(metadata: Option<&VaultPolicyMetadataV2>) -> bool {
    metadata
        .into_iter()
        .flat_map(|metadata| &metadata.policies)
        .flat_map(|policy| &policy.factors)
        .any(device::is_device_seal_factor)
}

#[cfg(feature = "passphrase-factor")]
fn ensure_v2_for_passphrase(version: u8) -> Result<()> {
    if version == VERSION_V2 {
        Ok(())
    } else {
        Err(anyhow!(
            "passphrase factors require v2; run `sshenv migrate-vault --to v2` first"
        ))
    }
}

#[cfg(feature = "device-seal")]
fn ensure_v2_for_device_seal(version: u8) -> Result<()> {
    if version == VERSION_V2 {
        Ok(())
    } else {
        Err(anyhow!(
            "device-seal factors require v2; run `sshenv migrate-vault --to v2` first"
        ))
    }
}

fn payload_aad_for_version(version: u8) -> Result<&'static [u8]> {
    match version {
        VERSION => Ok(PAYLOAD_AAD),
        VERSION_V2 => Ok(V2_PAYLOAD_AAD),
        _ => Err(VaultModelsError::UnsupportedVersion(version).into()),
    }
}

fn policy_metadata_from_recipients(recipients: &[RecipientEntry]) -> VaultPolicyMetadataV2 {
    VaultPolicyMetadataV2 {
        generation: 0,
        profile_keys_enabled: false,
        policies: Vec::new(),
        recipients: recipients
            .iter()
            .map(|recipient| RecipientMetadataV2 {
                fingerprint: recipient.fingerprint.clone(),
                public_descriptor: recipient.public_key_line.clone(),
                kind: recipient::recipient_descriptor_kind(&recipient.public_key_line),
            })
            .collect(),
        recovery_share_sets: Vec::new(),
        remote_factors: Vec::new(),
    }
}

fn format_fingerprint_list(values: &[&String]) -> String {
    if values.is_empty() {
        "(none)".to_string()
    } else {
        values
            .iter()
            .map(|value| value.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

pub fn atomic_write(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    atomic_write_with_overwrite(path, bytes, mode, true)
}

fn atomic_write_with_overwrite(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    overwrite: bool,
) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("vault path has no parent directory: {}", path.display()))?;

    if !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create parent directory {}", parent.display()))?;
    }

    let parent_for_tempfile = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };

    let mut tmp = tempfile::NamedTempFile::new_in(parent_for_tempfile).with_context(|| {
        format!(
            "failed to create temp file in {}",
            parent_for_tempfile.display()
        )
    })?;
    tmp.write_all(bytes)
        .with_context(|| format!("failed to write temp vault file {}", tmp.path().display()))?;
    tmp.as_file_mut().sync_all().ok();

    set_permissions_mode_on_file(tmp.as_file(), mode)
        .with_context(|| format!("failed to set mode {mode:o} on {}", tmp.path().display()))?;

    if overwrite {
        tmp.persist(path)
    } else {
        tmp.persist_noclobber(path)
    }
    .with_context(|| format!("failed to persist vault at {}", path.display()))?;
    restrict_private_file_permissions(path, mode)
        .with_context(|| format!("failed to restrict permissions on {}", path.display()))?;
    Ok(())
}

/// Apply platform-appropriate private-file permissions for files that would
/// be `0600` on Unix. Public/non-secret modes are intentionally left alone.
pub fn restrict_private_file_permissions(path: &Path, mode: u32) -> Result<()> {
    if mode.trailing_zeros() >= 6 {
        restrict_current_user_file(path)?;
    }
    Ok(())
}

#[cfg(unix)]
fn set_permissions_mode_on_file(file: &fs::File, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let perms = fs::Permissions::from_mode(mode);
    file.set_permissions(perms).context("failed to chmod")?;
    Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::missing_const_for_fn, clippy::unnecessary_wraps)]
fn set_permissions_mode_on_file(_file: &fs::File, _mode: u32) -> Result<()> {
    Ok(())
}

#[cfg(windows)]
fn restrict_current_user_file(path: &Path) -> Result<()> {
    use std::ffi::OsStr;
    use std::mem::MaybeUninit;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null_mut;

    use windows_sys::Win32::Security::Authorization::{
        EXPLICIT_ACCESS_W, SE_FILE_OBJECT, SET_ACCESS, SetEntriesInAclW, SetNamedSecurityInfoW,
        TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetTokenInformation, NO_INHERITANCE,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, TOKEN_QUERY, TOKEN_USER,
        TokenUser,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token = null_mut();
    // SAFETY: Opens the current process token for query only.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) } == 0 {
        return Err(std::io::Error::last_os_error()).context("failed to open process token");
    }
    let token = HandleGuard(token);

    let mut needed = 0_u32;
    // SAFETY: This first call intentionally probes the required buffer length.
    unsafe {
        GetTokenInformation(token.0, TokenUser, null_mut(), 0, &raw mut needed);
    }
    if needed == 0 {
        return Err(std::io::Error::last_os_error()).context("failed to query token user length");
    }

    let buffer_len = usize::try_from(needed).context("token user buffer too large")?;
    let buffer_units = buffer_len.div_ceil(std::mem::size_of::<TOKEN_USER>());
    let mut buffer = vec![MaybeUninit::<TOKEN_USER>::uninit(); buffer_units];
    // SAFETY: `buffer` is writable and sized according to the previous query.
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            needed,
            &raw mut needed,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error()).context("failed to query token user");
    }

    // SAFETY: The buffer was populated as a TOKEN_USER by GetTokenInformation.
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    let user_sid = user.User.Sid;

    let trustee = TRUSTEE_W {
        pMultipleTrustee: null_mut(),
        MultipleTrusteeOperation: 0,
        TrusteeForm: TRUSTEE_IS_SID,
        TrusteeType: TRUSTEE_IS_USER,
        ptstrName: user_sid.cast(),
    };
    let access = EXPLICIT_ACCESS_W {
        grfAccessPermissions: 0x001F_01FF, // FILE_ALL_ACCESS
        grfAccessMode: SET_ACCESS,
        grfInheritance: NO_INHERITANCE,
        Trustee: trustee,
    };
    let mut acl: *mut ACL = null_mut();
    // SAFETY: Creates a new ACL for the single current-user ACE.
    let rc = unsafe { SetEntriesInAclW(1, &raw const access, null_mut(), &raw mut acl) };
    if rc != 0 {
        return Err(std::io::Error::from_raw_os_error(
            i32::try_from(rc).unwrap_or(i32::MAX),
        ))
        .context("failed to build private file ACL");
    }
    let acl = LocalAllocGuard(acl.cast());

    let wide_path: Vec<u16> = OsStr::new(path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `wide_path` is NUL-terminated, `user_sid` and ACL are valid for this call.
    let rc = unsafe {
        SetNamedSecurityInfoW(
            wide_path.as_ptr().cast_mut(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION,
            user_sid,
            null_mut(),
            acl.0.cast(),
            null_mut(),
        )
    };
    if rc != 0 {
        return Err(std::io::Error::from_raw_os_error(
            i32::try_from(rc).unwrap_or(i32::MAX),
        ))
        .context("failed to set private file ACL");
    }
    Ok(())
}

#[cfg(windows)]
struct HandleGuard(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for HandleGuard {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

#[cfg(windows)]
struct LocalAllocGuard(windows_sys::Win32::Foundation::HLOCAL);

#[cfg(windows)]
impl Drop for LocalAllocGuard {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::LocalFree(self.0);
        }
    }
}

#[cfg(not(windows))]
#[allow(clippy::missing_const_for_fn, clippy::unnecessary_wraps)]
fn restrict_current_user_file(_path: &Path) -> Result<()> {
    Ok(())
}

/// Resolve the default vault file path, respecting `$SSHENV_VAULT` and the
/// user's home directory.
#[must_use]
pub fn default_vault_path() -> PathBuf {
    if let Ok(p) = std::env::var("SSHENV_VAULT") {
        return PathBuf::from(p);
    }
    switchy_fs::directories::home_dir().map_or_else(
        || PathBuf::from(".sshenv/vault"),
        |h| h.join(".sshenv").join("vault"),
    )
}

#[cfg(all(test, feature = "simulator"))]
mod simulator_tests;

#[cfg(all(test, not(feature = "simulator")))]
mod tests {
    use super::*;
    use sshenv_vault_models::MAGIC;

    fn ed25519() -> ssh_key::PrivateKey {
        ssh_key::PrivateKey::random(&mut ssh_key::rand_core::OsRng, ssh_key::Algorithm::Ed25519)
            .unwrap()
    }

    #[test]
    fn an_encrypted_vault_reopens_without_storage() {
        let private = ed25519();
        let (mut vault, data_key) =
            Vault::create(&private.public_key().to_openssh().unwrap()).unwrap();
        vault
            .profiles
            .set("app", "TOKEN", "secret-value".to_owned());

        let bytes = vault.encrypt(&data_key).unwrap();

        let identity = private.to_openssh(ssh_key::LineEnding::LF).unwrap();
        let (opened, _) = Vault::unlock_with_identity_strings(
            Vault::decode_ciphertext(&bytes).unwrap(),
            &[identity.as_str()],
            None,
        )
        .unwrap();
        assert_eq!(
            opened
                .profiles
                .get("app")
                .and_then(|vars| vars.get("TOKEN")),
            Some(&"secret-value".to_owned())
        );
    }

    #[test]
    fn encrypting_leaves_saving_to_the_vault_file_alone() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("vault");
        let private = ed25519();
        let (mut vault, data_key) =
            Vault::create(&private.public_key().to_openssh().unwrap()).unwrap();
        vault.save(&path, &data_key).unwrap();

        vault.profiles.set("app", "TOKEN", "value".to_owned());
        vault.encrypt(&data_key).unwrap();

        // Still the file's snapshot: saving doesn't see a conflict
        vault.save(&path, &data_key).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_writer_lock_is_removed_once_released() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("vault");
        let lock_path = temp.path().join("vault.lock");
        let private = ed25519();
        let (vault, data_key) = Vault::create(&private.public_key().to_openssh().unwrap()).unwrap();

        vault.save(&path, &data_key).unwrap();
        assert!(!lock_path.exists());

        let writer = VaultWriter::acquire(&path).unwrap();
        assert!(lock_path.exists());
        drop(writer);
        assert!(!lock_path.exists());
    }

    #[test]
    fn writers_stay_exclusive_while_lock_files_come_and_go() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let temp = tempfile::tempdir().unwrap();
        let path = Arc::new(temp.path().join("vault"));
        let active = Arc::new(AtomicUsize::new(0));
        let overlaps = Arc::new(AtomicUsize::new(0));

        let threads: Vec<_> = (0..8)
            .map(|_| {
                let path = Arc::clone(&path);
                let active = Arc::clone(&active);
                let overlaps = Arc::clone(&overlaps);
                std::thread::spawn(move || {
                    for _ in 0..25 {
                        let writer = VaultWriter::acquire(&path).unwrap();
                        if active.fetch_add(1, Ordering::SeqCst) != 0 {
                            overlaps.fetch_add(1, Ordering::SeqCst);
                        }
                        std::thread::yield_now();
                        active.fetch_sub(1, Ordering::SeqCst);
                        drop(writer);
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }

        assert_eq!(overlaps.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn insert_if_absent_preserves_existing_value() {
        let temp = tempfile::tempdir().unwrap();
        let private = ssh_key::PrivateKey::random(
            &mut ssh_key::rand_core::OsRng,
            ssh_key::Algorithm::Ed25519,
        )
        .unwrap();
        let private_path = temp.path().join("identity");
        std::fs::write(
            &private_path,
            private
                .to_openssh(ssh_key::LineEnding::LF)
                .unwrap()
                .as_bytes(),
        )
        .unwrap();
        let store = SshenvStore::new(
            SshenvStoreConfig::new(temp.path().join("vault"))
                .with_private_key_paths(vec![private_path]),
        );
        store
            .init(&private.public_key().to_openssh().unwrap())
            .unwrap();
        store
            .insert_secret_if_absent("test", "KEY", Zeroizing::new("first".to_owned()))
            .unwrap();
        assert!(
            store
                .insert_secret_if_absent("test", "KEY", Zeroizing::new("second".to_owned()))
                .is_err()
        );
        assert_eq!(
            store.get_secret("test", "KEY").unwrap().unwrap().as_str(),
            "first"
        );
    }

    #[cfg(feature = "device-seal")]
    #[test]
    fn selected_device_factor_survives_encrypted_profile_round_trip() {
        let (public, _) = generate_keypair();
        let (mut vault, key) = Vault::create(&public).unwrap();
        vault.migrate_to_v2(&[public]).unwrap();
        vault.enable_profile_keys().unwrap();
        vault.profiles.set("test", "KEY", "value".into());
        let factor = UnlockFactorV2 {
            id: "controlled-device".into(),
            kind: UnlockFactorKindV2::DeviceSeal,
            recipient_fingerprint: None,
            params: BTreeMap::new(),
        };
        let mut created = 0;
        vault
            .require_profile_device_seal_with("test", || {
                created += 1;
                Ok((factor.clone(), Zeroizing::new([9; DATA_KEY_LEN])))
            })
            .unwrap();
        assert_eq!(created, 1);
        let before = vault.policy_metadata.clone();
        assert!(
            vault
                .enable_device_seal_factor_with(|| Err(anyhow!("unavailable")))
                .is_err()
        );
        assert_eq!(vault.policy_metadata, before);
        vault
            .enable_device_seal_factor_with(|| {
                Ok((factor.clone(), Zeroizing::new([9; DATA_KEY_LEN])))
            })
            .unwrap();
        assert!(
            vault
                .enable_device_seal_factor_with(|| panic!("duplicate must not acquire custody"))
                .is_err()
        );
        let mut bytes = Vec::new();
        vault
            .save_with_effects(
                &key,
                || Ok(DataKey::new([7; DATA_KEY_LEN])),
                |value, _| {
                    bytes = value.to_vec();
                    Ok(())
                },
            )
            .unwrap();
        let (mut metadata_only, _) = Vault::unlock_metadata_with_data_key_and_device_factor(
            Vault::decode_ciphertext(&bytes).unwrap(),
            DataKey::new(*key),
            None,
            |metadata| {
                assert_eq!(metadata, &factor);
                Ok(Zeroizing::new([9; DATA_KEY_LEN]))
            },
        )
        .unwrap();
        assert!(metadata_only.profiles.get("test").is_none());
        assert!(
            metadata_only
                .unlock_profile_with_device_factor("test", &key, None, |_| Err(anyhow!(
                    "custody unavailable"
                )))
                .is_err()
        );
        assert!(metadata_only.profiles.get("test").is_none());
        metadata_only
            .unlock_profile_with_device_factor("test", &key, None, |metadata| {
                assert_eq!(metadata, &factor);
                Ok(Zeroizing::new([9; DATA_KEY_LEN]))
            })
            .unwrap();
        assert_eq!(metadata_only.profiles.get("test").unwrap()["KEY"], "value");
        for fail in [true, false] {
            let mut derived = 0;
            let opened = Vault::unlock_with_data_key_and_device_factor(
                Vault::decode_ciphertext(&bytes).unwrap(),
                DataKey::new(*key),
                None,
                |metadata| {
                    derived += 1;
                    assert_eq!(metadata, &factor);
                    if fail {
                        return Err(anyhow!("selected custody unavailable"));
                    }
                    Ok(Zeroizing::new([9; DATA_KEY_LEN]))
                },
            );
            assert_eq!(derived, if fail { 1 } else { 2 });
            if fail {
                assert!(opened.is_err());
            } else {
                let (opened, _) = opened.unwrap();
                assert_eq!(opened.profiles.get("test").unwrap()["KEY"], "value");
            }
        }
        assert!(
            Vault::unlock_with_data_key_and_device_factor(
                Vault::decode_ciphertext(&bytes).unwrap(),
                DataKey::new(*key),
                None,
                |_| Ok(Zeroizing::new([8; DATA_KEY_LEN])),
            )
            .is_err()
        );
    }

    #[test]
    fn controlled_save_repeats_ciphertext_and_preserves_digest_on_failure() {
        let (public, identity) = generate_keypair();
        let (mut vault, key) = Vault::create(&public).unwrap();
        vault.migrate_to_v2(&[public]).unwrap();
        vault.enable_profile_keys().unwrap();
        vault.profiles.set("test", "KEY", "value".into());
        let mut first = Vec::new();
        let mut generated = 0;
        vault
            .save_with_effects(
                &key,
                || {
                    generated += 1;
                    Ok(DataKey::new([7; DATA_KEY_LEN]))
                },
                |bytes, expected| {
                    assert!(expected.is_none());
                    first = bytes.to_vec();
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(generated, 1);
        let digest = vault_digest(&first);
        let failure = vault.save_with_effects(
            &key,
            || Ok(DataKey::new([7; DATA_KEY_LEN])),
            |bytes, expected| {
                assert_eq!(expected, Some(digest));
                assert_eq!(bytes, first);
                Err(VaultWriteConflict.into())
            },
        );
        assert!(failure.is_err());
        assert_eq!(vault.source_digest.get(), Some(digest));
        let (mut opened, _) =
            Vault::unlock(Vault::decode_ciphertext(&first).unwrap(), &[identity]).unwrap();
        opened
            .save_with_effects(
                &key,
                || panic!("unchanged entries reuse their key"),
                |bytes, expected| {
                    assert_eq!(expected, Some(digest));
                    assert_eq!(bytes, first);
                    Ok(())
                },
            )
            .unwrap();
        opened.rotate_profile_key("test").unwrap();
        assert!(
            opened
                .save_with_effects(
                    &key,
                    || Err(anyhow!("entropy unavailable")),
                    |_, _| { panic!("entropy failure must precede commit") }
                )
                .is_err()
        );
        assert_eq!(opened.source_digest.get(), Some(digest));
        opened
            .save_with_effects(
                &key,
                || Ok(DataKey::new([8; DATA_KEY_LEN])),
                |bytes, expected| {
                    assert_eq!(expected, Some(digest));
                    assert_ne!(bytes, first);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(
            opened
                .profiles
                .get("test")
                .and_then(|values| values.get("KEY"))
                .map(String::as_str),
            Some("value")
        );
    }

    #[test]
    fn simultaneous_snapshots_have_only_one_successful_save() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("vault");
        let (public, identity) = generate_keypair();
        let (vault, key) = Vault::create(&public).unwrap();
        vault.save(&path, &key).unwrap();
        let identities = vec![identity];
        let first = Vault::unlock(Vault::load_ciphertext(&path).unwrap(), &identities).unwrap();
        let second = Vault::unlock(Vault::load_ciphertext(&path).unwrap(), &identities).unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let handles = [first, second]
            .into_iter()
            .enumerate()
            .map(|(index, (mut vault, key))| {
                let path = path.clone();
                let barrier = barrier.clone();
                let key = Zeroizing::new(*key);
                std::thread::spawn(move || {
                    vault.profiles.set("test", "KEY", index.to_string());
                    barrier.wait();
                    vault.save(&path, &key).is_ok()
                })
            })
            .collect::<Vec<_>>();
        assert_eq!(
            handles.len(),
            2,
            "both competing writers must start before either is joined"
        );
        let successes = handles
            .into_iter()
            .map(|handle| usize::from(handle.join().unwrap()))
            .sum::<usize>();
        assert_eq!(successes, 1);
    }

    #[test]
    fn stale_writer_cannot_overwrite_newer_credentials() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("vault");
        let (public, identity) = generate_keypair();
        let (original, key) = Vault::create(&public).unwrap();
        original.save(&path, &key).unwrap();
        let identities = vec![identity];
        let (mut first, first_key) =
            Vault::unlock(Vault::load_ciphertext(&path).unwrap(), &identities).unwrap();
        let (mut stale, stale_key) =
            Vault::unlock(Vault::load_ciphertext(&path).unwrap(), &identities).unwrap();
        first.profiles.set("test", "KEY", "first".to_owned());
        first.save(&path, &first_key).unwrap();
        stale.profiles.set("test", "KEY", "stale".to_owned());
        let error = stale.save(&path, &stale_key).unwrap_err();
        assert!(error.downcast_ref::<VaultWriteConflict>().is_some());
        let (current, _) =
            Vault::unlock(Vault::load_ciphertext(&path).unwrap(), &identities).unwrap();
        assert_eq!(current.profiles.profiles["test"]["KEY"], "first");
        // A successfully saved instance can be saved again, but cannot recreate
        // a file deleted by another actor without explicit reload/recreation.
        first.save(&path, &first_key).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(first.save(&path, &first_key).is_err());
    }

    #[test]
    fn retained_writer_publishes_without_relocking_and_rejects_stale_data() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("vault");
        let (public, identity) = generate_keypair();
        let (original, key) = Vault::create(&public).unwrap();
        original.save(&path, &key).unwrap();
        let identities = vec![identity];
        let (mut stale, stale_key) =
            Vault::unlock(Vault::load_ciphertext(&path).unwrap(), &identities).unwrap();
        let owner = VaultWriter::acquire(&path).unwrap();
        let (mut current, current_key) =
            Vault::unlock(owner.load_ciphertext().unwrap(), &identities).unwrap();
        current.profiles.set("test", "KEY", "current".to_owned());
        owner.save(&current, &current_key).unwrap();
        owner.save(&current, &current_key).unwrap();
        stale.profiles.set("test", "KEY", "stale".to_owned());
        assert!(
            owner
                .save(&stale, &stale_key)
                .unwrap_err()
                .downcast_ref::<VaultWriteConflict>()
                .is_some()
        );
        let (saved, _) = Vault::unlock(owner.load_ciphertext().unwrap(), &identities).unwrap();
        assert_eq!(saved.profiles.profiles["test"]["KEY"], "current");
    }

    #[test]
    fn save_as_new_preserves_source_and_tracks_destination() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("vault");
        let destination = temp.path().join("recovered-vault");
        let (public, identity) = generate_keypair();
        let (original, key) = Vault::create(&public).unwrap();
        original.save(&source, &key).unwrap();
        let source_bytes = fs::read(&source).unwrap();
        let identities = vec![identity];
        let (mut recovered, key) =
            Vault::unlock(Vault::load_ciphertext(&source).unwrap(), &identities).unwrap();
        recovered
            .profiles
            .set("test", "KEY", "recovered".to_owned());
        assert!(recovered.save(&destination, &key).is_err());
        recovered.save_as_new(&destination, &key).unwrap();
        assert_eq!(fs::read(&source).unwrap(), source_bytes);
        let (loaded, _) =
            Vault::unlock(Vault::load_ciphertext(&destination).unwrap(), &identities).unwrap();
        assert_eq!(loaded.profiles.profiles["test"]["KEY"], "recovered");
        recovered.save(&destination, &key).unwrap();
        let destination_bytes = fs::read(&destination).unwrap();
        assert!(recovered.save_as_new(&destination, &key).is_err());
        assert_eq!(fs::read(&destination).unwrap(), destination_bytes);
        // A failed save-as-new must not reset ordinary conflict detection.
        recovered.save(&destination, &key).unwrap();
        assert!(recovered.save(&source, &key).is_err());
        assert_eq!(fs::read(&source).unwrap(), source_bytes);
    }

    #[test]
    fn save_as_new_refuses_existing_unrelated_file() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("existing");
        fs::write(&path, b"not a vault").unwrap();
        let (public, _) = generate_keypair();
        let (vault, key) = Vault::create(&public).unwrap();
        assert!(vault.save_as_new(&path, &key).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"not a vault");
    }

    /// Generate a fresh `ssh-ed25519` keypair on demand, returning
    /// `(openssh_pubkey_line, age_identity)`.
    fn generate_keypair() -> (String, Box<dyn age::Identity>) {
        use ssh_key::rand_core::OsRng;
        use ssh_key::{Algorithm, PrivateKey};
        let priv_key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).expect("gen key");
        let pub_key_line = priv_key
            .public_key()
            .to_openssh()
            .expect("serialize pubkey");
        let privkey_pem = priv_key
            .to_openssh(ssh_key::LineEnding::LF)
            .expect("serialize privkey")
            .to_string();
        let id = age::ssh::Identity::from_buffer(std::io::Cursor::new(privkey_pem), None)
            .expect("parse age identity");
        (pub_key_line, Box::new(id))
    }

    fn test_vault_with_profile_key_mode() -> Vault {
        let (pubkey, _identity) = generate_keypair();
        let (mut vault, _key) = Vault::create(&pubkey).expect("create vault");
        vault.profiles.set("p", "K", "v".to_string());
        vault
            .migrate_to_v2(std::slice::from_ref(&pubkey))
            .expect("migrate");
        vault.enable_profile_keys().expect("enable profile keys");
        vault.profiles.profile_entries.insert(
            "p".to_string(),
            ProfileEntry {
                wrapped_key: vec![1],
                ciphertext: vec![2],
            },
        );
        vault
    }

    #[test]
    fn create_save_load_unlock_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault_path = dir.path().join("vault");

        let (pubkey, identity) = generate_keypair();

        let (mut v, key) = Vault::create(&pubkey).expect("create vault");
        v.profiles.set("p", "K", "value".into());
        v.save(&vault_path, &key).expect("save vault");

        let ct = Vault::load_ciphertext(&vault_path).expect("load ciphertext");
        let identities: Vec<Box<dyn age::Identity>> = vec![identity];
        let (unlocked, _key) = Vault::unlock(ct, &identities).expect("unlock");
        assert_eq!(
            unlocked.profiles.get("p").unwrap().get("K").unwrap(),
            "value"
        );
    }

    #[cfg(not(feature = "simulator"))]
    #[test]
    fn native_age_vault_round_trip_preserves_versions_and_metadata() {
        use age::secrecy::ExposeSecret as _;
        let identity = age::x25519::Identity::generate();
        let public = identity.to_public().to_string();
        let secret = identity.to_string();
        let directory = tempfile::tempdir().unwrap();
        for version in [VERSION, VERSION_V2] {
            let path = directory.path().join(format!("vault-{version}"));
            let (mut vault, key) = Vault::create(&public).unwrap();
            vault
                .profiles
                .set("subscription", "TOKEN", "test-value".into());
            if version == VERSION_V2 {
                vault.migrate_to_v2(std::slice::from_ref(&public)).unwrap();
                assert_eq!(
                    vault.policy_metadata.as_ref().unwrap().recipients[0].kind,
                    UnlockFactorKindV2::AgeRecipient
                );
            }
            vault.save(&path, &key).unwrap();
            let ciphertext = Vault::load_ciphertext(&path).unwrap();
            assert_eq!(ciphertext.header.version, version);
            let recovered = recipient::unwrap_data_key_with_strings(
                &ciphertext.recipients,
                &[secret.expose_secret()],
            )
            .unwrap();
            let (unlocked, _) =
                Vault::unlock_with_data_key_and_passphrase(ciphertext, recovered, None).unwrap();
            assert_eq!(
                unlocked
                    .profiles
                    .get("subscription")
                    .unwrap()
                    .get("TOKEN")
                    .unwrap(),
                "test-value"
            );
        }
    }

    #[test]
    fn unlock_with_recovered_data_key_roundtrips() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault_path = dir.path().join("vault");

        let (pubkey, _identity) = generate_keypair();
        let (mut v, key) = Vault::create(&pubkey).expect("create vault");
        v.profiles.set("p", "K", "recovered".into());
        v.save(&vault_path, &key).expect("save vault");

        let ct = Vault::load_ciphertext(&vault_path).expect("load ciphertext");
        let (unlocked, _key) = Vault::unlock_with_data_key_and_passphrase(ct, key, None)
            .expect("unlock with data key");
        assert_eq!(
            unlocked.profiles.get("p").unwrap().get("K").unwrap(),
            "recovered"
        );
    }

    #[test]
    fn duplicate_recipient_rejected() {
        let (pubkey, _id) = generate_keypair();
        let (mut v, key) = Vault::create(&pubkey).expect("create vault");
        let err = v
            .add_recipient(&pubkey, &key)
            .expect_err("should be duplicate");
        assert!(err.to_string().contains("duplicate"), "got: {err}");
    }

    #[test]
    fn profile_policy_validator_warns_when_portable_preset_lacks_profile_passphrase_binding() {
        let mut vault = test_vault_with_profile_key_mode();
        vault
            .profiles
            .set_profile_policy(
                "p",
                ProfilePolicy {
                    preset: ProfilePolicyPreset::Portable,
                    required_factors: Vec::new(),
                    factor_metadata: Vec::new(),
                },
            )
            .expect("set policy");

        let validation = vault.validate_profile_policy("p");

        assert_eq!(validation.error_count(), 0);
        assert!(validation.findings.iter().any(|finding| {
            finding.code == ProfilePolicyFindingCode::MissingPresetBinding
                && finding.requirement == Some(ProfileFactorRequirement::Passphrase)
        }));
    }

    #[test]
    fn profile_policy_validator_warns_when_team_preset_lacks_recovery_metadata() {
        let mut vault = test_vault_with_profile_key_mode();
        vault
            .profiles
            .set_profile_policy(
                "p",
                ProfilePolicy {
                    preset: ProfilePolicyPreset::Team,
                    required_factors: Vec::new(),
                    factor_metadata: Vec::new(),
                },
            )
            .expect("set policy");

        let validation = vault.validate_profile_policy("p");

        assert_eq!(validation.error_count(), 0);
        assert!(validation.findings.iter().any(|finding| {
            finding.code == ProfilePolicyFindingCode::TeamRequiresRecoveryMetadata
                && finding.factor == Some(UnlockFactorKindV2::RecoveryShare)
        }));
    }

    #[test]
    fn profile_policy_validator_accepts_team_preset_with_recovery_metadata() {
        let mut vault = test_vault_with_profile_key_mode();
        vault
            .policy_metadata
            .as_mut()
            .expect("metadata")
            .recovery_share_sets
            .push(sshenv_vault_models::RecoveryShareSetMetadataV2 {
                id: "team".to_string(),
                label: None,
                threshold: 1,
                shares: vec![sshenv_vault_models::RecoveryShareMetadataV2 {
                    id: "alice".to_string(),
                    label: None,
                    holder: Some("Alice".to_string()),
                    public_identifier: None,
                }],
                shamir: None,
            });
        vault
            .profiles
            .set_profile_policy(
                "p",
                ProfilePolicy {
                    preset: ProfilePolicyPreset::Team,
                    required_factors: Vec::new(),
                    factor_metadata: Vec::new(),
                },
            )
            .expect("set policy");

        let validation = vault.validate_profile_policy("p");

        assert_eq!(validation.error_count(), 0, "{:?}", validation.findings);
        assert!(!validation.findings.iter().any(|finding| {
            finding.code == ProfilePolicyFindingCode::TeamRequiresRecoveryMetadata
        }));
    }

    #[test]
    fn profile_policy_validator_warns_when_required_factor_is_unsatisfied() {
        let mut vault = test_vault_with_profile_key_mode();
        vault
            .profiles
            .set_profile_policy(
                "p",
                ProfilePolicy {
                    preset: ProfilePolicyPreset::Standard,
                    required_factors: vec![ProfileFactorRequirement::DeviceSeal],
                    factor_metadata: Vec::new(),
                },
            )
            .expect("set policy");

        let validation = vault.validate_profile_policy("p");

        assert_eq!(validation.error_count(), 0);
        assert!(validation.findings.iter().any(|finding| {
            finding.code == ProfilePolicyFindingCode::UnsatisfiedRequirement
                && finding.requirement == Some(ProfileFactorRequirement::DeviceSeal)
        }));
    }

    #[cfg(feature = "passphrase-factor")]
    #[test]
    fn profile_policy_validator_accepts_enforced_portable_passphrase_policy() {
        let mut vault = test_vault_with_profile_key_mode();
        vault
            .require_profile_passphrase("p", "test-passphrase")
            .expect("require passphrase");
        let mut policy = vault.profiles.profile_policy("p").cloned().expect("policy");
        policy.preset = ProfilePolicyPreset::Portable;
        vault
            .profiles
            .set_profile_policy("p", policy)
            .expect("set policy");

        let validation = vault.validate_profile_policy("p");

        assert_eq!(validation.error_count(), 0, "{:?}", validation.findings);
        assert_eq!(validation.warning_count(), 0, "{:?}", validation.findings);
    }

    #[test]
    fn profile_policy_validator_errors_on_unsupported_profile_factor_metadata() {
        let mut vault = test_vault_with_profile_key_mode();
        vault
            .profiles
            .set_profile_policy(
                "p",
                ProfilePolicy {
                    preset: ProfilePolicyPreset::Standard,
                    required_factors: Vec::new(),
                    factor_metadata: vec![sshenv_vault_models::UnlockFactorV2 {
                        id: "hardware:test".to_string(),
                        kind: UnlockFactorKindV2::HardwareRecipient,
                        recipient_fingerprint: None,
                        params: BTreeMap::new(),
                    }],
                },
            )
            .expect("set policy");

        let validation = vault.validate_profile_policy("p");

        assert!(validation.findings.iter().any(|finding| {
            finding.code == ProfilePolicyFindingCode::UnsupportedFactorMetadata
                && finding.factor == Some(UnlockFactorKindV2::HardwareRecipient)
        }));
    }

    #[test]
    fn profile_policy_check_aggregates_all_profiles() {
        let mut vault = test_vault_with_profile_key_mode();
        vault
            .profiles
            .set_profile_policy(
                "p",
                ProfilePolicy {
                    preset: ProfilePolicyPreset::Portable,
                    required_factors: Vec::new(),
                    factor_metadata: Vec::new(),
                },
            )
            .expect("set policy");

        let check = vault.validate_profile_policies();

        assert_eq!(check.profiles_checked, 1);
        assert_eq!(check.warnings, 1);
        assert_eq!(check.errors, 0);
        assert!(check.profiles.contains_key("p"));
    }

    #[test]
    fn profile_policy_repair_plan_base_applies_non_secret_actions() {
        let mut vault = test_vault_with_profile_key_mode();
        vault.profiles.profile_entries.remove("p");
        vault
            .profiles
            .set_profile_policy(
                "p",
                ProfilePolicy {
                    preset: ProfilePolicyPreset::Standard,
                    required_factors: Vec::new(),
                    factor_metadata: Vec::new(),
                },
            )
            .expect("set policy");

        let validation = vault.validate_profile_policy("p");
        let plan = vault.plan_profile_policy_repair("p", Some(&validation));
        let result = vault
            .apply_profile_policy_repair_plan_base("p", &plan)
            .expect("apply base repair");

        assert!(result.changed);
        assert!(
            result
                .applied_actions
                .contains(&ProfilePolicyRepairAction::RegenerateProfileEntry),
            "{:?}",
            result.applied_actions
        );
        assert!(
            result
                .applied_actions
                .contains(&ProfilePolicyRepairAction::RotateProfileKey),
            "{:?}",
            result.applied_actions
        );
        assert!(
            result.remaining_actions.is_empty(),
            "{:?}",
            result.remaining_actions
        );
    }

    #[test]
    fn profile_policy_repair_plan_uses_structured_findings() {
        let mut vault = test_vault_with_profile_key_mode();
        vault
            .profiles
            .set_profile_policy(
                "p",
                ProfilePolicy {
                    preset: ProfilePolicyPreset::Portable,
                    required_factors: Vec::new(),
                    factor_metadata: Vec::new(),
                },
            )
            .expect("set policy");

        let validation = vault.validate_profile_policy("p");
        let plan = vault.plan_profile_policy_repair("p", Some(&validation));

        assert_eq!(plan.findings, validation.findings);
        if cfg!(feature = "passphrase-factor") {
            assert!(plan.repairable, "{:?}", plan.unrepairable);
            assert!(
                plan.actions
                    .contains(&ProfilePolicyRepairAction::BindPassphrase),
                "{:?}",
                plan.actions
            );
            assert!(
                plan.actions
                    .contains(&ProfilePolicyRepairAction::RotateProfileKey),
                "{:?}",
                plan.actions
            );
        } else {
            assert!(!plan.repairable, "{:?}", plan.actions);
            assert!(
                !plan
                    .actions
                    .contains(&ProfilePolicyRepairAction::BindPassphrase),
                "{:?}",
                plan.actions
            );
            assert!(
                plan.unrepairable.iter().any(|reason| reason
                    == "passphrase binding requires a build with passphrase-factor support"),
                "{:?}",
                plan.unrepairable
            );
        }
    }

    #[test]
    fn vault_file_has_magic() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault");
        let (pubkey, _id) = generate_keypair();
        let (v, key) = Vault::create(&pubkey).expect("create");
        v.save(&path, &key).expect("save");
        let bytes = fs::read(&path).expect("read");
        assert_eq!(&bytes[..4], &MAGIC);
    }

    #[test]
    #[cfg(unix)]
    fn vault_file_is_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault");
        let (pubkey, _id) = generate_keypair();
        let (v, key) = Vault::create(&pubkey).expect("create");
        v.save(&path, &key).expect("save");
        let meta = fs::metadata(&path).expect("meta");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn migrate_to_v2_preserves_secret_access_and_public_key_metadata() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault");

        let (pubkey, identity) = generate_keypair();
        let (mut v, key) = Vault::create(&pubkey).expect("create");
        v.profiles.set("p", "K", "migrated".into());
        v.migrate_to_v2(std::slice::from_ref(&pubkey))
            .expect("migrate");
        v.save(&path, &key).expect("save v2");

        let ct = Vault::load_ciphertext(&path).expect("load v2");
        assert_eq!(ct.header.version, VERSION_V2);
        assert_eq!(ct.recipients[0].public_key_line, pubkey);
        assert!(ct.policy_metadata.is_some());

        let identities: Vec<Box<dyn age::Identity>> = vec![identity];
        let (unlocked, _) = Vault::unlock(ct, &identities).expect("unlock v2");
        assert_eq!(unlocked.header.version, VERSION_V2);
        assert_eq!(
            unlocked.profiles.get("p").unwrap().get("K").unwrap(),
            "migrated"
        );
    }

    #[test]
    fn profile_key_mode_roundtrips_and_uses_profile_entries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault");

        let (pubkey, identity) = generate_keypair();
        let (mut v, key) = Vault::create(&pubkey).expect("create");
        v.profiles.set("p", "K", "profile-keyed".into());
        v.migrate_to_v2(std::slice::from_ref(&pubkey))
            .expect("migrate");
        assert!(v.enable_profile_keys().expect("enable profile keys"));
        v.save(&path, &key).expect("save profile-keyed v2");

        let parsed = Vault::load_ciphertext(&path).expect("load ciphertext");
        assert!(
            parsed
                .policy_metadata
                .as_ref()
                .is_some_and(|metadata| metadata.profile_keys_enabled)
        );
        let payload_key = payload_key_for_data_key(key.as_slice(), &[]);
        let plaintext = decrypt_payload_with_aad(
            payload_key.as_slice(),
            &parsed.payload_ciphertext,
            V2_PAYLOAD_AAD,
        )
        .expect("decrypt outer payload");
        let encoded: ProfileMap = serde_json::from_slice(&plaintext).expect("profile map json");
        assert!(encoded.profiles.is_empty());
        assert!(encoded.profile_entries.contains_key("p"));

        let identities: Vec<Box<dyn age::Identity>> = vec![identity];
        let (unlocked, _) = Vault::unlock(parsed, &identities).expect("unlock profile-keyed");
        assert_eq!(
            unlocked.profiles.get("p").unwrap().get("K").unwrap(),
            "profile-keyed"
        );
    }

    #[test]
    fn partial_profile_unlock_save_preserves_locked_profile_entries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault");

        let (pubkey, identity) = generate_keypair();
        let (mut v, key) = Vault::create(&pubkey).expect("create");
        v.profiles.set("p1", "K", "one".into());
        v.profiles.set("p2", "K", "two".into());
        v.migrate_to_v2(std::slice::from_ref(&pubkey))
            .expect("migrate");
        v.enable_profile_keys().expect("enable profile keys");
        v.save(&path, &key).expect("save profile-keyed v2");

        let initial_entries = profile_entries_from_saved_vault(&path, key.as_slice());
        let parsed = Vault::load_ciphertext(&path).expect("load ciphertext");
        let identities: Vec<Box<dyn age::Identity>> = vec![identity];
        let (mut metadata_only, _) =
            Vault::unlock_metadata_with_passphrase(parsed, &identities, None)
                .expect("unlock metadata");
        metadata_only
            .unlock_profile_with_passphrase("p1", &key, None)
            .expect("unlock p1");
        metadata_only.rotate_profile_key("p1").expect("rotate p1");
        metadata_only
            .save(&path, &key)
            .expect("save partial unlock");

        let rotated_entries = profile_entries_from_saved_vault(&path, key.as_slice());
        assert_ne!(initial_entries.get("p1"), rotated_entries.get("p1"));
        assert_eq!(
            initial_entries.get("p2"),
            rotated_entries.get("p2"),
            "locked, unmodified profile entry should be preserved"
        );
    }

    #[test]
    fn rotate_profile_key_changes_only_target_profile_entry() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault");

        let (pubkey, identity) = generate_keypair();
        let (mut v, key) = Vault::create(&pubkey).expect("create");
        v.profiles.set("p1", "K", "one".into());
        v.profiles.set("p2", "K", "two".into());
        v.migrate_to_v2(std::slice::from_ref(&pubkey))
            .expect("migrate");
        v.enable_profile_keys().expect("enable profile keys");
        v.save(&path, &key).expect("save profile-keyed v2");

        let initial_entries = profile_entries_from_saved_vault(&path, key.as_slice());
        let parsed = Vault::load_ciphertext(&path).expect("load ciphertext");
        let identities: Vec<Box<dyn age::Identity>> = vec![identity];
        let (mut unlocked, _) = Vault::unlock(parsed, &identities).expect("unlock");
        unlocked
            .rotate_profile_key("p1")
            .expect("rotate profile key");
        unlocked.save(&path, &key).expect("save rotation");

        let rotated_entries = profile_entries_from_saved_vault(&path, key.as_slice());
        assert_ne!(
            initial_entries.get("p1"),
            rotated_entries.get("p1"),
            "target profile entry should be re-encrypted"
        );
        assert_eq!(
            initial_entries.get("p2"),
            rotated_entries.get("p2"),
            "untouched profile entry should be preserved"
        );
    }

    fn profile_entries_from_saved_vault(
        path: &Path,
        data_key: &[u8],
    ) -> BTreeMap<String, ProfileEntry> {
        let parsed = Vault::load_ciphertext(path).expect("load ciphertext");
        let payload_key = payload_key_for_data_key(data_key, &[]);
        let plaintext = decrypt_payload_with_aad(
            payload_key.as_slice(),
            &parsed.payload_ciphertext,
            V2_PAYLOAD_AAD,
        )
        .expect("decrypt outer payload");
        let encoded: ProfileMap = serde_json::from_slice(&plaintext).expect("profile map json");
        encoded.profile_entries
    }

    #[test]
    #[cfg(feature = "passphrase-factor")]
    fn profile_requirement_binds_profile_payload_to_factor() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault");

        let (pubkey, _identity) = generate_keypair();
        let (mut v, key) = Vault::create(&pubkey).expect("create");
        v.profiles.set("p", "K", "factor-bound".into());
        v.migrate_to_v2(std::slice::from_ref(&pubkey))
            .expect("migrate");
        v.enable_profile_keys().expect("enable profile keys");
        v.enable_passphrase_factor("profile passphrase")
            .expect("enable passphrase");
        v.profiles
            .set_profile_policy(
                "p",
                sshenv_vault_models::ProfilePolicy {
                    preset: sshenv_vault_models::ProfilePolicyPreset::Standard,
                    required_factors: vec![ProfileFactorRequirement::Passphrase],
                    factor_metadata: Vec::new(),
                },
            )
            .expect("set profile policy");
        v.save(&path, &key).expect("save factor-bound profile");

        let parsed = Vault::load_ciphertext(&path).expect("load ciphertext");
        let factor_keys = payload_key_factors_for_metadata_with(
            parsed.policy_metadata.as_ref(),
            Some("profile passphrase"),
            parsed.generation(),
            &mut device_seal_factor_key,
        )
        .expect("derive factors");
        let payload_key = payload_key_for_data_key(key.as_slice(), &factor_keys);
        let plaintext = decrypt_payload_with_aad(
            payload_key.as_slice(),
            &parsed.payload_ciphertext,
            V2_PAYLOAD_AAD,
        )
        .expect("decrypt outer payload");
        let encoded: ProfileMap = serde_json::from_slice(&plaintext).expect("profile map json");
        let entry = encoded.profile_entries.get("p").expect("profile entry");
        let raw_profile_key = decrypt_payload_with_aad(
            payload_key.as_slice(),
            &entry.wrapped_key,
            V2_PROFILE_KEY_AAD,
        )
        .expect("unwrap profile key");

        assert!(
            decrypt_payload_with_aad(&raw_profile_key, &entry.ciphertext, V2_PROFILE_PAYLOAD_AAD,)
                .is_err(),
            "raw profile key should not decrypt factor-bound profile payload"
        );
        let passphrase_factor = factor_keys
            .iter()
            .find(|factor| factor.kind == UnlockFactorKindV2::Passphrase)
            .expect("passphrase factor key");
        let bound_profile_key =
            bind_data_key_to_factor(&raw_profile_key, passphrase_factor.key.as_slice());
        let profile_plaintext = decrypt_payload_with_aad(
            bound_profile_key.as_slice(),
            &entry.ciphertext,
            V2_PROFILE_PAYLOAD_AAD,
        )
        .expect("decrypt bound profile payload");
        let vars: BTreeMap<String, String> =
            serde_json::from_slice(&profile_plaintext).expect("profile vars json");
        assert_eq!(vars.get("K").unwrap(), "factor-bound");
    }

    #[test]
    #[cfg(feature = "passphrase-factor")]
    fn passphrase_factor_requires_ssh_and_passphrase() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault");

        let (pubkey, identity) = generate_keypair();
        let (mut v, key) = Vault::create(&pubkey).expect("create");
        v.profiles.set("p", "K", "passphrased".into());
        v.migrate_to_v2(std::slice::from_ref(&pubkey))
            .expect("migrate");
        v.enable_passphrase_factor("correct horse battery staple")
            .expect("enable passphrase");
        v.save(&path, &key).expect("save passphrase vault");

        let ct = Vault::load_ciphertext(&path).expect("load");
        let identities: Vec<Box<dyn age::Identity>> = vec![identity];
        assert!(Vault::unlock(ct, &identities).is_err());

        let ct = Vault::load_ciphertext(&path).expect("load again");
        let (mut unlocked, data_key) =
            Vault::unlock_with_passphrase(ct, &identities, Some("correct horse battery staple"))
                .expect("unlock with passphrase");
        assert_eq!(
            unlocked.profiles.get("p").unwrap().get("K").unwrap(),
            "passphrased"
        );

        unlocked
            .change_passphrase_factor("new passphrase")
            .expect("change passphrase");
        unlocked.save(&path, &data_key).expect("save changed");
        let ct = Vault::load_ciphertext(&path).expect("load changed");
        assert!(
            Vault::unlock_with_passphrase(ct, &identities, Some("correct horse battery staple"))
                .is_err()
        );
        let ct = Vault::load_ciphertext(&path).expect("load changed again");
        let (mut unlocked, data_key) =
            Vault::unlock_with_passphrase(ct, &identities, Some("new passphrase"))
                .expect("unlock changed passphrase");

        unlocked
            .disable_passphrase_factor()
            .expect("disable passphrase");
        unlocked.save(&path, &data_key).expect("save disabled");
        let ct = Vault::load_ciphertext(&path).expect("load disabled");
        let (unlocked, _) = Vault::unlock(ct, &identities).expect("unlock without passphrase");
        assert_eq!(
            unlocked.profiles.get("p").unwrap().get("K").unwrap(),
            "passphrased"
        );
    }

    #[test]
    #[cfg(feature = "rekey")]
    fn rotate_data_key_preserves_recipient_access() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault");

        let (pubkey_a, id_a) = generate_keypair();
        let (pubkey_b, id_b) = generate_keypair();

        let (mut v, old_key) = Vault::create(&pubkey_a).expect("create");
        v.add_recipient(&pubkey_b, &old_key).expect("add B");
        v.profiles.set("p", "K", "rotated".into());

        let new_key = v.rotate_data_key(&[pubkey_a, pubkey_b]).expect("rotate");
        assert_ne!(old_key.as_slice(), new_key.as_slice());
        v.save(&path, &new_key).expect("save");

        let ct = Vault::load_ciphertext(&path).unwrap();
        let identities: Vec<Box<dyn age::Identity>> = vec![id_a, id_b];
        let (unlocked, _) = Vault::unlock(ct, &identities).expect("unlock after rotate");
        assert_eq!(
            unlocked.profiles.get("p").unwrap().get("K").unwrap(),
            "rotated"
        );
    }

    #[test]
    fn add_recipient_then_unlock_with_either_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault");

        let (pubkey_a, id_a) = generate_keypair();
        let (pubkey_b, id_b) = generate_keypair();

        let (mut v, key) = Vault::create(&pubkey_a).expect("create");
        v.add_recipient(&pubkey_b, &key).expect("add B");
        v.profiles.set("p", "K", "hello".into());
        v.save(&path, &key).expect("save");

        // Unlock with B alone.
        let ct = Vault::load_ciphertext(&path).unwrap();
        let (unlocked, _) = Vault::unlock(ct, &[id_b]).expect("unlock with B");
        assert_eq!(
            unlocked.profiles.get("p").unwrap().get("K").unwrap(),
            "hello"
        );

        // Unlock with A alone.
        let ct = Vault::load_ciphertext(&path).unwrap();
        let (unlocked, _) = Vault::unlock(ct, &[id_a]).expect("unlock with A");
        assert_eq!(
            unlocked.profiles.get("p").unwrap().get("K").unwrap(),
            "hello"
        );
    }
}
