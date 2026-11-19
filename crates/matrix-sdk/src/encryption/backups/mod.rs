// Copyright 2023 The Matrix.org Foundation C.I.C.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Room key backup support
//!
//! This module implements support for server-side key backups[[1]]. The module
//! allows you to connect to an existing backup, create or delete backups from
//! the homeserver, and download room keys from a backup.
//!
//! [1]: https://spec.matrix.org/unstable/client-server-api/#server-side-key-backups

use std::collections::{BTreeMap, BTreeSet};

use futures_core::Stream;
use futures_util::StreamExt;
#[cfg(feature = "experimental-encrypted-state-events")]
use matrix_sdk_base::crypto::types::events::room::encrypted::EncryptedEvent;
use matrix_sdk_base::crypto::{
    OlmMachine, RoomKeyImportResult,
    backups::MegolmV1BackupKey,
    store::types::BackupDecryptionKey,
    types::{RoomKeyBackupInfo, requests::KeysBackupRequest},
};
#[cfg(feature = "experimental-push-secrets")]
use ruma::events::secret::push::ToDeviceSecretPushEvent;
#[cfg(feature = "experimental-encrypted-state-events")]
use ruma::serde::JsonCastable;
use ruma::{
    OwnedRoomId, RoomId, TransactionId,
    api::{
        client::backup::{
            RoomKeyBackup, add_backup_keys, create_backup_version, get_backup_keys,
            get_backup_keys_for_room, get_backup_keys_for_session, get_latest_backup_info,
        },
        error::ErrorKind,
    },
    events::{
        room::encrypted::OriginalSyncRoomEncryptedEvent,
        secret::{request::SecretName, send::ToDeviceSecretSendEvent},
    },
    serde::Raw,
};
use tokio_stream::wrappers::{BroadcastStream, errors::BroadcastStreamRecvError};
use tracing::{Span, error, info, instrument, trace, warn};

pub mod futures;
pub(crate) mod types;

use matrix_sdk_base::crypto::olm::ExportedRoomKey;
use types::UploadGate;
pub use types::{BackupState, UploadState};

use self::futures::WaitForSteadyState;
use crate::{Client, Error, Room, encryption::BackupDownloadStrategy};

/// The backups manager for the [`Client`].
#[derive(Debug, Clone)]
pub struct Backups {
    pub(super) client: Client,
}

impl Backups {
    /// Create a new backup version, encrypted with a new backup recovery key.
    ///
    /// The backup recovery key will be persisted locally and shared with
    /// trusted devices as `m.secret.send` to-device messages.
    ///
    /// After the backup has been created, all room keys will be uploaded to the
    /// homeserver.
    ///
    /// _Warning_: This will overwrite any existing backup.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, encryption::backups::BackupState};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// let backups = client.encryption().backups();
    /// backups.create().await?;
    ///
    /// assert_eq!(backups.state(), BackupState::Enabled);
    /// # anyhow::Ok(()) };
    /// ```
    pub async fn create(&self) -> Result<(), Error> {
        self.create_with_decryption_key(BackupDecryptionKey::new()).await
    }

    /// [`Backups::create()`], with `backup_key` (unpadded base64) as the new
    /// version's backup decryption key instead of one generated here.
    ///
    /// Filow patch 4: a caller that records the key of the version it is
    /// about to create, before the homeserver hears of it, chooses the key
    /// first. With [`Backups::create()`] the key is known only once the
    /// version exists and the device stores it: a process stopped in between
    /// leaves the device backing up with a key the caller never recorded.
    pub async fn create_with_key(&self, backup_key: &str) -> Result<(), Error> {
        let decryption_key = BackupDecryptionKey::from_base64(backup_key).map_err(|e| {
            <serde_json::Error as serde::de::Error>::custom(format!(
                "Couldn't deserialize the backup recovery key: {e:?}"
            ))
        })?;
        self.create_with_decryption_key(decryption_key).await
    }

    async fn create_with_decryption_key(
        &self,
        decryption_key: BackupDecryptionKey,
    ) -> Result<(), Error> {
        self.client.inner.e2ee.backup_state.clear_backup_exists_on_server();
        let _guard = self.client.locks().backup_modify_lock.lock().await;

        self.set_state(BackupState::Creating);

        // Create a future so we can catch errors and go back to the `Unknown`
        // state. This is a hack to get around the lack of `try` blocks in Rust.
        let future = async {
            let olm_machine = self.client.olm_machine().await;
            let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;

            // Get the info about the new backup key, this needs to be uploaded to the
            // homeserver[1].
            //
            // We need to sign the `RoomKeyBackupInfo` so other clients which
            // might want to start using the backup without having access to the
            // `BackupDecryptionKey` can do so, as per [spec]:
            //
            // Clients must only store keys in backups after they have ensured
            // that the `auth_data` has not been tampered with. This can be done
            // either by:
            //
            // - checking that it is signed by the user's master cross-signing
            //   key or by a verified device belonging to the same user, or
            // - by deriving the public key from a private key that it obtained
            //   from a trusted source. Trusted sources for the private key
            //   include the user entering the key, retrieving the key stored in
            //   secret storage, or obtaining the key via secret sharing from a
            //   verified device belonging to the same user.
            //
            // [1]: https://spec.matrix.org/v1.8/client-server-api/#post_matrixclientv3room_keysversion
            // [spec]: https://spec.matrix.org/v1.8/client-server-api/#server-side-key-backups
            let mut backup_info = decryption_key.to_backup_info();

            if let Err(e) = olm_machine.backup_machine().sign_backup(&mut backup_info).await {
                warn!("Unable to sign the newly created backup version: {e:?}");
            }

            let algorithm = Raw::new(&backup_info)?.cast();
            let request = create_backup_version::v3::Request::new(algorithm);
            let response = self.client.send(request).await?;
            let version = response.version;

            // Reset any state we might have had before the new backup was
            // created. TODO: This should remove the old stored key and version.
            olm_machine.backup_machine().disable_backup().await?;

            let backup_key = decryption_key.megolm_v1_public_key();

            // Save the newly created keys and the version we received from the
            // server.
            olm_machine
                .backup_machine()
                .save_decryption_key(Some(decryption_key), Some(version.to_owned()))
                .await?;

            // Enable the backup and start the upload of room keys.
            self.enable(olm_machine, backup_key, version).await?;

            #[cfg(feature = "experimental-push-secrets")]
            {
                // Push the backup key to our own verified devices.
                // `push_secret_to_verified_devices` depends on having existing
                // Olm sessions with the devices that the secret is being pushed
                // to, so make sure we have Olm sessions with all our other
                // devices.
                if let Some((txn_id, keys_claim_request)) = olm_machine
                    .get_missing_sessions(vec![olm_machine.user_id()].into_iter())
                    .await?
                {
                    let keys_claim_response = self.client.send(keys_claim_request).await?;
                    olm_machine.mark_request_as_sent(&txn_id, &keys_claim_response).await?;
                }

                // We can ignore errors here because the only way this function
                // fails is if the secret is not found. But we saved the
                // decryption key above, so this will never happen.
                let _ = olm_machine.push_secret_to_verified_devices(SecretName::RecoveryKey).await;
            }

            Ok(())
        };

        let result = future.await;

        if result.is_err() {
            self.set_state(BackupState::Unknown);
        }

        result
    }

    /// Disable and delete the currently active backup only if previously
    /// enabled before, otherwise an error will be returned.
    ///
    /// For a more aggressive variant see [`Backups::disable_and_delete`] which
    /// will delete the remote backup without checking the local state.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, encryption::backups::BackupState};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// let backups = client.encryption().backups();
    /// backups.disable().await?;
    ///
    /// assert_eq!(backups.state(), BackupState::Unknown);
    /// # anyhow::Ok(()) };
    /// ```
    #[instrument(skip_all, fields(version))]
    pub async fn disable(&self) -> Result<(), Error> {
        let _guard = self.client.locks().backup_modify_lock.lock().await;

        self.set_state(BackupState::Disabling);

        // Create a future so we can catch errors and go back to the `Unknown`
        // state.
        let future = async {
            let olm_machine = self.client.olm_machine().await;
            let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;

            let backup_keys = olm_machine.backup_machine().get_backup_keys().await?;

            if let Some(version) = backup_keys.backup_version {
                Span::current().record("version", &version);
                info!("Deleting and disabling backup");

                self.delete_backup_from_server(version).await?;
                info!("Backup successfully deleted");

                olm_machine.backup_machine().disable_backup().await?;

                info!("Backup successfully disabled and deleted");

                Ok(())
            } else {
                info!("Backup is not enabled, can't disable it");
                Err(Error::BackupNotEnabled)
            }
        };

        let result = future.await;

        self.set_state(BackupState::Unknown);

        result
    }

    /// Completely disable and delete all backup versions, both locally and from
    /// the server, no matter if they were previously setup locally or not.
    ///
    /// ⚠️ This method is mainly used when resetting the crypto identity and for
    /// most other use cases its safer [`Backups::disable`] counterpart should
    /// be used.
    ///
    /// It will fetch the current backup version from the server, delete it,
    /// then repeat this until no backups remain, before proceeding to disabling
    /// local backups as well
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, encryption::backups::BackupState};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// let backups = client.encryption().backups();
    /// backups.disable_and_delete().await?;
    ///
    /// assert_eq!(backups.state(), BackupState::Unknown);
    /// # anyhow::Ok(()) };
    /// ```
    pub async fn disable_and_delete(&self) -> Result<(), Error> {
        let _guard = self.client.locks().backup_modify_lock.lock().await;

        self.set_state(BackupState::Disabling);

        // Create a future so we can catch errors and go back to the `Unknown`
        // state.
        let future = async {
            while let Some(response) = self.get_current_version().await? {
                self.delete_backup_from_server(response.version).await?;
            }

            let olm_machine = self.client.olm_machine().await;
            let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;

            olm_machine.backup_machine().disable_backup().await?;

            Ok(())
        };

        let result = future.await;

        self.set_state(BackupState::Unknown);

        result
    }

    /// Returns a future to wait for room keys to be uploaded.
    ///
    /// Awaiting the future will wake up a task to upload room keys which have
    /// not yet been uploaded to the homeserver. It will then wait for the task
    /// to finish uploading.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, encryption::backups::UploadState};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// use futures_util::StreamExt;
    ///
    /// let backups = client.encryption().backups();
    /// let wait_for_steady_state = backups.wait_for_steady_state();
    ///
    /// let mut progress_stream = wait_for_steady_state.subscribe_to_progress();
    ///
    /// tokio::spawn(async move {
    ///     while let Some(update) = progress_stream.next().await {
    ///         let Ok(update) = update else { break };
    ///
    ///         match update {
    ///             UploadState::Uploading(counts) => {
    ///                 println!(
    ///                     "Uploaded {} out of {} room keys.",
    ///                     counts.backed_up, counts.total
    ///                 );
    ///             }
    ///             UploadState::Error => break,
    ///             UploadState::Done => break,
    ///             _ => (),
    ///         }
    ///     }
    /// });
    ///
    /// wait_for_steady_state.await?;
    ///
    /// # anyhow::Ok(()) };
    /// ```
    pub fn wait_for_steady_state(&self) -> WaitForSteadyState<'_> {
        WaitForSteadyState {
            backups: self,
            progress: self.client.inner.e2ee.backup_state.upload_progress.clone(),
            timeout: None,
        }
    }

    /// Get a stream of updates to the [`BackupState`].
    ///
    /// This method will send out the current state as the first update.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, encryption::backups::BackupState};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// use futures_util::StreamExt;
    ///
    /// let backups = client.encryption().backups();
    ///
    /// let mut state_stream = backups.state_stream();
    ///
    /// while let Some(update) = state_stream.next().await {
    ///     let Ok(update) = update else { break };
    ///
    ///     match update {
    ///         BackupState::Enabled => {
    ///             println!("Backups have been enabled");
    ///         }
    ///         _ => (),
    ///     }
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    pub fn state_stream(
        &self,
    ) -> impl Stream<Item = Result<BackupState, BroadcastStreamRecvError>> + use<> {
        self.client.inner.e2ee.backup_state.global_state.subscribe()
    }

    /// Get the current [`BackupState`] for this [`Client`].
    pub fn state(&self) -> BackupState {
        self.client.inner.e2ee.backup_state.global_state.get()
    }

    /// Hold every upload of room keys to the backup, until
    /// [`Backups::release_uploads_to()`] with the generation returned here.
    /// Room keys keep arriving and are stored as not backed up, so nothing is
    /// lost: they are uploaded once released. An upload already sent is not
    /// recalled. Holds for this [`Client`] only, in memory: a client built
    /// again starts with uploads not held.
    ///
    /// Each hold returns a new generation, and only a release naming the
    /// newest one applies: a release meant for an earlier hold (an operation
    /// that started before it, ending late) cannot undo a later hold.
    ///
    /// Filow patch 6: a device resumes the backup key it stores when it
    /// starts (the [`OlmMachine`] loads it, and the post-login task enables
    /// it), without asking anyone whether it is still the key to back up
    /// with. A homeserver can make a backup version the device stores
    /// current again (label and key), one a device revoked since knows. The
    /// caller holds uploads before the client restores its session, and
    /// releases them once it has checked the key against what it trusts.
    pub fn hold_uploads(&self) -> u64 {
        let mut gate = self.client.inner.e2ee.backup_state.upload_gate.lock().unwrap();
        gate.0 += 1;
        gate.1 = UploadGate::Held;
        gate.0
    }

    /// Let room keys reach the backup again after the hold of generation
    /// `hold` ([`Backups::hold_uploads()`]), starting with those that arrived
    /// meanwhile, but only those of requests whose room keys are encrypted to
    /// the backup key whose public half (unpadded base64, as a backup
    /// version's `auth_data.public_key` carries it) is `backup_public_key`: a
    /// key enabled afterwards, or beside the stored one, by any path (another
    /// version taken up, a key received as a secret) is held until released
    /// in turn. Returns false, and changes nothing, when a newer hold was
    /// placed since.
    pub fn release_uploads_to(&self, hold: u64, backup_public_key: &str) -> bool {
        {
            let mut gate = self.client.inner.e2ee.backup_state.upload_gate.lock().unwrap();
            if gate.0 != hold {
                return false;
            }
            gate.1 = UploadGate::ReleasedTo(backup_public_key.to_owned());
        }
        self.maybe_trigger_backup();
        true
    }

    /// Whether uploads of room keys to the backup are held
    /// ([`Backups::hold_uploads()`]), as opposed to never held or released.
    pub fn uploads_held(&self) -> bool {
        self.client.inner.e2ee.backup_state.upload_gate.lock().unwrap().1 == UploadGate::Held
    }

    /// The public half of the backup key uploads were last released to
    /// ([`Backups::release_uploads_to()`]), if they are released.
    pub fn uploads_released_to(&self) -> Option<String> {
        match &self.client.inner.e2ee.backup_state.upload_gate.lock().unwrap().1 {
            UploadGate::ReleasedTo(key) => Some(key.clone()),
            UploadGate::Open | UploadGate::Held => None,
        }
    }

    /// Whether room keys encrypted to the backup key whose public half is
    /// `backup_key` may be uploaded: never held, or released to that key.
    fn uploads_allowed_to(&self, backup_key: &str) -> bool {
        match &self.client.inner.e2ee.backup_state.upload_gate.lock().unwrap().1 {
            UploadGate::Open => true,
            UploadGate::Held => false,
            UploadGate::ReleasedTo(released) => released == backup_key,
        }
    }

    /// Whether the backup key room keys are encrypted to now may not be
    /// uploaded to (held, or released to another key).
    pub(crate) async fn uploads_blocked(&self) -> Result<bool, Error> {
        let gate = self.client.inner.e2ee.backup_state.upload_gate.lock().unwrap().1.clone();
        Ok(match gate {
            UploadGate::Open => false,
            UploadGate::Held => true,
            UploadGate::ReleasedTo(released) => {
                self.enabled_backup_public_key().await?.as_deref() != Some(released.as_str())
            }
        })
    }

    /// The public half (unpadded base64) of the backup key room keys are
    /// encrypted to now, if a backup is enabled: the key uploads go to, which
    /// is not always the one [`Backups::stored_backup_public_key()`] reads.
    pub async fn enabled_backup_public_key(&self) -> Result<Option<String>, Error> {
        let olm_machine = self.client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;
        Ok(olm_machine.backup_machine().enabled_backup_public_key().await)
    }

    /// The public half (unpadded base64, as a backup version's
    /// `auth_data.public_key` carries it) of the backup decryption key this
    /// device stores, if it stores one.
    ///
    /// Filow patch 4: a caller that found the backup key it trusts is not the
    /// current version's needs to know whether this device backs up with
    /// another key the homeserver serves as current, to move it off that key.
    pub async fn stored_backup_public_key(&self) -> Result<Option<String>, Error> {
        let olm_machine = self.client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;
        let keys = olm_machine.backup_machine().get_backup_keys().await?;

        Ok(keys.decryption_key.map(|key| key.megolm_v1_public_key().to_base64()))
    }

    /// Make `backup_key` (unpadded base64) the backup decryption key this
    /// device stores and backs up with, under the backup version it stores,
    /// whatever the homeserver serves as current. Room keys are marked not
    /// backed up, so they are all encrypted to `backup_key` from now on. With
    /// no stored version, the key is stored and nothing is backed up until a
    /// version is enabled.
    ///
    /// Filow patch 4: a fail-closed for a device that backs up with a key
    /// the caller no longer trusts (one a revoked device knew, which the
    /// homeserver made current again) and cannot rotate off it. Disabling
    /// would not last: the stored key is resumed at the next start.
    pub async fn adopt_backup_key(&self, backup_key: &str) -> Result<(), Error> {
        let _guard = self.client.locks().backup_modify_lock.lock().await;

        let olm_machine = self.client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;
        let backup_machine = olm_machine.backup_machine();

        let decryption_key = BackupDecryptionKey::from_base64(backup_key).map_err(|e| {
            <serde_json::Error as serde::de::Error>::custom(format!(
                "Couldn't deserialize the backup recovery key: {e:?}"
            ))
        })?;
        let version = backup_machine.get_backup_keys().await?.backup_version;

        backup_machine.disable_backup().await?;
        backup_machine.save_decryption_key(Some(decryption_key.clone()), version.clone()).await?;

        if let Some(version) = version {
            let public_key = decryption_key.megolm_v1_public_key();
            public_key.set_version(version);
            backup_machine.enable_backup_v1(public_key).await?;
            self.set_state(BackupState::Enabled);
            self.maybe_trigger_backup();
        } else {
            self.set_state(BackupState::Unknown);
        }

        Ok(())
    }

    /// Stop backing up, and forget the backup decryption key and version this
    /// device stores: nothing resumes a backup at the next start from them,
    /// and the device no longer holds a backup key to serve to a device that
    /// asks for it. The homeserver's backup versions are left as they are,
    /// and so is the secret inbox (it holds only secrets this device asked
    /// for).
    ///
    /// Filow patch 4: [`Backups::disable()`] deletes the version on the
    /// homeserver and leaves the key stored, which is resumed at the next
    /// start. A device that must stop holding a backup key it may no longer
    /// trust, and must not delete a version other devices back up to, has no
    /// other way.
    pub async fn forget_backup_key(&self) -> Result<(), Error> {
        let _guard = self.client.locks().backup_modify_lock.lock().await;

        let olm_machine = self.client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;
        let backup_machine = olm_machine.backup_machine();

        backup_machine.disable_backup().await?;
        backup_machine.forget_decryption_key().await?;
        self.set_state(BackupState::Unknown);

        Ok(())
    }

    /// Are backups enabled for the current [`Client`]?
    ///
    /// This method will check if we locally have an active backup key and
    /// backup version and are ready to upload room keys to a backup.
    pub async fn are_enabled(&self) -> bool {
        let olm_machine = self.client.olm_machine().await;

        if let Some(machine) = olm_machine.as_ref() {
            machine.backup_machine().enabled().await
        } else {
            false
        }
    }

    /// Does a backup exist on the server?
    ///
    /// This method will request info about the current backup from the
    /// homeserver and if a backup exists return `true`, otherwise `false`.
    pub async fn fetch_exists_on_server(&self) -> Result<bool, Error> {
        let exists_on_server = self.get_current_version().await?.is_some();
        self.client.inner.e2ee.backup_state.set_backup_exists_on_server(exists_on_server);
        Ok(exists_on_server)
    }

    /// Does a backup exist on the server?
    ///
    /// This method is identical to [`Self::fetch_exists_on_server`] except that
    /// we cache the latest answer in memory and only empty the cache if the
    /// local device adds or deletes a backup itself.
    ///
    /// Do not use this method if you need an accurate answer about whether a
    /// backup exists - instead use [`Self::fetch_exists_on_server`]. This
    /// method is useful when performance is more important than guaranteed
    /// accuracy, such as when classifying UTDs.
    pub async fn exists_on_server(&self) -> Result<bool, Error> {
        // If we have an answer cached, return it immediately
        if let Some(cached_value) = self.client.inner.e2ee.backup_state.backup_exists_on_server() {
            return Ok(cached_value);
        }

        // Otherwise, delegate to fetch_exists_on_server. (It will update the
        // cached value for us.)
        self.fetch_exists_on_server().await
    }

    /// Subscribe to a stream that notifies when a room key for the specified
    /// room is downloaded from the key backup.
    pub fn room_keys_for_room_stream(
        &self,
        room_id: &RoomId,
    ) -> impl Stream<Item = Result<BTreeMap<String, BTreeSet<String>>, BroadcastStreamRecvError>> + use<>
    {
        let room_id = room_id.to_owned();

        // TODO: This is a bit crap to say the least. The type is
        // non-descriptive and doesn't even contain all the important data. It
        // should be a stream of `RoomKeyInfo` like the OlmMachine has... But on
        // the other hand we should just be able to use the corresponding
        // OlmMachine stream and remove this. Currently we can't do this because
        // the OlmMachine gets destroyed and recreated all the time to be able
        // to support the notifications-related multiprocessing on iOS.
        self.room_keys_stream().filter_map(move |import_result| {
            let room_id = room_id.to_owned();

            async move {
                match import_result {
                    Ok(mut import_result) => import_result.keys.remove(&room_id).map(Ok),
                    Err(e) => Some(Err(e)),
                }
            }
        })
    }

    /// Download all room keys for a certain room from the server-side key
    /// backup.
    pub async fn download_room_keys_for_room(&self, room_id: &RoomId) -> Result<(), Error> {
        let olm_machine = self.client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;

        let backup_keys = olm_machine.store().load_backup_keys().await?;

        if let Some(decryption_key) = backup_keys.decryption_key
            && let Some(version) = backup_keys.backup_version
        {
            let request =
                get_backup_keys_for_room::v3::Request::new(version.clone(), room_id.to_owned());
            let response = self.client.send(request).await?;

            // Transform response to standard format (map of room ID -> room
            // key).
            let response = get_backup_keys::v3::Response::new(BTreeMap::from([(
                room_id.to_owned(),
                RoomKeyBackup::new(response.sessions),
            )]));

            self.handle_downloaded_room_keys(response, decryption_key, &version, olm_machine)
                .await?;
        }

        Ok(())
    }

    /// Download a single room key from the server-side key backup.
    ///
    /// Returns `true` if we managed to download a room key, `false` or an error
    /// if we failed to download it. `false` indicates that there was no error,
    /// we just don't have backups enabled so we can't download a room key.
    pub async fn download_room_key(
        &self,
        room_id: &RoomId,
        session_id: &str,
    ) -> Result<bool, Error> {
        let olm_machine = self.client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;

        let backup_keys = olm_machine.store().load_backup_keys().await?;

        if let Some(decryption_key) = backup_keys.decryption_key {
            if let Some(version) = backup_keys.backup_version {
                let request = get_backup_keys_for_session::v3::Request::new(
                    version.clone(),
                    room_id.to_owned(),
                    session_id.to_owned(),
                );
                let response = self.client.send(request).await?;

                // Transform response to standard format (map of room ID -> room
                // key).
                let response = get_backup_keys::v3::Response::new(BTreeMap::from([(
                    room_id.to_owned(),
                    RoomKeyBackup::new(BTreeMap::from([(
                        session_id.to_owned(),
                        response.key_data,
                    )])),
                )]));

                self.handle_downloaded_room_keys(response, decryption_key, &version, olm_machine)
                    .await?;

                Ok(true)
            } else {
                Ok(false)
            }
        } else {
            Ok(false)
        }
    }

    /// Set the state of the backup.
    fn set_state(&self, new_state: BackupState) {
        let old_state = self.client.inner.e2ee.backup_state.global_state.set(new_state);

        if old_state != new_state {
            info!("Backup state changed from {old_state:?} to {new_state:?}");
        }
    }

    /// Set the backup state to the `Enabled` variant and insert the backup key
    /// and version into the [`OlmMachine`].
    async fn enable(
        &self,
        olm_machine: &OlmMachine,
        backup_key: MegolmV1BackupKey,
        version: String,
    ) -> Result<(), Error> {
        backup_key.set_version(version);
        olm_machine.backup_machine().enable_backup_v1(backup_key).await?;

        self.set_state(BackupState::Enabled);

        Ok(())
    }

    /// Decrypt and forward a response containing backed up room keys to the
    /// [`OlmMachine`].
    async fn handle_downloaded_room_keys(
        &self,
        backed_up_keys: get_backup_keys::v3::Response,
        backup_decryption_key: BackupDecryptionKey,
        backup_version: &str,
        olm_machine: &OlmMachine,
    ) -> Result<(), Error> {
        let mut decrypted_room_keys: Vec<_> = Vec::new();

        for (room_id, room_keys) in backed_up_keys.rooms {
            for (session_id, room_key) in room_keys.sessions {
                let room_key = match room_key.deserialize() {
                    Ok(k) => k,
                    Err(e) => {
                        warn!(
                            "Couldn't deserialize a room key we downloaded from backups, session \
                             ID: {session_id}, error: {e:?}"
                        );
                        continue;
                    }
                };

                let room_key =
                    match backup_decryption_key.decrypt_session_data(room_key.session_data) {
                        Ok(k) => k,
                        Err(e) => {
                            warn!(
                                "Couldn't decrypt a room key we downloaded from backups, session \
                                 ID: {session_id}, error: {e:?}"
                            );
                            continue;
                        }
                    };

                decrypted_room_keys.push(ExportedRoomKey::from_backed_up_room_key(
                    room_id.to_owned(),
                    session_id,
                    room_key,
                ));
            }
        }

        let result = olm_machine
            .store()
            .import_room_keys(decrypted_room_keys, Some(backup_version), |_, _| {})
            .await?;

        // Since we can't use the usual room keys stream from the `OlmMachine`
        // we're going to send things out in our own custom broadcaster.
        let _ = self.client.inner.e2ee.backup_state.room_keys_broadcaster.send(result);

        Ok(())
    }

    /// Download all room keys from the backup on the homeserver.
    async fn download_all_room_keys(
        &self,
        decryption_key: BackupDecryptionKey,
        version: String,
    ) -> Result<(), Error> {
        let request = get_backup_keys::v3::Request::new(version.clone());
        let response = self.client.send(request).await?;

        let olm_machine = self.client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;

        self.handle_downloaded_room_keys(response, decryption_key, &version, olm_machine).await?;

        Ok(())
    }

    fn room_keys_stream(
        &self,
    ) -> impl Stream<Item = Result<RoomKeyImportResult, BroadcastStreamRecvError>> + use<> {
        BroadcastStream::new(self.client.inner.e2ee.backup_state.room_keys_broadcaster.subscribe())
    }

    /// Get info about the currently active backup from the server.
    async fn get_current_version(
        &self,
    ) -> Result<Option<get_latest_backup_info::v3::Response>, Error> {
        let request = get_latest_backup_info::v3::Request::new();

        match self.client.send(request).await {
            Ok(r) => Ok(Some(r)),
            Err(e) => {
                if let Some(kind) = e.client_api_error_kind() {
                    if kind == &ErrorKind::NotFound { Ok(None) } else { Err(e.into()) }
                } else {
                    Err(e.into())
                }
            }
        }
    }

    async fn delete_backup_from_server(&self, version: String) -> Result<(), Error> {
        let request = ruma::api::client::backup::delete_backup_version::v3::Request::new(version);

        let ret = match self.client.send(request).await {
            Ok(_) => Ok(()),
            Err(e) => {
                if let Some(kind) = e.client_api_error_kind() {
                    if kind == &ErrorKind::NotFound { Ok(()) } else { Err(e.into()) }
                } else {
                    Err(e.into())
                }
            }
        };

        // If the request succeeded, the backup is gone. If it failed, we are
        // not really sure what the backup state is. Either way, clear the cache
        // so we check next time we need to know.
        self.client.inner.e2ee.backup_state.clear_backup_exists_on_server();

        ret
    }

    #[instrument(skip(self, olm_machine, request))]
    async fn send_backup_request(
        &self,
        olm_machine: &OlmMachine,
        request_id: &TransactionId,
        request: KeysBackupRequest,
    ) -> Result<(), Error> {
        trace!("Uploading some room keys");

        let add_backup_keys = add_backup_keys::v3::Request::new(request.version, request.rooms);

        match self.client.send(add_backup_keys).await {
            Ok(response) => {
                olm_machine.mark_request_as_sent(request_id, &response).await?;

                let new_counts = olm_machine.backup_machine().room_key_counts().await?;

                self.client
                    .inner
                    .e2ee
                    .backup_state
                    .upload_progress
                    .set(UploadState::Uploading(new_counts));

                let delay =
                    self.client.inner.e2ee.backup_state.upload_delay.read().unwrap().to_owned();
                crate::sleep::sleep(delay).await;

                Ok(())
            }
            Err(error) => {
                if let Some(kind) = error.client_api_error_kind() {
                    match kind {
                        ErrorKind::NotFound => {
                            warn!(
                                "No backup found on the server, the backup likely got deleted, \
                                 disabling backups."
                            );

                            self.handle_deleted_backup_version(olm_machine).await?;
                        }
                        ErrorKind::WrongRoomKeysVersion(wrong_version) => {
                            warn!(
                                new_version = wrong_version.current_version,
                                "A new backup version was found on the server, disabling backups."
                            );

                            // TODO: If we're verified and there are other
                            // devices besides us, request the new backup key
                            // over `m.secret.send`.

                            self.handle_deleted_backup_version(olm_machine).await?;
                        }

                        _ => (),
                    }
                }

                Err(error.into())
            }
        }
    }

    /// Poll the [`OlmMachine`] for room keys which need to be backed up and
    /// send out the request to the homeserver.
    ///
    /// This should only be called by the [`BackupUploadingTask`].
    ///
    /// [`BackupUploadingTask`]: crate::client::tasks::BackupUploadingTask
    pub(crate) async fn backup_room_keys(&self) -> Result<(), Error> {
        let _guard = self.client.locks().backup_upload_lock.lock().await;

        let olm_machine = self.client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;

        // Filow patch 6: the gate is checked against the key the request
        // about to go is encrypted to, after it is made, so no change of key
        // in between gets past it. A refused request is dropped, its room
        // keys left marked not backed up, and made once more with the key
        // enabled now (it may have been made under another); refused again,
        // no steady state is claimed.
        let mut remade = false;
        while let Some((request_id, request, backup_key)) =
            olm_machine.backup_machine().backup_with_key().await?
        {
            if !self.uploads_allowed_to(&backup_key) {
                olm_machine.backup_machine().discard_pending_backup().await;
                if remade {
                    trace!("Uploads to the backup are held");
                    return Ok(());
                }
                remade = true;
                continue;
            }
            remade = false;
            self.send_backup_request(olm_machine, &request_id, request).await?;
        }

        self.client.inner.e2ee.backup_state.upload_progress.set(UploadState::Done);

        Ok(())
    }

    /// Set up a `m.secret.send` listener and re-enable backups if we have a
    /// backup recovery key stored.
    pub(crate) async fn setup_and_resume(&self) -> Result<(), Error> {
        info!("Setting up secret listeners and trying to resume backups");

        self.client.add_event_handler(Self::secret_send_event_handler);
        #[cfg(feature = "experimental-push-secrets")]
        self.client.add_event_handler(Self::secret_push_event_handler);

        if self.client.inner.e2ee.encryption_settings.backup_download_strategy
            == BackupDownloadStrategy::AfterDecryptionFailure
        {
            self.client.add_event_handler(Self::utd_event_handler);
        }

        self.maybe_resume_backups().await?;

        Ok(())
    }

    /// Try to enable backups with the given backup recovery key.
    ///
    /// This should be called if we receive a backup recovery, either:
    ///
    /// - As an `m.secret.send` to-device message from a trusted device.
    /// - From 4S (i.e. from the `m.megolm_backup.v1` event global account
    ///   data).
    ///
    /// In both cases the method will compare the currently active backup
    /// version to the backup recovery key's version and, if there is a match,
    /// activate backups on this device and start uploading room keys to the
    /// backup.
    ///
    /// Returns true if backups were just enabled or were already enabled,
    /// otherwise false.
    pub(crate) async fn maybe_enable_backups(
        &self,
        maybe_recovery_key: &str,
    ) -> Result<bool, EnableBackupError> {
        self.enable_backups_with(maybe_recovery_key, false).await
    }

    /// [`Backups::maybe_enable_backups()`], except that a backup already
    /// enabled for the current version counts only when it uses this very
    /// key and the homeserver serves this key's public half for that version.
    /// Otherwise this key replaces the stored one if it is the current
    /// version's, or [`EnableBackupError::InconsistentBackupDecryptionKey`] is
    /// returned.
    ///
    /// Filow patch 4: the version is a label the homeserver chooses. A
    /// homeserver serving a new backup version's public key under the label of
    /// the version a device already backs up to would otherwise keep that
    /// device encrypting room keys to its old backup key.
    pub(crate) async fn enable_backups_with_key(
        &self,
        recovery_key: &str,
    ) -> Result<bool, EnableBackupError> {
        self.enable_backups_with(recovery_key, true).await
    }

    #[instrument(skip_all)]
    async fn enable_backups_with(
        &self,
        maybe_recovery_key: &str,
        exact_key: bool,
    ) -> Result<bool, EnableBackupError> {
        let _guard = self.client.locks().backup_modify_lock.lock().await;

        // Create a future here which allows us to catch any failure that might
        // happen so we can later on fall back to the correct `BackupState`.
        let future = async {
            self.set_state(BackupState::Enabling);

            let olm_machine = self.client.olm_machine().await;
            let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;
            let backup_machine = olm_machine.backup_machine();

            let decryption_key =
                BackupDecryptionKey::from_base64(maybe_recovery_key).map_err(|e| {
                    <serde_json::Error as serde::de::Error>::custom(format!(
                        "Couldn't deserialize the backup recovery key: {e:?}"
                    ))
                })?;

            // Let's try to see if there's a backup on the homeserver.
            let current_version = self.get_current_version().await?;

            let Some(current_version) = current_version else {
                warn!("Tried to enable backups, but no backup version was found on the server.");
                return Ok(false);
            };

            Span::current().record("backup_version", &current_version.version);

            let backup_info: RoomKeyBackupInfo = current_version.algorithm.deserialize_as()?;
            let stored_keys = backup_machine.get_backup_keys().await?;

            // Filow patch 4: with `exact_key`, the stored key must be this one,
            // and this one the version's.
            let same_key = !exact_key
                || (decryption_key.backup_key_matches(&backup_info)
                    && stored_keys.decryption_key.as_ref().is_some_and(|stored| {
                        stored.megolm_v1_public_key().to_base64()
                            == decryption_key.megolm_v1_public_key().to_base64()
                    }));

            if stored_keys.backup_version.as_ref() == Some(&current_version.version)
                && self.are_enabled().await
                && same_key
            {
                // If we already have a backup enabled which is using the
                // currently active backup version, do nothing but tell the
                // caller using the return value that backups are enabled.
                Ok(true)
            } else if decryption_key.backup_key_matches(&backup_info) {
                info!(
                    "We have found the correct backup recovery key. Storing the backup recovery \
                     key and enabling backups."
                );

                // We're enabling a new backup, reset the `backed_up` flags on
                // the room keys and remove any key/version we might have.
                backup_machine.disable_backup().await?;

                let backup_key = decryption_key.megolm_v1_public_key();
                backup_key.set_version(current_version.version.to_owned());

                // Persist the new keys and enable the backup.
                backup_machine
                    .save_decryption_key(
                        Some(decryption_key.to_owned()),
                        Some(current_version.version.to_owned()),
                    )
                    .await?;
                backup_machine.enable_backup_v1(backup_key).await?;

                // If the user has set up the client to download any room keys,
                // do so now. This is not really useful in a real scenario since
                // the API to download room keys is not paginated.
                //
                // You need to download all room keys at once, parse a
                // potentially huge JSON response and decrypt all the room keys
                // found in the backup.
                //
                // This doesn't work for any sizeable account.
                if self.client.inner.e2ee.encryption_settings.backup_download_strategy
                    == BackupDownloadStrategy::OneShot
                {
                    self.set_state(BackupState::Downloading);

                    if let Err(e) =
                        self.download_all_room_keys(decryption_key, current_version.version).await
                    {
                        warn!("Couldn't automatically download all room keys from backup: {e:?}");
                    }
                }

                // Trigger the upload of any room keys we might need to upload.
                self.maybe_trigger_backup();

                Ok(true)
            } else {
                let derived_key = decryption_key.megolm_v1_public_key();
                let downloaded_key = current_version.algorithm;

                warn!(
                    ?derived_key,
                    ?downloaded_key,
                    "Found an active backup but the recovery key we received isn't the one used for \
                     this backup version"
                );

                Err(EnableBackupError::InconsistentBackupDecryptionKey)
            }
        };

        match future.await {
            Ok(enabled) => {
                if enabled {
                    self.set_state(BackupState::Enabled);
                } else {
                    self.set_state(BackupState::Unknown);
                }

                Ok(enabled)
            }
            Err(e) => {
                self.set_state(BackupState::Unknown);

                Err(e)
            }
        }
    }

    /// Try to resume backups from a backup recovery key we have found in the
    /// crypto store.
    ///
    /// Returns true if backups have been resumed, false otherwise.
    async fn resume_backup_from_stored_backup_key(
        &self,
        olm_machine: &OlmMachine,
    ) -> Result<bool, Error> {
        let backup_keys = olm_machine.store().load_backup_keys().await?;

        if let Some(decryption_key) = backup_keys.decryption_key {
            if let Some(version) = backup_keys.backup_version {
                let backup_key = decryption_key.megolm_v1_public_key();

                self.enable(olm_machine, backup_key, version).await?;

                Ok(true)
            } else {
                Ok(false)
            }
        } else {
            Ok(false)
        }
    }

    /// Try to resume backups by iterating through the `m.secret.send` and
    /// `io.element.msc4385.secret.push` to-device messages the [`OlmMachine`]
    /// has received and stored in the secret inbox.
    async fn maybe_resume_from_secret_inbox(&self, olm_machine: &OlmMachine) -> Result<(), Error> {
        let secrets = olm_machine.store().get_secrets_from_inbox(&SecretName::RecoveryKey).await?;

        for secret in secrets {
            match self.maybe_enable_backups(&secret).await {
                Ok(enabled) => {
                    if enabled {
                        break;
                    }
                }
                Err(EnableBackupError::InconsistentBackupDecryptionKey) => {
                    // Ignore a bad backup decryption key here. We already
                    // logged the details inside maybe_enable_backups().
                }
                Err(EnableBackupError::Error(e)) => return Err(e),
            }
        }

        olm_machine.store().delete_secrets_from_inbox(&SecretName::RecoveryKey).await?;

        Ok(())
    }

    /// Check and re-enable a backup if we have a backup recovery key locally.
    pub(super) async fn maybe_resume_backups(&self) -> Result<(), Error> {
        let olm_machine = self.client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;

        // Let us first check if we have a stored backup recovery key and a
        // backup version.
        if !self.resume_backup_from_stored_backup_key(olm_machine).await? {
            // We didn't manage to enable backups from a stored backup recovery
            // key, let us check our secret inbox. Perhaps we can find a valid
            // key there.
            self.maybe_resume_from_secret_inbox(olm_machine).await?;
        }

        Ok(())
    }

    /// Listen for `m.secret.send` to-device messages and check the secret inbox
    /// if we do receive one.
    #[instrument(skip_all)]
    pub(crate) async fn secret_send_event_handler(_: ToDeviceSecretSendEvent, client: Client) {
        let olm_machine = client.olm_machine().await;

        // TODO: Because of our crude multi-process support, which reloads the
        // whole [`OlmMachine`] the `secrets_stream` might stop giving you
        // updates. Once that's fixed, stop listening to individual secret send
        // events and listen to the secrets stream.
        if let Some(olm_machine) = olm_machine.as_ref() {
            if let Err(e) =
                client.encryption().backups().maybe_resume_from_secret_inbox(olm_machine).await
            {
                error!("Could not handle `m.secret.send` event: {e:?}");
            }
        } else {
            error!("Tried to handle a `m.secret.send` event but no OlmMachine was initialized");
        }
    }

    /// Listen for `io.element.msc4385.secret.push` to-device messages and check
    /// the pushed secret inbox if we do receive one.
    #[cfg(feature = "experimental-push-secrets")]
    #[instrument(skip_all)]
    pub(crate) async fn secret_push_event_handler(_: ToDeviceSecretPushEvent, client: Client) {
        let olm_machine = client.olm_machine().await;

        // TODO: As with `secret_send_event_handler`, because of our crude
        // multi-process support, which reloads the whole [`OlmMachine`] the
        // `secrets_stream` might stop giving you updates. Once that's fixed,
        // stop listening to individual secret push events and listen to the
        // secrets stream.
        if let Some(olm_machine) = olm_machine.as_ref() {
            if let Err(e) =
                client.encryption().backups().maybe_resume_from_secret_inbox(olm_machine).await
            {
                error!("Could not handle `io.element.msc4385.secret.push` event: {e:?}");
            }
        } else {
            error!(
                "Tried to handle a `io.element.msc4385.secret.push` event but no OlmMachine was initialized"
            );
        }
    }

    /// Handle UTD events by triggering download from key backup.
    ///
    /// This function is registered as an event handler; it exists to deal with
    /// cases where [`Room::decrypt_event`] is not called and instead the event
    /// should be decrypted by the time this crate sees the event, such as for
    /// events received via `/sync` (as opposed to via `/messages`, `/context`,
    /// etc.)
    #[allow(clippy::unused_async)] // Because it's used as an event handler, which must be async.
    pub(crate) async fn utd_event_handler(
        event: Raw<OriginalSyncRoomEncryptedEvent>,
        room: Room,
        client: Client,
    ) {
        client.encryption().backups().maybe_download_room_key(room.room_id().to_owned(), event);
    }

    /// Send a notification to the task responsible for key backup downloads
    /// that it should attempt to download the keys for the given event.
    #[cfg(not(feature = "experimental-encrypted-state-events"))]
    pub(crate) fn maybe_download_room_key(
        &self,
        room_id: OwnedRoomId,
        event: Raw<OriginalSyncRoomEncryptedEvent>,
    ) {
        let tasks = self.client.inner.e2ee.tasks.lock();
        if let Some(task) = tasks.download_room_keys.as_ref() {
            task.trigger_download_for_utd_event(room_id, event);
        }
    }

    /// Send a notification to the task responsible for key backup downloads
    /// that it should attempt to download the keys for the given event.
    #[cfg(feature = "experimental-encrypted-state-events")]
    pub(crate) fn maybe_download_room_key<T: JsonCastable<EncryptedEvent>>(
        &self,
        room_id: OwnedRoomId,
        event: Raw<T>,
    ) {
        let tasks = self.client.inner.e2ee.tasks.lock();
        if let Some(task) = tasks.download_room_keys.as_ref() {
            task.trigger_download_for_utd_event(room_id, event);
        }
    }

    /// Send a notification to the task which is responsible for uploading room
    /// keys to the backup that it might have new room keys to back up.
    pub(crate) fn maybe_trigger_backup(&self) {
        let tasks = self.client.inner.e2ee.tasks.lock();

        if let Some(tasks) = tasks.upload_room_keys.as_ref() {
            tasks.trigger_upload();
        }
    }

    /// Disable our backups locally if we notice that the backup has been
    /// removed on the homeserver.
    async fn handle_deleted_backup_version(&self, olm_machine: &OlmMachine) -> Result<(), Error> {
        olm_machine.backup_machine().disable_backup().await?;
        self.set_state(BackupState::Unknown);

        Ok(())
    }
}

/// An error that happened while we were attempting to enable key backups.
#[derive(Debug, thiserror::Error)]
pub enum EnableBackupError {
    /// The private decryption key we found does not match the public key for
    /// the enabled backup.
    #[error("The backup decryption key does not match the latest backup version")]
    InconsistentBackupDecryptionKey,

    /// A general error occurred while enabling key backup.
    #[error(transparent)]
    Error(Error),
}

impl<T: Into<Error>> From<T> for EnableBackupError {
    fn from(value: T) -> Self {
        Self::Error(value.into())
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod test {
    use std::{assert_matches, time::Duration};

    use matrix_sdk_base::crypto::{
        GossipRequest, GossippedSecret, SecretInfo,
        store::types::Changes,
        types::events::{
            olm_v1::{DecryptedSecretSendEvent, OlmV1Keys},
            secret_send::SecretSendContent,
        },
    };
    use matrix_sdk_test::async_test;
    #[cfg(feature = "experimental-push-secrets")]
    use ruma::{device_id, user_id};
    use serde_json::json;
    use vodozemac::Curve25519PublicKey;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method, path},
    };

    use super::*;
    use crate::test_utils::{logged_in_client, mocks::MatrixMockServer};

    fn room_key() -> ExportedRoomKey {
        let json = json!({
            "algorithm": "m.megolm.v1.aes-sha2",
            "room_id": "!DovneieKSTkdHKpIXy:morpheus.localhost",
            "sender_key": "DeHIg4gwhClxzFYcmNntPNF9YtsdZbmMy8+3kzCMXHA",
            "session_id": "gM8i47Xhu0q52xLfgUXzanCMpLinoyVyH7R58cBuVBU",
            "session_key": "AQAAAABvWMNZjKFtebYIePKieQguozuoLgzeY6wKcyJjLJcJtQgy1dPqTBD12U+XrYLrRHn\
                            lKmxoozlhFqJl456+9hlHCL+yq+6ScFuBHtJepnY1l2bdLb4T0JMDkNsNErkiLiLnD6yp3J\
                            DSjIhkdHxmup/huygrmroq6/L5TaThEoqvW4DPIuO14btKudsS34FF82pwjKS4p6Mlch+0e\
                            fHAblQV",
            "sender_claimed_keys":{},
            "forwarding_curve25519_key_chain":[]
        });

        serde_json::from_value(json)
            .expect("We should be able to deserialize our exported room key")
    }

    async fn backup_disabling_test_body(
        client: &Client,
        server: &MockServer,
        put_response: ResponseTemplate,
    ) {
        let _post_scope = Mock::given(method("POST"))
            .and(path("_matrix/client/unstable/room_keys/version"))
            .and(header("authorization", "Bearer 1234"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
              "version": "1"
            })))
            .expect(1)
            .named("POST for the backup creation")
            .mount_as_scoped(server)
            .await;

        let _put_scope = Mock::given(method("PUT"))
            .and(path("_matrix/client/unstable/room_keys/keys"))
            .and(header("authorization", "Bearer 1234"))
            .respond_with(put_response)
            .expect(1)
            .named("POST for the backup creation")
            .mount_as_scoped(server)
            .await;

        client
            .encryption()
            .backups()
            .create()
            .await
            .expect("We should be able to create a new backup");

        assert_eq!(client.encryption().backups().state(), BackupState::Enabled);

        client
            .encryption()
            .backups()
            .backup_room_keys()
            .await
            .expect_err("Backups should be disabled");

        assert_eq!(client.encryption().backups().state(), BackupState::Unknown);
    }

    #[async_test]
    async fn test_resuming_backups_when_keys_are_consistent_makes_backups_enabled() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let backups = client.encryption().backups();
        let backup_decryption_key = BackupDecryptionKey::new();

        let matching_public_key = derive_public_key_from(&backup_decryption_key);

        server
            .mock_room_keys_version()
            .exists_with_key(&matching_public_key.to_base64())
            .expect(1)
            .mount()
            .await;

        // Given there is a backup decryption key waiting in the secrets inbox,
        // which is consistent with the public key
        queue_backup_decryption_key_secret(client, &backup_decryption_key.to_base64()).await;

        // When we resume backups
        let res = backups.maybe_resume_backups().await;

        // Then no error is returned
        assert_matches!(res, Ok(_));

        // And the backup state is now enabled
        assert_eq!(backups.state(), BackupState::Enabled);
    }

    #[async_test]
    async fn test_resuming_backups_when_keys_are_inconsistent_has_no_effect() {
        // Note: this was written when we added new error-surfacing logic to
        // matrix_sdk::encryption::backups::Backups::maybe_enable_backups, and
        // this test checks that the previous behaviour is preserved: we ignore
        // inconsistent backup keys when resuming backups. This may not turn out
        // to be the correct behaviour, so this test may need updating if we
        // decide this condition should be handled differently.

        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let backups = client.encryption().backups();
        let backup_decryption_key = BackupDecryptionKey::new();

        let non_matching_public_key = derive_public_key_from(&BackupDecryptionKey::new());

        server
            .mock_room_keys_version()
            .exists_with_key(&non_matching_public_key.to_base64())
            .expect(1)
            .mount()
            .await;

        // Given there is a backup decryption key waiting in the secrets inbox,
        // but it doesn't match the public backup key
        queue_backup_decryption_key_secret(client, &backup_decryption_key.to_base64()).await;

        // When we attempt to resume backups
        let res = backups.maybe_resume_backups().await;

        // Then no error is returned ...
        assert_matches!(res, Ok(_));

        // ... even though the backup setup failed because the decryption keys
        // were inconsistent
        assert_eq!(backups.state(), BackupState::Unknown);
    }

    #[async_test]
    async fn test_errors_when_resuming_backups_are_propagated() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let backups = client.encryption().backups();

        // Given an invalid backup decryption key is waiting in the secrets
        // inbox
        queue_backup_decryption_key_secret(client, "not valid base64").await;

        // When we attempt to resume backups
        let res = backups.maybe_resume_backups().await;

        // Then an error is returned
        assert_matches!(res, Err(Error::SerdeJson(_)));

        // And the backup state is unknown
        assert_eq!(backups.state(), BackupState::Unknown);
    }

    #[async_test]
    async fn test_backup_disabling_after_remote_deletion() {
        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;

        {
            let machine = client.olm_machine().await;
            machine
                .as_ref()
                .unwrap()
                .store()
                .import_exported_room_keys(vec![room_key()], |_, _| {})
                .await
                .expect("We should be able to import a room key");
        }

        backup_disabling_test_body(
            &client,
            &server,
            ResponseTemplate::new(404).set_body_json(json!({
                "errcode": "M_NOT_FOUND",
                "error": "Unknown backup version"
            })),
        )
        .await;

        backup_disabling_test_body(
            &client,
            &server,
            ResponseTemplate::new(403).set_body_json(json!({
                "current_version": "42",
                "errcode": "M_WRONG_ROOM_KEYS_VERSION",
                "error": "Wrong backup version."
            })),
        )
        .await;

        server.verify().await;
    }

    #[async_test]
    async fn test_when_a_backup_exists_then_fetch_exists_on_server_returns_true() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server.mock_room_keys_version().exists().expect(1).mount().await;

        let exists = client
            .encryption()
            .backups()
            .fetch_exists_on_server()
            .await
            .expect("We should be able to check if backups exist on the server");

        assert!(exists, "We should deduce that a backup exists on the server");
    }

    #[async_test]
    async fn test_repeated_calls_to_fetch_exists_on_server_makes_repeated_requests() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        // Expect 2 requests to the server
        server.mock_room_keys_version().exists().expect(2).mount().await;

        let backups = client.encryption().backups();

        // Call fetch_exists_on_server twice
        backups.fetch_exists_on_server().await.unwrap();
        let exists = backups.fetch_exists_on_server().await.unwrap();

        assert!(exists, "We should deduce that a backup exists on the server");
    }

    #[async_test]
    async fn test_when_no_backup_exists_then_fetch_exists_on_server_returns_false() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server.mock_room_keys_version().none().expect(1).mount().await;

        let exists = client
            .encryption()
            .backups()
            .fetch_exists_on_server()
            .await
            .expect("We should be able to check if backups exist on the server");

        assert!(!exists, "We should deduce that no backup exists on the server");
    }

    #[async_test]
    async fn test_when_server_returns_an_error_then_fetch_exists_on_server_returns_an_error() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        {
            let _scope =
                server.mock_room_keys_version().error429().expect(1).mount_as_scoped().await;

            client.encryption().backups().fetch_exists_on_server().await.expect_err(
                "If the /version endpoint returns a non 404 error we should throw an error",
            );
        }

        {
            let _scope =
                server.mock_room_keys_version().error404().expect(1).mount_as_scoped().await;

            client.encryption().backups().fetch_exists_on_server().await.expect_err(
                "If the /version endpoint returns a non-Matrix 404 error we should throw an error",
            );
        }
    }

    #[async_test]
    async fn test_when_a_backup_exists_then_exists_on_server_returns_true() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server.mock_room_keys_version().exists().expect(1).mount().await;

        let exists = client
            .encryption()
            .backups()
            .exists_on_server()
            .await
            .expect("We should be able to check if backups exist on the server");

        assert!(exists, "We should deduce that a backup exists on the server");
    }

    #[async_test]
    async fn test_when_no_backup_exists_then_exists_on_server_returns_false() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server.mock_room_keys_version().none().expect(1).mount().await;

        let exists = client
            .encryption()
            .backups()
            .exists_on_server()
            .await
            .expect("We should be able to check if backups exist on the server");

        assert!(!exists, "We should deduce that no backup exists on the server");
    }

    #[async_test]
    async fn test_when_server_returns_an_error_then_exists_on_server_returns_an_error() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        {
            let _scope =
                server.mock_room_keys_version().error429().expect(1).mount_as_scoped().await;

            client.encryption().backups().exists_on_server().await.expect_err(
                "If the /version endpoint returns a non 404 error we should throw an error",
            );
        }

        {
            let _scope =
                server.mock_room_keys_version().error404().expect(1).mount_as_scoped().await;

            client.encryption().backups().exists_on_server().await.expect_err(
                "If the /version endpoint returns a non-Matrix 404 error we should throw an error",
            );
        }
    }

    #[async_test]
    async fn test_repeated_calls_to_exists_on_server_do_not_make_additional_requests() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        // Create a mock stating that the request should only be made once
        server.mock_room_keys_version().exists().expect(1).mount().await;

        let backups = client.encryption().backups();

        // Call exists_on_server several times
        backups.exists_on_server().await.unwrap();
        backups.exists_on_server().await.unwrap();
        backups.exists_on_server().await.unwrap();

        let exists = backups
            .exists_on_server()
            .await
            .expect("We should be able to check if backups exist on the server");

        assert!(exists, "We should deduce that a backup exists on the server");

        // We check expectations here, confirming that only one call was made
    }

    #[async_test]
    async fn test_adding_a_backup_invalidates_exists_on_server_cache() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let backups = client.encryption().backups();

        {
            let _scope = server.mock_room_keys_version().none().expect(1).mount_as_scoped().await;

            // Call exists_on_server to fill the cache
            let exists = backups.exists_on_server().await.unwrap();
            assert!(!exists, "No backup exists at this point");
        }

        // Create a new backup. Should invalidate the cache
        server.mock_add_room_keys_version().ok().expect(1).mount().await;
        backups.create().await.expect("Failed to create a backup");

        server.mock_room_keys_version().exists().expect(1).mount().await;
        let exists = backups
            .exists_on_server()
            .await
            .expect("We should be able to check if backups exist on the server");

        assert!(exists, "But now a backup does exist");
    }

    #[async_test]
    async fn test_removing_a_backup_invalidates_exists_on_server_cache() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let backups = client.encryption().backups();

        {
            let _scope = server.mock_room_keys_version().exists().expect(1).mount_as_scoped().await;

            // Call exists_on_server to fill the cache
            let exists = backups.exists_on_server().await.unwrap();
            assert!(exists, "A backup exists at this point");
        }

        // Delete the backup. Should invalidate the cache
        server.mock_delete_room_keys_version().ok().expect(1).mount().await;
        backups.delete_backup_from_server("1".to_owned()).await.expect("Failed to delete a backup");

        server.mock_room_keys_version().none().expect(1).mount().await;
        let exists = backups
            .exists_on_server()
            .await
            .expect("We should be able to check if backups exist on the server");

        assert!(!exists, "But now there is no backup");
    }

    // Filow patch 6: held uploads send nothing, and claim no steady state,
    // until released; then the room keys that arrived meanwhile go up.
    #[async_test]
    async fn test_held_uploads_wait_for_their_release() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let backups = client.encryption().backups();
        let upload = || {
            Mock::given(method("PUT"))
                .and(wiremock::matchers::path_regex("room_keys/keys$"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(json!({ "etag": "1", "count": 1 })),
                )
        };

        let hold = backups.hold_uploads();
        assert!(backups.uploads_held());

        server.mock_add_room_keys_version().ok().expect(1).mount().await;
        backups.create().await.expect("We should be able to create a new backup");
        {
            let machine = client.olm_machine().await;
            machine
                .as_ref()
                .unwrap()
                .store()
                .import_exported_room_keys(vec![room_key()], |_, _| {})
                .await
                .expect("We should be able to import a room key");
        }

        {
            let _none = upload()
                .expect(0)
                .named("no upload while held")
                .mount_as_scoped(server.server())
                .await;
            backups.backup_room_keys().await.expect("a held upload is no error");
            assert_matches!(
                backups.wait_for_steady_state().await,
                Err(futures::SteadyStateError::BackupDisabled)
            );
            let machine = client.olm_machine().await;
            let counts =
                machine.as_ref().unwrap().backup_machine().room_key_counts().await.unwrap();
            assert_eq!(counts.backed_up, 0);
        }

        let _one = upload()
            .expect(1)
            .named("the held key, once released")
            .mount_as_scoped(server.server())
            .await;
        // Let the upload task run through every trigger it got while held,
        // so the release's own trigger is what sends the key.
        crate::sleep::sleep(Duration::from_millis(300)).await;
        let stored = backups.stored_backup_public_key().await.unwrap().expect("a stored key");
        assert!(backups.release_uploads_to(hold, &stored));
        assert!(!backups.uploads_held());
        assert_eq!(backups.uploads_released_to(), Some(stored));
        // Released, the key goes up on its own, with nobody waiting for it.
        let uploaded = async {
            loop {
                let machine = client.olm_machine().await;
                let counts =
                    machine.as_ref().unwrap().backup_machine().room_key_counts().await.unwrap();
                if counts.backed_up == 1 {
                    break;
                }
                drop(machine);
                crate::sleep::sleep(Duration::from_millis(20)).await;
            }
        };
        matrix_sdk_common::timeout::timeout(uploaded, Duration::from_secs(5))
            .await
            .expect("the held room key goes up once released");
        backups.wait_for_steady_state().await.expect("a steady state once released");
    }

    // Filow patch 6: a hold placed while someone waits for the steady state
    // ends the wait rather than leave it hanging.
    #[async_test]
    async fn test_a_hold_placed_while_waiting_ends_the_wait() {
        use std::future::IntoFuture;

        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let backups = client.encryption().backups();
        server.mock_add_room_keys_version().ok().expect(1).mount().await;
        Mock::given(method("PUT"))
            .and(wiremock::matchers::path_regex("room_keys/keys$"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({ "etag": "1", "count": 1 }))
                    .set_delay(Duration::from_millis(300)),
            )
            .mount(server.server())
            .await;
        backups.create().await.expect("We should be able to create a new backup");
        {
            let machine = client.olm_machine().await;
            machine
                .as_ref()
                .unwrap()
                .store()
                .import_exported_room_keys(vec![room_key()], |_, _| {})
                .await
                .expect("We should be able to import a room key");
        }

        // A second room key arrives while the first is on its way, and the
        // hold comes with it: the second is held, so no steady state comes.
        let session = vodozemac::megolm::GroupSession::new(Default::default());
        let second: ExportedRoomKey = serde_json::from_value(json!({
            "algorithm": "m.megolm.v1.aes-sha2",
            "room_id": "!DovneieKSTkdHKpIXy:morpheus.localhost",
            "sender_key": "DeHIg4gwhClxzFYcmNntPNF9YtsdZbmMy8+3kzCMXHA",
            "session_id": session.session_id(),
            "session_key": vodozemac::megolm::InboundGroupSession::new(
                &session.session_key(),
                Default::default(),
            )
            .export_at(0)
            .unwrap()
            .to_base64(),
            "sender_claimed_keys": {},
            "forwarding_curve25519_key_chain": []
        }))
        .unwrap();
        let wait = backups.wait_for_steady_state();
        let hold = async {
            crate::sleep::sleep(Duration::from_millis(100)).await;
            backups.hold_uploads();
            let machine = client.olm_machine().await;
            machine
                .as_ref()
                .unwrap()
                .store()
                .import_exported_room_keys(vec![second], |_, _| {})
                .await
                .expect("We should be able to import a second room key");
        };
        let (waited, ()) = futures_util::join!(
            matrix_sdk_common::timeout::timeout(wait.into_future(), Duration::from_secs(5)),
            hold
        );
        assert_matches!(
            waited.expect("the wait ends"),
            Err(futures::SteadyStateError::BackupDisabled)
        );
    }

    // Filow patch 6, review of Filow #1691: a release covers the key room
    // keys are encrypted to, not the key stored. A key enabled beside the
    // stored one gets nothing, and a request made for it is dropped rather
    // than handed out again, so the released key gets the room key once it
    // is enabled again.
    #[async_test]
    async fn test_a_release_does_not_cover_a_key_enabled_beside_the_stored_one() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let backups = client.encryption().backups();
        let upload = || {
            Mock::given(method("PUT"))
                .and(wiremock::matchers::path_regex("room_keys/keys$"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(json!({ "etag": "1", "count": 1 })),
                )
        };
        server.mock_add_room_keys_version().ok().expect(1).mount().await;
        let hold = backups.hold_uploads();
        backups.create().await.expect("We should be able to create a new backup");
        let released = backups.stored_backup_public_key().await.unwrap().expect("a stored key");
        assert!(backups.release_uploads_to(hold, &released));
        let machine = client.olm_machine().await;
        let backup_machine = machine.as_ref().unwrap().backup_machine().clone();
        drop(machine);
        let version = backup_machine.backup_version().await.expect("an enabled version");
        let beside = BackupDecryptionKey::new().megolm_v1_public_key();
        beside.set_version(version.clone());
        backup_machine.enable_backup_v1(beside.clone()).await.unwrap();
        assert_eq!(backups.stored_backup_public_key().await.unwrap(), Some(released.clone()));
        assert_eq!(backups.enabled_backup_public_key().await.unwrap(), Some(beside.to_base64()));
        {
            let machine = client.olm_machine().await;
            machine
                .as_ref()
                .unwrap()
                .store()
                .import_exported_room_keys(vec![room_key()], |_, _| {})
                .await
                .expect("We should be able to import a room key");
        }

        {
            let _none = upload()
                .expect(0)
                .named("no upload to the key enabled beside")
                .mount_as_scoped(server.server())
                .await;
            backups.backup_room_keys().await.expect("a held upload is no error");
            assert_matches!(
                backups.wait_for_steady_state().await,
                Err(futures::SteadyStateError::BackupDisabled)
            );
        }

        let _one = upload()
            .expect(1)
            .named("the released key, enabled again")
            .mount_as_scoped(server.server())
            .await;
        let stored = backup_machine
            .get_backup_keys()
            .await
            .unwrap()
            .decryption_key
            .unwrap()
            .megolm_v1_public_key();
        stored.set_version(version);
        backup_machine.enable_backup_v1(stored).await.unwrap();
        backups
            .wait_for_steady_state()
            .await
            .expect("a steady state once the released key is back");
    }

    // Filow patch 6, review of Filow #1691 (L-A): a release meant for an
    // earlier hold cannot undo a later one.
    #[async_test]
    async fn test_a_release_for_an_earlier_hold_is_refused() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let backups = client.encryption().backups();

        let earlier = backups.hold_uploads();
        let later = backups.hold_uploads();
        assert!(later > earlier);
        assert!(!backups.release_uploads_to(earlier, "a key"));
        assert!(backups.uploads_held());
        assert_eq!(backups.uploads_released_to(), None);

        assert!(backups.release_uploads_to(later, "a key"));
        assert_eq!(backups.uploads_released_to().as_deref(), Some("a key"));
    }

    // Filow patch 6, review of Filow #1691 (I-2): a request made under a key
    // no longer enabled is dropped and made again with the key enabled now,
    // which goes up if it is the released one.
    #[async_test]
    async fn test_a_request_made_under_another_key_is_made_again() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let backups = client.encryption().backups();
        server.mock_add_room_keys_version().ok().expect(1).mount().await;
        let hold = backups.hold_uploads();
        backups.create().await.expect("We should be able to create a new backup");
        let released = backups.stored_backup_public_key().await.unwrap().expect("a stored key");
        let machine = client.olm_machine().await;
        let backup_machine = machine.as_ref().unwrap().backup_machine().clone();
        machine
            .as_ref()
            .unwrap()
            .store()
            .import_exported_room_keys(vec![room_key()], |_, _| {})
            .await
            .expect("We should be able to import a room key");
        drop(machine);
        let version = backup_machine.backup_version().await.expect("an enabled version");
        let beside = BackupDecryptionKey::new().megolm_v1_public_key();
        beside.set_version(version.clone());
        backup_machine.enable_backup_v1(beside.clone()).await.unwrap();
        let (_, _, made_under) =
            backup_machine.backup_with_key().await.unwrap().expect("a request");
        assert_eq!(made_under, beside.to_base64());
        let stored = backup_machine
            .get_backup_keys()
            .await
            .unwrap()
            .decryption_key
            .unwrap()
            .megolm_v1_public_key();
        stored.set_version(version);
        backup_machine.enable_backup_v1(stored).await.unwrap();

        let _one = Mock::given(method("PUT"))
            .and(wiremock::matchers::path_regex("room_keys/keys$"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({ "etag": "1", "count": 1 })),
            )
            .expect(1)
            .named("the room key, made again under the released key")
            .mount_as_scoped(server.server())
            .await;
        assert!(backups.release_uploads_to(hold, &released));
        backups.backup_room_keys().await.expect("an upload");
        assert_eq!(backup_machine.room_key_counts().await.unwrap().backed_up, 1);
    }

    // Filow patch 6: without a hold, nothing changes.
    #[async_test]
    async fn test_uploads_are_not_held_by_default() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let backups = client.encryption().backups();
        assert!(!backups.uploads_held());
        assert_eq!(backups.uploads_released_to(), None);
    }

    // Filow patch 6: a release covers one backup key. A key stored later, by
    // any path, is held until released in turn.
    #[async_test]
    async fn test_a_release_covers_only_the_key_it_names() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let backups = client.encryption().backups();
        let upload = || {
            Mock::given(method("PUT"))
                .and(wiremock::matchers::path_regex("room_keys/keys$"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(json!({ "etag": "1", "count": 1 })),
                )
        };
        server.mock_add_room_keys_version().ok().expect(1).mount().await;
        let hold = backups.hold_uploads();
        backups.create().await.expect("We should be able to create a new backup");
        let released = backups.stored_backup_public_key().await.unwrap().expect("a stored key");
        assert!(backups.release_uploads_to(hold, &released));
        let other = BackupDecryptionKey::new();
        backups.adopt_backup_key(&other.to_base64()).await.expect("adopt another key");
        {
            let machine = client.olm_machine().await;
            machine
                .as_ref()
                .unwrap()
                .store()
                .import_exported_room_keys(vec![room_key()], |_, _| {})
                .await
                .expect("We should be able to import a room key");
        }

        {
            let _none = upload()
                .expect(0)
                .named("no upload to a key not released")
                .mount_as_scoped(server.server())
                .await;
            backups.backup_room_keys().await.expect("a held upload is no error");
            assert_matches!(
                backups.wait_for_steady_state().await,
                Err(futures::SteadyStateError::BackupDisabled)
            );
        }

        let _one = upload()
            .expect(1)
            .named("the other key, once released")
            .mount_as_scoped(server.server())
            .await;
        assert!(backups.release_uploads_to(hold, &other.megolm_v1_public_key().to_base64()));
        backups.wait_for_steady_state().await.expect("a steady state once released");
    }

    #[async_test]
    async fn test_waiting_for_steady_state_resets_the_delay() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server.mock_add_room_keys_version().ok().expect(1).mount().await;

        client
            .encryption()
            .backups()
            .create()
            .await
            .expect("We should be able to create a new backup");

        let backups = client.encryption().backups();

        let old_duration =
            { client.inner.e2ee.backup_state.upload_delay.read().unwrap().to_owned() };

        let wait_for_steady_state =
            backups.wait_for_steady_state().with_delay(Duration::from_nanos(100));

        let mut progress_stream = wait_for_steady_state.subscribe_to_progress();

        let task = matrix_sdk_common::executor::spawn({
            let client = client.to_owned();
            async move {
                while let Some(state) = progress_stream.next().await {
                    let Ok(state) = state else {
                        panic!("Error while waiting for the upload state")
                    };

                    match state {
                        UploadState::Idle => (),
                        UploadState::Done => {
                            let current_delay = {
                                client
                                    .inner
                                    .e2ee
                                    .backup_state
                                    .upload_delay
                                    .read()
                                    .unwrap()
                                    .to_owned()
                            };

                            assert_ne!(current_delay, old_duration);
                            break;
                        }
                        _ => panic!("We should not have entered any other state"),
                    }
                }
            }
        });

        wait_for_steady_state.await.expect("We should be able to wait for the steady state");
        task.await.unwrap();

        let current_duration =
            { client.inner.e2ee.backup_state.upload_delay.read().unwrap().to_owned() };

        assert_eq!(old_duration, current_duration);
    }

    /// Given a private backup decryption key, return the matching public key
    /// for that backup
    fn derive_public_key_from(backup_decryption_key: &BackupDecryptionKey) -> Curve25519PublicKey {
        let backup_info = backup_decryption_key.to_backup_info();
        match backup_info {
            RoomKeyBackupInfo::MegolmBackupV1Curve25519AesSha2(megolm_v1_auth_data) => {
                megolm_v1_auth_data.public_key
            }
            RoomKeyBackupInfo::Other { .. } => {
                panic!("Unexpected backup info type")
            }
        }
    }

    /// Add a new secret to the secrets inbox of this client's OlmMachine
    /// containing the supplied backup decryption key.
    async fn queue_backup_decryption_key_secret(
        client: Client,
        secret_backup_decryption_key: &str,
    ) {
        let _guard = client.olm_machine().await;
        let machine = _guard.as_ref().unwrap();
        let transaction_id = TransactionId::new();
        let secret_info = SecretInfo::SecretRequest(SecretName::RecoveryKey);
        let user_id = machine.user_id().to_owned();

        let gossip_request = GossipRequest {
            request_recipient: machine.user_id().to_owned(),
            request_id: transaction_id.clone(),
            info: secret_info.clone(),
            sent_out: true,
        };

        let event = DecryptedSecretSendEvent {
            sender: user_id.clone(),
            recipient: user_id.clone(),
            keys: OlmV1Keys { ed25519: machine.identity_keys().ed25519 },
            recipient_keys: OlmV1Keys { ed25519: machine.identity_keys().ed25519 },
            sender_device_keys: None,
            content: SecretSendContent::new(
                transaction_id.to_owned(),
                secret_backup_decryption_key.to_owned(),
            ),
        };

        let gossipped_secret =
            GossippedSecret { secret_name: SecretName::RecoveryKey, gossip_request, event };

        let changes = Changes { secrets: vec![gossipped_secret.into()], ..Default::default() };

        machine
            .store()
            .save_changes(changes)
            .await
            .expect("We should be able to import a room key");
    }

    #[async_test]
    #[cfg(feature = "experimental-push-secrets")]
    async fn test_push_secret_on_create() {
        let server = MatrixMockServer::new().await;
        server.mock_add_room_keys_version().ok().mount().await;
        server.mock_crypto_endpoints_preset().await;

        // Set up two devices for the test user
        let client = server
            .client_builder_for_crypto_end_to_end(
                user_id!("@example:localhost"),
                device_id!("DEVICEID"),
            )
            .build()
            .await;
        let _other_client = server
            .set_up_new_device_for_encryption(&client, device_id!("OTHERDEVICEID"), vec![])
            .await;

        // both devices are cross-signed
        client.encryption().bootstrap_cross_signing(None).await.unwrap();
        let other_device = client
            .encryption()
            .get_device(user_id!("@example:localhost"), device_id!("OTHERDEVICEID"))
            .await
            .unwrap()
            .unwrap();
        other_device.verify().await.unwrap();
        client.encryption().request_user_identity(user_id!("@example:localhost")).await.unwrap();

        // We create a new backup on one device
        client
            .encryption()
            .backups()
            .create()
            .await
            .expect("We should be able to create a new backup");

        // which should result in pushing the key to our other device (i.e. a
        // to-device event should be sent)
        let (_guard, to_device) =
            server.mock_capture_put_to_device(client.user_id().unwrap()).await;
        client.send_outgoing_requests().await.unwrap();
        to_device.await;
    }
}
