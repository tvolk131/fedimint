use anyhow::{Context as _, ensure};
use fedimint_core::db::{Database, IDatabaseTransactionOpsCoreTyped};
use fedimint_core::encoding::{Decodable, Encodable};
use fedimint_core::{impl_db_lookup, impl_db_record};
use fedimint_derive_secret::DerivableSecret;
use serde::{Deserialize, Serialize};

use crate::backend::PaymentId;
use crate::{Adapter, Record};

#[derive(Debug, Encodable, Decodable, Serialize)]
struct PaymentKey(PaymentId);
#[derive(Debug, Encodable, Decodable)]
struct PaymentPrefix;
impl_db_record!(key = PaymentKey, value = Vec<u8>, db_prefix = 0x01);
impl_db_lookup!(key = PaymentKey, query_prefix = PaymentPrefix);

#[derive(Serialize, Deserialize)]
struct Envelope {
    version: u32,
    id: PaymentId,
    scope: (fedimint_core::config::FederationId, u16),
    record: Record,
}

pub(crate) struct Store {
    pub db: Database,
    key: fedimint_aead::LessSafeKey,
    scope: (fedimint_core::config::FederationId, u16),
}

impl Store {
    pub fn new(
        db: Database,
        root: &DerivableSecret,
        scope: (fedimint_core::config::FederationId, u16),
    ) -> Self {
        Self {
            db,
            key: fedimint_aead::LessSafeKey::new(
                root.tweak(
                    &("fedimint/gateway/ptlc/local/v1".to_owned(), scope).consensus_encode_to_vec(),
                )
                .to_chacha20_poly1305_key(),
            ),
            scope,
        }
    }

    pub fn encode(&self, id: PaymentId, record: Record) -> anyhow::Result<Vec<u8>> {
        Ok(fedimint_aead::encrypt(
            serde_json::to_vec(&Envelope {
                version: 1,
                id,
                scope: self.scope,
                record,
            })?,
            &self.key,
        )?)
    }

    pub fn decode(&self, id: PaymentId, mut ciphertext: Vec<u8>) -> anyhow::Result<Record> {
        let envelope: Envelope =
            serde_json::from_slice(fedimint_aead::decrypt(&mut ciphertext, &self.key)?)?;
        ensure!(
            envelope.version == 1 && envelope.id == id && envelope.scope == self.scope,
            "wrong PTLC database binding"
        );
        Ok(envelope.record)
    }

    pub async fn get(&self, id: PaymentId) -> anyhow::Result<Option<Record>> {
        self.db
            .begin_transaction_nc()
            .await
            .get_value(&PaymentKey(id))
            .await
            .map(|ciphertext| self.decode(id, ciphertext))
            .transpose()
    }

    pub async fn read(&self, id: PaymentId) -> anyhow::Result<Record> {
        self.get(id).await?.context("unknown PTLC payment")
    }

    pub async fn write(&self, id: PaymentId, record: Record) -> anyhow::Result<()> {
        let ciphertext = self.encode(id, record)?;
        let mut dbtx = self.db.begin_transaction().await;
        dbtx.insert_entry(&PaymentKey(id), &ciphertext).await;
        dbtx.commit_tx_result().await?;
        Ok(())
    }

    /// Atomic insert before external effects. Commit conflicts prevent two
    /// concurrently constructed adapters from both dispatching the escrow.
    pub async fn insert(&self, id: PaymentId, record: Record) -> anyhow::Result<bool> {
        let mut dbtx = self.db.begin_transaction().await;
        if let Some(ciphertext) = dbtx.get_value(&PaymentKey(id)).await {
            let previous = self.decode(id, ciphertext)?;
            ensure!(
                previous.agreement == record.agreement,
                "changed PTLC request"
            );
            return Ok(false);
        }
        dbtx.insert_new_entry(&PaymentKey(id), &self.encode(id, record)?)
            .await;
        dbtx.commit_tx_result().await?;
        Ok(true)
    }
}

impl Adapter<'_> {
    /// List durable IDs for reconciliation after restart; no secret material.
    pub async fn payments(&self) -> Vec<PaymentId> {
        use futures::StreamExt as _;
        self.store
            .db
            .begin_transaction_nc()
            .await
            .find_by_prefix(&PaymentPrefix)
            .await
            .map(|(key, _)| key.0)
            .collect()
            .await
    }
}
