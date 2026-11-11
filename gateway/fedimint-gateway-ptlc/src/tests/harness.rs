use std::collections::BTreeMap;

use bitcoin::hashes::{Hash, sha256};
use fedimint_core::config::FederationId;
use fedimint_core::core::{DynInput, DynModuleConsensusItem, DynOutput};
use fedimint_core::db::mem_impl::MemDatabase;
use fedimint_core::db::{Database, IDatabaseTransactionOpsCoreTyped};
use fedimint_core::module::audit::Audit;
use fedimint_core::module::registry::ModuleDecoderRegistry;
use fedimint_core::module::{AmountUnit, CoreConsensusVersion};
use fedimint_core::secp256k1::{Keypair, SECP256K1};
use fedimint_core::transaction::{Transaction, TransactionSignature};
use fedimint_core::{Amount, OutPoint, PeerId};
use fedimint_dummy_common::DummyInput;
use fedimint_dummy_common::config::{DummyConfig, DummyConfigConsensus, DummyConfigPrivate};
use fedimint_dummy_server::Dummy;
use fedimint_mintv2_common::{Denomination, MintOutput, Note, nonce_message};
use fedimint_mintv2_server::db::BlindedSignatureShareKey;
use fedimint_mintv2_server::{Mint, MintInit};
use fedimint_server::consensus::transaction::{TxProcessingMode, process_transaction_with_dbtx};
use fedimint_server_core::{
    ConfigGenModuleArgs, DynServerModule, ServerModule, ServerModuleInit, ServerModuleRegistry,
    TransactionConsensusContext,
};
use fedimint_simplicity_client::common::SimplicityConsensusItem;
use fedimint_simplicity_client::sign_transaction;
use fedimint_simplicity_server::Simplicity;
use fedimint_simplicity_server::db::{ContractKey, StoredContract};

pub(super) const SIMP: u16 = 4;
pub(super) const MINT: u16 = 5;
pub(super) const DUMMY: u16 = 6;

pub(super) fn key() -> Keypair {
    Keypair::new(SECP256K1, &mut rand::thread_rng())
}
pub(super) fn federation_id() -> FederationId {
    FederationId(sha256::Hash::hash(b"simplicity-test-federation"))
}
pub(super) fn transaction(inputs: Vec<DynInput>, outputs: Vec<DynOutput>) -> Transaction {
    Transaction {
        inputs,
        outputs,
        nonce: rand::random(),
        signatures: TransactionSignature::NaiveMultisig(vec![]),
    }
}

pub(super) struct MintRequest {
    pub(super) key: Keypair,
    blind: tbs::BlindingKey,
    denomination: Denomination,
}
impl MintRequest {
    pub(super) fn new(denomination: Denomination) -> Self {
        Self {
            key: key(),
            blind: tbs::BlindingKey::random(),
            denomination,
        }
    }
    pub(super) fn output(&self) -> DynOutput {
        DynOutput::from_typed(
            MINT,
            MintOutput::new_v0(
                self.denomination,
                tbs::blind_message(nonce_message(self.key.public_key()), self.blind),
                [0; 16],
            ),
        )
    }
}

pub(super) struct Harness {
    pub(super) db: Database,
    pub(super) modules: ServerModuleRegistry,
}
impl Harness {
    pub(super) fn new() -> Self {
        let decoders = ModuleDecoderRegistry::new([
            (
                SIMP,
                fedimint_simplicity_client::common::KIND,
                Simplicity::decoder(),
            ),
            (MINT, fedimint_mintv2_common::KIND, Mint::decoder()),
            (DUMMY, fedimint_dummy_common::KIND, Dummy::decoder()),
        ]);
        let db = Database::new(MemDatabase::new(), decoders);
        let peers = vec![PeerId::from(0)];
        let cfg = MintInit
            .trusted_dealer_gen(
                &peers,
                &ConfigGenModuleArgs {
                    network: bitcoin::Network::Regtest,
                    disable_base_fees: true,
                },
            )
            .remove(&peers[0])
            .unwrap()
            .to_typed()
            .unwrap();
        let modules = ServerModuleRegistry::new([
            (
                SIMP,
                fedimint_simplicity_client::common::KIND,
                DynServerModule::from(Simplicity::new_for_testing(peers).unwrap()),
            ),
            (
                MINT,
                fedimint_mintv2_common::KIND,
                DynServerModule::from(Mint::new(cfg, db.with_prefix_module_id(MINT).0)),
            ),
            (
                DUMMY,
                fedimint_dummy_common::KIND,
                DynServerModule::from(Dummy::new(DummyConfig {
                    private: DummyConfigPrivate,
                    consensus: DummyConfigConsensus,
                })),
            ),
        ]);
        Self { db, modules }
    }
    pub(super) async fn process(&self, tx: &Transaction, session: u64) -> anyhow::Result<()> {
        let mut dbtx = self.db.begin_transaction().await;
        let result = process_transaction_with_dbtx(
            self.modules.clone(),
            &mut dbtx.to_ref_nc(),
            tx,
            CoreConsensusVersion::new(2, 1),
            TxProcessingMode::Consensus,
            TransactionConsensusContext {
                federation_id: federation_id(),
                session_index: session,
            },
        )
        .await;
        match result {
            Ok(()) => {
                dbtx.commit_tx_result().await?;
                Ok(())
            }
            Err(error) => {
                dbtx.ignore_uncommitted();
                Err(anyhow::anyhow!(error))
            }
        }
    }
    pub(super) async fn check_submission(
        &self,
        tx: &Transaction,
        session: u64,
    ) -> anyhow::Result<()> {
        let mut dbtx = self.db.begin_transaction().await;
        let result = process_transaction_with_dbtx(
            self.modules.clone(),
            &mut dbtx.to_ref_nc(),
            tx,
            CoreConsensusVersion::new(2, 1),
            TxProcessingMode::Submission,
            TransactionConsensusContext {
                federation_id: federation_id(),
                session_index: session,
            },
        )
        .await;
        dbtx.ignore_uncommitted();
        result.map_err(anyhow::Error::from)
    }
    pub(super) async fn fund(&self, outputs: Vec<DynOutput>) -> Transaction {
        let key = key();
        let mut tx = transaction(
            vec![DynInput::from_typed(
                DUMMY,
                DummyInput {
                    amount: Amount::from_sats(100_000),
                    unit: AmountUnit::BITCOIN,
                    pub_key: key.public_key(),
                },
            )],
            outputs,
        );
        sign_transaction(&mut tx, &[key]).unwrap();
        self.process(&tx, 0).await.unwrap();
        tx
    }
    pub(super) async fn note(&self, request: &MintRequest, point: OutPoint) -> Note {
        let db = self.db.with_prefix_module_id(MINT).0;
        let share = db
            .begin_transaction_nc()
            .await
            .get_value(&BlindedSignatureShareKey(point))
            .await
            .unwrap();
        let signature = tbs::aggregate_signature_shares(&BTreeMap::from([(0, share)]));
        Note {
            denomination: request.denomination,
            nonce: request.key.public_key(),
            signature: tbs::unblind_signature(request.blind, signature),
        }
    }
    pub(super) async fn contract(&self, point: OutPoint) -> Option<StoredContract> {
        self.db
            .with_prefix_module_id(SIMP)
            .0
            .begin_transaction_nc()
            .await
            .get_value(&ContractKey(point))
            .await
    }
    pub(super) async fn vote(&self, count: u64) {
        let db = self.db.with_prefix_module_id(SIMP).0;
        let mut dbtx = db.begin_transaction().await;
        self.modules
            .get_expect(SIMP)
            .process_consensus_item(
                &mut dbtx.to_ref_nc(),
                &DynModuleConsensusItem::from_typed(
                    SIMP,
                    SimplicityConsensusItem::BlockCount(count),
                ),
                PeerId::from(0),
            )
            .await
            .unwrap();
        dbtx.commit_tx_result().await.unwrap();
    }
    pub(super) async fn audit(&self) -> i64 {
        let db = self.db.with_prefix_module_id(SIMP).0;
        let mut audit = Audit::default();
        self.modules
            .get_expect(SIMP)
            .audit(&mut db.begin_transaction_nc().await, &mut audit, SIMP)
            .await;
        audit.net_assets().unwrap().milli_sat
    }
}
