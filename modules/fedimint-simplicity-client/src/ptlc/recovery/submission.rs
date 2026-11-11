//! Narrow, fully funded submission; bypasses the auto-funding builder while
//! using the existing core executor's durable exact-transaction submission.
use fedimint_client_module::transaction::{
    TRANSACTION_SUBMISSION_MODULE_INSTANCE, TxSubmissionStates, TxSubmissionStatesSM,
};
use fedimint_core::core::{IntoDynInstance as _, OperationId};
use fedimint_core::db::IDatabaseTransactionOpsCoreTyped as _;
use fedimint_core::impl_db_record;
use fedimint_core::transaction::Transaction;

use super::*;
pub use crate::states::OperationStatus as ExactStatus;
use crate::states::{OperationStatus, SimplicityState};
use crate::wallet::db;

/// Local operation identity, retained across process restarts. It is never
/// recreated by mnemonic recovery. Full transaction bytes live only in the
/// protected core executor database until they are published.
#[derive(Debug, Clone, Eq, PartialEq, Encodable, Decodable)]
pub struct ExactAttempt {
    pub operation_id: OperationId,
    pub txid: TransactionId,
}
#[derive(Debug, Clone, Encodable, Decodable, Serialize)]
struct AttemptKey(OutPoint);
// Additive, feature-specific module-local record. No state machine encodings
// or existing wallet records are changed.
impl_db_record!(key = AttemptKey, value = ExactAttempt, db_prefix = 0x40);

impl SimplicityClientModule {
    pub async fn exact_ptlc_attempt(&self, point: OutPoint) -> Option<ExactAttempt> {
        self.store
            .db
            .begin_transaction_nc()
            .await
            .get_value(&AttemptKey(point))
            .await
    }

    /// Explicit authorization to submit a recovered exact claim. Repeating this
    /// call returns the SAME durable attempt, including after rejection. It
    /// never calls a payment service, creates ecash inputs or adjusts outputs.
    /// `operation_status`/`await_operation` use core quorum rejection and
    /// authenticated history synchronization; transport uncertainty stays
    /// submitted. The core executor resumes the same bytes after DB restart.
    pub async fn submit_ptlc_claim(&self, point: OutPoint) -> anyhow::Result<ExactAttempt> {
        if let Some(attempt) = self.exact_ptlc_attempt(point).await {
            return Ok(attempt);
        }
        self.sync().await?;
        let recovered = self
            .recovered_ptlcs()
            .await?
            .into_iter()
            .find(|ptlc| ptlc.outpoint == point)
            .context("unknown owned PTLC")?;
        let snapshot = self.pruning_snapshot([point]).await?;
        let tx = recovered.exact_claim(&self.ptlc_recovery_keys(), &snapshot)?;
        self.persist_exact_claim(point, tx).await
    }

    async fn persist_exact_claim(
        &self,
        point: OutPoint,
        tx: Transaction,
    ) -> anyhow::Result<ExactAttempt> {
        let mut dbtx = self.store.db.begin_transaction().await;
        if let Some(attempt) = dbtx.get_value(&AttemptKey(point)).await {
            return Ok(attempt);
        }
        ensure!(
            !self.store.is_recovering().await,
            "wallet recovery must finish first"
        );
        let contract: WalletContract = dbtx
            .get_value(&db::ContractKey(point))
            .await
            .context("unknown escrow")?;
        ensure!(contract.spent_by.is_none(), "escrow already spent");
        ensure!(
            dbtx.get_value(&db::ReservationKey(point)).await.is_none(),
            "escrow is reserved"
        );
        let attempt = ExactAttempt {
            operation_id: OperationId::new_random(),
            txid: tx.tx_hash(),
        };
        dbtx.insert_new_entry(&AttemptKey(point), &attempt).await;
        dbtx.insert_new_entry(&db::ReservationKey(point), &attempt.operation_id)
            .await;
        dbtx.insert_new_entry(&db::OperationResultKey(attempt.operation_id), &None)
            .await;
        self.context
            .manual_operation_start_dbtx(
                &mut dbtx.to_ref_nc(),
                attempt.operation_id,
                "simplicity-ptlc-exact-v1",
                (),
                vec![
                    TxSubmissionStatesSM {
                        operation_id: attempt.operation_id,
                        state: TxSubmissionStates::Created(tx),
                    }
                    .into_dyn(TRANSACTION_SUBMISSION_MODULE_INSTANCE),
                    SimplicityState {
                        operation_id: attempt.operation_id,
                        txid: attempt.txid,
                        inputs: vec![point],
                        status: OperationStatus::Submitted,
                    }
                    .into_dyn(self.store.module),
                ],
            )
            .await?;
        crate::intent::advance_revision(&mut dbtx.to_ref_nc()).await;
        dbtx.commit_tx_result().await?;
        Ok(attempt)
    }
}
