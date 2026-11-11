use anyhow::{Context as _, ensure};
use async_trait::async_trait;
use fedimint_client::Client;
use fedimint_core::config::FederationId;
use fedimint_core::core::ModuleInstanceId;
use fedimint_core::session_outcome::{ConsensusItem, SessionStatus};
use fedimint_core::transaction::Transaction;
use fedimint_simplicity_client::SimplicityClientModule;
use fedimint_simplicity_client::pruning::PruningSnapshot;

use crate::PaymentRequest;

// Deliberately private: production callers cannot turn supplied clocks, CMRs
// or a success boolean into authenticated federation evidence.
#[async_trait]
pub(crate) trait Federation: Send + Sync {
    fn scope(&self) -> (FederationId, ModuleInstanceId);
    async fn snapshot(&self, request: &PaymentRequest) -> anyhow::Result<PruningSnapshot>;
    async fn transactions(&self, session: u64) -> anyhow::Result<Vec<Transaction>>;
    async fn submit(&self, tx: Transaction) -> anyhow::Result<()>;
}

pub(crate) struct ClientFederation<'a>(pub &'a Client);

#[async_trait]
impl Federation for ClientFederation<'_> {
    fn scope(&self) -> (FederationId, ModuleInstanceId) {
        self.0
            .get_first_module::<SimplicityClientModule>()
            .expect("adapter construction verified Simplicity module")
            .scope()
    }

    async fn snapshot(&self, request: &PaymentRequest) -> anyhow::Result<PruningSnapshot> {
        let module = self.0.get_first_module::<SimplicityClientModule>()?;
        let snapshot = module.pruning_snapshot([request.escrow]).await?;
        let stored = snapshot
            .contracts
            .get(&request.escrow)
            .context("missing escrow")?;
        ensure!(
            stored.creation_session == request.funding_session,
            "wrong funding session"
        );
        let transactions = self.transactions(request.funding_session).await?;
        let funding = transactions
            .iter()
            .find(|tx| tx.tx_hash() == request.escrow.txid)
            .context("escrow funding absent from authenticated history")?;
        let output = funding
            .outputs
            .get(usize::try_from(request.escrow.out_idx)?)
            .context("invalid funding outpoint")?;
        ensure!(
            output.module_instance_id() == self.scope().1,
            "wrong funding module"
        );
        let output = output
            .as_any()
            .downcast_ref::<fedimint_simplicity_client::common::ContractOutput>()
            .context("wrong funding output type")?;
        ensure!(
            *output == stored.output,
            "escrow differs from accepted funding"
        );
        Ok(snapshot)
    }

    async fn transactions(&self, session: u64) -> anyhow::Result<Vec<Transaction>> {
        let module = self.0.get_first_module::<SimplicityClientModule>()?;
        let history = module.session_history().await;
        let items = match history.session(session).await? {
            SessionStatus::Complete(outcome) => outcome.items,
            SessionStatus::Pending(items) => items,
            SessionStatus::Initial => vec![],
        };
        Ok(items
            .into_iter()
            .filter_map(|item| match item.item {
                ConsensusItem::Transaction(tx) => Some(tx),
                _ => None,
            })
            .collect())
    }

    async fn submit(&self, tx: Transaction) -> anyhow::Result<()> {
        // Admission is deliberately ignored as a settlement decision. Only
        // authenticated history can advance a claim to Accepted.
        let _ = self.0.api().submit_transaction(tx).await;
        Ok(())
    }
}
