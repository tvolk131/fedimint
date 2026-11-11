//! Opt-in gateway settlement for experimental Simplicity PTLCs.
//! No HTTP endpoint and no Lightning node PTLC implementation are provided.
//! See the crate README for trust, crash consistency and inclusion limits.
pub mod backend;
mod federation;
#[cfg(any(test, feature = "simulator"))]
pub mod simulator;
mod store;
#[cfg(test)]
mod tests;

use std::sync::Arc;

use anyhow::{Context as _, ensure};
use backend::{ExternalPayment, ExternalPtlcBackend, ExternalStatus, PaymentId};
use bitcoin::hashes::Hash as _;
use federation::{ClientFederation, Federation};
use fedimint_client::Client;
use fedimint_core::core::{DynInput, ModuleInstanceId};
use fedimint_core::db::Database;
use fedimint_core::encoding::{Decodable as _, Encodable as _};
use fedimint_core::module::CommonModuleInit as _;
use fedimint_core::module::registry::ModuleDecoderRegistry;
use fedimint_core::secp256k1::{Keypair, SecretKey, XOnlyPublicKey};
use fedimint_core::transaction::Transaction;
use fedimint_core::{Amount, OutPoint};
use fedimint_derive_secret::DerivableSecret;
use fedimint_simplicity_client::compiler::{Value, ValueConstructible as _};
use fedimint_simplicity_client::pruning::PruningSnapshot;
use fedimint_simplicity_client::ptlc::{AdaptorSignature, Ptlc, SpendPath};
use fedimint_simplicity_client::{
    SimplicityClientModule, common, owner_program, sign_transaction, signature_value,
};
use serde::{Deserialize, Serialize};
use simplicity::dag::DagLike as _;
use store::Store;
use tokio::sync::Mutex;

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
pub enum Direction {
    Outgoing,
    Incoming,
}

/// Public agreed terms. The backend route and transcript are sensitive locally.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct PaymentRequest {
    pub direction: Direction,
    pub terms: Ptlc,
    pub escrow: OutPoint,
    pub funding_session: u64,
    pub payout_key: XOnlyPublicKey,
    /// Caps the entire escrow-minus-payout difference, including overpayment.
    pub max_fee: Amount,
    pub external: ExternalPayment,
}

/// An exact unsigned claim proposal. Use the canonical unpruned input with
/// `Ptlc::placeholder_witnesses(Claim)`. Only this input's program/witness and
/// outer signatures are replaced; outputs, nonce and claim key are immutable.
/// Fee sizing uses this conservative input; final actual fees are checked too.
pub struct Request {
    pub payment: PaymentRequest,
    pub proposal: Transaction,
    /// Required from the payer for outgoing payments. For incoming payments
    /// the gateway creates and durably retains this transcript itself.
    pub adaptor: Option<AdaptorSignature>,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
pub enum Status {
    /// Start was durably recorded. Only query the same external payment now.
    ExternalUnknown,
    ExternalHeld,
    ExternalFailed,
    /// A valid external scalar is durable, but no claim has been submitted.
    /// Late settlement may leave this state requiring manual handling.
    ExternalSettled,
    /// A scalar is saved; the exact claim is durable before submission.
    ClaimPending,
    /// Authenticated federation history contains the agreed claim.
    ClaimAccepted,
    /// Incoming external hold settled after authenticated claim observation.
    Complete,
}

#[derive(Serialize, Deserialize)]
struct Record {
    agreement: Vec<u8>,
    payment: PaymentRequest,
    proposal: Vec<u8>,
    adaptor: AdaptorSignature,
    scalar: Option<[u8; 32]>,
    claim: Option<Vec<u8>>,
    status: Status,
}

/// Distinct gateway claim and refund authorities. Keep the refund key in the
/// application's wallet; this adapter verifies ownership but never refunds.
/// Secret-bearing keys deliberately omit Debug.
pub struct GatewayKeys {
    pub claim: Keypair,
    pub refund: Keypair,
}

/// Single gateway worker per dedicated database and backend account. Keep the
/// database under the normal exclusive process lock. Do not run independent
/// workers on copies of it. The encryption root and gateway key must be stable.
/// All secret-bearing types deliberately omit Debug.
pub struct Adapter<'a> {
    federation: Box<dyn Federation + 'a>,
    backend: Arc<dyn ExternalPtlcBackend>,
    store: Store,
    key: Keypair,
    refund: XOnlyPublicKey,
    margin: u64,
    lock: Mutex<()>,
}

impl<'a> Adapter<'a> {
    /// Connect to the first registered Simplicity instance of a real client.
    /// `db` must be a dedicated, durable gateway database, never wallet tables.
    /// `margin` is a block-count safety policy, not an inclusion guarantee.
    pub fn new(
        client: &'a Client,
        db: Database,
        root: &DerivableSecret,
        backend: Arc<dyn ExternalPtlcBackend>,
        keys: GatewayKeys,
        margin: u64,
    ) -> anyhow::Result<Self> {
        client.get_first_module::<SimplicityClientModule>()?;
        Self::with_federation(
            Box::new(ClientFederation(client)),
            db,
            root,
            backend,
            keys,
            margin,
        )
    }

    fn with_federation(
        federation: Box<dyn Federation + 'a>,
        db: Database,
        root: &DerivableSecret,
        backend: Arc<dyn ExternalPtlcBackend>,
        keys: GatewayKeys,
        margin: u64,
    ) -> anyhow::Result<Self> {
        let key = keys.claim;
        let refund = keys.refund.x_only_public_key().0;
        ensure!(
            key.x_only_public_key().0 != refund,
            "gateway claim and refund keys must differ"
        );
        let caps = backend.capabilities();
        ensure!(
            caps.full_point_ptlc && caps.bitcoin_block_count && caps.durable_idempotency,
            "backend lacks required PTLC capabilities"
        );
        ensure!(margin > 0, "PTLC margin must be positive");
        Ok(Self {
            store: Store::new(
                db,
                &root.tweak(
                    &(backend.identity(), key.public_key(), refund, margin)
                        .consensus_encode_to_vec(),
                ),
                federation.scope(),
            ),
            federation,
            backend,
            key,
            refund,
            margin,
            lock: Mutex::new(()),
        })
    }

    /// Stable scoped identifier, also usable when `start` returns an error
    /// after durable persistence. Errors never imply that an external
    /// payment failed.
    pub fn payment_id(&self, point: OutPoint) -> PaymentId {
        (
            "fedimint/gateway/ptlc/payment/v1".to_owned(),
            self.federation.scope(),
            point,
        )
            .consensus_hash_sha256()
            .to_byte_array()
    }

    fn decode(&self, bytes: &[u8]) -> anyhow::Result<Transaction> {
        let modules = ModuleDecoderRegistry::new([(
            self.federation.scope().1,
            common::KIND,
            common::SimplicityCommonInit::decoder(),
        )]);
        Ok(Transaction::consensus_decode_whole(bytes, &modules)?)
    }

    fn digest(&self, tx: &Transaction) -> anyhow::Result<[u8; 32]> {
        let (fed, module) = self.federation.scope();
        Ok(common::signature_hash(fed, module, tx)?)
    }

    fn validate(
        &self,
        payment: &PaymentRequest,
        tx: &Transaction,
        snapshot: &PruningSnapshot,
    ) -> anyhow::Result<()> {
        let module = self.federation.scope().1;
        let terms = &payment.terms;
        let escrow = snapshot
            .contracts
            .get(&payment.escrow)
            .context("missing authenticated escrow")?;
        terms.validate_output(&escrow.output)?;
        ensure!(
            escrow.creation_session == payment.funding_session,
            "wrong funding session"
        );
        ensure!(
            snapshot
                .block_count
                .checked_add(self.margin)
                .context("clock overflow")?
                < terms.expiry_block_count,
            "unsafe PTLC expiry"
        );
        ensure!(
            payment.external.direction == payment.direction
                && payment.external.point == terms.payment_point
                && payment.external.amount.msats > 0,
            "external payment terms mismatch"
        );
        let gateway = self.key.x_only_public_key().0;
        match payment.direction {
            Direction::Outgoing => {
                ensure!(
                    terms.claimant == gateway && payment.payout_key == gateway,
                    "gateway must own claim and payout"
                );
                ensure!(
                    payment.external.expiry_block_count
                        > snapshot
                            .block_count
                            .checked_add(self.margin)
                            .context("clock overflow")?
                        && payment
                            .external
                            .expiry_block_count
                            .checked_add(self.margin)
                            .context("expiry overflow")?
                            <= terms.expiry_block_count,
                    "unsafe outgoing external expiry"
                );
            }
            Direction::Incoming => {
                ensure!(
                    terms.funder == gateway
                        && terms.refund == self.refund
                        && terms.claimant == payment.payout_key,
                    "gateway must fund recipient claim"
                );
                ensure!(
                    terms
                        .expiry_block_count
                        .checked_add(self.margin)
                        .context("expiry overflow")?
                        <= payment.external.expiry_block_count,
                    "unsafe incoming external expiry"
                );
                ensure!(
                    payment.external.amount.msats
                        >= terms
                            .amount
                            .msats
                            .checked_add(common::output_fee(&escrow.output).msats)
                            .context("amount overflow")?,
                    "incoming payment does not cover escrow creation"
                );
            }
        }
        ensure!(
            tx.consensus_encode_to_vec().len() <= Transaction::MAX_TX_SIZE,
            "claim proposal exceeds transaction size limit"
        );
        ensure!(
            matches!(&tx.signatures, fedimint_core::transaction::TransactionSignature::NaiveMultisig(signatures) if signatures.is_empty()),
            "claim proposal must be unsigned"
        );
        ensure!(
            tx.inputs.len() == 1 && tx.outputs.len() == 1,
            "expected one escrow and one payout"
        );
        let input = contract_input(tx, module)?;
        ensure!(
            input.outpoint == payment.escrow
                && input.claim_key.x_only_public_key().0 == terms.claimant,
            "wrong escrow or claim authority"
        );
        if payment.direction == Direction::Outgoing {
            ensure!(
                input.claim_key == self.key.public_key(),
                "outgoing claim requires the gateway's exact full public key"
            );
        }
        let expected = terms.program()?.input(
            payment.escrow,
            input.claim_key,
            Ptlc::placeholder_witnesses(SpendPath::Claim),
        )?;
        ensure!(
            *input == expected,
            "proposal is not canonical unsigned claim"
        );
        let output = &tx.outputs[0];
        ensure!(output.module_instance_id() == module, "wrong payout module");
        let output = output
            .as_any()
            .downcast_ref::<common::ContractOutput>()
            .context("wrong payout type")?;
        ensure!(
            output.recovery.len() <= common::MAX_RECOVERY_BYTES
                && output.version == common::EXECUTION_VERSION
                && output.bundle() == Some(&Default::default())
                && output.cmr == owner_program(payment.payout_key)?.cmr()
                && output.state == [0; 32]
                && output.amount.msats > 0,
            "wrong payout destination or asset bundle"
        );
        let charged = terms
            .amount
            .msats
            .checked_sub(output.amount.msats)
            .context("payout exceeds escrow")?;
        ensure!(
            charged <= payment.max_fee.msats,
            "claim exceeds agreed fee ceiling"
        );
        let fee = common::runtime::input_fee(input)?
            .msats
            .checked_add(common::output_fee(output).msats)
            .context("fee overflow")?;
        ensure!(
            charged >= fee,
            "claim does not cover actual output and input fees"
        );
        if payment.direction == Direction::Outgoing {
            ensure!(
                payment.external.amount <= output.amount,
                "external payment exceeds gateway payout"
            );
        }
        Ok(())
    }

    /// Persist the immutable agreement before the single external start call.
    /// Duplicates only reconcile. A crash before start may strand this ID in
    /// Unknown; even a NotFound response does not authorize another payment.
    pub async fn start(&self, request: Request) -> anyhow::Result<PaymentId> {
        let _guard = self.lock.lock().await;
        let id = self.payment_id(request.payment.escrow);
        let proposal = request.proposal.consensus_encode_to_vec();
        let agreement = serde_json::to_vec(&(
            &request.payment,
            &proposal,
            &request.adaptor,
            self.backend.identity(),
            self.key.public_key(),
            self.margin,
        ))?;
        // Reject changed duplicate requests even after the escrow was spent.
        if let Some(previous) = self.store.get(id).await? {
            ensure!(previous.agreement == agreement, "changed PTLC request");
            self.reconcile_locked(id).await?;
            return Ok(id);
        }
        let snapshot = self.federation.snapshot(&request.payment).await?;
        self.validate(&request.payment, &request.proposal, &snapshot)?;
        let digest = self.digest(&request.proposal)?;
        let adaptor = match request.payment.direction {
            Direction::Outgoing => request.adaptor.clone().context("missing payer adaptor")?,
            Direction::Incoming => {
                ensure!(
                    request.adaptor.is_none(),
                    "incoming adaptor must be gateway generated"
                );
                AdaptorSignature::encrypt(&self.key, request.payment.terms.payment_point, digest)
            }
        };
        ensure!(
            adaptor.verify(
                request.payment.terms.funder,
                request.payment.terms.payment_point,
                digest
            ),
            "invalid adaptor"
        );
        let record = Record {
            agreement,
            payment: request.payment.clone(),
            proposal,
            adaptor,
            scalar: None,
            claim: None,
            status: Status::ExternalUnknown,
        };
        let fresh = self.store.insert(id, record).await?;
        if fresh {
            // Repeat quorum checks after durable recording, immediately before
            // paying. Failure retains the ID and never authorizes a new start.
            let snapshot = self.federation.snapshot(&request.payment).await?;
            self.validate(&request.payment, &request.proposal, &snapshot)?;
            // Transport uncertainty permits durable lookup only.
            if let Ok(status) = self.backend.start(id, &request.payment.external).await {
                self.apply_external(id, status).await?;
            }
        } else {
            self.reconcile_locked(id).await?;
        }
        Ok(id)
    }

    pub async fn status(&self, id: PaymentId) -> anyhow::Result<Status> {
        Ok(self.store.read(id).await?.status)
    }

    /// Incoming adaptor is disclosed only after the backend authenticates its
    /// held incoming payment. The online recipient completes and submits it.
    pub async fn incoming_adaptor(&self, id: PaymentId) -> anyhow::Result<AdaptorSignature> {
        let record = self.store.read(id).await?;
        ensure!(
            record.payment.direction == Direction::Incoming
                && record.status == Status::ExternalHeld,
            "incoming external hold not authenticated"
        );
        let tx = self.decode(&record.proposal)?;
        let snapshot = self.federation.snapshot(&record.payment).await?;
        self.validate(&record.payment, &tx, &snapshot)?;
        Ok(record.adaptor)
    }

    pub async fn reconcile(&self, id: PaymentId) -> anyhow::Result<Status> {
        let _guard = self.lock.lock().await;
        self.reconcile_locked(id).await?;
        self.status(id).await
    }

    async fn reconcile_locked(&self, id: PaymentId) -> anyhow::Result<()> {
        let status = self.backend.lookup(id).await?;
        self.apply_external(id, status).await
    }

    async fn apply_external(&self, id: PaymentId, external: ExternalStatus) -> anyhow::Result<()> {
        let mut record = self.store.read(id).await?;
        // A local terminal state never authorizes a new external side effect.
        if matches!(record.status, Status::ExternalFailed | Status::Complete) {
            return Ok(());
        }
        match external {
            ExternalStatus::Unknown => return Ok(()),
            ExternalStatus::Failed(payment) => {
                ensure!(
                    payment == record.payment.external,
                    "backend changed payment terms"
                );
                ensure!(
                    record.scalar.is_none() && record.claim.is_none(),
                    "backend contradicted settlement"
                );
                record.status = Status::ExternalFailed;
            }
            ExternalStatus::Held(payment) => {
                ensure!(
                    payment == record.payment.external,
                    "backend changed payment terms"
                );
                if record.payment.direction == Direction::Incoming {
                    if record.status == Status::ClaimAccepted {
                        let scalar = SecretKey::from_slice(
                            &record.scalar.context("missing accepted claim scalar")?,
                        )?;
                        // Repeating settle completes this same hold only. It
                        // cannot create or replay an outgoing payment.
                        let result = self.backend.settle(id, &payment, &scalar).await;
                        if let Ok(ExternalStatus::Settled(terms, returned)) = result {
                            ensure!(
                                terms == payment && returned == scalar,
                                "backend settlement mismatch"
                            );
                            record.status = Status::Complete;
                        }
                    } else if record.status == Status::ExternalUnknown {
                        record.status = Status::ExternalHeld;
                    }
                }
            }
            ExternalStatus::Settled(payment, scalar) => {
                ensure!(
                    payment == record.payment.external
                        && scalar.public_key(fedimint_core::secp256k1::SECP256K1)
                            == record.payment.terms.payment_point,
                    "backend returned wrong terms or full payment scalar"
                );
                if record.payment.direction == Direction::Incoming {
                    ensure!(
                        record.status == Status::ClaimAccepted,
                        "incoming settled before accepted claim"
                    );
                    ensure!(
                        record.scalar == Some(scalar.secret_bytes()),
                        "incoming scalar mismatch"
                    );
                    record.status = Status::Complete;
                } else {
                    record.scalar = Some(scalar.secret_bytes());
                    if record.claim.is_none() {
                        record.status = Status::ExternalSettled;
                    }
                    // Persist the valid scalar before further network calls.
                    self.store.write(id, record).await?;
                    return self.claim_outgoing(id).await;
                }
            }
        }
        self.store.write(id, record).await
    }

    async fn claim_outgoing(&self, id: PaymentId) -> anyhow::Result<()> {
        let mut record = self.store.read(id).await?;
        if record.status == Status::ClaimAccepted {
            return Ok(());
        }
        let tx = if let Some(claim) = &record.claim {
            // Retry only byte-for-byte the durable submitted transaction. No
            // new authorization, funding, fee bump or alternate payout.
            self.decode(claim)?
        } else {
            let mut tx = self.decode(&record.proposal)?;
            let snapshot = self.federation.snapshot(&record.payment).await?;
            self.validate(&record.payment, &tx, &snapshot)?;
            let (fed, module) = self.federation.scope();
            let terms = &record.payment.terms;
            let scalar = SecretKey::from_slice(&record.scalar.context("missing payment scalar")?)?;
            let completed = record.adaptor.complete(
                terms.funder,
                terms.payment_point,
                self.digest(&tx)?,
                &scalar,
            )?;
            let env = snapshot.environment(fed, module, &tx, 0)?;
            let claimant = signature_value(fed, module, &tx, &self.key)?;
            let input = terms.program()?.input_with_environment(
                record.payment.escrow,
                self.key.public_key(),
                Ptlc::witnesses(
                    SpendPath::Claim,
                    Value::byte_array(*completed.as_ref()),
                    claimant,
                ),
                &env,
            )?;
            let fee = common::runtime::execute(&input, &env)?.msats;
            let output = tx.outputs[0]
                .as_any()
                .downcast_ref::<common::ContractOutput>()
                .context("missing payout")?;
            ensure!(
                fee.checked_add(common::output_fee(output).msats)
                    .context("fee overflow")?
                    <= terms.amount.msats - output.amount.msats,
                "completed claim fee exceeds funded budget"
            );
            tx.inputs[0] = DynInput::from_typed(module, input);
            sign_transaction(&mut tx, &[self.key])?;
            record.claim = Some(tx.consensus_encode_to_vec());
            record.status = Status::ClaimPending;
            self.store.write(id, record).await?;
            tx
        };
        self.federation.submit(tx).await
    }

    /// Read an authenticated session and extract only from its actual published
    /// claim witness, never a caller-provided scalar or success indication.
    /// Session indices are locators, not authentication. Rejected publication
    /// can reveal the scalar but cannot trigger incoming external settlement.
    pub async fn observe_claim(&self, id: PaymentId, session: u64) -> anyhow::Result<Status> {
        let _guard = self.lock.lock().await;
        let mut record = self.store.read(id).await?;
        ensure!(
            !matches!(
                record.status,
                Status::ExternalUnknown | Status::ExternalFailed
            ),
            "external payment not established"
        );
        if record.status == Status::Complete {
            return Ok(Status::Complete);
        }
        let proposal = self.decode(&record.proposal)?;
        let digest = self.digest(&proposal)?;
        for tx in self.federation.transactions(session).await? {
            if self.digest(&tx).ok() != Some(digest) {
                continue;
            }
            let input = contract_input(&tx, self.federation.scope().1)?;
            ensure!(
                input.outpoint == record.payment.escrow,
                "wrong observed escrow"
            );
            let program = common::runtime::decode_program(input)?;
            let scalar = program
                .post_order_iter::<simplicity::dag::InternalSharing>()
                .find_map(|node| {
                    let simplicity::node::Inner::Witness(value) = node.node.inner() else {
                        return None;
                    };
                    let bytes = value.raw_byte_iter().collect::<Vec<_>>();
                    let signature =
                        fedimint_core::secp256k1::schnorr::Signature::from_slice(&bytes).ok()?;
                    record
                        .adaptor
                        .extract(
                            record.payment.terms.funder,
                            record.payment.terms.payment_point,
                            digest,
                            &signature,
                        )
                        .ok()
                })
                .context("accepted spend did not publish agreed claim signature")?;
            if let Some(claim) = &record.claim {
                ensure!(
                    *claim == tx.consensus_encode_to_vec(),
                    "accepted claim differs from durable claim"
                );
            }
            record.scalar = Some(scalar.secret_bytes());
            record.claim = Some(tx.consensus_encode_to_vec());
            record.status = Status::ClaimAccepted;
            self.store.write(id, record).await?;
            self.reconcile_locked(id).await?;
            return self.status(id).await;
        }
        anyhow::bail!("agreed claim absent from authenticated session")
    }
}

fn contract_input(
    tx: &Transaction,
    module: ModuleInstanceId,
) -> anyhow::Result<&common::ContractInput> {
    ensure!(
        tx.inputs.len() == 1 && tx.inputs[0].module_instance_id() == module,
        "wrong claim inputs"
    );
    tx.inputs[0]
        .as_any()
        .downcast_ref::<common::ContractInput>()
        .context("wrong claim input type")
}
