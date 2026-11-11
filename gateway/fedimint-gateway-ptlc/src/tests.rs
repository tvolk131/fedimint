mod harness;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use fedimint_core::config::FederationId;
use fedimint_core::core::DynOutput;
use fedimint_core::db::mem_impl::MemDatabase;
use fedimint_core::secp256k1::SECP256K1;
use fedimint_mintv2_common::{Denomination, MintInput};
use fedimint_simplicity_client::common::ContractOutput;
use fedimint_simplicity_client::placeholder_signature;
use fedimint_simplicity_server::Simplicity;

use self::harness::*;
use super::*;
use crate::simulator::{Fault, SimulatedNode};

struct TestFederation {
    harness: Harness,
    accepted: Mutex<BTreeMap<u64, Vec<Transaction>>>,
    /// Lose all submissions until explicitly cleared, modeling a transport
    /// timeout without a definitive rejection or a safe reservation release.
    offline: AtomicBool,
}

impl TestFederation {
    fn new() -> Self {
        Self {
            harness: Harness::new(),
            accepted: Mutex::new(BTreeMap::new()),
            offline: AtomicBool::new(false),
        }
    }
    async fn accept(&self, tx: &Transaction, session: u64) -> anyhow::Result<()> {
        self.harness.process(tx, session).await?;
        self.accepted
            .lock()
            .await
            .entry(session)
            .or_default()
            .push(tx.clone());
        Ok(())
    }
}

#[async_trait]
impl Federation for Arc<TestFederation> {
    fn scope(&self) -> (FederationId, u16) {
        (federation_id(), SIMP)
    }
    async fn snapshot(&self, payment: &PaymentRequest) -> anyhow::Result<PruningSnapshot> {
        let stored = self
            .harness
            .contract(payment.escrow)
            .await
            .context("spent or missing escrow")?;
        let history = self.accepted.lock().await;
        let funding = history
            .get(&payment.funding_session)
            .and_then(|txs| txs.iter().find(|tx| tx.tx_hash() == payment.escrow.txid))
            .context("not in accepted test history")?;
        let output = funding
            .outputs
            .get(payment.escrow.out_idx as usize)
            .context("wrong outpoint")?;
        ensure!(
            output.module_instance_id() == SIMP
                && output.as_any().downcast_ref::<ContractOutput>() == Some(&stored.output),
            "wrong accepted funding"
        );
        let db = self.harness.db.with_prefix_module_id(SIMP).0;
        let block_count = self
            .harness
            .modules
            .get_expect(SIMP)
            .as_any()
            .downcast_ref::<Simplicity>()
            .unwrap()
            .consensus_block_count(&mut db.begin_transaction_nc().await)
            .await;
        Ok(PruningSnapshot {
            session_index: 2,
            block_count,
            contracts: BTreeMap::from([(payment.escrow, stored)]),
            ..Default::default()
        })
    }
    async fn transactions(&self, session: u64) -> anyhow::Result<Vec<Transaction>> {
        Ok(self
            .accepted
            .lock()
            .await
            .get(&session)
            .cloned()
            .unwrap_or_default())
    }
    async fn submit(&self, tx: Transaction) -> anyhow::Result<()> {
        if self.offline.load(Ordering::SeqCst) {
            anyhow::bail!("simulated federation transport timeout");
        }
        // An exact resubmission is safe. Model the API returning no new outcome
        // for already accepted bytes without reapplying the module transaction.
        if self
            .accepted
            .lock()
            .await
            .values()
            .flatten()
            .any(|old| old == &tx)
        {
            return Ok(());
        }
        self.accept(&tx, 2).await
    }
}

struct Fixture {
    fed: Arc<TestFederation>,
    node: Arc<SimulatedNode>,
    db: Database,
    root: DerivableSecret,
    gateway: Keypair,
    claimant: Keypair,
    funder: Keypair,
    refund: Keypair,
    scalar: SecretKey,
    payment: PaymentRequest,
    proposal: Transaction,
}

impl Fixture {
    async fn new(direction: Direction) -> Self {
        let fed = Arc::new(TestFederation::new());
        let funder = key();
        let claimant = key();
        let refund = key();
        let scalar = SecretKey::from_slice(&[42; 32]).unwrap();
        let gateway = match direction {
            Direction::Outgoing => claimant,
            Direction::Incoming => funder,
        };
        // Fund from a freshly issued and unblinded Mint v2 note, then spend it
        // through the real core and Simplicity module transaction processor.
        let request = MintRequest::new(Denomination(20));
        let issue = fed.harness.fund(vec![request.output()]).await;
        let note = fed
            .harness
            .note(
                &request,
                OutPoint {
                    txid: issue.tx_hash(),
                    out_idx: 0,
                },
            )
            .await;
        let mut terms = Ptlc {
            funder: funder.x_only_public_key().0,
            refund: refund.x_only_public_key().0,
            claimant: claimant.x_only_public_key().0,
            payment_point: scalar.public_key(SECP256K1),
            amount: note.amount(),
            expiry_block_count: 100,
        };
        terms.amount.msats -= common::output_fee(&terms.output(vec![]).unwrap()).msats;
        let mut deposit = transaction(
            vec![DynInput::from_typed(MINT, MintInput::new_v0(note))],
            vec![DynOutput::from_typed(SIMP, terms.output(vec![]).unwrap())],
        );
        sign_transaction(&mut deposit, &[request.key]).unwrap();
        fed.accept(&deposit, 1).await.unwrap();
        fed.harness.vote(80).await;
        let escrow = OutPoint {
            txid: deposit.tx_hash(),
            out_idx: 0,
        };
        let input = terms
            .program()
            .unwrap()
            .input(
                escrow,
                claimant.public_key(),
                Ptlc::placeholder_witnesses(SpendPath::Claim),
            )
            .unwrap();
        let mut payout = owner_program(claimant.x_only_public_key().0)
            .unwrap()
            .output(terms.amount, [0; 32], vec![])
            .unwrap();
        payout.amount.msats -=
            common::runtime::input_fee(&input).unwrap().msats + common::output_fee(&payout).msats;
        let proposal = transaction(
            vec![DynInput::from_typed(SIMP, input)],
            vec![DynOutput::from_typed(SIMP, payout.clone())],
        );
        let external = ExternalPayment {
            direction,
            point: terms.payment_point,
            amount: match direction {
                Direction::Outgoing => Amount::from_msats(payout.amount.msats - 100),
                Direction::Incoming => Amount::from_msats(
                    terms.amount.msats + common::output_fee(&terms.output(vec![]).unwrap()).msats,
                ),
            },
            expiry_block_count: if direction == Direction::Outgoing {
                95
            } else {
                110
            },
            route: b"authenticated-simulated-offer".to_vec(),
        };
        let payment = PaymentRequest {
            direction,
            terms,
            escrow,
            funding_session: 1,
            payout_key: claimant.x_only_public_key().0,
            max_fee: Amount::from_msats(20_000),
            external,
        };
        let node = Arc::new(SimulatedNode::default());
        node.offer(
            payment.external.clone(),
            (direction == Direction::Outgoing).then_some(scalar),
        )
        .unwrap();
        Self {
            fed,
            node,
            db: Database::new(MemDatabase::new(), ModuleDecoderRegistry::default()),
            root: DerivableSecret::new_root(&[7; 32], b"gateway-test"),
            gateway,
            claimant,
            funder,
            refund,
            scalar,
            payment,
            proposal,
        }
    }

    fn keys(&self) -> GatewayKeys {
        GatewayKeys {
            claim: self.gateway,
            refund: self.refund,
        }
    }
    fn adapter(&self) -> Adapter<'static> {
        Adapter::with_federation(
            Box::new(self.fed.clone()),
            self.db.clone(),
            &self.root,
            self.node.clone(),
            self.keys(),
            3,
        )
        .unwrap()
    }
    fn request(&self) -> Request {
        Request {
            payment: self.payment.clone(),
            proposal: self.proposal.clone(),
            adaptor: (self.payment.direction == Direction::Outgoing).then(|| {
                AdaptorSignature::encrypt(
                    &self.funder,
                    self.payment.terms.payment_point,
                    common::signature_hash(federation_id(), SIMP, &self.proposal).unwrap(),
                )
            }),
        }
    }
    async fn recipient_claim(&self, adaptor: &AdaptorSignature) -> Transaction {
        let mut tx = self.proposal.clone();
        let digest = common::signature_hash(federation_id(), SIMP, &tx).unwrap();
        let completed = adaptor
            .complete(
                self.payment.terms.funder,
                self.payment.terms.payment_point,
                digest,
                &self.scalar,
            )
            .unwrap();
        let snapshot = self.fed.snapshot(&self.payment).await.unwrap();
        let env = snapshot.environment(federation_id(), SIMP, &tx, 0).unwrap();
        let input = self
            .payment
            .terms
            .program()
            .unwrap()
            .input_with_environment(
                self.payment.escrow,
                self.claimant.public_key(),
                Ptlc::witnesses(
                    SpendPath::Claim,
                    Value::byte_array(*completed.as_ref()),
                    signature_value(federation_id(), SIMP, &tx, &self.claimant).unwrap(),
                ),
                &env,
            )
            .unwrap();
        tx.inputs[0] = DynInput::from_typed(SIMP, input);
        sign_transaction(&mut tx, &[self.claimant]).unwrap();
        tx
    }
    async fn refund(&self) -> Transaction {
        let mut tx = self.proposal.clone();
        tx.inputs[0] = DynInput::from_typed(
            SIMP,
            self.payment
                .terms
                .program()
                .unwrap()
                .input(
                    self.payment.escrow,
                    self.refund.public_key(),
                    Ptlc::placeholder_witnesses(SpendPath::Refund),
                )
                .unwrap(),
        );
        let snapshot = self.fed.snapshot(&self.payment).await.unwrap();
        let env = snapshot.environment(federation_id(), SIMP, &tx, 0).unwrap();
        let input = self
            .payment
            .terms
            .program()
            .unwrap()
            .input_with_environment(
                self.payment.escrow,
                self.refund.public_key(),
                Ptlc::witnesses(
                    SpendPath::Refund,
                    signature_value(federation_id(), SIMP, &tx, &self.refund).unwrap(),
                    placeholder_signature(),
                ),
                &env,
            )
            .unwrap();
        tx.inputs[0] = DynInput::from_typed(SIMP, input);
        sign_transaction(&mut tx, &[self.refund]).unwrap();
        tx
    }
}

#[tokio::test]
async fn outgoing_real_mint_funding_claim_and_witness_extraction() {
    let f = Fixture::new(Direction::Outgoing).await;
    let adapter = f.adapter();
    let id = adapter.start(f.request()).await.unwrap();
    assert_eq!(adapter.status(id).await.unwrap(), Status::ClaimPending);
    assert!(f.fed.harness.contract(f.payment.escrow).await.is_none());
    assert_eq!(
        f.fed.harness.audit().await,
        -(f.proposal.outputs[0]
            .as_any()
            .downcast_ref::<ContractOutput>()
            .unwrap()
            .amount
            .msats as i64)
    );
    assert_eq!(
        adapter.observe_claim(id, 2).await.unwrap(),
        Status::ClaimAccepted
    );
    let record = adapter.store.read(id).await.unwrap();
    assert_eq!(record.scalar, Some(f.scalar.secret_bytes()));
    let tx = adapter.decode(record.claim.as_ref().unwrap()).unwrap();
    assert!(
        f.fed
            .harness
            .contract(OutPoint {
                txid: tx.tx_hash(),
                out_idx: 0
            })
            .await
            .is_some()
    );
    assert_eq!(adapter.start(f.request()).await.unwrap(), id);
    assert_eq!(f.node.starts(), 1);
}

#[tokio::test]
async fn incoming_interactive_claim_extracts_published_witness_then_settles_hold() {
    let f = Fixture::new(Direction::Incoming).await;
    let adapter = f.adapter();
    let id = adapter.start(f.request()).await.unwrap();
    assert_eq!(adapter.status(id).await.unwrap(), Status::ExternalHeld);
    let adaptor = adapter.incoming_adaptor(id).await.unwrap();
    let claim = f.recipient_claim(&adaptor).await;
    // Providing a session locator with no accepted transaction proves nothing.
    assert!(adapter.observe_claim(id, 2).await.is_err());
    assert_eq!(f.node.settlements(), 0);
    f.fed.accept(&claim, 2).await.unwrap();
    assert_eq!(
        adapter.observe_claim(id, 2).await.unwrap(),
        Status::Complete
    );
    assert_eq!(f.node.settlements(), 1);
    assert_eq!(adapter.reconcile(id).await.unwrap(), Status::Complete);
    assert_eq!(adapter.start(f.request()).await.unwrap(), id);
    assert_eq!(f.node.starts(), 1);
}

#[tokio::test]
async fn lost_external_response_restart_and_duplicate_never_pay_again() {
    let f = Fixture::new(Direction::Outgoing).await;
    f.node.fault(Fault::UnknownAfter);
    let adapter = f.adapter();
    let id = adapter.start(f.request()).await.unwrap();
    assert_eq!(adapter.status(id).await.unwrap(), Status::ExternalUnknown);
    drop(adapter);
    let restarted = f.adapter();
    assert_eq!(restarted.payments().await, vec![id]);
    assert_eq!(restarted.start(f.request()).await.unwrap(), id);
    assert_eq!(restarted.status(id).await.unwrap(), Status::ClaimPending);
    assert_eq!(
        restarted.observe_claim(id, 2).await.unwrap(),
        Status::ClaimAccepted
    );
    assert_eq!(f.node.starts(), 1);
}

#[tokio::test]
async fn unknown_before_dispatch_remains_unknown_even_after_restart() {
    let f = Fixture::new(Direction::Outgoing).await;
    f.node.fault(Fault::UnknownBefore);
    let adapter = f.adapter();
    let id = adapter.start(f.request()).await.unwrap();
    drop(adapter);
    let restarted = f.adapter();
    for _ in 0..3 {
        assert_eq!(restarted.start(f.request()).await.unwrap(), id);
    }
    assert_eq!(
        restarted.reconcile(id).await.unwrap(),
        Status::ExternalUnknown
    );
    assert_eq!(f.node.starts(), 1);
    assert!(f.fed.harness.contract(f.payment.escrow).await.is_some());
}

#[tokio::test]
async fn pending_payment_and_lost_claim_submission_resume_exact_bytes() {
    let f = Fixture::new(Direction::Outgoing).await;
    f.node.fault(Fault::Pending);
    let adapter = f.adapter();
    let id = adapter.start(f.request()).await.unwrap();
    f.node.resolve(id).unwrap();
    f.fed.offline.store(true, Ordering::SeqCst);
    assert!(adapter.reconcile(id).await.is_err());
    let saved = adapter.store.read(id).await.unwrap().claim.unwrap();
    assert_eq!(adapter.status(id).await.unwrap(), Status::ClaimPending);
    drop(adapter);
    let restarted = f.adapter();
    f.fed.offline.store(false, Ordering::SeqCst);
    assert_eq!(restarted.reconcile(id).await.unwrap(), Status::ClaimPending);
    assert_eq!(
        restarted.store.read(id).await.unwrap().claim.unwrap(),
        saved
    );
    assert_eq!(
        restarted.observe_claim(id, 2).await.unwrap(),
        Status::ClaimAccepted
    );
    assert_eq!(f.node.starts(), 1);
}

#[tokio::test]
async fn definitive_external_failure_does_not_claim_or_restart_payment() {
    let f = Fixture::new(Direction::Outgoing).await;
    f.node.fault(Fault::Fail);
    let adapter = f.adapter();
    let id = adapter.start(f.request()).await.unwrap();
    assert_eq!(adapter.reconcile(id).await.unwrap(), Status::ExternalFailed);
    assert_eq!(adapter.start(f.request()).await.unwrap(), id);
    assert!(adapter.observe_claim(id, 2).await.is_err());
    assert!(f.fed.harness.contract(f.payment.escrow).await.is_some());
    assert_eq!(f.node.starts(), 1);
}

#[tokio::test]
async fn reject_negated_scalar_and_reconcile_authentic_result_without_repaying() {
    let f = Fixture::new(Direction::Outgoing).await;
    f.node.fault(Fault::InvalidScalar);
    let adapter = f.adapter();
    assert!(adapter.start(f.request()).await.is_err());
    let id = adapter.payment_id(f.payment.escrow);
    assert_eq!(adapter.status(id).await.unwrap(), Status::ExternalUnknown);
    assert!(adapter.store.read(id).await.unwrap().scalar.is_none());
    assert_eq!(adapter.reconcile(id).await.unwrap(), Status::ClaimPending);
    assert_eq!(f.node.starts(), 1);
}

#[tokio::test]
async fn outgoing_negated_full_claim_key_is_rejected_before_external_payment() {
    let f = Fixture::new(Direction::Outgoing).await;
    let adapter = f.adapter();
    let mut request = f.request();
    let negated = f.gateway.public_key().negate(SECP256K1);
    assert_eq!(
        negated.x_only_public_key().0,
        f.gateway.public_key().x_only_public_key().0
    );
    request.proposal.inputs[0] = DynInput::from_typed(
        SIMP,
        f.payment
            .terms
            .program()
            .unwrap()
            .input(
                f.payment.escrow,
                negated,
                Ptlc::placeholder_witnesses(SpendPath::Claim),
            )
            .unwrap(),
    );
    let digest = adapter.digest(&request.proposal).unwrap();
    let authorization = AdaptorSignature::encrypt(&f.funder, f.payment.terms.payment_point, digest);
    assert!(authorization.verify(
        f.payment.terms.funder,
        f.payment.terms.payment_point,
        digest
    ));
    request.adaptor = Some(authorization);
    let error = adapter.start(request).await.unwrap_err();
    assert!(error.to_string().contains("exact full public key"));
    assert_eq!(f.node.starts(), 0);
    assert!(adapter.payments().await.is_empty());
    adapter.start(f.request()).await.unwrap();
    assert_eq!(f.node.starts(), 1);
}

#[tokio::test]
async fn reject_altered_terms_proposals_adaptors_and_unfunded_outpoints_before_payment() {
    let f = Fixture::new(Direction::Outgoing).await;
    let adapter = f.adapter();
    for change in 0..13 {
        let mut request = f.request();
        match change {
            0 => request.payment.terms.amount.msats += 1,
            1 => request.payment.terms.payment_point = f.scalar.negate().public_key(SECP256K1),
            2 => request.payment.funding_session = 0,
            3 => request.payment.escrow.out_idx = 1,
            4 => request.payment.payout_key = f.refund.x_only_public_key().0,
            5 => request.payment.external.expiry_block_count = 99,
            6 => request.payment.max_fee = Amount::ZERO,
            7 => {
                request.adaptor = Some(AdaptorSignature::encrypt(
                    &f.refund,
                    f.payment.terms.payment_point,
                    adapter.digest(&f.proposal).unwrap(),
                ))
            }
            8 => {
                request.proposal.outputs[0] = DynOutput::from_typed(
                    SIMP,
                    owner_program(f.refund.x_only_public_key().0)
                        .unwrap()
                        .output(Amount::from_msats(1), [0; 32], vec![])
                        .unwrap(),
                );
            }
            9 => {
                let mut output = request.proposal.outputs[0]
                    .as_any()
                    .downcast_ref::<ContractOutput>()
                    .unwrap()
                    .clone();
                output.recovery = vec![0; common::MAX_RECOVERY_BYTES];
                request.proposal.outputs[0] = DynOutput::from_typed(SIMP, output);
            }
            10 => {
                let mut output = request.proposal.outputs[0]
                    .as_any()
                    .downcast_ref::<ContractOutput>()
                    .unwrap()
                    .clone();
                output.extension = None;
                request.proposal.outputs[0] = DynOutput::from_typed(SIMP, output);
            }
            11 => request.payment.external.expiry_block_count = 82,
            12 => request.proposal.nonce[0] ^= 1,
            _ => unreachable!(),
        }
        assert!(adapter.start(request).await.is_err(), "mutation {change}");
    }
    assert_eq!(f.node.starts(), 0);
    let id = adapter.start(f.request()).await.unwrap();
    let mut changed = f.request();
    changed.payment.external.route.push(0);
    assert!(adapter.start(changed).await.is_err());
    assert_eq!(adapter.status(id).await.unwrap(), Status::ClaimPending);
    assert_eq!(f.node.starts(), 1);
}

#[tokio::test]
async fn expiry_margin_prevents_payment_and_refund_is_separate_authority() {
    let f = Fixture::new(Direction::Outgoing).await;
    f.fed.harness.vote(97).await;
    let adapter = f.adapter();
    assert!(adapter.start(f.request()).await.is_err());
    assert_eq!(f.node.starts(), 0);
    // Build actual refund only at expiry; SDK execution rejects it before then.
    f.fed.harness.vote(100).await;
    let refund = f.refund().await;
    f.fed.accept(&refund, 2).await.unwrap();
    assert!(f.fed.harness.contract(f.payment.escrow).await.is_none());
}

#[tokio::test]
async fn rejected_expired_publication_reveals_scalar_but_cannot_settle_incoming() {
    let f = Fixture::new(Direction::Incoming).await;
    let adapter = f.adapter();
    let id = adapter.start(f.request()).await.unwrap();
    let adaptor = adapter.incoming_adaptor(id).await.unwrap();
    let claim = f.recipient_claim(&adaptor).await;
    f.fed.harness.check_submission(&claim, 2).await.unwrap();
    f.fed.harness.vote(100).await;
    assert!(f.fed.accept(&claim, 2).await.is_err());
    assert!(adapter.observe_claim(id, 2).await.is_err());
    assert_eq!(f.node.settlements(), 0);
    assert_eq!(adapter.status(id).await.unwrap(), Status::ExternalHeld);
    let refund = f.refund().await;
    f.fed.accept(&refund, 2).await.unwrap();
    assert!(adapter.observe_claim(id, 2).await.is_err());
}

#[tokio::test]
async fn incoming_lost_settlement_response_recovers_from_same_external_hold() {
    let f = Fixture::new(Direction::Incoming).await;
    let adapter = f.adapter();
    let id = adapter.start(f.request()).await.unwrap();
    let claim = f
        .recipient_claim(&adapter.incoming_adaptor(id).await.unwrap())
        .await;
    f.fed.accept(&claim, 2).await.unwrap();
    f.node.fault(Fault::UnknownAfter);
    assert_eq!(
        adapter.observe_claim(id, 2).await.unwrap(),
        Status::ClaimAccepted
    );
    drop(adapter);
    let restarted = f.adapter();
    assert_eq!(restarted.reconcile(id).await.unwrap(), Status::Complete);
    assert_eq!(f.node.settlements(), 1);
}

#[tokio::test]
async fn local_records_are_encrypted_and_bound_to_gateway_backend_and_scope() {
    let f = Fixture::new(Direction::Incoming).await;
    let adapter = f.adapter();
    let id = adapter.start(f.request()).await.unwrap();
    let record = adapter.store.read(id).await.unwrap();
    let mut encrypted = adapter.store.encode(id, record).unwrap();
    assert!(
        !encrypted
            .windows(32)
            .any(|bytes| bytes == f.scalar.secret_bytes())
    );
    assert!(adapter.store.decode([1; 32], encrypted.clone()).is_err());
    encrypted[20] ^= 1;
    assert!(adapter.store.decode(id, encrypted).is_err());
    let other = Adapter::with_federation(
        Box::new(f.fed.clone()),
        f.db.clone(),
        &f.root,
        f.node.clone(),
        GatewayKeys {
            claim: f.refund,
            refund: f.gateway,
        },
        3,
    )
    .unwrap();
    assert!(other.reconcile(id).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disk_database_close_reopen_preserves_id_scalar_and_exact_claim() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gateway.redb");
    let mut f = Fixture::new(Direction::Outgoing).await;
    f.db = Database::new(
        fedimint_cursed_redb::MemAndRedb::new(&path).await.unwrap(),
        ModuleDecoderRegistry::default(),
    );
    f.fed.offline.store(true, Ordering::SeqCst);
    let adapter = f.adapter();
    // External settlement succeeds; federation transport is unavailable.
    assert!(adapter.start(f.request()).await.is_err());
    let id = adapter.payment_id(f.payment.escrow);
    let bytes = adapter.store.read(id).await.unwrap().claim.unwrap();
    drop(adapter);
    // Release every database handle and the exclusive backend lock.
    f.db = Database::new(MemDatabase::new(), ModuleDecoderRegistry::default());
    f.db = Database::new(
        fedimint_cursed_redb::MemAndRedb::new(&path).await.unwrap(),
        ModuleDecoderRegistry::default(),
    );
    let reopened = f.adapter();
    assert_eq!(reopened.payments().await, vec![id]);
    assert_eq!(
        reopened.store.read(id).await.unwrap().scalar,
        Some(f.scalar.secret_bytes())
    );
    assert_eq!(reopened.store.read(id).await.unwrap().claim.unwrap(), bytes);
    f.fed.offline.store(false, Ordering::SeqCst);
    reopened.reconcile(id).await.unwrap();
    assert_eq!(
        reopened.observe_claim(id, 2).await.unwrap(),
        Status::ClaimAccepted
    );
    assert_eq!(f.node.starts(), 1);
}

struct UnsupportedBackend;
#[async_trait]
impl ExternalPtlcBackend for UnsupportedBackend {
    fn identity(&self) -> [u8; 32] {
        [0; 32]
    }
    fn capabilities(&self) -> backend::Capabilities {
        backend::Capabilities {
            full_point_ptlc: false,
            bitcoin_block_count: true,
            durable_idempotency: true,
        }
    }
    async fn lookup(&self, _: PaymentId) -> anyhow::Result<ExternalStatus> {
        panic!("unsupported backend must never be called")
    }
    async fn start(&self, _: PaymentId, _: &ExternalPayment) -> anyhow::Result<ExternalStatus> {
        panic!("unsupported backend must never be called")
    }
    async fn settle(
        &self,
        _: PaymentId,
        _: &ExternalPayment,
        _: &SecretKey,
    ) -> anyhow::Result<ExternalStatus> {
        panic!("unsupported backend must never be called")
    }
}

#[tokio::test]
async fn unsupported_backend_and_zero_margin_are_rejected_at_construction() {
    let f = Fixture::new(Direction::Outgoing).await;
    assert!(
        Adapter::with_federation(
            Box::new(f.fed.clone()),
            f.db.clone(),
            &f.root,
            Arc::new(UnsupportedBackend),
            f.keys(),
            3
        )
        .is_err()
    );
    assert!(
        Adapter::with_federation(
            Box::new(f.fed.clone()),
            f.db.clone(),
            &f.root,
            f.node.clone(),
            f.keys(),
            0
        )
        .is_err()
    );
    assert_eq!(f.node.starts(), 0);
}

struct PausingBackend {
    node: Arc<SimulatedNode>,
    dispatched: tokio::sync::Notify,
}

#[async_trait]
impl ExternalPtlcBackend for PausingBackend {
    fn identity(&self) -> [u8; 32] {
        self.node.identity()
    }
    fn capabilities(&self) -> backend::Capabilities {
        self.node.capabilities()
    }
    async fn lookup(&self, id: PaymentId) -> anyhow::Result<ExternalStatus> {
        self.node.lookup(id).await
    }
    async fn start(
        &self,
        id: PaymentId,
        terms: &ExternalPayment,
    ) -> anyhow::Result<ExternalStatus> {
        let _ = self.node.start(id, terms).await?;
        self.dispatched.notify_one();
        // Transport remains pending after the external side effect. The caller
        // cancels the future just as an HTTP timeout or daemon shutdown would.
        std::future::pending().await
    }
    async fn settle(
        &self,
        id: PaymentId,
        terms: &ExternalPayment,
        scalar: &SecretKey,
    ) -> anyhow::Result<ExternalStatus> {
        self.node.settle(id, terms, scalar).await
    }
}

#[tokio::test]
async fn cancelled_transport_future_is_reconciled_without_repeating_payment() {
    let f = Fixture::new(Direction::Outgoing).await;
    let backend = Arc::new(PausingBackend {
        node: f.node.clone(),
        dispatched: tokio::sync::Notify::new(),
    });
    let adapter = Adapter::with_federation(
        Box::new(f.fed.clone()),
        f.db.clone(),
        &f.root,
        backend.clone(),
        f.keys(),
        3,
    )
    .unwrap();
    let mut pending = Box::pin(adapter.start(f.request()));
    tokio::select! {
        _ = backend.dispatched.notified() => {},
        result = &mut pending => panic!("start should be pending: {result:?}"),
    }
    drop(pending);
    let id = adapter.payment_id(f.payment.escrow);
    assert_eq!(adapter.status(id).await.unwrap(), Status::ExternalUnknown);
    drop(adapter);
    let restarted = f.adapter();
    assert_eq!(restarted.start(f.request()).await.unwrap(), id);
    assert_eq!(
        restarted.observe_claim(id, 2).await.unwrap(),
        Status::ClaimAccepted
    );
    assert_eq!(f.node.starts(), 1);
}

#[tokio::test]
async fn incoming_requires_gateway_possession_of_distinct_refund_authority() {
    let f = Fixture::new(Direction::Incoming).await;
    let adapter = Adapter::with_federation(
        Box::new(f.fed.clone()),
        f.db.clone(),
        &f.root,
        f.node.clone(),
        GatewayKeys {
            claim: f.gateway,
            refund: key(),
        },
        3,
    )
    .unwrap();
    assert!(adapter.start(f.request()).await.is_err());
    assert_eq!(f.node.starts(), 0);
    assert!(
        Adapter::with_federation(
            Box::new(f.fed.clone()),
            f.db.clone(),
            &f.root,
            f.node.clone(),
            GatewayKeys {
                claim: f.gateway,
                refund: f.gateway
            },
            3
        )
        .is_err()
    );
}

#[tokio::test]
async fn late_external_success_retains_scalar_without_claim_or_payment_replay() {
    let f = Fixture::new(Direction::Outgoing).await;
    f.node.fault(Fault::Pending);
    let adapter = f.adapter();
    let id = adapter.start(f.request()).await.unwrap();
    f.fed.harness.vote(98).await;
    f.node.resolve(id).unwrap();
    assert!(adapter.reconcile(id).await.is_err());
    assert_eq!(adapter.status(id).await.unwrap(), Status::ExternalSettled);
    let record = adapter.store.read(id).await.unwrap();
    assert_eq!(record.scalar, Some(f.scalar.secret_bytes()));
    assert!(record.claim.is_none());
    assert!(f.fed.harness.contract(f.payment.escrow).await.is_some());
    drop(adapter);
    let restarted = f.adapter();
    assert!(restarted.start(f.request()).await.is_err());
    assert_eq!(f.node.starts(), 1);
    // This does not make the external payment atomic with a federation claim:
    // only the payer's distinct refund authority can spend after expiry.
    f.fed.harness.vote(100).await;
    f.fed.accept(&f.refund().await, 2).await.unwrap();
}

#[tokio::test]
async fn external_hold_cannot_be_rebound_to_another_escrow_operation() {
    let f = Fixture::new(Direction::Incoming).await;
    let payment = &f.payment.external;
    assert!(matches!(
        f.node.start([1; 32], payment).await.unwrap(),
        ExternalStatus::Held(_)
    ));
    assert!(f.node.start([2; 32], payment).await.is_err());
    assert!(matches!(
        f.node.lookup([2; 32]).await.unwrap(),
        ExternalStatus::Unknown
    ));
    assert!(f.node.offer(payment.clone(), None).is_err());
    assert!(matches!(
        f.node.settle([1; 32], payment, &f.scalar).await.unwrap(),
        ExternalStatus::Settled(_, _)
    ));
    assert!(f.node.start([2; 32], payment).await.is_err());
    assert_eq!(f.node.settlements(), 1);
}
