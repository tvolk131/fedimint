use std::sync::Arc;

use fedimint_core::PeerId;
use fedimint_core::core::DynOutput;
use fedimint_core::db::Database;
use fedimint_core::db::mem_impl::MemDatabase;
use fedimint_core::module::CommonModuleInit as _;
use fedimint_core::module::registry::ModuleDecoderRegistry;
use fedimint_core::session_outcome::{AcceptedItem, ConsensusItem, SessionOutcome};
use fedimint_core::transaction::{Transaction, TransactionSignature};

use super::*;
use crate::common::StoredContract;
use crate::pruning::PruningSnapshot;
use crate::ptlc::AdaptorSignature;

const MODULE: u16 = 7;
fn federation() -> FederationId {
    FederationId(sha256::Hash::hash(b"ptlc recovery test federation"))
}
fn root(seed: u8) -> DerivableSecret {
    DerivableSecret::new_root(&[seed; 32], b"ptlc recovery tests")
}
fn keys(seed: u8) -> RecoveryKeys {
    RecoveryKeys::new(&root(seed), federation(), MODULE)
}
fn database() -> Database {
    Database::new(
        MemDatabase::new(),
        ModuleDecoderRegistry::from_iter([(
            MODULE,
            common::KIND,
            common::SimplicityCommonInit::decoder(),
        )]),
    )
}
async fn wallet(seed: u8) -> WalletStore {
    WalletStore::open(
        database(),
        &root(seed),
        federation(),
        MODULE,
        Arc::new(PtlcTemplates),
    )
    .await
    .unwrap()
}
fn session(transactions: &[Transaction]) -> SessionOutcome {
    SessionOutcome {
        items: transactions
            .iter()
            .map(|tx| AcceptedItem {
                peer: PeerId::from(0),
                item: ConsensusItem::Transaction(tx.clone()),
            })
            .collect(),
    }
}
fn output_tx(outputs: Vec<ContractOutput>) -> Transaction {
    Transaction {
        inputs: vec![],
        outputs: outputs
            .into_iter()
            .map(|output| DynOutput::from_typed(MODULE, output))
            .collect(),
        nonce: rand::random(),
        signatures: TransactionSignature::NaiveMultisig(vec![]),
    }
}
struct Fixture {
    terms: Ptlc,
    funder: ContractDescriptor,
    recipient: ContractDescriptor,
    funding: Transaction,
    point: OutPoint,
    snapshot: PruningSnapshot,
}
impl Fixture {
    fn new() -> Self {
        let terms = Ptlc {
            funder: keys(1)
                .role_key([11; 32], RecoveryKeyRole::Funder)
                .x_only_public_key()
                .0,
            refund: keys(1)
                .role_key([11; 32], RecoveryKeyRole::Refund)
                .x_only_public_key()
                .0,
            claimant: keys(2)
                .role_key([22; 32], RecoveryKeyRole::Claimant)
                .x_only_public_key()
                .0,
            payment_point: keys(2)
                .role_key([22; 32], RecoveryKeyRole::Scalar)
                .public_key(),
            amount: Amount::from_sats(1000),
            expiry_block_count: 100,
        };
        let funder = keys(1)
            .descriptor(
                terms.clone(),
                RecoveryRole::Funder,
                [11; 32],
                [42; 32],
                false,
            )
            .unwrap();
        let recipient = keys(2)
            .descriptor(
                terms.clone(),
                RecoveryRole::Recipient,
                [22; 32],
                [42; 32],
                true,
            )
            .unwrap();
        let recovery = escrow_annotations(
            keys(1).annotation(&funder).unwrap(),
            keys(2).annotation(&recipient).unwrap(),
        )
        .unwrap();
        assert!(recovery.len() <= 1024);
        let output = terms.output(recovery).unwrap();
        let funding = output_tx(vec![output.clone()]);
        let point = OutPoint {
            txid: funding.tx_hash(),
            out_idx: 0,
        };
        let snapshot = PruningSnapshot {
            block_count: 5,
            contracts: [(
                point,
                StoredContract {
                    output,
                    creation_session: 0,
                    creation_block_count: 5,
                },
            )]
            .into(),
            ..Default::default()
        };
        Self {
            terms,
            funder,
            recipient,
            funding,
            point,
            snapshot,
        }
    }
    fn capsule(&self) -> RecoveryCapsule {
        let keys = keys(2);
        let descriptor = ContractDescriptor::owner([33; 32]);
        let output = keys
            .keys
            .program(&descriptor, &BuiltinTemplates)
            .unwrap()
            .1
            .output(
                Amount::from_msats(1),
                [0; 32],
                keys.keys.encrypt(&descriptor).unwrap(),
            )
            .unwrap();
        let mut proposal = ClaimProposal {
            escrow: self.point,
            nonce: [44; 8],
            output,
            claim_key: keys.keys.signing_key(&self.recipient).public_key(),
        };
        for _ in 0..4 {
            let authorization = AdaptorSignature::encrypt(
                &self::keys(1).role_key([11; 32], RecoveryKeyRole::Funder),
                self.terms.payment_point,
                proposal.digest(federation(), MODULE, &self.terms).unwrap(),
            );
            let capsule = keys
                .capsule(&self.recipient, proposal.clone(), &authorization)
                .unwrap();
            let fee = capsule
                .required_fee(&keys, &self.recipient, &self.snapshot)
                .unwrap();
            if proposal.output.amount.msats + fee.msats == self.terms.amount.msats {
                return capsule;
            }
            proposal.output.amount.msats = self.terms.amount.msats - fee.msats;
        }
        panic!("fee did not stabilize")
    }
}

#[test]
fn encrypted_roles_are_bounded_scoped_and_distinct() {
    let fixture = Fixture::new();
    let annotation = &fixture.snapshot.contracts[&fixture.point].output.recovery;
    assert_eq!(
        keys(1).keys.decrypt(annotation).unwrap(),
        Some(fixture.funder.clone())
    );
    assert_eq!(
        keys(2).keys.decrypt(annotation).unwrap(),
        Some(fixture.recipient.clone())
    );
    assert!(keys(3).keys.decrypt(annotation).unwrap().is_none());
    assert!(
        RecoveryKeys::new(&root(2), federation(), MODULE + 1)
            .keys
            .decrypt(annotation)
            .unwrap()
            .is_none()
    );
    assert!(
        RecoveryKeys::new(&root(2), FederationId(sha256::Hash::hash(b"other")), MODULE)
            .keys
            .decrypt(annotation)
            .unwrap()
            .is_none()
    );
    assert_ne!(
        keys(1).role_key([11; 32], RecoveryKeyRole::Funder),
        keys(1).role_key([11; 32], RecoveryKeyRole::Refund)
    );
    let mut corrupted = annotation.clone();
    *corrupted.last_mut().unwrap() ^= 1;
    assert!(keys(2).keys.decrypt(&corrupted).unwrap().is_none());
    let duplicated = escrow_annotations(
        keys(2).annotation(&fixture.recipient).unwrap(),
        keys(2).annotation(&fixture.recipient).unwrap(),
    )
    .unwrap();
    assert!(keys(2).keys.decrypt(&duplicated).is_err());
    assert!(
        keys(1)
            .descriptor(
                fixture.terms.clone(),
                RecoveryRole::Recipient,
                [11; 32],
                [42; 32],
                false
            )
            .is_err()
    );
    assert!(
        keys(2)
            .descriptor(
                fixture.terms.clone(),
                RecoveryRole::Funder,
                [22; 32],
                [42; 32],
                true
            )
            .is_err()
    );
    assert!(!format!("{:?}", fixture.recipient).contains("parameters"));
}

#[tokio::test]
async fn conservative_fee_overpayment_requires_explicit_bounded_authorization() {
    let fixture = Fixture::new();
    let recipient = keys(2);
    let exact = fixture.capsule();
    let mut proposal = exact.proposal.clone();
    proposal.output.amount.msats -= 100;
    let charged = fixture.terms.amount - proposal.output.amount;
    let authorize = |proposal: &ClaimProposal| {
        AdaptorSignature::encrypt(
            &keys(1).role_key([11; 32], RecoveryKeyRole::Funder),
            fixture.terms.payment_point,
            proposal
                .digest(federation(), MODULE, &fixture.terms)
                .unwrap(),
        )
    };
    let authorization = authorize(&proposal);
    let strict = recipient
        .capsule(&fixture.recipient, proposal.clone(), &authorization)
        .unwrap();
    assert!(
        recipient
            .capsule_anchor(&fixture.recipient, &strict, &fixture.snapshot)
            .is_err()
    );
    assert!(
        recipient
            .capsule_with_fee_limit(
                &fixture.recipient,
                proposal.clone(),
                &authorization,
                Amount::from_msats(charged.msats - 1),
            )
            .is_err()
    );
    let capsule = recipient
        .capsule_with_fee_limit(&fixture.recipient, proposal, &authorization, charged)
        .unwrap();
    let anchor = recipient
        .capsule_anchor(&fixture.recipient, &capsule, &fixture.snapshot)
        .unwrap();
    let restored = wallet(2).await;
    restored
        .apply_session(
            0,
            &session(&[fixture.funding.clone(), output_tx(vec![anchor])]),
            true,
        )
        .await
        .unwrap();
    let ready = restored.recovered_ptlcs().await.unwrap().remove(0);
    assert_eq!(ready.outcome, RecoveredOutcome::ClaimReady);
    let claim = ready.exact_claim(&recipient, &fixture.snapshot).unwrap();
    assert!(capsule::exact_fee(&claim).unwrap() < charged);
    assert_eq!(ready.claim_proposal(), Some(&capsule.proposal));

    let mut underfunded = exact.proposal;
    underfunded.output.amount.msats += 100;
    let authorization = authorize(&underfunded);
    let capsule = recipient
        .capsule_with_fee_limit(&fixture.recipient, underfunded, &authorization, charged)
        .unwrap();
    assert!(
        recipient
            .capsule_anchor(&fixture.recipient, &capsule, &fixture.snapshot)
            .is_err()
    );
}

#[tokio::test]
async fn root_only_recovery_requires_confirmed_capsule_and_preserves_terminal_history() {
    let fixture = Fixture::new();
    let before = wallet(2).await;
    before
        .apply_session(0, &session(std::slice::from_ref(&fixture.funding)), true)
        .await
        .unwrap();
    let recovered = before.recovered_ptlcs().await.unwrap().remove(0);
    assert_eq!(recovered.outcome, RecoveredOutcome::NeedsAuthorization);
    assert!(recovered.exact_claim(&keys(2), &fixture.snapshot).is_err());
    assert_eq!(
        recovered
            .payment_scalar(&keys(2))
            .unwrap()
            .unwrap()
            .public_key(crate::SECP256K1),
        fixture.terms.payment_point
    );
    drop(before);
    let capsule = fixture.capsule();
    let anchor = keys(2)
        .capsule_anchor(&fixture.recipient, &capsule, &fixture.snapshot)
        .unwrap();
    assert!(anchor.recovery.len() <= 1024);
    let publication = output_tx(vec![anchor]);
    // Completely discard the client DB and replay history from the root.
    let restored = wallet(2).await;
    restored
        .apply_session(
            0,
            &session(&[fixture.funding.clone(), publication.clone()]),
            true,
        )
        .await
        .unwrap();
    let ready = restored.recovered_ptlcs().await.unwrap().remove(0);
    assert_eq!(ready.outcome, RecoveredOutcome::ClaimReady);
    assert_eq!(ready.claim_proposal(), Some(&capsule.proposal));
    let claim = ready.exact_claim(&keys(2), &fixture.snapshot).unwrap();
    let input = claim.inputs[0]
        .as_any()
        .downcast_ref::<common::ContractInput>()
        .unwrap();
    let env = fixture
        .snapshot
        .environment(federation(), MODULE, &claim, 0)
        .unwrap();
    common::runtime::execute(input, &env).unwrap();
    claim
        .validate_signatures(&[capsule.proposal.claim_key])
        .unwrap();
    assert_eq!(
        capsule.proposal.output.amount + capsule::exact_fee(&claim).unwrap(),
        fixture.terms.amount
    );
    assert_eq!(
        ready.exact_claim(&keys(2), &fixture.snapshot).unwrap(),
        claim
    );
    let mut expired = fixture.snapshot.clone();
    expired.block_count = 100;
    assert!(ready.exact_claim(&keys(2), &expired).is_err());
    restored
        .apply_session(1, &session(std::slice::from_ref(&claim)), true)
        .await
        .unwrap();
    assert_eq!(
        restored.recovered_ptlcs().await.unwrap()[0].outcome,
        RecoveredOutcome::Claimed(claim.tx_hash())
    );
    drop(restored);
    let terminal = wallet(1).await;
    terminal
        .apply_session(0, &session(&[fixture.funding.clone(), publication]), true)
        .await
        .unwrap();
    terminal
        .apply_session(1, &session(std::slice::from_ref(&claim)), true)
        .await
        .unwrap();
    assert_eq!(
        terminal.recovered_ptlcs().await.unwrap()[0].outcome,
        RecoveredOutcome::Claimed(claim.tx_hash())
    );
    assert_eq!(
        terminal.recovered_ptlcs().await.unwrap()[0]
            .payment_scalar(&keys(1))
            .unwrap(),
        None
    );
    let stranger = wallet(3).await;
    stranger
        .apply_session(0, &session(&[fixture.funding, claim]), true)
        .await
        .unwrap();
    assert!(stranger.recovered_ptlcs().await.unwrap().is_empty());
}

#[tokio::test]
async fn copied_annotations_and_wrong_capsules_never_create_claim_authority() {
    let fixture = Fixture::new();
    let mut capsule = fixture.capsule();
    let keys = keys(2);
    let mut wrong_context = fixture.recipient.clone();
    let mut metadata = terms(&wrong_context).unwrap();
    metadata.context[0] ^= 1;
    wrong_context.parameters = metadata.consensus_encode_to_vec();
    assert!(
        keys.capsule_anchor(&wrong_context, &capsule, &fixture.snapshot)
            .is_err()
    );
    capsule.proposal.nonce[0] ^= 1;
    assert!(capsule.validate(&keys, &fixture.recipient).is_err());
    capsule.proposal.nonce[0] ^= 1;
    capsule.proposal.escrow.out_idx += 1;
    assert!(capsule.validate(&keys, &fixture.recipient).is_err());
    let mut output = fixture.snapshot.contracts[&fixture.point].output.clone();
    output.amount.msats += 1;
    let copied = output_tx(vec![output]);
    let wallet = wallet(2).await;
    wallet
        .apply_session(0, &session(&[copied, fixture.funding.clone()]), true)
        .await
        .unwrap();
    assert_eq!(wallet.recovered_ptlcs().await.unwrap().len(), 1);
    assert_eq!(
        wallet.recovered_ptlcs().await.unwrap()[0].outcome,
        RecoveredOutcome::NeedsAuthorization
    );
    let mut version = fixture.recipient.clone();
    version.template_version += 1;
    assert!(keys.annotation(&version).is_err());
    let mut unknown_scalar = fixture.recipient.clone();
    let mut terms = terms(&unknown_scalar).unwrap();
    terms.owns_scalar = false;
    unknown_scalar.parameters = terms.consensus_encode_to_vec();
    assert!(
        fixture
            .capsule()
            .transaction(&keys, &unknown_scalar, &fixture.snapshot)
            .is_err()
    );
}

#[tokio::test]
async fn recovered_refund_needs_only_dedicated_key_and_stale_claim_is_terminal() {
    let fixture = Fixture::new();
    let capsule = fixture.capsule();
    let publication = output_tx(vec![
        keys(2)
            .capsule_anchor(&fixture.recipient, &capsule, &fixture.snapshot)
            .unwrap(),
    ]);
    let restored = wallet(1).await;
    restored
        .apply_session(0, &session(std::slice::from_ref(&fixture.funding)), true)
        .await
        .unwrap();
    let recovered = restored.recovered_ptlcs().await.unwrap().remove(0);
    assert_eq!(recovered.outcome, RecoveredOutcome::RefundAvailable);
    assert_eq!(
        recovered
            .refund_intent()
            .unwrap()
            .signature_witness
            .as_deref(),
        Some("FUNDER_SIGNATURE")
    );
    let refund_key = keys(1).keys.signing_key(&recovered.descriptor);
    assert_eq!(refund_key.x_only_public_key().0, fixture.terms.refund);
    assert_ne!(refund_key.x_only_public_key().0, fixture.terms.funder);
    let mut snapshot = fixture.snapshot.clone();
    snapshot.block_count = 100;
    let input = fixture
        .terms
        .program()
        .unwrap()
        .input(
            fixture.point,
            refund_key.public_key(),
            Ptlc::placeholder_witnesses(SpendPath::Refund),
        )
        .unwrap();
    let mut refund = Transaction {
        inputs: vec![fedimint_core::core::DynInput::from_typed(MODULE, input)],
        outputs: vec![],
        nonce: [55; 8],
        signatures: TransactionSignature::NaiveMultisig(vec![]),
    };
    let signature = crate::signature_value(federation(), MODULE, &refund, &refund_key).unwrap();
    let env = snapshot
        .environment(federation(), MODULE, &refund, 0)
        .unwrap();
    let input = fixture
        .terms
        .program()
        .unwrap()
        .input_with_environment(
            fixture.point,
            refund_key.public_key(),
            Ptlc::witnesses(SpendPath::Refund, signature, crate::placeholder_signature()),
            &env,
        )
        .unwrap();
    common::runtime::execute(&input, &env).unwrap();
    refund.inputs[0] = fedimint_core::core::DynInput::from_typed(MODULE, input);
    crate::sign_transaction(&mut refund, &[refund_key]).unwrap();
    restored
        .apply_session(1, &session(std::slice::from_ref(&refund)), true)
        .await
        .unwrap();
    assert_eq!(
        restored.recovered_ptlcs().await.unwrap()[0].outcome,
        RecoveredOutcome::Refunded(refund.tx_hash())
    );
    assert!(
        restored.recovered_ptlcs().await.unwrap()[0]
            .refund_intent()
            .is_err()
    );
    let recipient = wallet(2).await;
    recipient
        .apply_session(0, &session(&[fixture.funding, publication]), true)
        .await
        .unwrap();
    recipient
        .apply_session(1, &session(&[refund]), true)
        .await
        .unwrap();
    let stale = recipient.recovered_ptlcs().await.unwrap().remove(0);
    assert!(matches!(stale.outcome, RecoveredOutcome::Refunded(_)));
    assert!(stale.exact_claim(&keys(2), &fixture.snapshot).is_err());
    snapshot.contracts.clear();
    assert!(
        capsule
            .transaction(&keys(2), &fixture.recipient, &snapshot)
            .is_err()
    );
}

#[test]
fn valid_authorization_with_wrong_funding_or_asset_output_is_not_recoverable() {
    let fixture = Fixture::new();
    let keys = keys(2);
    let mut proposal = fixture.capsule().proposal;
    proposal.output.amount.msats += 1;
    let authorization = AdaptorSignature::encrypt(
        &self::keys(1).role_key([11; 32], RecoveryKeyRole::Funder),
        fixture.terms.payment_point,
        proposal
            .digest(federation(), MODULE, &fixture.terms)
            .unwrap(),
    );
    let capsule = keys
        .capsule(&fixture.recipient, proposal.clone(), &authorization)
        .unwrap();
    assert!(
        keys.capsule_anchor(&fixture.recipient, &capsule, &fixture.snapshot)
            .is_err()
    );
    proposal.output.extension = None;
    let authorization = AdaptorSignature::encrypt(
        &self::keys(1).role_key([11; 32], RecoveryKeyRole::Funder),
        fixture.terms.payment_point,
        proposal
            .digest(federation(), MODULE, &fixture.terms)
            .unwrap(),
    );
    assert!(
        keys.capsule(&fixture.recipient, proposal, &authorization)
            .is_err()
    );
    let mut metadata = terms(&fixture.recipient).unwrap();
    metadata.salt[0] ^= 1;
    let mut descriptor = fixture.recipient;
    descriptor.parameters = metadata.consensus_encode_to_vec();
    assert!(keys.annotation(&descriptor).is_err());
}
