//! Actual client recovery and spends against four guardian processes. Dummy
//! native funding is used here; PTLC/Mint v2 conservation has separate tests.
use fedimint_simplicity_client::ptlc::recovery::{
    ClaimProposal, PtlcTemplates, RecoveredOutcome, RecoveryKeyRole, RecoveryRole,
    escrow_annotations,
};
use fedimint_simplicity_client::ptlc::{AdaptorSignature, Ptlc};

use super::*;

async fn builder(stopped: bool) -> ClientBuilder {
    let mut builder = Client::builder().await;
    builder.with_module(DummyClientInit);
    builder.with_module(SimplicityClientInit {
        templates: Arc::new(PtlcTemplates),
        ..Default::default()
    });
    if stopped {
        builder.stopped();
    }
    builder
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mnemonic_only_ptlc_claim_refund_and_exact_restart() {
    let _ = fedimint_logging::TracingSetup::default().init();
    tokio::time::timeout(Duration::from_secs(240), run())
        .await
        .unwrap();
}
async fn run() {
    let mut fed = Federation::new().await;
    let (point, refund_point, terms, proposal) = {
        let alice = join(builder, &fed, db(), 71, false, false).await;
        let bob = join(builder, &fed, db(), 72, false, false).await;
        funds(&alice).await;
        let a = alice.get_first_module::<SimplicityClientModule>().unwrap();
        let b = bob.get_first_module::<SimplicityClientModule>().unwrap();
        let ak = a.ptlc_recovery_keys();
        let bk = b.ptlc_recovery_keys();
        let terms = Ptlc {
            funder: ak
                .role_key([1; 32], RecoveryKeyRole::Funder)
                .x_only_public_key()
                .0,
            refund: ak
                .role_key([1; 32], RecoveryKeyRole::Refund)
                .x_only_public_key()
                .0,
            claimant: bk
                .role_key([2; 32], RecoveryKeyRole::Claimant)
                .x_only_public_key()
                .0,
            payment_point: bk.role_key([2; 32], RecoveryKeyRole::Scalar).public_key(),
            amount: Amount::from_sats(100),
            expiry_block_count: 100,
        };
        let ad = ak
            .descriptor(terms.clone(), RecoveryRole::Funder, [1; 32], [3; 32], false)
            .unwrap();
        let bd = bk
            .descriptor(
                terms.clone(),
                RecoveryRole::Recipient,
                [2; 32],
                [3; 32],
                true,
            )
            .unwrap();
        let annotation =
            escrow_annotations(ak.annotation(&ad).unwrap(), bk.annotation(&bd).unwrap()).unwrap();
        let escrow = terms.output(annotation).unwrap();
        // The second escrow intentionally has no capsule. Both funder refunds
        // remain recoverable even if the setup process dies immediately here.
        let funding = submit(&a, vec![], vec![escrow.clone(), escrow], vec![]).await;
        let point = OutPoint {
            txid: funding,
            out_idx: 0,
        };
        let refund_point = OutPoint {
            txid: funding,
            out_idx: 1,
        };
        b.sync().await.unwrap();
        assert!(
            b.recovered_ptlcs()
                .await
                .unwrap()
                .iter()
                .all(|p| p.outcome == RecoveredOutcome::NeedsAuthorization)
        );
        let snapshot = b.pruning_snapshot([point]).await.unwrap();
        let mut proposal = ClaimProposal {
            escrow: point,
            nonce: [4; 8],
            output: b
                .receive(Amount::from_msats(1), AssetBundle::default())
                .unwrap(),
            claim_key: b.descriptor_key(&bd).public_key(),
        };
        let capsule = loop {
            let digest = proposal.digest(fed.id, fed.simplicity, &terms).unwrap();
            let authorization = AdaptorSignature::encrypt(
                &ak.role_key([1; 32], RecoveryKeyRole::Funder),
                terms.payment_point,
                digest,
            );
            let capsule = bk.capsule(&bd, proposal.clone(), &authorization).unwrap();
            let fee = capsule.required_fee(&bk, &bd, &snapshot).unwrap();
            if proposal.output.amount + fee == terms.amount {
                break capsule;
            }
            proposal.output.amount = terms.amount - fee;
        };
        let anchor = bk.capsule_anchor(&bd, &capsule, &snapshot).unwrap();
        assert!(anchor.recovery.len() <= 1024);
        // Publisher knows only receiver-prepared ciphertext, not the receiver root.
        submit(&a, vec![], vec![anchor], vec![]).await;
        drop(a);
        drop(b);
        drop(ad);
        drop(bd);
        drop(capsule);
        alice.shutdown().await;
        bob.shutdown().await;
        (point, refund_point, terms, proposal)
    };

    // The only restoration inputs are roots (seeded mnemonic equivalents),
    // federation configuration and authenticated history. Both DBs are fresh.
    let alice = join(builder, &fed, db(), 71, false, true).await;
    let bob_db = db();
    let bob = join(builder, &fed, bob_db.clone(), 72, false, true).await;
    let b = bob.get_first_module::<SimplicityClientModule>().unwrap();
    let recovered = b.recovered_ptlcs().await.unwrap();
    let ready = recovered.iter().find(|p| p.outpoint == point).unwrap();
    assert_eq!(ready.outcome, RecoveredOutcome::ClaimReady);
    assert_eq!(ready.claim_proposal(), Some(&proposal));
    assert_eq!(
        ready
            .payment_scalar(&b.ptlc_recovery_keys())
            .unwrap()
            .unwrap()
            .public_key(SECP256K1),
        terms.payment_point
    );
    assert_eq!(
        recovered
            .iter()
            .find(|p| p.outpoint == refund_point)
            .unwrap()
            .outcome,
        RecoveredOutcome::NeedsAuthorization
    );
    assert!(b.submit_ptlc_claim(refund_point).await.is_err());
    assert!(b.exact_ptlc_attempt(point).await.is_none()); // root recovery did not replay
    let expected = ready
        .exact_claim(
            &b.ptlc_recovery_keys(),
            &b.pruning_snapshot([point]).await.unwrap(),
        )
        .unwrap();
    drop(b);
    bob.shutdown().await;
    let bob = open(builder(true).await, bob_db.clone(), 72).await;
    let b = bob.get_first_module::<SimplicityClientModule>().unwrap();
    let attempt = b.submit_ptlc_claim(point).await.unwrap();
    assert_eq!(attempt.txid, expected.tx_hash());
    assert_eq!(b.submit_ptlc_claim(point).await.unwrap(), attempt);
    assert_eq!(
        b.operation_status(attempt.operation_id).await,
        Some(fedimint_simplicity_client::states::OperationStatus::Submitted)
    );
    drop(b);
    bob.shutdown().await;
    // Without a quorum the executor can neither establish acceptance nor a
    // definitive rejection. Reopening and resubmitting must retain the attempt.
    fed.stop(PeerId::from(2));
    fed.stop(PeerId::from(3));
    let uncertain = open(builder(false).await, bob_db.clone(), 72).await;
    let b = uncertain
        .get_first_module::<SimplicityClientModule>()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        b.operation_status(attempt.operation_id).await,
        Some(fedimint_simplicity_client::states::OperationStatus::Submitted)
    );
    assert_eq!(b.submit_ptlc_claim(point).await.unwrap(), attempt);
    drop(b);
    uncertain.shutdown().await;
    fed.start(PeerId::from(2));
    fed.start(PeerId::from(3));
    fed.wait_all_clock().await;
    let bob = open(builder(false).await, bob_db, 72).await;
    let b = bob.get_first_module::<SimplicityClientModule>().unwrap();
    assert_eq!(b.exact_ptlc_attempt(point).await, Some(attempt.clone()));
    b.await_operation(attempt.operation_id).await.unwrap();
    let confirmed = b
        .history()
        .await
        .into_iter()
        .find(|entry| entry.transaction.tx_hash() == attempt.txid)
        .unwrap();
    assert_eq!(confirmed.transaction, expected); // every signature, nonce and output byte
    assert_eq!(
        b.recovered_ptlcs()
            .await
            .unwrap()
            .iter()
            .find(|p| p.outpoint == point)
            .unwrap()
            .outcome,
        RecoveredOutcome::Claimed(attempt.txid)
    );
    // Actually spend the recovered owner payout back through the SDK.
    funds(&bob).await;
    submit(
        &b,
        vec![SpendIntent::owner(OutPoint {
            txid: attempt.txid,
            out_idx: 0,
        })],
        vec![],
        vec![],
    )
    .await;
    drop(b);
    bob.shutdown().await;

    fed.set_block_count(100).await;
    let a = alice.get_first_module::<SimplicityClientModule>().unwrap();
    a.sync().await.unwrap();
    let refund = a
        .recovered_ptlcs()
        .await
        .unwrap()
        .into_iter()
        .find(|p| p.outpoint == refund_point)
        .unwrap();
    funds(&alice).await;
    let refunded = submit(&a, vec![refund.refund_intent().unwrap()], vec![], vec![]).await;
    drop(a);
    alice.shutdown().await;
    // Both terminal outcomes survive loss of the entire DB after payout spends.
    let restored = join(builder, &fed, db(), 71, false, true).await;
    let a = restored
        .get_first_module::<SimplicityClientModule>()
        .unwrap();
    let terminal = a.recovered_ptlcs().await.unwrap();
    assert_eq!(
        terminal
            .iter()
            .find(|p| p.outpoint == point)
            .unwrap()
            .outcome,
        RecoveredOutcome::Claimed(attempt.txid)
    );
    assert_eq!(
        terminal
            .iter()
            .find(|p| p.outpoint == refund_point)
            .unwrap()
            .outcome,
        RecoveredOutcome::Refunded(refunded)
    );
    drop(a);
    restored.shutdown().await;
    let recipient = join(builder, &fed, db(), 72, false, true).await;
    let b = recipient
        .get_first_module::<SimplicityClientModule>()
        .unwrap();
    let recovered = b.recovered_ptlcs().await.unwrap();
    assert_eq!(
        recovered
            .iter()
            .find(|p| p.outpoint == point)
            .unwrap()
            .outcome,
        RecoveredOutcome::Claimed(attempt.txid)
    );
    assert_eq!(
        recovered
            .iter()
            .find(|p| p.outpoint == refund_point)
            .unwrap()
            .outcome,
        RecoveredOutcome::Refunded(refunded)
    );
    assert!(
        b.contract(OutPoint {
            txid: attempt.txid,
            out_idx: 0
        })
        .await
        .unwrap()
        .spent_by
        .is_some()
    );
    assert!(b.exact_ptlc_attempt(point).await.is_none());
    drop(b);
    recipient.shutdown().await;
    let stranger = join(builder, &fed, db(), 73, false, true).await;
    let s = stranger
        .get_first_module::<SimplicityClientModule>()
        .unwrap();
    assert!(s.recovered_ptlcs().await.unwrap().is_empty());
    assert!(s.submit_ptlc_claim(point).await.is_err());
    drop(s);
    stranger.shutdown().await;
    fed.completed = true;
}
