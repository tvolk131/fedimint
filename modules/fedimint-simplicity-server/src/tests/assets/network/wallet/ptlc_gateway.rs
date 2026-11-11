//! Gateway-to-recipient settlement through real quorum/history APIs, including
//! root-only recipient recovery. The external PTLC node is simulated.
use fedimint_gateway_ptlc::backend::ExternalPayment;
use fedimint_gateway_ptlc::simulator::SimulatedNode;
use fedimint_gateway_ptlc::{Adapter, Direction, GatewayKeys, PaymentRequest, Request, Status};
use fedimint_simplicity_client::common;
use fedimint_simplicity_client::ptlc::Ptlc;
use fedimint_simplicity_client::ptlc::recovery::{
    ClaimProposal, PtlcTemplates, RecoveredOutcome, RecoveryKeyRole, RecoveryRole,
    escrow_annotations,
};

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
async fn gateway_incoming_claim_after_mnemonic_recovery_settles_external_hold_once() {
    let _ = fedimint_logging::TracingSetup::default().init();
    tokio::time::timeout(Duration::from_secs(240), run())
        .await
        .unwrap();
}

async fn run() {
    let mut fed = Federation::new().await;
    let gateway = join(builder, &fed, db(), 84, false, false).await;
    funds(&gateway).await;
    let g = gateway
        .get_first_module::<SimplicityClientModule>()
        .unwrap();
    let gk = g.ptlc_recovery_keys();
    let claim_key = gk.role_key([1; 32], RecoveryKeyRole::Funder);
    let refund_key = gk.role_key([1; 32], RecoveryKeyRole::Refund);
    let node = Arc::new(SimulatedNode::default());
    let adapter_db = db();
    let adapter_root = DerivableSecret::new_root(&[86; 32], b"gateway-ptlc-network");
    let adapter = Adapter::new(
        &gateway,
        adapter_db.clone(),
        &adapter_root,
        node.clone(),
        GatewayKeys {
            claim: claim_key,
            refund: refund_key,
        },
        5,
    )
    .unwrap();

    let (point, payment, proposal, id) = {
        let recipient = join(builder, &fed, db(), 85, false, false).await;
        let r = recipient
            .get_first_module::<SimplicityClientModule>()
            .unwrap();
        let rk = r.ptlc_recovery_keys();
        let terms = Ptlc {
            funder: claim_key.x_only_public_key().0,
            refund: refund_key.x_only_public_key().0,
            claimant: rk
                .role_key([2; 32], RecoveryKeyRole::Claimant)
                .x_only_public_key()
                .0,
            payment_point: rk.role_key([2; 32], RecoveryKeyRole::Scalar).public_key(),
            amount: Amount::from_sats(100),
            expiry_block_count: 100,
        };
        let gd = gk
            .descriptor(terms.clone(), RecoveryRole::Funder, [1; 32], [3; 32], false)
            .unwrap();
        let rd = rk
            .descriptor(
                terms.clone(),
                RecoveryRole::Recipient,
                [2; 32],
                [3; 32],
                true,
            )
            .unwrap();
        let escrow = terms
            .output(
                escrow_annotations(gk.annotation(&gd).unwrap(), rk.annotation(&rd).unwrap())
                    .unwrap(),
            )
            .unwrap();
        let creation_fee = common::output_fee(&escrow);
        let funding = submit(&g, vec![], vec![escrow], vec![]).await;
        let point = OutPoint {
            txid: funding,
            out_idx: 0,
        };
        r.sync().await.unwrap();
        let contract = r.contract(point).await.unwrap();
        let snapshot = r.pruning_snapshot([point]).await.unwrap();
        // The adapter deliberately requires the recipient's payout owner to
        // equal its claimant key. This owner descriptor remains recoverable.
        let owner = ContractDescriptor::owner(rd.key_nonce);
        assert_eq!(
            r.descriptor_key(&owner).x_only_public_key().0,
            terms.claimant
        );
        let mut proposal = ClaimProposal {
            escrow: point,
            nonce: [4; 8],
            output: r
                .output(&owner, terms.amount, [0; 32], AssetBundle::default())
                .unwrap(),
            claim_key: r.descriptor_key(&rd).public_key(),
        };
        let draft = proposal.draft(fed.simplicity, &terms).unwrap();
        let input = draft.inputs[0]
            .as_any()
            .downcast_ref::<common::ContractInput>()
            .unwrap();
        let max_fee =
            common::runtime::input_fee(input).unwrap() + common::output_fee(&proposal.output);
        proposal.output.amount = terms.amount - max_fee;
        let payment = PaymentRequest {
            direction: Direction::Incoming,
            terms: terms.clone(),
            escrow: point,
            funding_session: contract.creation_session,
            payout_key: terms.claimant,
            max_fee,
            external: ExternalPayment {
                direction: Direction::Incoming,
                point: terms.payment_point,
                amount: terms.amount + creation_fee,
                expiry_block_count: 110,
                route: b"network-test-held-incoming-ptlc".to_vec(),
            },
        };
        node.offer(payment.external.clone(), None).unwrap();
        let id = adapter
            .start(Request {
                payment: payment.clone(),
                proposal: proposal.draft(fed.simplicity, &terms).unwrap(),
                adaptor: None,
            })
            .await
            .unwrap();
        assert_eq!(adapter.status(id).await.unwrap(), Status::ExternalHeld);
        assert_eq!(node.starts(), 1);
        assert_eq!(node.settlements(), 0);

        let authorization = adapter.incoming_adaptor(id).await.unwrap();
        assert!(authorization.verify(
            terms.funder,
            terms.payment_point,
            proposal.digest(fed.id, fed.simplicity, &terms).unwrap(),
        ));
        // Conservative gateway fee sizing can overpay the eventual pruned
        // claim; allow exactly this explicitly agreed ceiling.
        let capsule = rk
            .capsule_with_fee_limit(&rd, proposal.clone(), &authorization, max_fee)
            .unwrap();
        let anchor = rk.capsule_anchor(&rd, &capsule, &snapshot).unwrap();
        submit(&g, vec![], vec![anchor], vec![]).await;
        r.sync().await.unwrap();
        assert_eq!(
            r.recovered_ptlcs().await.unwrap()[0].outcome,
            RecoveredOutcome::ClaimReady
        );
        // No claimant key, scalar, capsule or recipient database escapes this
        // scope. Restoring below uses only the same root and federation config.
        drop(r);
        recipient.shutdown().await;
        (point, payment, proposal, id)
    };
    drop(adapter);

    let adapter = Adapter::new(
        &gateway,
        adapter_db.clone(),
        &adapter_root,
        node.clone(),
        GatewayKeys {
            claim: claim_key,
            refund: refund_key,
        },
        5,
    )
    .unwrap();
    assert_eq!(adapter.payments().await, vec![id]);
    assert_eq!(adapter.reconcile(id).await.unwrap(), Status::ExternalHeld);
    assert_eq!(node.starts(), 1);
    let restored = join(builder, &fed, db(), 85, false, true).await;
    let r = restored
        .get_first_module::<SimplicityClientModule>()
        .unwrap();
    let recovered = r.recovered_ptlcs().await.unwrap();
    let ready = recovered.iter().find(|p| p.outpoint == point).unwrap();
    assert_eq!(ready.outcome, RecoveredOutcome::ClaimReady);
    assert_eq!(ready.claim_proposal(), Some(&proposal));
    assert!(r.exact_ptlc_attempt(point).await.is_none());
    let attempt = r.submit_ptlc_claim(point).await.unwrap();
    r.await_operation(attempt.operation_id).await.unwrap();
    let accepted = r
        .history()
        .await
        .into_iter()
        .find(|entry| entry.transaction.tx_hash() == attempt.txid)
        .unwrap();
    assert_eq!(node.settlements(), 0);
    // This crosses the production ClientFederation boundary: the session is a
    // locator, and acceptance/witness extraction come from guardian history.
    assert_eq!(
        adapter.observe_claim(id, accepted.session).await.unwrap(),
        Status::Complete
    );
    assert_eq!(node.settlements(), 1);
    drop(adapter);
    let adapter = Adapter::new(
        &gateway,
        adapter_db,
        &adapter_root,
        node.clone(),
        GatewayKeys {
            claim: claim_key,
            refund: refund_key,
        },
        5,
    )
    .unwrap();
    assert_eq!(adapter.reconcile(id).await.unwrap(), Status::Complete);
    assert_eq!(
        adapter
            .start(Request {
                payment: payment.clone(),
                proposal: proposal.draft(fed.simplicity, &payment.terms).unwrap(),
                adaptor: None,
            })
            .await
            .unwrap(),
        id
    );
    assert_eq!(
        adapter.observe_claim(id, accepted.session).await.unwrap(),
        Status::Complete
    );
    assert_eq!(node.starts(), 1);
    assert_eq!(node.settlements(), 1);
    drop(adapter);
    drop(g);
    drop(r);
    restored.shutdown().await;
    gateway.shutdown().await;
    fed.completed = true;
}
