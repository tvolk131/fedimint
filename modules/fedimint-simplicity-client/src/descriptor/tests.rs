use bitcoin::hashes::{Hash, sha256};
use fedimint_core::config::FederationId;
use fedimint_core::encoding::Encodable as _;
use fedimint_derive_secret::DerivableSecret;

use super::{BuiltinTemplates, ContractDescriptor, ContractTemplates, WalletKeys};
use crate::tests::support::{OriginalTemplates, original_descriptor};

fn keys(seed: u8, federation: u8, module: u16) -> WalletKeys {
    WalletKeys::new(
        &DerivableSecret::new_root(&[seed; 32], b"test"),
        FederationId(sha256::Hash::from_byte_array([federation; 32])),
        module,
    )
}

#[test]
fn recovery_annotations_are_randomized_authenticated_and_context_bound() {
    let alice = keys(1, 2, 3);
    let descriptor = ContractDescriptor::owner([4; 32]);
    let first = alice.encrypt(&descriptor).unwrap();
    let second = alice.encrypt(&descriptor).unwrap();
    assert_ne!(first, second);
    assert_eq!(alice.decrypt(&first).unwrap(), Some(descriptor.clone()));
    for other in [keys(9, 2, 3), keys(1, 9, 3), keys(1, 2, 9)] {
        assert_eq!(other.decrypt(&first).unwrap(), None);
        assert_ne!(
            other.signing_key(&descriptor).public_key(),
            alice.signing_key(&descriptor).public_key()
        );
    }
    let mut corrupted = first.clone();
    *corrupted.last_mut().unwrap() ^= 1;
    assert_eq!(alice.decrypt(&corrupted).unwrap(), None);
    for len in 0..32 {
        assert_eq!(alice.decrypt(&first[..len]).unwrap(), None);
    }
}

#[test]
fn descriptors_reproduce_policies_and_preserve_application_context() {
    let alice = keys(1, 2, 3);
    let cases: [(ContractDescriptor, &dyn ContractTemplates); 2] = [
        (ContractDescriptor::owner([3; 32]), &BuiltinTemplates),
        // A descriptor whose parameters select the policy's consensus clocks.
        (original_descriptor([4; 32], 17, 21), &OriginalTemplates),
    ];
    for (mut descriptor, templates) in cases {
        descriptor.application_data = b"recoverable application context".to_vec();
        let expected = alice.program(&descriptor, templates).unwrap();
        let recovered = keys(1, 2, 3)
            .decrypt(&alice.encrypt(&descriptor).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(recovered, descriptor);
        let actual = alice.program(&recovered, templates).unwrap();
        assert_eq!(actual.0, expected.0);
        assert_eq!(actual.1.cmr(), expected.1.cmr());
    }
    // Parameters are part of the policy: another clock is another CMR.
    let first = alice
        .program(&original_descriptor([4; 32], 17, 21), &OriginalTemplates)
        .unwrap();
    let other = alice
        .program(&original_descriptor([4; 32], 17, 22), &OriginalTemplates)
        .unwrap();
    assert_ne!(first.1.cmr(), other.1.cmr());
    let mut unsupported = ContractDescriptor::owner([1; 32]);
    unsupported.template_version = 2;
    let recovered = alice
        .decrypt(&alice.encrypt(&unsupported).unwrap())
        .unwrap()
        .unwrap();
    assert!(alice.program(&recovered, &BuiltinTemplates).is_err());
    assert!(alice.program(&recovered, &OriginalTemplates).is_err());
    unsupported.application_data = vec![0; 1024];
    assert!(alice.encrypt(&unsupported).is_err());
}

#[test]
fn party_envelopes_are_recognized_without_optional_policy_support() {
    let alice = keys(1, 2, 3);
    let bob = keys(2, 2, 3);
    let mut unsupported = ContractDescriptor::owner([5; 32]);
    unsupported.template = "ptlc-escrow".to_owned();
    let mut envelope = b"FMP1".to_vec();
    envelope.extend(
        (
            alice.encrypt(&unsupported).unwrap(),
            bob.encrypt(&ContractDescriptor::owner([6; 32])).unwrap(),
        )
            .consensus_encode_to_vec(),
    );
    let restored = alice.decrypt(&envelope).unwrap().unwrap();
    assert_eq!(restored, unsupported);
    assert!(alice.program(&restored, &BuiltinTemplates).is_err());
    assert!(keys(3, 2, 3).decrypt(&envelope).unwrap().is_none());

    for bytes in [b"FMP1".to_vec(), vec![b'F', b'M', b'P', b'1', 0xff]] {
        // A truncated public container cannot block an unrelated wallet.
        assert!(alice.decrypt(&bytes).unwrap().is_none());
    }
    let mut nested = b"FMP1".to_vec();
    nested.extend((envelope.clone(), envelope).consensus_encode_to_vec());
    assert!(alice.decrypt(&nested).unwrap().is_none());
}

#[tokio::test]
async fn recovery_fails_closed_for_owned_unsupported_party_policy() {
    use std::sync::Arc;

    use fedimint_core::core::DynOutput;
    use fedimint_core::db::Database;
    use fedimint_core::db::mem_impl::MemDatabase;
    use fedimint_core::module::CommonModuleInit as _;
    use fedimint_core::module::registry::ModuleDecoderRegistry;
    use fedimint_core::session_outcome::{AcceptedItem, ConsensusItem, SessionOutcome};
    use fedimint_core::transaction::{Transaction, TransactionSignature};
    use fedimint_core::{Amount, PeerId};

    let alice = keys(1, 2, 3);
    let mut unsupported = ContractDescriptor::owner([5; 32]);
    unsupported.template = "ptlc-escrow".to_owned();
    let mut annotation = b"FMP1".to_vec();
    annotation.extend(
        (
            alice.encrypt(&unsupported).unwrap(),
            keys(2, 2, 3)
                .encrypt(&ContractDescriptor::owner([6; 32]))
                .unwrap(),
        )
            .consensus_encode_to_vec(),
    );
    let program =
        crate::owner_program(alice.signing_key(&unsupported).x_only_public_key().0).unwrap();
    let output = program
        .output(Amount::from_sats(1), [0; 32], annotation)
        .unwrap();
    let history = SessionOutcome {
        items: vec![AcceptedItem {
            peer: PeerId::from(0),
            item: ConsensusItem::Transaction(Transaction {
                inputs: vec![],
                outputs: vec![DynOutput::from_typed(3, output)],
                nonce: [0; 8],
                signatures: TransactionSignature::NaiveMultisig(vec![]),
            }),
        }],
    };
    for seed in [1, 3] {
        let database = Database::new(
            MemDatabase::new(),
            ModuleDecoderRegistry::from_iter([(
                3,
                crate::common::KIND,
                crate::common::SimplicityCommonInit::decoder(),
            )]),
        );
        let store = crate::wallet::WalletStore::open(
            database,
            &DerivableSecret::new_root(&[seed; 32], b"test"),
            FederationId(sha256::Hash::from_byte_array([2; 32])),
            3,
            Arc::new(BuiltinTemplates),
        )
        .await
        .unwrap();
        let recovered = store.apply_session(0, &history, true).await;
        if seed == 1 {
            assert!(
                recovered
                    .unwrap_err()
                    .to_string()
                    .contains("unsupported contract template")
            );
        } else {
            recovered.unwrap();
            assert!(store.contracts().await.is_empty());
        }
    }
}
