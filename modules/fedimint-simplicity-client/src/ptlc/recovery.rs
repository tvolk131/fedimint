//! Opt-in, versioned PTLC recovery. Register [`PtlcTemplates`] explicitly.
//! Escrow annotations restore roles; a separate confirmed owner output carries
//! the recipient's authorization. An incomplete setup never implies readiness.
mod capsule;
mod submission;
#[cfg(test)]
mod tests;

use std::fmt;

use anyhow::{Context as _, ensure};
use bitcoin::hashes::{Hash as _, sha256};
pub use capsule::{ClaimProposal, RecoveryCapsule};
use fedimint_core::config::FederationId;
use fedimint_core::core::ModuleInstanceId;
use fedimint_core::encoding::{Decodable, Encodable};
use fedimint_core::secp256k1::{Keypair, SecretKey, XOnlyPublicKey};
use fedimint_core::{Amount, OutPoint, TransactionId};
use fedimint_derive_secret::DerivableSecret;
use serde::{Deserialize, Serialize};
pub use submission::{ExactAttempt, ExactStatus};

use super::{Ptlc, SpendPath};
use crate::common::{self, ContractOutput};
use crate::descriptor::{BuiltinTemplates, ContractDescriptor, ContractTemplates, WalletKeys};
use crate::wallet::{WalletContract, WalletStore};
use crate::{ContractProgram, SimplicityClientModule, SpendIntent};

const ESCROW: &str = "ptlc-escrow";
const CAPSULE: &str = "ptlc-capsule";

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize, Encodable, Decodable)]
pub enum RecoveryRole {
    Funder,
    Recipient,
}

#[derive(Clone, Eq, PartialEq, Encodable, Decodable)]
struct Terms {
    ptlc: Ptlc,
    role: RecoveryRole,
    context: [u8; 32],
    owns_scalar: bool,
    salt: [u8; 32],
}

fn terms(descriptor: &ContractDescriptor) -> anyhow::Result<Terms> {
    ensure!(
        descriptor.template == ESCROW && descriptor.template_version == 1,
        "unsupported PTLC descriptor"
    );
    ensure!(
        descriptor.application_data.is_empty(),
        "unexpected PTLC application data"
    );
    let terms = Terms::consensus_decode_whole(&descriptor.parameters, &Default::default())?;
    ensure!(
        !terms.owns_scalar || terms.role == RecoveryRole::Recipient,
        "invalid scalar role"
    );
    Ok(terms)
}

/// Retains historical PTLC meaning and the SDK's v1 owner template. This is
/// application policy, not a default wallet policy or guardian extension.
#[derive(Debug)]
pub struct PtlcTemplates;

impl ContractTemplates for PtlcTemplates {
    fn compile(
        &self,
        descriptor: &ContractDescriptor,
        owner: XOnlyPublicKey,
    ) -> anyhow::Result<(u32, ContractProgram)> {
        match descriptor.template.as_str() {
            ESCROW => {
                let terms = terms(descriptor)?;
                let expected = match terms.role {
                    RecoveryRole::Funder => terms.ptlc.refund,
                    RecoveryRole::Recipient => terms.ptlc.claimant,
                };
                ensure!(owner == expected, "PTLC role key mismatch");
                Ok((common::EXECUTION_VERSION, terms.ptlc.program()?))
            }
            CAPSULE => {
                capsule::read(descriptor)?;
                Ok((common::EXECUTION_VERSION, crate::owner_program(owner)?))
            }
            _ => BuiltinTemplates.compile(descriptor, owner),
        }
    }

    fn validate_output(
        &self,
        descriptor: &ContractDescriptor,
        output: &ContractOutput,
    ) -> anyhow::Result<()> {
        match descriptor.template.as_str() {
            ESCROW => terms(descriptor)?.ptlc.validate_output(output),
            CAPSULE => {
                capsule::read(descriptor)?;
                ensure!(
                    output.version == common::EXECUTION_VERSION
                        && output.amount == Amount::ZERO
                        && output.bundle() == Some(&Default::default())
                        && output.state
                            == sha256::Hash::hash(&descriptor.parameters).to_byte_array(),
                    "invalid PTLC capsule anchor"
                );
                Ok(())
            }
            _ => BuiltinTemplates.validate_output(descriptor, output),
        }
    }

    fn owns_balance(&self, descriptor: &ContractDescriptor) -> bool {
        // Conditional escrows are capabilities, not unconditional balances.
        BuiltinTemplates.owns_balance(descriptor)
    }
}

/// Scoped, deterministic role keys. Debug never exposes salts or secrets.
#[derive(Clone)]
pub struct RecoveryKeys {
    keys: WalletKeys,
    federation: FederationId,
    module: ModuleInstanceId,
}
impl fmt::Debug for RecoveryKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryKeys").finish_non_exhaustive()
    }
}
impl RecoveryKeys {
    pub fn new(root: &DerivableSecret, federation: FederationId, module: ModuleInstanceId) -> Self {
        Self {
            keys: WalletKeys::new(root, federation, module),
            federation,
            module,
        }
    }

    /// Use a fresh random salt per negotiation. The salt is restored inside
    /// each encrypted descriptor; labels separate all three signing roles.
    pub fn role_key(&self, salt: [u8; 32], label: RecoveryKeyRole) -> Keypair {
        self.keys
            .signing_key(&ContractDescriptor::owner(role_nonce(salt, label)))
    }

    pub fn descriptor(
        &self,
        ptlc: Ptlc,
        role: RecoveryRole,
        salt: [u8; 32],
        context: [u8; 32],
        owns_scalar: bool,
    ) -> anyhow::Result<ContractDescriptor> {
        let key_nonce = role_nonce(
            salt,
            match role {
                RecoveryRole::Funder => RecoveryKeyRole::Refund,
                RecoveryRole::Recipient => RecoveryKeyRole::Claimant,
            },
        );
        let descriptor = ContractDescriptor {
            template: ESCROW.to_owned(),
            template_version: 1,
            parameters: Terms {
                ptlc,
                role,
                context,
                owns_scalar,
                salt,
            }
            .consensus_encode_to_vec(),
            key_nonce,
            application_data: vec![],
        };
        self.validate_descriptor(&descriptor)?;
        Ok(descriptor)
    }

    fn validate_descriptor(&self, descriptor: &ContractDescriptor) -> anyhow::Result<Terms> {
        let terms = terms(descriptor)?;
        let salt = terms.salt;
        let label = match terms.role {
            RecoveryRole::Funder => RecoveryKeyRole::Refund,
            RecoveryRole::Recipient => RecoveryKeyRole::Claimant,
        };
        ensure!(
            descriptor.key_nonce == role_nonce(salt, label),
            "invalid PTLC derivation salt"
        );
        self.keys.program(descriptor, &PtlcTemplates)?;
        if terms.role == RecoveryRole::Funder {
            ensure!(
                self.role_key(salt, RecoveryKeyRole::Funder)
                    .x_only_public_key()
                    .0
                    == terms.ptlc.funder,
                "wrong funder claim key"
            );
        }
        if terms.owns_scalar {
            ensure!(
                self.role_key(salt, RecoveryKeyRole::Scalar).public_key()
                    == terms.ptlc.payment_point,
                "wrong locally owned scalar"
            );
        }
        Ok(terms)
    }

    pub fn annotation(&self, descriptor: &ContractDescriptor) -> anyhow::Result<Vec<u8>> {
        self.validate_descriptor(descriptor)?;
        self.keys.encrypt(descriptor)
    }
}

#[derive(Debug, Clone, Copy)]
pub enum RecoveryKeyRole {
    Funder,
    Refund,
    Claimant,
    Scalar,
}
fn role_nonce(salt: [u8; 32], role: RecoveryKeyRole) -> [u8; 32] {
    let label = match role {
        RecoveryKeyRole::Funder => b"funder".as_slice(),
        RecoveryKeyRole::Refund => b"refund",
        RecoveryKeyRole::Claimant => b"claimant",
        RecoveryKeyRole::Scalar => b"scalar",
    };
    (b"ptlc/recovery/keys/v1".to_vec(), salt, label.to_vec())
        .consensus_hash_sha256()
        .to_byte_array()
}

/// Combine independently prepared annotations. Neither party needs the other's
/// mnemonic. The bounded container cannot nest or contain two owned records.
pub fn escrow_annotations(funder: Vec<u8>, recipient: Vec<u8>) -> anyhow::Result<Vec<u8>> {
    ensure!(
        funder.starts_with(b"FMS1") && recipient.starts_with(b"FMS1"),
        "invalid party annotations"
    );
    let mut bytes = b"FMP1".to_vec();
    bytes.extend((funder, recipient).consensus_encode_to_vec());
    ensure!(
        bytes.len() <= common::MAX_RECOVERY_BYTES,
        "PTLC annotations exceed limit"
    );
    Ok(bytes)
}
pub(crate) fn decrypt_parties(
    keys: &WalletKeys,
    bytes: &[u8],
) -> anyhow::Result<Option<ContractDescriptor>> {
    if bytes.len() > common::MAX_RECOVERY_BYTES {
        return Ok(None);
    }
    let Ok((first, second)) =
        <(Vec<u8>, Vec<u8>)>::consensus_decode_whole(&bytes[4..], &Default::default())
    else {
        return Ok(None);
    };
    if !first.starts_with(b"FMS1") || !second.starts_with(b"FMS1") {
        return Ok(None);
    }
    let first = keys.decrypt(&first)?;
    let second = keys.decrypt(&second)?;
    ensure!(
        first.is_none() || second.is_none(),
        "ambiguous PTLC party annotations"
    );
    Ok(first.or(second))
}

/// Recovered capabilities, with all sensitive fields redacted from Debug.
/// `ClaimReady` requires a confirmed capsule and a locally recoverable scalar.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum RecoveredOutcome {
    RefundAvailable,
    NeedsAuthorization,
    NeedsScalar,
    ClaimReady,
    Claimed(TransactionId),
    Refunded(TransactionId),
    SpentUnknown(TransactionId),
}
#[derive(Clone)]
pub struct RecoveredPtlc {
    pub outpoint: OutPoint,
    pub ptlc: Ptlc,
    pub role: RecoveryRole,
    pub context: [u8; 32],
    pub outcome: RecoveredOutcome,
    descriptor: ContractDescriptor,
    capsule: Option<RecoveryCapsule>,
}
impl fmt::Debug for RecoveredPtlc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveredPtlc")
            .field("outpoint", &self.outpoint)
            .field("role", &self.role)
            .field("outcome", &self.outcome)
            .finish_non_exhaustive()
    }
}
impl RecoveredPtlc {
    pub fn payment_scalar(&self, keys: &RecoveryKeys) -> anyhow::Result<Option<SecretKey>> {
        let terms = keys.validate_descriptor(&self.descriptor)?;
        Ok(terms.owns_scalar.then(|| {
            keys.role_key(terms.salt, RecoveryKeyRole::Scalar)
                .secret_key()
        }))
    }
    pub fn claim_proposal(&self) -> Option<&ClaimProposal> {
        self.capsule.as_ref().map(|capsule| &capsule.proposal)
    }
    /// Refund uses only the separately derived refund key. Generic submission
    /// signs this witness after funding; the claim key is never reused.
    pub fn refund_intent(&self) -> anyhow::Result<SpendIntent> {
        ensure!(
            self.role == RecoveryRole::Funder && self.outcome == RecoveredOutcome::RefundAvailable,
            "refund unavailable"
        );
        Ok(SpendIntent {
            outpoint: self.outpoint,
            witnesses: Ptlc::placeholder_witnesses(SpendPath::Refund),
            signature_witness: Some("FUNDER_SIGNATURE".to_owned()),
        })
    }
    pub fn exact_claim(
        &self,
        keys: &RecoveryKeys,
        snapshot: &crate::pruning::PruningSnapshot,
    ) -> anyhow::Result<fedimint_core::transaction::Transaction> {
        ensure!(
            self.outcome == RecoveredOutcome::ClaimReady,
            "claim recovery incomplete or escrow spent"
        );
        self.capsule
            .as_ref()
            .context("missing claim authorization")?
            .transaction(keys, &self.descriptor, snapshot)
    }
}

impl WalletStore {
    pub fn ptlc_recovery_keys(&self) -> RecoveryKeys {
        RecoveryKeys {
            keys: self.keys.clone(),
            federation: self.federation,
            module: self.module,
        }
    }
    /// Read only authenticated local history. Never restarts an unconfirmed
    /// intention, requests authorization, or initiates an external payment.
    pub async fn recovered_ptlcs(&self) -> anyhow::Result<Vec<RecoveredPtlc>> {
        let keys = self.ptlc_recovery_keys();
        let contracts = self.contracts().await;
        let history = self.history().await;
        let mut result = vec![];
        for (point, contract) in &contracts {
            if contract.descriptor.template != ESCROW {
                continue;
            }
            let terms = keys.validate_descriptor(&contract.descriptor)?;
            terms.ptlc.validate_output(&contract.output)?;
            let mut capsules = vec![];
            for (_, anchor) in &contracts {
                if anchor.descriptor.template != CAPSULE {
                    continue;
                }
                let capsule = capsule::read(&anchor.descriptor)?;
                if capsule.proposal.escrow != *point {
                    continue;
                }
                // Validate every matching capsule independently. Invalid/copied
                // metadata is never an authority and cannot hide a valid one.
                if capsule.validate(&keys, &contract.descriptor).is_ok()
                    && !capsules.contains(&capsule)
                {
                    capsules.push(capsule);
                }
            }
            ensure!(
                capsules.len() <= 1,
                "conflicting confirmed PTLC claim authorizations"
            );
            let capsule = capsules.pop();
            let outcome = if let Some(txid) = contract.spent_by {
                let tx = &history
                    .iter()
                    .find(|entry| entry.transaction.tx_hash() == txid)
                    .context("missing confirmed PTLC spend")?
                    .transaction;
                // A confirmed spend determines the branch by executing each
                // original policy path, not by scalar extraction or API hints.
                let path =
                    capsule::confirmed_path(*point, &terms.ptlc, self.federation, self.module, tx)?;
                match path {
                    Some(SpendPath::Claim) => RecoveredOutcome::Claimed(txid),
                    Some(SpendPath::Refund) => RecoveredOutcome::Refunded(txid),
                    None => RecoveredOutcome::SpentUnknown(txid),
                }
            } else if terms.role == RecoveryRole::Funder {
                RecoveredOutcome::RefundAvailable
            } else if capsule.is_none() {
                RecoveredOutcome::NeedsAuthorization
            } else if !terms.owns_scalar {
                RecoveredOutcome::NeedsScalar
            } else {
                RecoveredOutcome::ClaimReady
            };
            result.push(RecoveredPtlc {
                outpoint: *point,
                ptlc: terms.ptlc,
                role: terms.role,
                context: terms.context,
                outcome,
                descriptor: contract.descriptor.clone(),
                capsule,
            });
        }
        Ok(result)
    }
}
impl SimplicityClientModule {
    pub fn ptlc_recovery_keys(&self) -> RecoveryKeys {
        self.store.ptlc_recovery_keys()
    }
    pub async fn recovered_ptlcs(&self) -> anyhow::Result<Vec<RecoveredPtlc>> {
        self.store.recovered_ptlcs().await
    }
}
