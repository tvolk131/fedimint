use anyhow::{Context as _, ensure};
use fedimint_core::core::{DynInput, DynOutput};
use fedimint_core::encoding::{Decodable, Encodable};
use fedimint_core::secp256k1::{Message, PublicKey, SECP256K1};
use fedimint_core::transaction::{Transaction, TransactionSignature};
use schnorr_fun::adaptor::EncryptedSignature;
use schnorr_fun::fun::{Point, Scalar};
use simplicity::dag::{DagLike as _, InternalSharing};

use super::*;
use crate::compiler::{Value, ValueConstructible};
use crate::pruning::PruningSnapshot;
use crate::ptlc::AdaptorSignature;

/// Compact exact v1 claim proposal: one escrow input and one native owner
/// output, with no automatic funding/change. Keep the output bytes and nonce
/// unchanged when requesting the funder's adaptor authorization.
#[derive(Clone, Eq, PartialEq, Encodable, Decodable)]
pub struct ClaimProposal {
    pub escrow: OutPoint,
    pub nonce: [u8; 8],
    pub output: ContractOutput,
    pub claim_key: PublicKey,
}
impl fmt::Debug for ClaimProposal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimProposal")
            .field("escrow", &self.escrow)
            .finish_non_exhaustive()
    }
}
impl ClaimProposal {
    /// Only the input reference/key, nonce, and exact output affect this
    /// digest. Draft witnesses are placeholders, never a submit-ready
    /// transaction.
    pub fn draft(&self, module: ModuleInstanceId, ptlc: &Ptlc) -> anyhow::Result<Transaction> {
        Ok(Transaction {
            inputs: vec![DynInput::from_typed(
                module,
                ptlc.program()?.input(
                    self.escrow,
                    self.claim_key,
                    Ptlc::placeholder_witnesses(SpendPath::Claim),
                )?,
            )],
            outputs: vec![DynOutput::from_typed(module, self.output.clone())],
            nonce: self.nonce,
            signatures: TransactionSignature::NaiveMultisig(vec![]),
        })
    }
    pub fn digest(
        &self,
        federation: FederationId,
        module: ModuleInstanceId,
        ptlc: &Ptlc,
    ) -> anyhow::Result<[u8; 32]> {
        common::signature_hash(federation, module, &self.draft(module, ptlc)?).map_err(Into::into)
    }
}

/// Encrypted in a separate zero-valued owner output AFTER escrow creation.
/// No transaction/program is embedded; historical template v1 regenerates it.
#[derive(Clone, Eq, PartialEq, Encodable, Decodable)]
pub struct RecoveryCapsule {
    pub proposal: ClaimProposal,
    /// None preserves exact balance. Some explicitly authorizes bounded fee
    /// overpayment on federations with core consensus version >= 2.1.
    fee_limit: Option<Amount>,
    context: [u8; 32],
    r: [u8; 32],
    s: [u8; 32],
    negate: bool,
}
impl fmt::Debug for RecoveryCapsule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryCapsule").finish_non_exhaustive()
    }
}
impl RecoveryCapsule {
    fn adaptor(&self) -> anyhow::Result<AdaptorSignature> {
        Ok(AdaptorSignature(EncryptedSignature {
            R: Point::from_xonly_bytes(self.r).context("invalid capsule nonce point")?,
            s_hat: Scalar::from_bytes(self.s).context("invalid capsule encrypted scalar")?,
            needs_negation: self.negate,
        }))
    }
    pub(super) fn validate(
        &self,
        keys: &RecoveryKeys,
        descriptor: &ContractDescriptor,
    ) -> anyhow::Result<()> {
        let terms = keys.validate_descriptor(descriptor)?;
        if let Some(limit) = self.fee_limit {
            let charged = terms
                .ptlc
                .amount
                .msats
                .checked_sub(self.proposal.output.amount.msats)
                .context("claim payout exceeds escrow")?;
            ensure!(charged <= limit.msats, "claim exceeds agreed fee ceiling");
        }
        ensure!(
            terms.role == RecoveryRole::Recipient && terms.context == self.context,
            "wrong capsule role/context"
        );
        let claimant = keys.keys.signing_key(descriptor);
        ensure!(
            self.proposal.claim_key == claimant.public_key(),
            "wrong capsule claim key"
        );
        let output = &self.proposal.output;
        let payout = keys
            .keys
            .decrypt(&output.recovery)?
            .context("claim payout is not recoverable by recipient")?;
        ensure!(
            payout.template == "owner"
                && payout.template_version == 1
                && payout.parameters.is_empty()
                && payout.application_data.is_empty(),
            "claim requires a native owner payout"
        );
        let (version, program) = keys.keys.program(&payout, &BuiltinTemplates)?;
        ensure!(
            output.version == version
                && output.cmr == program.cmr()
                && output.state == [0; 32]
                && output.amount.msats > 0
                && output.bundle() == Some(&Default::default()),
            "invalid exact claim payout"
        );
        let digest = self
            .proposal
            .digest(keys.federation, keys.module, &terms.ptlc)?;
        ensure!(
            self.adaptor()?
                .verify(terms.ptlc.funder, terms.ptlc.payment_point, digest),
            "invalid exact claim authorization"
        );
        Ok(())
    }
    /// Produce actual pruned bytes with both signatures. This discloses the
    /// scalar to transcript holders; it does not establish acceptance.
    fn signed(
        &self,
        keys: &RecoveryKeys,
        descriptor: &ContractDescriptor,
        snapshot: &PruningSnapshot,
    ) -> anyhow::Result<Transaction> {
        self.validate(keys, descriptor)?;
        let terms = keys.validate_descriptor(descriptor)?;
        ensure!(
            terms.owns_scalar,
            "payment scalar is not mnemonic-recoverable"
        );
        let stored = snapshot
            .contracts
            .get(&self.proposal.escrow)
            .context("missing escrow observation")?;
        terms.ptlc.validate_output(&stored.output)?;
        let secret = keys
            .role_key(terms.salt, RecoveryKeyRole::Scalar)
            .secret_key();
        let key = keys.keys.signing_key(descriptor);
        let mut tx = self.proposal.draft(keys.module, &terms.ptlc)?;
        let digest = common::signature_hash(keys.federation, keys.module, &tx)?;
        let completed = self.adaptor()?.complete(
            terms.ptlc.funder,
            terms.ptlc.payment_point,
            digest,
            &secret,
        )?;
        let witnesses = Ptlc::witnesses(
            SpendPath::Claim,
            Value::byte_array(*completed.as_ref()),
            crate::signature_value(keys.federation, keys.module, &tx, &key)?,
        );
        let env = snapshot.environment(keys.federation, keys.module, &tx, 0)?;
        tx.inputs[0] = DynInput::from_typed(
            keys.module,
            terms.ptlc.program()?.input_with_environment(
                self.proposal.escrow,
                key.public_key(),
                witnesses,
                &env,
            )?,
        );
        crate::sign_transaction(&mut tx, &[key])?;
        Ok(tx)
    }
    /// Fee of the exact signed/pruned input plus the actual annotated output.
    /// If the proposal is unbalanced, adjust its output and request a NEW
    /// authorization BEFORE publishing a capsule, never after submission.
    pub fn required_fee(
        &self,
        keys: &RecoveryKeys,
        descriptor: &ContractDescriptor,
        snapshot: &PruningSnapshot,
    ) -> anyhow::Result<Amount> {
        exact_fee(&self.signed(keys, descriptor, snapshot)?)
    }
    pub(super) fn transaction(
        &self,
        keys: &RecoveryKeys,
        descriptor: &ContractDescriptor,
        snapshot: &PruningSnapshot,
    ) -> anyhow::Result<Transaction> {
        let tx = self.signed(keys, descriptor, snapshot)?;
        let terms = terms(descriptor)?;
        let required = self
            .proposal
            .output
            .amount
            .msats
            .checked_add(exact_fee(&tx)?.msats)
            .context("claim amount overflow")?;
        ensure!(
            required == terms.ptlc.amount.msats
                || (self.fee_limit.is_some() && required < terms.ptlc.amount.msats),
            "exact PTLC claim is not fully funded"
        );
        common::resources::check_transaction(&tx)?;
        Ok(tx)
    }
}
pub(super) fn exact_fee(tx: &Transaction) -> anyhow::Result<Amount> {
    let input = tx
        .inputs
        .first()
        .context("missing claim input")?
        .as_any()
        .downcast_ref::<common::ContractInput>()
        .context("wrong claim input")?;
    let output = tx
        .outputs
        .first()
        .context("missing claim output")?
        .as_any()
        .downcast_ref::<ContractOutput>()
        .context("wrong claim output")?;
    Ok(Amount::from_msats(
        common::runtime::input_fee(input)?
            .msats
            .checked_add(common::output_fee(output).msats)
            .context("claim fee overflow")?,
    ))
}
pub(super) fn read(descriptor: &ContractDescriptor) -> anyhow::Result<RecoveryCapsule> {
    ensure!(
        descriptor.template == CAPSULE
            && descriptor.template_version == 1
            && descriptor.application_data.is_empty(),
        "unsupported PTLC capsule"
    );
    RecoveryCapsule::consensus_decode_whole(&descriptor.parameters, &Default::default())
        .map_err(Into::into)
}
impl RecoveryKeys {
    pub fn capsule(
        &self,
        descriptor: &ContractDescriptor,
        proposal: ClaimProposal,
        authorization: &AdaptorSignature,
    ) -> anyhow::Result<RecoveryCapsule> {
        self.make_capsule(descriptor, proposal, authorization, None)
    }
    /// Explicitly authorize conservative fee overpayment, bounded by the entire
    /// escrow-minus-payout difference. Requires core consensus version >= 2.1;
    /// older federations reject overpayment. Outputs and nonce remain
    /// immutable.
    pub fn capsule_with_fee_limit(
        &self,
        descriptor: &ContractDescriptor,
        proposal: ClaimProposal,
        authorization: &AdaptorSignature,
        max_fee: Amount,
    ) -> anyhow::Result<RecoveryCapsule> {
        self.make_capsule(descriptor, proposal, authorization, Some(max_fee))
    }
    fn make_capsule(
        &self,
        descriptor: &ContractDescriptor,
        proposal: ClaimProposal,
        authorization: &AdaptorSignature,
        fee_limit: Option<Amount>,
    ) -> anyhow::Result<RecoveryCapsule> {
        let terms = self.validate_descriptor(descriptor)?;
        let capsule = RecoveryCapsule {
            proposal,
            fee_limit,
            context: terms.context,
            r: authorization.0.R.to_xonly_bytes(),
            s: authorization.0.s_hat.to_bytes(),
            negate: authorization.0.needs_negation,
        };
        capsule.validate(self, descriptor)?;
        Ok(capsule)
    }
    /// Caller may hand this encrypted output to a counterparty to publish.
    /// The anchor never consumes or replaces the original escrow. Creating it
    /// has a normal output fee; the publisher must fund that fee explicitly.
    pub fn capsule_anchor(
        &self,
        descriptor: &ContractDescriptor,
        capsule: &RecoveryCapsule,
        snapshot: &PruningSnapshot,
    ) -> anyhow::Result<ContractOutput> {
        capsule.transaction(self, descriptor, snapshot)?;
        let descriptor = ContractDescriptor {
            template: CAPSULE.to_owned(),
            template_version: 1,
            parameters: capsule.consensus_encode_to_vec(),
            key_nonce: rand::random(),
            application_data: vec![],
        };
        let (_, program) = self.keys.program(&descriptor, &PtlcTemplates)?;
        let state = sha256::Hash::hash(&descriptor.parameters).to_byte_array();
        program.output(Amount::ZERO, state, self.keys.encrypt(&descriptor)?)
    }
}

/// Confirmed history is already authenticated; signatures distinguish the
/// paths without interpreting a raw unsigned REFUND witness as authority.
pub(super) fn confirmed_path(
    point: OutPoint,
    ptlc: &Ptlc,
    federation: FederationId,
    module: ModuleInstanceId,
    tx: &Transaction,
) -> anyhow::Result<Option<SpendPath>> {
    let digest = common::signature_hash(federation, module, tx)?;
    let message = Message::from_digest(digest);
    for input in tx
        .inputs
        .iter()
        .filter(|input| input.module_instance_id() == module)
    {
        let input = input
            .as_any()
            .downcast_ref::<common::ContractInput>()
            .context("wrong history input")?;
        if input.outpoint != point {
            continue;
        }
        let program = common::runtime::decode_program(input)?;
        if program.cmr().to_byte_array() != ptlc.program()?.cmr() {
            continue;
        }
        for node in program.post_order_iter::<InternalSharing>() {
            let simplicity::node::Inner::Witness(value) = node.node.inner() else {
                continue;
            };
            let Ok(signature) = fedimint_core::secp256k1::schnorr::Signature::from_slice(
                &value.raw_byte_iter().collect::<Vec<_>>(),
            ) else {
                continue;
            };
            if SECP256K1
                .verify_schnorr(&signature, &message, &ptlc.refund)
                .is_ok()
            {
                return Ok(Some(SpendPath::Refund));
            }
            if SECP256K1
                .verify_schnorr(&signature, &message, &ptlc.funder)
                .is_ok()
            {
                return Ok(Some(SpendPath::Claim));
            }
        }
    }
    Ok(None)
}
