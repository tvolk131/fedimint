//! Wallet-owned descriptors and encrypted annotations. Guardians only store
//! the resulting bytes; template interpretation is not a consensus rule.
use std::fmt;

use anyhow::{Context as _, ensure};
use fedimint_core::config::FederationId;
use fedimint_core::core::ModuleInstanceId;
use fedimint_core::encoding::{Decodable, Encodable};
use fedimint_core::secp256k1::{Keypair, SECP256K1, XOnlyPublicKey};
use fedimint_derive_secret::DerivableSecret;
use serde::{Deserialize, Serialize};

use crate::{ContractProgram, common};

const ENVELOPE: &[u8; 4] = b"FMS1";
const DESCRIPTOR_VERSION: u16 = 1;

/// A software-defined template plus the wallet-specific data needed to recover
/// it. Template identifiers and versions must keep their historical meaning.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize, Encodable, Decodable)]
pub struct ContractDescriptor {
    pub template: String,
    pub template_version: u32,
    pub parameters: Vec<u8>,
    /// Random derivation salt, carried inside the encrypted annotation. No
    /// sequential key counter or external address-book backup is required.
    pub key_nonce: [u8; 32],
    /// Application context or additional secrets, recoverable with the record.
    pub application_data: Vec<u8>,
}

impl fmt::Debug for ContractDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContractDescriptor")
            .field("template", &self.template)
            .field("template_version", &self.template_version)
            .finish_non_exhaustive()
    }
}

impl ContractDescriptor {
    pub fn owner(key_nonce: [u8; 32]) -> Self {
        Self {
            template: "owner".to_owned(),
            template_version: 1,
            parameters: vec![],
            key_nonce,
            application_data: vec![],
        }
    }
}

/// Matches the execution environment: input indices count only this module
/// instance's inputs; output indices address the complete outer transaction.
#[derive(Debug, Clone, Copy)]
pub struct SuccessorPosition {
    pub input_index: usize,
    pub output_index: usize,
}

/// Wallet applications can provide additional templates without teaching
/// guardians their policy or storing contract source outside the federation.
pub trait ContractTemplates: fmt::Debug + Send + Sync {
    /// Apply template-specific wallet policy, not guardian consensus rules.
    /// Discovery also uses this to ignore copied annotations attached to an
    /// incompatible output. Unsupported authenticated templates must fail in
    /// `compile` instead of being silently treated as foreign holdings.
    fn validate_output(
        &self,
        _descriptor: &ContractDescriptor,
        _output: &common::ContractOutput,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    /// Whether native collateral is a wallet balance. Watching a shared vault
    /// does not imply owning its collateral. Applications opt in per template.
    fn owns_balance(&self, _descriptor: &ContractDescriptor) -> bool {
        false
    }

    /// Recognize a public successor only from a transaction spending the known
    /// predecessor. Require a non-copyable authority or a covenant-enforced
    /// input/output assignment. Matching a CMR alone is insufficient.
    fn is_successor(
        &self,
        _descriptor: &ContractDescriptor,
        _before: &common::ContractOutput,
        _after: &common::ContractOutput,
        _position: SuccessorPosition,
    ) -> bool {
        false
    }

    fn compile(
        &self,
        descriptor: &ContractDescriptor,
        owner: XOnlyPublicKey,
    ) -> anyhow::Result<(u32, ContractProgram)>;
}

#[derive(Debug)]
pub struct BuiltinTemplates;

impl ContractTemplates for BuiltinTemplates {
    fn owns_balance(&self, descriptor: &ContractDescriptor) -> bool {
        descriptor.template_version == 1 && descriptor.template == "owner"
    }

    fn compile(
        &self,
        descriptor: &ContractDescriptor,
        owner: XOnlyPublicKey,
    ) -> anyhow::Result<(u32, ContractProgram)> {
        ensure!(
            descriptor.template_version == 1,
            "unsupported template version"
        );
        match descriptor.template.as_str() {
            "owner" => {
                ensure!(
                    descriptor.parameters.is_empty(),
                    "unexpected owner parameters"
                );
                Ok((
                    common::EXECUTION_VERSION,
                    crate::owner::owner_program(owner)?,
                ))
            }
            _ => anyhow::bail!("unsupported contract template: {}", descriptor.template),
        }
    }
}

/// Secrets are scoped to both federation and module even when callers supply
/// the same root. Spending and annotation encryption use separate derivations.
#[derive(Clone)]
pub struct WalletKeys {
    secret: DerivableSecret,
}

impl fmt::Debug for WalletKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WalletKeys").finish_non_exhaustive()
    }
}

impl WalletKeys {
    pub(crate) fn identity(&self) -> [u8; 32] {
        self.secret
            .tweak(b"local database identity")
            .to_random_bytes()
    }
    pub fn new(root: &DerivableSecret, federation: FederationId, module: ModuleInstanceId) -> Self {
        Self {
            secret: root.tweak(
                &(
                    "fedimint/simplicity/wallet/v1".to_owned(),
                    federation,
                    module,
                )
                    .consensus_encode_to_vec(),
            ),
        }
    }

    pub fn signing_key(&self, descriptor: &ContractDescriptor) -> Keypair {
        self.secret
            .tweak(b"spending")
            .tweak(&descriptor.key_nonce)
            .to_secp_key(SECP256K1)
    }

    fn encryption_key(&self) -> fedimint_aead::LessSafeKey {
        fedimint_aead::LessSafeKey::new(self.secret.tweak(b"recovery").to_chacha20_poly1305_key())
    }

    pub(crate) fn receipt_key(&self) -> fedimint_aead::LessSafeKey {
        fedimint_aead::LessSafeKey::new(
            self.secret
                .tweak(b"sender receipts")
                .to_chacha20_poly1305_key(),
        )
    }

    /// Receivers produce this annotation and hand it to senders along with the
    /// destination policy. Senders need neither a wallet identifier nor a view
    /// key. Reusing an annotation would link outputs; generate a fresh one for
    /// each receive request.
    pub fn encrypt(&self, descriptor: &ContractDescriptor) -> anyhow::Result<Vec<u8>> {
        let plaintext = (DESCRIPTOR_VERSION, descriptor.clone()).consensus_encode_to_vec();
        ensure!(
            plaintext.len() + ENVELOPE.len() + 12 + 16 <= common::MAX_RECOVERY_BYTES,
            "descriptor exceeds the recovery annotation limit"
        );
        let mut annotation = ENVELOPE.to_vec();
        annotation.extend(fedimint_aead::encrypt(plaintext, &self.encryption_key())?);
        Ok(annotation)
    }

    /// An unauthenticatable record belongs to another wallet (or is malformed)
    /// and is ignored. Once authenticated, an unknown or malformed descriptor
    /// is an error: do not silently finish recovery with missing owned state.
    pub fn decrypt(&self, annotation: &[u8]) -> anyhow::Result<Option<ContractDescriptor>> {
        if annotation.starts_with(b"FMP1") {
            return self.decrypt_parties(annotation);
        }
        if annotation.len() > common::MAX_RECOVERY_BYTES || !annotation.starts_with(ENVELOPE) {
            return Ok(None);
        }
        let mut ciphertext = annotation[ENVELOPE.len()..].to_vec();
        let Ok(plaintext) = fedimint_aead::decrypt(&mut ciphertext, &self.encryption_key()) else {
            return Ok(None);
        };
        // Version is inside the authenticated ciphertext so a future template
        // version owned by this wallet cannot be mistaken for somebody else's.
        let (version, descriptor) =
            <(u16, ContractDescriptor)>::consensus_decode_whole(plaintext, &Default::default())
                .context("invalid authenticated recovery descriptor")?;
        ensure!(
            version == DESCRIPTOR_VERSION,
            "unsupported recovery descriptor version"
        );
        Ok(Some(descriptor))
    }

    /// Envelope recognition is independent of template support. An owned
    /// unsupported policy must reach the normal recovery error even when the
    /// corresponding optional client feature is not compiled in.
    fn decrypt_parties(&self, annotation: &[u8]) -> anyhow::Result<Option<ContractDescriptor>> {
        if annotation.len() > common::MAX_RECOVERY_BYTES {
            return Ok(None);
        }
        let Some(encoded) = annotation.strip_prefix(b"FMP1") else {
            return Ok(None);
        };
        let Ok((first, second)) =
            <(Vec<u8>, Vec<u8>)>::consensus_decode_whole(encoded, &Default::default())
        else {
            return Ok(None);
        };
        // Only ordinary envelopes can be nested: no recursive containers or
        // adversary-controlled decoding depth.
        if !first.starts_with(ENVELOPE) || !second.starts_with(ENVELOPE) {
            return Ok(None);
        }
        let first = self.decrypt(&first)?;
        let second = self.decrypt(&second)?;
        ensure!(
            first.is_none() || second.is_none(),
            "ambiguous party annotations"
        );
        Ok(first.or(second))
    }

    pub fn program(
        &self,
        descriptor: &ContractDescriptor,
        templates: &dyn ContractTemplates,
    ) -> anyhow::Result<(u32, ContractProgram)> {
        templates.compile(
            descriptor,
            self.signing_key(descriptor).x_only_public_key().0,
        )
    }
}

#[cfg(test)]
mod tests;

/// Unique authorities cannot be copied. Their exact preservation under the same
/// policy binds a successor within its authenticated consuming transaction.
pub fn preserves_authorities(
    before: &common::ContractOutput,
    after: &common::ContractOutput,
) -> bool {
    before.cmr == after.cmr
        && before.version == after.version
        && before.bundle().is_some_and(|old| {
            !old.authorities.is_empty()
                && after
                    .bundle()
                    .is_some_and(|new| old.authorities == new.authorities)
        })
}
