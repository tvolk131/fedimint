//! Development-only node with pre-registered external offers and durable IDs.
//! Keeping this object across adapter restarts models a separately durable
//! node. It is in-memory, deterministic and must never handle real payments.
use std::collections::BTreeMap;
use std::sync::Mutex;

use anyhow::{Context as _, ensure};
use async_trait::async_trait;
use fedimint_core::encoding::Encodable as _;
use fedimint_core::secp256k1::{Keypair, SECP256K1, SecretKey};
use fedimint_simplicity_client::ptlc::AdaptorSignature;

use crate::Direction;
use crate::backend::{
    Capabilities, ExternalPayment, ExternalPtlcBackend, ExternalStatus, PaymentId,
};

#[derive(Clone, Copy, Default)]
pub enum Fault {
    #[default]
    None,
    Fail,
    /// Drop transport before node records the operation.
    UnknownBefore,
    /// Node settles, but the response is lost.
    UnknownAfter,
    Pending,
    /// Return the negated scalar once, which has the same x-only point.
    InvalidScalar,
}

struct Offer {
    bound: Option<PaymentId>,
    payment: ExternalPayment,
    scalar: Option<SecretKey>,
}
struct Payment {
    terms: ExternalPayment,
    scalar: Option<SecretKey>,
    failed: bool,
}
#[derive(Default)]
struct State {
    offers: BTreeMap<Vec<u8>, Offer>,
    payments: BTreeMap<PaymentId, Payment>,
    fault: Fault,
    starts: usize,
    settlements: usize,
}

#[derive(Default)]
pub struct SimulatedNode {
    state: Mutex<State>,
}

impl SimulatedNode {
    pub fn offer(
        &self,
        payment: ExternalPayment,
        payee_secret: Option<SecretKey>,
    ) -> anyhow::Result<()> {
        if let Some(secret) = payee_secret {
            ensure!(
                secret.public_key(SECP256K1) == payment.point,
                "wrong simulated payee scalar"
            );
        }
        let mut state = self.state.lock().expect("simulator mutex");
        ensure!(
            !state.offers.contains_key(&payment.route),
            "external offer already exists"
        );
        state.offers.insert(
            payment.route.clone(),
            Offer {
                bound: None,
                payment,
                scalar: payee_secret,
            },
        );
        Ok(())
    }
    pub fn fault(&self, fault: Fault) {
        self.state.lock().expect("simulator mutex").fault = fault;
    }
    pub fn starts(&self) -> usize {
        self.state.lock().expect("simulator mutex").starts
    }
    pub fn settlements(&self) -> usize {
        self.state.lock().expect("simulator mutex").settlements
    }

    /// Resolve a previously pending outgoing payment, representing node-side
    /// progress while the gateway was offline. Does not initiate a payment.
    pub fn resolve(&self, id: PaymentId) -> anyhow::Result<()> {
        let mut state = self.state.lock().expect("simulator mutex");
        let route = state
            .payments
            .get(&id)
            .context("missing simulated payment")?
            .terms
            .route
            .clone();
        let scalar = state
            .offers
            .get(&route)
            .and_then(|offer| offer.scalar)
            .context("missing payee secret")?;
        let payment = state
            .payments
            .get_mut(&id)
            .context("missing simulated payment")?;
        ensure!(
            !payment.failed && payment.terms.direction == Direction::Outgoing,
            "payment is not pending outgoing"
        );
        payment.scalar = Some(external_completion(&payment.terms, scalar)?);
        Ok(())
    }
}

fn status(payment: &Payment) -> ExternalStatus {
    if payment.failed {
        ExternalStatus::Failed(payment.terms.clone())
    } else if let Some(scalar) = payment.scalar {
        ExternalStatus::Settled(payment.terms.clone(), scalar)
    } else {
        ExternalStatus::Held(payment.terms.clone())
    }
}

// A simulated external payee completes a separate node-side adaptor. The node
// learns settlement from that signature, as a future PTLC-capable node would.
fn external_completion(terms: &ExternalPayment, scalar: SecretKey) -> anyhow::Result<SecretKey> {
    let signer = Keypair::from_secret_key(SECP256K1, &SecretKey::from_slice(&[91; 32])?);
    let digest = serde_json::to_vec(terms)?
        .consensus_hash_sha256()
        .to_byte_array();
    let adaptor = AdaptorSignature::encrypt(&signer, terms.point, digest);
    let signature = adaptor.complete(signer.x_only_public_key().0, terms.point, digest, &scalar)?;
    adaptor.extract(
        signer.x_only_public_key().0,
        terms.point,
        digest,
        &signature,
    )
}

#[async_trait]
impl ExternalPtlcBackend for SimulatedNode {
    fn identity(&self) -> [u8; 32] {
        [73; 32]
    }
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            full_point_ptlc: true,
            bitcoin_block_count: true,
            durable_idempotency: true,
        }
    }

    async fn lookup(&self, id: PaymentId) -> anyhow::Result<ExternalStatus> {
        Ok(self
            .state
            .lock()
            .expect("simulator mutex")
            .payments
            .get(&id)
            .map(status)
            .unwrap_or(ExternalStatus::Unknown))
    }

    async fn start(
        &self,
        id: PaymentId,
        terms: &ExternalPayment,
    ) -> anyhow::Result<ExternalStatus> {
        let mut state = self.state.lock().expect("simulator mutex");
        state.starts += 1;
        if let Some(payment) = state.payments.get(&id) {
            ensure!(payment.terms == *terms, "changed simulated payment");
            return Ok(status(payment));
        }
        let fault = std::mem::take(&mut state.fault);
        if matches!(fault, Fault::UnknownBefore) {
            anyhow::bail!("simulated transport loss before dispatch");
        }
        let offer = state
            .offers
            .get_mut(&terms.route)
            .context("unknown external offer")?;
        ensure!(offer.payment == *terms, "changed external offer");
        ensure!(
            offer.bound.is_none_or(|bound| bound == id),
            "external offer is bound to another operation"
        );
        offer.bound = Some(id);
        let scalar = if terms.direction == Direction::Outgoing
            && !matches!(fault, Fault::Fail | Fault::Pending)
        {
            Some(external_completion(
                terms,
                offer.scalar.context("external payee unavailable")?,
            )?)
        } else {
            None
        };
        let payment = Payment {
            terms: terms.clone(),
            scalar,
            failed: matches!(fault, Fault::Fail),
        };
        let result = if matches!(fault, Fault::InvalidScalar) {
            ExternalStatus::Settled(
                terms.clone(),
                scalar
                    .context("invalid-scalar fault needs outgoing")?
                    .negate(),
            )
        } else {
            status(&payment)
        };
        state.payments.insert(id, payment);
        if matches!(fault, Fault::UnknownAfter) {
            anyhow::bail!("simulated lost settled response");
        }
        Ok(result)
    }

    async fn settle(
        &self,
        id: PaymentId,
        terms: &ExternalPayment,
        scalar: &SecretKey,
    ) -> anyhow::Result<ExternalStatus> {
        let mut state = self.state.lock().expect("simulator mutex");
        let payment = state
            .payments
            .get_mut(&id)
            .context("missing incoming hold")?;
        ensure!(
            payment.terms == *terms && terms.direction == Direction::Incoming && !payment.failed,
            "wrong incoming hold"
        );
        ensure!(
            scalar.public_key(SECP256K1) == terms.point,
            "invalid incoming scalar"
        );
        if payment.scalar.is_none() {
            payment.scalar = Some(external_completion(terms, *scalar)?);
            state.settlements += 1;
        }
        let fault = std::mem::take(&mut state.fault);
        if matches!(fault, Fault::UnknownAfter) {
            anyhow::bail!("simulated lost incoming completion");
        }
        Ok(status(state.payments.get(&id).expect("existing payment")))
    }
}

use bitcoin::hashes::Hash as _;
