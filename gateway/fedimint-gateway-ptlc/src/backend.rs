//! Trusted external payment boundary. No implementation for LND, LDK or BOLT11.
use async_trait::async_trait;
use fedimint_core::Amount;
use fedimint_core::secp256k1::{PublicKey, SecretKey};
use serde::{Deserialize, Serialize};

use crate::Direction;

/// Stable for the life of the escrow, including across process restarts.
pub type PaymentId = [u8; 32];

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExternalPayment {
    pub direction: Direction,
    pub point: PublicKey,
    pub amount: Amount,
    /// Same Bitcoin block-count convention as the federation (tip + 1).
    pub expiry_block_count: u64,
    /// Opaque backend-specific destination or incoming hold identifier.
    pub route: Vec<u8>,
}

#[derive(Clone, Copy, Debug)]
pub struct Capabilities {
    pub full_point_ptlc: bool,
    pub bitcoin_block_count: bool,
    /// The backend durably binds IDs to exact terms and supports lookup after
    /// unknown transport outcomes, including after its own restart.
    pub durable_idempotency: bool,
}

/// Transport errors are uncertainty, never a definitive payment failure.
/// Secrets deliberately have no Debug implementation here.
pub enum ExternalStatus {
    Unknown,
    Held(ExternalPayment),
    Failed(ExternalPayment),
    Settled(ExternalPayment, SecretKey),
}

/// Implementations are trusted payment software. Authenticate node responses,
/// check the full point and exact terms, and retain the ID forever. `start`
/// for incoming payments must authenticate an actual held external PTLC; it
/// must not fabricate funding merely because a caller supplied an identifier.
/// Each external offer/hold must bind to only one operation ID, including
/// across different escrows and federations. A failed payment is terminal and
/// may never become settled later.
#[async_trait]
pub trait ExternalPtlcBackend: Send + Sync {
    /// Stable authenticated node/account identity, not a display name.
    fn identity(&self) -> [u8; 32];
    fn capabilities(&self) -> Capabilities;
    async fn lookup(&self, id: PaymentId) -> anyhow::Result<ExternalStatus>;
    async fn start(
        &self,
        id: PaymentId,
        payment: &ExternalPayment,
    ) -> anyhow::Result<ExternalStatus>;
    /// Complete the same incoming hold. This must be idempotent and must never
    /// initiate a new payment. Unknown outcomes are resolved with lookup.
    async fn settle(
        &self,
        id: PaymentId,
        payment: &ExternalPayment,
        scalar: &SecretKey,
    ) -> anyhow::Result<ExternalStatus>;
}
