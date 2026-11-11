# Experimental gateway PTLC adapter

This crate connects the real Fedimint Simplicity client to an **explicit,
PTLC-capable external backend**. It is an unaudited development prototype.
Building gatewayd with `--features experimental-ptlc` registers
`SimplicityClientInit` and reexports the adapter as `fedimint_gateway_server::ptlc`. There is no public
endpoint, automatic routing, node capability advertisement, or running daemon
worker. Existing HTLC/BOLT11 processing, including rejection of point payment
images in BOLT11, is unchanged. Neither LND nor the current LDK interface is
represented as supporting PTLCs.

## Application integration

Construct `Adapter::new` with an existing configured `Client`, a **dedicated,
durable, exclusively locked** database, stable encryption root, stable gateway
claim/refund `GatewayKeys`, positive block-count margin, and
`ExternalPtlcBackend`. It uses the client's first Simplicity instance; its federation/module scope comes from that
client, not request parameters. Registration alone does not construct a worker
or supply its key/backend/database. Gateway applications must retain those
handles and explicitly run the methods below.

A `Request` contains public `PaymentRequest` terms, a caller-supplied exact
`Transaction`, and (outgoing only) the payer's adaptor signature. The deliberately
narrow supported transaction shape is one Simplicity PTLC input and one v1,
empty-asset-bundle owner-key payout output with zero state. The unsigned input
must equal `terms.program().input(escrow, claimant_public_key,
Ptlc::placeholder_witnesses(SpendPath::Claim))`. The application supplies all
outputs and the nonce before adaptor signing. The adapter checks the escrow,
claim authority, expected owner policy, payout amount, actual output annotation
fee, conservative unpruned input fee, and entire escrow-minus-payout fee ceiling.
It checks the final pruned input fee again. Conservative sizing can overpay the
actual fee, within the agreed ceiling. It never adds funding, changes outputs,
bumps fees, signs refunds, or rewrites the core PTLC policy.

Outgoing: the gateway must be both claimant and payout owner. The external amount
must fit its net payout. `start` authenticates the accepted funding transaction
using `SimplicityClientModule::session_history`, compares its actual outpoint and
output to quorum point queries, checks clocks/expiry margins and verifies the
payer's adaptor over the exact transaction intent. It records the agreement
before external `start`. A valid returned scalar must match the **full** point;
its negation is rejected. The scalar is durably encrypted before claim building;
the exact signed claim is durably encrypted before submission. `observe_claim`
reads authenticated session history to establish acceptance. Admission, scalar
knowledge and successful transport are never treated as acceptance.

Incoming: an online recipient proposes the claim. The gateway must own the
funder claim and distinct refund keys; the recipient must own both claimant and
payout keys. The external incoming amount must cover escrow creation. The backend must authenticate an
existing incoming hold with the exact point, amount, expiry and route identifier.
Only then may `incoming_adaptor` disclose the gateway-generated, durably saved
transcript. The recipient completes it and submits its claim independently.
`observe_claim` finds the agreed intent in authenticated history and extracts the
scalar from the **actual published Simplicity witness**. Only accepted claims
permit completion of the same external hold. A disclosed signature in a rejected
transaction can leak the scalar but does not trigger this settlement path.

Call `payments`, `reconcile`, and `observe_claim` after restart. Session arguments
are history locators, not caller assertions of inclusion. No generic recovery
APIs, funding creation, mnemonic recovery automation or offline/threshold
receiving are implemented here. Existing wallet PTLC recovery can compose the
exact transaction, but integrating recovery capsules and wallet ownership
annotations is the application/parent task's responsibility. Incoming funding
must already exist; this adapter does not construct or reserve it.

## Crash and trust boundaries

The payment ID commits to federation, module and escrow outpoint. A changed
request for that escrow is rejected, including after it is spent. The agreement
also commits to backend identity, gateway public key, margin, adaptor, proposal,
route, point, amount and expiries. Record encryption is scoped to the federation,
module, backend identity, claim/refund keys and margin; each authenticated plaintext envelope
also binds its version and payment ID. Secrets/transcripts/exact claims are
locally encrypted; secret-bearing adapter/request/record/status types omit
`Debug`. Keep the encryption root and local database protected and retain all
terminal records. Ciphertext storage is not a defense against rollback, deletion,
a compromised process, or running workers on independent database copies.

Only the newly inserted durable request may invoke external `start`. Duplicate
calls and restarts query that same ID. Even **NotFound** after a timeout never
permits a new outgoing payment. A crash after persistence but before dispatch can
therefore strand an operation permanently in Unknown. This chooses safety over
liveness; manual external reconciliation is required, with no reset/retry API.
Incoming `settle` may be repeated only against the same already authenticated
hold and must be idempotent. An external offer/hold must bind to exactly one
operation ID, even across different escrows or federations. The backend is
trusted payment software: it must
authenticate node responses, persist IDs/terms across its own restarts, make
failure terminal, and never reinterpret settle as initiating a new payment.

An external success can precede a failed/expired federation claim. Block-count
margins reduce this risk but provide **no inclusion guarantee or atomicity**.
The accepted-funding/history queries and current quorum clock/contract queries
are separate observations, not an atomic snapshot or reservation. A consensus
clock can advance after either check. Late settlement retains the scalar in
`ExternalSettled` (or the exact submitted claim in `ClaimPending`) for explicit
inspection; it never releases funding, refunds,
replays payment, or creates a new claim. Refunds require the original distinct
refund authority at/after expiry; claim signatures are never reused for them.

All balances, contracts, terms and published witnesses are public. Recovery
annotations are public ciphertext only when the application supplies encryption;
this adapter does not automatically annotate payouts. No production privacy or
fund-safety claim is made.

## Simulator and validation

The `simulator` feature exposes a separate deterministic in-memory node model
with registered external offers, held/failed/settled status, stable IDs, a second
external adaptor exchange, and before/after-dispatch transport faults. Preserve
the node instance to model its independent persistence across gateway restarts.
It is not a production backend and does not implement a Lightning protocol.

Run `cargo test -p fedimint-gateway-ptlc --lib` and
`cargo check -p fedimint-gateway-server --features experimental-ptlc` with the
project's normal `--cfg tokio_unstable` build configuration. Tests use fresh Mint
v2 funds and the real core/Simplicity server transaction processor. The test
federation boundary reads locally accepted transactions; it does **not** exercise
a multi-guardian network or the real client's session-signature API end to end.
The production client context/quorum/history adapter is compile checked. Tests
cover both settlement directions, actual witness extraction, failures, unknown
outcomes, duplicates, restart and disk close/reopen, exact resubmission, altered
requests/payouts/fees, full-point scalar validation, unsupported capabilities,
record authentication and expiry/refund behavior. Live-node PTLC compatibility,
production performance, and Rust 1.93 CI execution require further validation.
