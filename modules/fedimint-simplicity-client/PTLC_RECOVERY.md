# Mnemonic recovery and exact claims (experimental)

Enable `fedimint-simplicity-client/ptlc` and explicitly register
`SimplicityClientInit { templates: Arc::new(ptlc::recovery::PtlcTemplates),
..Default::default() }`. This registry supports the existing v1 owner template
and the immutable `ptlc-escrow`/`ptlc-capsule` v1 templates. Custom applications
can delegate these template names to this registry. Nothing changes guardian
consensus or default client application policy.

Two-party envelope recognition is unconditional. A binary without PTLC policy
support still recognizes its own encrypted descriptor and reports an unsupported
owned template; it must not report successful recovery while silently omitting
refundable escrows. Other wallets' envelopes remain ignored.

## Setup protocol

1. Each party obtains `wallet.ptlc_recovery_keys()` and chooses a fresh random
   32-byte salt. `role_key(salt, RecoveryKeyRole::...)` derives separate funder,
   refund, claimant and scalar keys. The wallet root is already scoped to its
   federation and module; these keys add versioned role and salt domains. Use
   the funder's `Funder` and `Refund` keys and the recipient's `Claimant` key.
   For a locally owned payment scalar use the recipient's `Scalar` key's full
   public point, including parity. Never replace the refund key with a claim
   key. External scalars are supported for observation, but are reported as
   `NeedsScalar` rather than mnemonic-recoverable claim capability.
2. Agree the complete `Ptlc` and an application context identifier (32 bytes).
   Each party calls `descriptor(terms, role, salt, context, owns_scalar)` and
   `annotation(&descriptor)`. Combine their ciphertexts with
   `escrow_annotations(funder_annotation, recipient_annotation)` and pass the
   result to `Ptlc::output`. It must fit the consensus 1 KiB annotation limit.
   The sender can publish recipient-prepared bytes without knowing its root.
   Authenticate inclusion and the exact funded outpoint before signing.
   This envelope supports one owned role per wallet root; same-root self-payments
   are rejected during ordinary wallet preparation.
3. Prepare a `ClaimProposal`: exactly one original escrow input and one v1
   native owner output created by the recipient's `receive`, its exact output
   bytes (including annotation), nonce and claimant's full outer claim key.
   `proposal.draft(module, &terms)` exposes the unsigned exact proposal and
   `proposal.digest(federation, module, &terms)` its inner digest. Authenticate
   and approve the entire proposal before requesting the funder's adaptor.
4. The recipient verifies that authorization with
   `keys.capsule(&descriptor, proposal, &adaptor)`. `required_fee` computes the
   actual signed/pruned input fee plus the **actual annotated output fee**.
   During negotiation only, adjust the output amount and request a new funder
   authorization until output plus fee exactly equals escrow value. Bound
   negotiation retries in the application. Never change a submitted proposal.
   For an application that sizes fees conservatively, explicitly opt into
   `capsule_with_fee_limit(&descriptor, proposal, &adaptor, max_fee)`. This
   permits overpayment while bounding the entire escrow-minus-payout difference;
   it still rejects underfunding and preserves the exact authorized transaction.
   Overpayment requires federation core consensus version **2.1 or later**.
5. `capsule_anchor` checks the authorization, local scalar, native owner payout,
   execution, balance and resource limits against a fresh quorum-authenticated
   pruning snapshot. It returns a zero-valued, recoverable owner output with a
   bounded encrypted capsule. Publish it in a **separate funded transaction**
   (ordinary `wallet.submit([], [anchor], [])` can fund its output fee). It does
   not consume, replace or alter the original escrow. Wait for authenticated
   history inclusion before advertising a recoverable authorized claim.

The separate anchor avoids circularity: the funder's adaptor binds the funded
escrow's outpoint, while putting that signature in the funding annotation would
change the funding transaction ID. Capsules contain only the original outpoint,
exact payout output, nonce/claim key, fee policy, application context and compact adaptor;
the versioned template regenerates the program and signatures. Neither the
payment scalar nor plaintext authorization is put in public history. The
capsule remains discoverable after its zero-valued anchor is spent.

A missing anchor is an interrupted setup: the recipient reports
`NeedsAuthorization`, never `ClaimReady`. A mnemonic cannot recreate someone
else's off-chain adaptor authorization. The funder's refund capability survives
this interruption without further counterparty interaction.

## Recovery and spending

Recover/open with the same root secret and explicit template registry and call
`sync()`. `recovered_ptlcs()` reads only authenticated local history. It restores
public terms, role, context, owned scalar, exact authorized claim proposal and
terminal claim/refund outcomes, even after all payout outputs are spent. Spent
escrows and anchors remain local historical records. Fresh roots or different
federation/module scopes cannot decrypt these records. Policies, values, empty
asset bundles, role-derived keys, versions, capsule context and exact digest
are checked independently of any individual guardian response. Copied
annotations on incompatible outputs do not create holdings.

`ClaimReady` means the capsule and a locally owned scalar are recoverable; it
is **not** a guarantee of remaining time, current unspentness or acceptance.
`exact_claim(keys, fresh_snapshot)` executes/prunes the authorized transaction
and refuses expired/missing/mismatched contexts or an unbalanced payout.
`claim_proposal()` exposes the recovered proposal for application integration;
there is no gateway adapter coupling here.

The funder's `refund_intent()` selects its mnemonic-derived dedicated refund
key and the refund witness. Use ordinary `wallet.submit` after the quorum block
count reaches expiry. Funding/change can be added to a newly signed refund;
they must never modify a co-authorized claim. `RefundAvailable` describes the
retained capability, which becomes executable at expiry.

`submit_ptlc_claim(outpoint)` is the narrow durable submission path. It syncs,
checks an owned unspent escrow and confirmed capsule, executes the exact claim,
then atomically reserves the escrow, records the attempt identity, and registers
the **complete immutable transaction** with the core submission executor. No
ecash inputs are selected, no outputs or nonce are changed, and no external payment
is initiated. A restart of the same DB resumes these same bytes. Repeated calls
return the original attempt, including after rejection. Use `operation_status`
and `await_operation` with its operation ID; acceptance is followed by
authenticated history reconciliation. API transport failures retain the same
submitted attempt. Definitive core quorum rejection is terminal, without an
automatic replacement transaction. No primary funding reservation exists for
this fully funded path, so none can be unsafely released.

Root-only recovery restores confirmed activity, **not** local operation IDs or
abandoned unconfirmed intentions. It never automatically submits a recovered
claim or replays an external payment. Explicit user/application authorization
is needed to call `submit_ptlc_claim` after root-only recovery. Before doing so,
reconcile any external protocol independently. Scalar extraction and completed
signature disclosure must never be treated as federation acceptance.

## Limits and validation

This is an unaudited example. All amounts, policies, witnesses and transactions
are public; only recovery annotations are encrypted. Protect the local database
as sensitive wallet material: it holds decrypted descriptors, salts, derived
secret context and complete submitted witnesses. Recovery objects, descriptors,
capsules and key wrappers redact sensitive Debug fields; do not serialize their
contents to logs. Recovery requires retained authenticated federation history,
its original configuration and software preserving these historical templates.
The scanner currently allocates the wallet's contracts/history and matches
capsules locally; it is not optimized for a large application history.

Tests live in `src/ptlc/recovery/tests.rs` and the server's
`tests/assets/network/wallet/ptlc_recovery.rs`. The latter uses four real
TLS/WebSocket/Aleph guardians with simulated Bitcoin and Dummy native funding;
it tests fresh-DB recovery, actual claim/refund spends, spent payout history,
foreign roots and a stopped-executor restart plus quorum loss preserving every transaction byte.
The existing `tests::ptlc` suite separately covers real core processing and Mint
v2 conservation. The four-guardian `tests/assets/network/wallet/ptlc_gateway.rs`
test composes a confirmed capsule, fresh-database mnemonic recovery and exact
claim submission with the [gateway adapter](../../gateway/fedimint-gateway-ptlc/README.md).
It settles a simulated external incoming hold only after reading the accepted
claim witness, including adapter restart and duplicate-request checks.
These tests do not establish live Lightning behavior, network
partition safety margins, or production fee calibration.
