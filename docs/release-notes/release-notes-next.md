# Next release

## Breaking Changes

* Provide a btcd v2 compatibility branch for v0.8.9. Exported
  Bitcoin Go types move to the v2 packages, and source builds require Go 1.27.3.
  The released RFQ, address, proof, and TLV fixes are retained.
  [PR #2366](https://github.com/lightninglabs/taproot-assets/pull/2366)

## Bug Fixes

* Recognize pgx v5 serialization errors so PostgreSQL transactions retry
  conflicting updates when using the upgraded lnd SQL dependency.
  [PR #2366](https://github.com/lightninglabs/taproot-assets/pull/2366)

* Preserve released lnd forwarding-response recovery and invoice replay fixes
  by updating the btcd v2 dependency revision and matching SQL and helper modules.
  [PR #2366](https://github.com/lightninglabs/taproot-assets/pull/2366)
