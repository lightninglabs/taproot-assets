package tapreorg_test

import (
	"testing"

	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/tapreorg"
	"github.com/stretchr/testify/require"
)

// hintThreshold is the threshold of the height hint scenarios: deep
// enough that a three-block re-org stays within the contract.
const hintThreshold = 4

// tipHintSpec builds a registration over one trigger, satisfied by
// sat, with the trigger hinted at the current chain tip, as the porter
// hints a parcel's inputs.
func (h *harness) tipHintSpec(sat *wire.MsgTx,
	op wire.OutPoint) tapreorg.RegistrationSpec {

	spec := h.spec(hintThreshold, []*wire.MsgTx{sat}, op)
	points := spec.Triggers.OutPoints()
	points[0].HeightHint = h.sim.BestHeight()
	triggers, err := tapreorg.NewTriggerSet(points)
	require.NoError(h.t, err)
	spec.Triggers = triggers

	return spec
}

// awaitBestHeight waits until the watcher has observed the chain tip,
// so that a registration records the tip as its creation height.
func (h *harness) awaitBestHeight() {
	h.t.Helper()

	require.Eventually(h.t, func() bool {
		return h.watcher.BestHeight() == h.sim.BestHeight()
	}, settleTimeout, settleTick)
}

// settleForeclosed waits until the anchoring is abandoned, and the
// abandonment delivered, by the foreclosure of the given parent through
// the given transaction.
func (h *harness) settleForeclosed(id, parent tapreorg.AnchoringID,
	foreclosing *wire.MsgTx) {

	h.t.Helper()

	h.settleWhere(id, func(a *tapreorg.Anchoring) bool {
		abandoned, ok := a.Phase.(tapreorg.Abandoned)
		if !ok {
			return false
		}
		cause, ok := abandoned.Cause.(tapreorg.Foreclosed)

		return ok && cause.Parent == parent &&
			cause.W.TxHash() == foreclosing.TxHash() &&
			tapreorg.PhaseEqual(a.DeliveredPhase, a.Phase)
	})
}

// buriedAt reports whether the anchoring is buried at the given height,
// and the burial delivered.
func buriedAt(a *tapreorg.Anchoring, height uint32) bool {
	b, ok := a.Phase.(tapreorg.Buried)

	return ok && b.W.Height() == height &&
		tapreorg.PhaseEqual(a.DeliveredPhase, a.Phase)
}

// TestWatcherGrandchildForeclosureBelowHint drives a two-level cascade
// whose foreclosing transaction lands below the middle anchoring's
// trigger hint. C's form spends an output of P's form, and D's form an
// output of C's, each registered with its trigger hinted at the chain
// tip. A re-org replaces P's form with a foreign spend at the form's
// old height, below C's hint. C is foreclosed through P, and D through
// C, by C's cause witness: the foreign spend, which spends P's trigger
// rather than C's, so C's trigger hint does not bound its height. D's
// certification subscription must hint low enough to find it all the
// same, or D stays live for good on a backend without a transaction
// index.
func TestWatcherGrandchildForeclosureBelowHint(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string

		// parentThreshold is P's threshold; C and D carry
		// hintThreshold.
		parentThreshold uint32

		// gap is the number of blocks mined on P's form before C
		// registers.
		gap int

		// depth is the depth of the re-org, within P's contract.
		depth int

		// under is how far below C's hint the foreign spend must
		// land.
		under uint32
	}{{
		name:            "uniform thresholds",
		parentThreshold: hintThreshold,
		gap:             1,
		depth:           3,
	}, {
		// The re-org is deeper than C's threshold admits, and the
		// foreign spend lands below even C's clamped hint: only
		// its own recorded location bounds it.
		name:            "deeper parent threshold",
		parentThreshold: 2 * hintThreshold,
		gap:             hintThreshold,
		depth:           hintThreshold + 2,
		under:           hintThreshold - 1,
	}}

	for idx, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t)
			h.sim.MineBlocks(int(tc.parentThreshold))
			h.start()

			witnessed := func(a *tapreorg.Anchoring) bool {
				return phaseKind(a.Phase) == "witnessed"
			}

			parentOp := wire.OutPoint{
				Hash: chainhash.Hash{0xe1, byte(idx)}, Index: 0,
			}
			parentForm := h.spendTx(parentOp)
			parentSpec := h.tipHintSpec(parentForm, parentOp)
			parentSpec.Threshold = tc.parentThreshold
			parentID := h.registerSpec(parentSpec, nil)

			h.sim.MineBlock(parentForm)
			h.settleWhere(parentID, witnessed)
			h.sim.MineBlocks(tc.gap)

			childHint := h.sim.BestHeight()
			childOp := wire.OutPoint{
				Hash: parentForm.TxHash(), Index: 0,
			}
			childForm := h.spendTx(childOp)
			childID := h.registerSpec(
				h.tipHintSpec(childForm, childOp), nil,
			)

			h.sim.MineBlock(childForm)
			h.settleWhere(childID, witnessed)

			grandchildOp := wire.OutPoint{
				Hash: childForm.TxHash(), Index: 0,
			}
			grandchildForm := h.spendTx(grandchildOp)
			grandchildSpec := h.tipHintSpec(
				grandchildForm, grandchildOp,
			)
			grandchildID := h.registerSpec(grandchildSpec, nil)

			foreign := h.spendTx(parentOp)
			blocks := make([][]*wire.MsgTx, tc.depth)
			blocks[0] = []*wire.MsgTx{foreign}
			h.sim.Reorg(tc.depth, blocks...)
			require.Less(
				t, txHeightOf(h.sim, foreign),
				int(childHint-tc.under),
			)

			h.sim.MineBlocks(int(tc.parentThreshold))

			h.settleForeclosed(childID, parentID, foreign)
			h.settleForeclosed(grandchildID, childID, foreign)
			require.NoError(t, h.escalation())
		})
	}
}

// TestWatcherLateSeed drives seed-only registrations, the genesis
// receive shape, made after blocks were mined on top of the seed. With
// no trigger set, the seed's subscriptions hint from the registration
// height, above the seed, and must find the seed all the same: else
// the anchoring never buries, and a later loss of the seed's block
// goes unseen.
func TestWatcherLateSeed(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string

		// above is the number of blocks mined on top of the seed
		// before the registration.
		above int

		// lose re-orgs the seed's block away with no successor
		// once the anchoring is sensed.
		lose bool
	}{{
		name:  "young seed buries",
		above: 2,
	}, {
		name:  "young seed loses its block",
		above: 2,
		lose:  true,
	}, {
		name:  "seed past the threshold buries",
		above: hintThreshold,
	}}

	for idx, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t)
			h.start()

			op := wire.OutPoint{
				Hash: chainhash.Hash{0xe2, byte(idx)}, Index: 0,
			}
			seedTx := h.spendTx(op)
			seedHeight := h.sim.MineBlock(seedTx)
			h.sim.MineBlocks(tc.above)
			h.awaitBestHeight()

			id := h.registerSeed(hintThreshold, seedTx)
			anchoring, err := h.store.GetAnchoring(t.Context(), id)
			require.NoError(t, err)
			require.Greater(t, anchoring.CreatedHeight, seedHeight)

			if !tc.lose {
				buried := func(a *tapreorg.Anchoring) bool {
					return buriedAt(a, seedHeight)
				}
				h.sim.MineBlocks(hintThreshold)
				h.settleWhere(id, buried)

				return
			}

			// The sensing loop is serial and a registration
			// hands its anchoring to it before returning, so
			// once a second registration returns, the seed's
			// adoption, with its verification of the seed's
			// location, is complete.
			barrierOp := wire.OutPoint{
				Hash: chainhash.Hash{0xe3, byte(idx)}, Index: 0,
			}
			h.register(hintThreshold, nil, barrierOp)

			h.sim.Reorg(tc.above+1, nil, nil, nil, nil)
			h.settleConverged(id, tapreorg.Unwitnessed{})
			require.NoError(t, h.escalation())
		})
	}
}

// TestWatcherRestartReorgBelowTriggerHint stops the watcher across an
// in-contract re-org that moves the anchoring's outcome below its
// trigger hint, the chain tip at registration, as the porter hints a
// parcel's inputs. The restarted sensor's subscriptions must find the
// outcome all the same: the witness mined again lower, through the
// candidate's confirmation subscription, or a foreign spend never seen
// before, through the trigger's spend subscription.
func TestWatcherRestartReorgBelowTriggerHint(t *testing.T) {
	t.Parallel()

	for idx, foreign := range []bool{false, true} {
		name := "witness mined again"
		if foreign {
			name = "foreign spend"
		}

		t.Run(name, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t)
			h.sim.MineBlocks(hintThreshold)
			h.start()

			op := wire.OutPoint{
				Hash: chainhash.Hash{0xe4, byte(idx)}, Index: 0,
			}
			form := h.spendTx(op)
			hint := h.sim.BestHeight()
			id := h.registerSpec(h.tipHintSpec(form, op), nil)

			h.sim.MineBlock(form)
			h.settleWhere(id, func(a *tapreorg.Anchoring) bool {
				return phaseKind(a.Phase) == "witnessed"
			})

			// Down. The deepest block the re-org removes holds
			// threshold-1 confirmations, so the re-org is
			// within the contract; the outcome lands below the
			// hint.
			outcome := form
			if foreign {
				outcome = h.spendTx(op)
			}
			require.NoError(t, h.watcher.Stop())
			h.sim.Reorg(3, []*wire.MsgTx{outcome}, nil, nil)
			require.Less(t, txHeightOf(h.sim, outcome), int(hint))

			h.watcher = h.newWatcher()
			require.NoError(t, h.watcher.Start())
			h.sim.MineBlocks(hintThreshold)

			// The witness buries the anchoring, and a foreign
			// spend abandons it.
			want := "buried"
			if foreign {
				want = "abandoned"
			}
			h.settleWhere(id, func(a *tapreorg.Anchoring) bool {
				return phaseKind(a.Phase) == want &&
					phaseKind(a.DeliveredPhase) == want
			})
			require.NoError(t, h.escalation())
		})
	}
}
