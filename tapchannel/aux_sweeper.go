package tapchannel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/address"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/commitment"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightninglabs/taproot-assets/tapchannelmsg"
	cmsg "github.com/lightninglabs/taproot-assets/tapchannelmsg"
	"github.com/lightninglabs/taproot-assets/tapfreighter"
	"github.com/lightninglabs/taproot-assets/tapnode"
	"github.com/lightninglabs/taproot-assets/tappsbt"
	"github.com/lightninglabs/taproot-assets/tapscript"
	"github.com/lightninglabs/taproot-assets/tapsend"
	"github.com/lightningnetwork/lnd/channeldb"
	lfn "github.com/lightningnetwork/lnd/fn/v2"
	"github.com/lightningnetwork/lnd/input"
	"github.com/lightningnetwork/lnd/keychain"
	"github.com/lightningnetwork/lnd/lntypes"
	"github.com/lightningnetwork/lnd/lnutils"
	"github.com/lightningnetwork/lnd/lnwallet"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/lightningnetwork/lnd/sweep"
	"github.com/lightningnetwork/lnd/tlv"
	"golang.org/x/exp/maps"
)

const (
	// sweeperBudgetMultiplier is the multiplier used to determine the
	// budget expressed in sats, report to lnd's sweeper. As we have small
	// outputs on chain, we'll need an increased budget (the amount we
	// should spend on fees) to make sure the outputs are always swept.
	sweeperBudgetMultiplier = 20

	// sweepAnchorOutputAmt is the BTC value placed on the asset-bearing
	// output of a sweep transaction. We use a value just above the
	// taproot dust limit (rather than tapsend.DummyAmtSats=1000) so the
	// sweep can be funded entirely from the small second-level HTLC
	// output value (~626 sats at floor rate) without pulling in any
	// wallet UTXOs, since the wallet's UTXO accounting can be off by
	// the AnchorSize amount in chains where the immediate parent tx
	// contains an anchor output.
	sweepAnchorOutputAmt = btcutil.Amount(400)
)

// resolutionReq carries a request to resolve a contract output along with a
// response channel of the result.
type resolutionReq struct {
	// req is the resolution request that we'll use to resolve the
	// contract.
	req lnwallet.ResolutionReq

	// resp is the channel that we'll use to send the result of the
	// resolution.
	resp chan lfn.Result[tlv.Blob]
}

// sweepAddrReq is a request to sweep a set of inputs to a specified address.
type sweepAddrReq struct {
	// inputs is the set of inputs to be swept.
	inputs []input.Input

	// change is the addr that the sweeper will use for the non-asset
	// funds. This includes an internal key so we can generate an exclusion
	// proof for the sweep transaction.
	change lnwallet.AddrWithKey

	// resp is the channel that we'll use to send the result of the sweep.
	resp chan lfn.Result[sweep.SweepOutput]
}

// broadcastReq is used by the sweeper to notify us of a transaction broadcast.
type broadcastReq struct {
	// req holds the sweep request that includes the set of inputs to be
	// swept.
	req *sweep.BumpRequest

	// tx is the transaction to be broadcast.
	tx *wire.MsgTx

	// fee is the fee that was used for the transaction.
	fee btcutil.Amount

	// outpointToTxIndex maps a spent outpoint to the tx index on the sweep
	// transaction of the corresponding output. This is only needed to make
	// sure we make proofs properly for the pre-signed HTLC transactions.
	outpointToTxIndex map[wire.OutPoint]int

	// resp is the error result of the broadcast.
	resp chan error
}

// AuxSweeperCfg holds the configuration for the AuxSweeper.
type AuxSweeperCfg struct {
	// AddrBook is the address book that the signer will use to generate
	// new script and internal keys for sweeping purposes.
	AddrBook *address.Book

	// ChainParams are the chain parameters of the network the signer is
	// operating on.
	ChainParams address.ChainParams

	// Signer is the backing wallet that can sign virtual packets.
	Signer VirtualPacketSigner

	// TxSender is what we'll use to broadcast a transaction to the
	// network, while ensuring we also update all our asset and UTXO state
	// on disk (insert a proper transfer, etc., etc.).
	TxSender tapfreighter.Porter

	// DefaultCourierAddr is the default address the funding controller uses
	// to deliver the funding output proofs to the channel peer.
	DefaultCourierAddr *url.URL

	// ProofFetcher is used to fetch proofs needed to properly import the
	// funding output into the database as our own.
	ProofFetcher proof.CourierDispatch

	// ProofArchive is used to store import funding output proofs.
	ProofArchive proof.Archiver

	// HeaderVerifier is used to verify headers in a proof.
	HeaderVerifier proof.HeaderVerifier

	// GroupVerifier is used to verify group keys in a proof.
	GroupVerifier proof.GroupVerifier

	// ChainBridge is used to fetch blocks from the main chain.
	ChainBridge tapnode.ChainBridge

	// IgnoreChecker is an optional function that can be used to check if
	// a proof should be ignored.
	IgnoreChecker lfn.Option[proof.IgnoreChecker]

	// AnchoringRegistrar registers imported sweep and commitment
	// proof files as speculative anchorings with the re-org watcher,
	// which then owns their full re-org lifecycle (re-confirmation
	// patching, conflict downgrades, and abandonment compensation
	// when a different sweep form wins). Implemented by the
	// custodian: the sweep side's speculative state has exactly the
	// receive shape — an imported file plus materialized asset rows
	// keyed to an anchor transaction. When a replacement sweep form
	// confirms after a re-org, its own materialization registers a
	// fresh anchoring for the winning transaction, while the stale
	// form's anchoring abandons and compensates its rows.
	AnchoringRegistrar ReceiveAnchoringRegistrar

	// HtlcStash records the HTLC sets of channel commitments as lnd
	// fetches their aux leaves. It is used to derive exclusion proofs
	// for plain BTC-only HTLC outputs when importing a force-closed
	// commitment transaction.
	HtlcStash *CommitHtlcStash
}

// AuxSweeper is used to sweep funds from a commitment transaction that has
// been broadcast on chain (a force close). This subsystem interacts with the
// contract resolution and sweeping subsystems of lnd.
type AuxSweeper struct {
	started atomic.Bool
	stopped atomic.Bool

	resolutionReqs chan *resolutionReq
	sweepAddrReqs  chan *sweepAddrReq
	broadcastReqs  chan *broadcastReq

	cfg *AuxSweeperCfg

	quit chan struct{}
	wg   sync.WaitGroup
}

// NewAuxSweeper creates a new instance of the AuxSweeper from the specified
// config.
func NewAuxSweeper(cfg *AuxSweeperCfg) *AuxSweeper {
	return &AuxSweeper{
		resolutionReqs: make(chan *resolutionReq),
		sweepAddrReqs:  make(chan *sweepAddrReq),
		broadcastReqs:  make(chan *broadcastReq),
		cfg:            cfg,
		quit:           make(chan struct{}),
	}
}

// SetHtlcStash sets the stash the sweeper uses to derive exclusion proofs
// for plain BTC-only HTLC outputs when importing a force-closed commitment
// transaction. It is called once the server's configuration is applied,
// before the sweeper is started.
func (a *AuxSweeper) SetHtlcStash(stash *CommitHtlcStash) {
	a.cfg.HtlcStash = stash
}

// Start starts the AuxSweeper.
func (a *AuxSweeper) Start() error {
	if !a.started.CompareAndSwap(false, true) {
		return nil
	}

	log.Infof("Starting AuxSweeper")

	a.wg.Add(1)
	go a.contractResolver()

	return nil
}

// Stop stops the AuxSweeper.
func (a *AuxSweeper) Stop() error {
	if !a.stopped.CompareAndSwap(false, true) {
		return nil
	}

	log.Infof("Stopping AuxSweeper")

	close(a.quit)
	a.wg.Wait()

	return nil
}

// createSweepVpackets creates vPackets that sweep the funds from the specified
// set of asset inputs into the backing wallet.
func (a *AuxSweeper) createSweepVpackets(sweepInputs []*cmsg.AssetOutput,
	tapscriptDesc lfn.Result[tapscriptSweepDesc],
	resReq lnwallet.ResolutionReq) lfn.Result[[]*tappsbt.VPacket] {

	type returnType = []*tappsbt.VPacket

	log.Infof("Creating sweep packets for %v inputs", len(sweepInputs))

	// Unpack the tapscript desc, as we need it to be able to continue
	// forward.
	sweepDesc, err := tapscriptDesc.Unpack()
	if err != nil {
		return lfn.Err[returnType](err)
	}

	allocs := make([]*tapsend.Allocation, 0, len(sweepInputs))
	ctx := context.Background()

	// If this is a second level HTLC sweep, then we already have
	// the output information locked in, as this was a pre-signed
	// transaction.
	if sweepDesc.auxSigInfo.IsSome() {
		var cltvTimeout fn.Option[uint32]
		sweepDesc.absoluteDelay.WhenSome(func(delay uint64) {
			cltvTimeout = fn.Some(uint32(delay))
		})

		// A second-level sweep is always tied to a specific HTLC, so
		// a missing HTLC ID is a hard error: falling back to a bogus
		// index would make the allocation lookups below silently
		// return nothing.
		htlcIndex, err := resReq.HtlcID.UnwrapOrErr(
			fmt.Errorf("second-level sweep missing HTLC ID"),
		)
		if err != nil {
			return lfn.Err[returnType](err)
		}

		// addAnchor is false here: we're allocating for the SWEEP of
		// the second-level HTLC output, not constructing the
		// second-level tx itself. The on-chain anchor (if any) is
		// independent of this sweep.
		alloc, err := createSecondLevelHtlcAllocations(
			resReq.ChanType, resReq.Initiator, sweepInputs,
			resReq.HtlcAmt, resReq.CommitCsvDelay, *resReq.KeyRing,
			fn.Some(resReq.ContractPoint.Index), cltvTimeout,
			htlcIndex, false,
		)
		if err != nil {
			return lfn.Err[returnType](err)
		}

		allocs = append(allocs, alloc...)
	} else {
		// Otherwise, for each out we want to sweep, we'll construct an
		// allocation that we'll use to deliver the funds back to the
		// wallet.
		sweepAssetSum := tapchannelmsg.OutputSum(sweepInputs)

		// For this local allocation we'll need to create a new script
		// key to use for the sweep transaction.
		scriptKeyGen := func(asset.ID) (asset.ScriptKey, error) {
			var emptyKey asset.ScriptKey

			scriptKey, err := a.cfg.AddrBook.NextScriptKey(
				ctx, asset.TaprootAssetsKeyFamily,
			)
			if err != nil {
				return emptyKey, err
			}

			return scriptKey, nil
		}

		// With the script key created, we can make a new allocation
		// that will be used to sweep the funds back to our wallet.
		//
		// We leave out the internal key here, as we'll make it later
		// once we actually have the other set of inputs we need to
		// sweep.
		allocs = append(allocs, &tapsend.Allocation{
			Type: tapsend.CommitAllocationToLocal,
			// This output index is provisional: lnd may place
			// required outputs (pre-signed second level HTLC
			// outputs) before the asset output, so the actual
			// index is derived from the final transaction at
			// broadcast time.
			OutputIndex:  0,
			Amount:       sweepAssetSum,
			AssetVersion: asset.V1,
			BtcAmount:    sweepAnchorOutputAmt,
			GenScriptKey: scriptKeyGen,
		})
	}

	log.Infof("Created %v allocations for commit tx sweep: %v",
		len(allocs), limitSpewer.Sdump(allocs))

	// With the allocations created above, we'll now extract a slice of
	// each of the input proofs for each asset.
	inputProofs := fn.Map(
		sweepInputs, func(o *cmsg.AssetOutput) *proof.Proof {
			return &o.Proof.Val
		},
	)

	// With the proofs constructed, we can now distribute the coins to
	// create the vPackets that we'll pass on to the next stage.
	vPackets, err := tapsend.DistributeCoins(
		inputProofs, allocs, &a.cfg.ChainParams, true, tappsbt.V1,
	)
	if err != nil {
		return lfn.Errf[returnType]("error distributing coins: %w", err)
	}

	log.Infof("Created %v sweep packets: %v", len(vPackets),
		limitSpewer.Sdump(vPackets))

	// Next, we'll prepare all the vPackets for the sweep transaction, and
	// also set the courier address.
	courierAddr := a.cfg.DefaultCourierAddr
	for idx := range vPackets {
		// If we have a relative delay, then we'll set it for all the
		// vOuts in this packet.
		sweepDesc.relativeDelay.WhenSome(func(delay uint64) {
			for _, vOut := range vPackets[idx].Outputs {
				vOut.RelativeLockTime = delay
			}
		})

		// Similarly, if we have an absolute delay, we'll set it for all
		// the vOuts in this packet.
		sweepDesc.absoluteDelay.WhenSome(func(expiry uint64) {
			for _, vOut := range vPackets[idx].Outputs {
				vOut.LockTime = expiry
			}
		})

		err := tapsend.PrepareOutputAssets(ctx, vPackets[idx])
		if err != nil {
			return lfn.Errf[returnType]("unable to prepare output "+
				"assets: %w", err)
		}

		for outIdx := range vPackets[idx].Outputs {
			//nolint:lll
			vPackets[idx].Outputs[outIdx].ProofDeliveryAddress = courierAddr
		}
	}

	return lfn.Ok(vPackets)
}

// signSweepVpackets attempts to sign the vPackets specified using the passed
// sign desc and script tree.
func (a *AuxSweeper) signSweepVpackets(vPackets []*tappsbt.VPacket,
	signDesc input.SignDescriptor, tapTweak, ctrlBlock []byte,
	auxSigDesc lfn.Option[lnwallet.AuxSigDesc],
	secondLevelSigIndex lfn.Option[uint32]) error {

	// Before we sign below, we also need to generate the tapscript With
	// the vPackets prepared, we can now sign the output asset we'll create
	// at a later step.
	for vPktIndex, vPacket := range vPackets {
		if len(vPacket.Inputs) != 1 {
			return fmt.Errorf("expected single input, got %v",
				len(vPacket.Inputs))
		}

		// Each vPacket only has a single input, as we're sweeping a
		// single asset from our commitment output.
		vIn := vPacket.Inputs[0]

		// Detect breach scenario: no control block means keyspend
		// (revocation). Normal force close uses scriptspend
		// (control block present). See also aux_leaf_signer.go
		// which uses DoubleTweak+SingleTweak for the same
		// detection when the control block isn't available.
		isBreach := len(ctrlBlock) == 0

		var (
			signingKey btcec.PublicKey
			leafToSign txscript.TapLeaf
			signMethod input.SignMethod
			tapLeafOpt lfn.Option[txscript.TapLeaf]
		)

		if isBreach {
			// For breach scenarios (HTLC revocations), the
			// common function applies both DoubleTweak
			// (revocation) and SingleTweak (HTLC index) to
			// derive the private key for signing. We discard
			// the returned signingKey and leaf because for
			// breach verification we use the asset's script
			// key instead (see below).
			_, _ = applySignDescToVIn(
				signDesc, vIn, &a.cfg.ChainParams, tapTweak,
				true,
			)

			// For keyspend, we need to verify the signature against
			// the asset's script key, not the derived signing key.
			// The asset script key was set during commitment
			// creation and incorporates both the revocation key
			// derivation and the HTLC index tweak via
			// TweakHtlcTree(), which also recomputes the taproot
			// output key with the script root.
			inputAsset := vIn.Asset()
			signingKey = *inputAsset.ScriptKey.PubKey
			signMethod = input.TaprootKeySpendSignMethod

			tapLeafOpt = lfn.None[txscript.TapLeaf]()
		} else {
			// For normal force close sweeps, we use scriptspend.
			signingKey, leafToSign = applySignDescToVIn(
				signDesc, vIn, &a.cfg.ChainParams, tapTweak,
				false,
			)

			// This is a normal scriptspend (not a breach
			// keyspend), so set the control block that
			// applySignDescToVIn prepared.
			vIn.TaprootLeafScript[0].ControlBlock = ctrlBlock

			signMethod = input.TaprootScriptSpendSignMethod

			tapLeafOpt = lfn.Some(leafToSign)
		}

		log.Tracef("signing vPacket[%d]: isBreach=%v, "+
			"signMethod=%v, signingKey=%x, "+
			"inputScriptKey=%x, tapTweak=%x, "+
			"singleTweak=%x, doubleTweak=%v",
			vPktIndex, isBreach,
			signMethod,
			signingKey.SerializeCompressed(),
			vIn.Asset().ScriptKey.PubKey.
				SerializeCompressed(),
			tapTweak,
			signDesc.SingleTweak,
			signDesc.DoubleTweak != nil)

		// With everything set, we can now sign the new leaf we'll
		// sweep into.
		ctxb := context.Background()
		signed, err := a.cfg.Signer.SignVirtualPacket(
			ctxb, vPacket,
			tapfreighter.WithValidator(&schnorrSigValidator{
				pubKey:     signingKey,
				tapLeaf:    tapLeafOpt,
				signMethod: signMethod,
			}),
		)
		if err != nil {
			return fmt.Errorf("error signing virtual "+
				"packet: %w", err)
		}

		if len(signed) != 1 || signed[0] != 0 {
			return fmt.Errorf("error signing virtual packet, " +
				"got no sig")
		}

		// At this point, the witness looks like: <sig> <witnessScript>
		// <ctrlBlock>. This is a second level transaction, so we have
		// another signature that we need to add to the witness this
		// additional signature for the multi-sig.
		err = lfn.MapOptionZ(
			auxSigDesc,
			func(aux lnwallet.AuxSigDesc) error {
				assetSigs, err := cmsg.DecodeAssetSigListRecord(
					aux.AuxSig,
				)
				if err != nil {
					return fmt.Errorf("error "+
						"decoding asset sig list "+
						"record: %w", err)
				}
				if vPktIndex >= len(assetSigs.Sigs) {
					return fmt.Errorf("no signature "+
						"at index %d, only have "+
						"%d", vPktIndex,
						len(assetSigs.Sigs))
				}

				auxSig := assetSigs.Sigs[vPktIndex]

				// With the sig obtained, we'll now insert the
				// signature at the specified index.
				//nolint:lll
				sigIndex, err := secondLevelSigIndex.UnwrapOrErr(
					fmt.Errorf("no sig index"),
				)
				if err != nil {
					return err
				}

				auxSigBytes := append(
					auxSig.Sig.Val.RawBytes(),
					byte(auxSig.SigHashType.Val),
				)

				newAsset := vPacket.Outputs[0].Asset

				//nolint:lll
				prevWitness := newAsset.PrevWitnesses[0].TxWitness
				prevWitness = slices.Insert(
					prevWitness, int(sigIndex), auxSigBytes,
				)
				return newAsset.UpdateTxWitness(0, prevWitness)
			},
		)
		if err != nil {
			return err
		}
	}

	return nil
}

// vPktsWithInput couples a vPkt along with the input that contained it.
type vPktsWithInput struct {
	// btcInput is the Bitcoin that the vPkt will the spending from (on the
	// TAP layer).
	btcInput input.Input

	// vPkts is the set of vPacket that will be used to spend the input.
	vPkts []*tappsbt.VPacket

	// tapSigDesc houses the information we'll need to re-sign the vPackets
	// above. Note that this is only set if this is a second level packet.
	tapSigDesc lfn.Option[cmsg.TapscriptSigDesc]

	// stxoFeatures are the alt leaves the outputs of the vPkts commit to.
	// For a pre-signed output they are the ones the output was signed
	// for. Any other output is ours alone.
	stxoFeatures STXOFeatures
}

// sweepOutputSTXOFeatures are the alt leaves an output that we alone create
// to sweep assets commits to.
var sweepOutputSTXOFeatures = STXOFeatures{STXO: true, Spender: true}

// addAltLeaves adds the alt leaves of the STXO features of each packet set to
// the outputs of its vPkts, so that their output commitments can be created
// without adding any.
func addAltLeaves(sets []vPktsWithInput) error {
	for _, set := range sets {
		for _, vPkt := range set.vPkts {
			for _, vOut := range vPkt.Outputs {
				if !set.stxoFeatures.STXO {
					continue
				}

				stxoLeaves, err := asset.CollectSTXO(vOut.Asset)
				if err != nil {
					return fmt.Errorf("unable to collect "+
						"STXO leaves: %w", err)
				}
				vOut.AltLeaves = append(
					vOut.AltLeaves, stxoLeaves...,
				)

				if !set.stxoFeatures.Spender {
					continue
				}

				spenderLeaves, err := asset.CollectSpenders(
					vOut.Asset,
				)
				if err != nil {
					return fmt.Errorf("unable to collect "+
						"spender leaves: %w", err)
				}
				vOut.AltLeaves = append(
					vOut.AltLeaves, spenderLeaves...,
				)
			}
		}
	}

	return nil
}

// isPresigned returns true if the vPktsWithInput is presigned. This will be the
// for an HTLC spent directly from our local commitment transaction.
func (v vPktsWithInput) isPresigned() bool {
	witType := v.btcInput.WitnessType()
	switch witType {
	case input.TaprootHtlcAcceptedLocalSuccess:
		return true
	case input.TaprootHtlcLocalOfferedTimeout:
		return true
	default:
		return false
	}
}

// sweepVpkts contains the set of vPkts needed for sweeping an output. Most
// outputs will only have the first level specified. The second level is needed
// for HTLC outputs on our local commitment transaction.
type sweepVpkts struct {
	// firstLevel houses vPackets that are used to sweep outputs directly
	// from the commitment transaction.
	firstLevel []vPktsWithInput

	// secondLevel is used to sweep outputs that are created by second level
	// HTLC transactions.
	secondLevel []vPktsWithInput
}

// firstLevelPkts returns a slice of the first level pkts.
func (s sweepVpkts) firstLevelPkts() []*tappsbt.VPacket {
	return fn.FlatMap(
		s.firstLevel, func(v vPktsWithInput) []*tappsbt.VPacket {
			return v.vPkts
		},
	)
}

// secondLevelPkts returns a slice of the second level pkts.
func (s sweepVpkts) secondLevelPkts() []*tappsbt.VPacket {
	return fn.FlatMap(
		s.secondLevel, func(v vPktsWithInput) []*tappsbt.VPacket {
			return v.vPkts
		},
	)
}

// allPkts returns a slice of both the first and second level pkts.
func (s sweepVpkts) allPkts() []*tappsbt.VPacket {
	return append(s.firstLevelPkts(), s.secondLevelPkts()...)
}

// allVpktsWithInput returns a slice of all vPktsWithInput.
func (s sweepVpkts) allVpktsWithInput() []vPktsWithInput {
	return append(s.firstLevel, s.secondLevel...)
}

// directSpendPkts returns the slice of all vPkts that are a direct spend from
// the commitment transaction. This excludes vPkts that are the pre-signed 2nd
// level transaction variant.
func (s sweepVpkts) directSpendPkts() []*tappsbt.VPacket {
	directSpends := lfn.Filter(
		s.allVpktsWithInput(), func(vi vPktsWithInput) bool {
			return !vi.isPresigned()
		},
	)
	directPkts := fn.FlatMap(
		directSpends, func(v vPktsWithInput) []*tappsbt.VPacket {
			return v.vPkts
		},
	)

	return directPkts
}

// createAndSignSweepVpackets creates vPackets that sweep the funds from the
// channel to the wallet, and then signs them as well.
func (a *AuxSweeper) createAndSignSweepVpackets(
	sweepInputs []*cmsg.AssetOutput, resReq lnwallet.ResolutionReq,
	sweepDesc lfn.Result[tapscriptSweepDesc],
) lfn.Result[[]*tappsbt.VPacket] {

	type returnType = []*tappsbt.VPacket
	type resultType = lfn.Result[returnType]

	// Based on the sweep inputs, make vPackets that sweep all the inputs
	// into a new output with a fresh script key. They won't have an
	// internal key set, we'll do that when we go to make the output to
	// anchor them all. We'll then take those, then sign all the vPackets
	// based on the specified sweepDesc.
	signPkts := func(vPkts []*tappsbt.VPacket,
		desc tapscriptSweepDesc) resultType {

		// If this is a second level output, then we'll use the
		// specified aux sign desc, otherwise, we'll use the
		// normal one.
		signDesc := lfn.MapOption(
			func(aux lnwallet.AuxSigDesc) input.SignDescriptor {
				return aux.SignDetails.SignDesc
			},
		)(desc.auxSigInfo).UnwrapOr(resReq.SignDesc)

		// For HTLC revocation sweeps (breach scenarios), we need to
		// apply the HTLC index tweak to the SignDesc. This is indicated
		// by an empty control block (keyspend path). The HTLC index is
		// passed in resReq.HtlcID. This tweak is applied at the ASSET
		// level only (not Bitcoin level).
		//
		// IMPORTANT: Only apply this for breach scenarios, NOT for
		// normal force close HTLC sweeps.
		isBreach := len(desc.ctrlBlockBytes) == 0
		if isBreach {
			// For breach scenarios, the HTLC ID must be present
			// to compute the single tweak.
			htlcID, err := resReq.HtlcID.UnwrapOrErr(errNoHtlcID)
			if err != nil {
				return lfn.Err[returnType](err)
			}

			// Derive the single tweak from the HTLC index,
			// using the same function used during commitment
			// creation to ensure consistency.
			tweakScalar := ScriptKeyTweakFromHtlcIndex(htlcID)
			var singleTweak [32]byte
			tweakScalar.PutBytesUnchecked(singleTweak[:])
			signDesc.SingleTweak = singleTweak[:]
		}

		err := a.signSweepVpackets(
			vPkts, signDesc, desc.scriptTree.TapTweak(),
			desc.ctrlBlockBytes, desc.auxSigInfo,
			desc.secondLevelSigIndex,
		)
		if err != nil {
			return lfn.Err[returnType](err)
		}

		return lfn.Ok(vPkts)
	}

	return lfn.FlatMapResult(
		a.createSweepVpackets(sweepInputs, sweepDesc, resReq),
		func(vPkts []*tappsbt.VPacket) resultType {
			return lfn.FlatMapResult(
				sweepDesc,
				func(desc tapscriptSweepDesc) resultType {
					return signPkts(vPkts, desc)
				},
			)
		},
	)
}

// tapscriptSweepDesc is a helper struct that contains the tapscript tree and
// the control block needed to generate a valid spend.
type tapscriptSweepDesc struct {
	auxSigInfo lfn.Option[lnwallet.AuxSigDesc]

	scriptTree input.TapscriptDescriptor

	ctrlBlockBytes []byte

	relativeDelay lfn.Option[uint64]

	absoluteDelay lfn.Option[uint64]

	secondLevelSigIndex lfn.Option[uint32]
}

// tapscriptSweepDescs contains the sweep decs for the first and second level.
// Most outputs only go to the first level, but HTLCs on our local commitment
// transaction go to the second level.
type tapscriptSweepDescs struct {
	firstLevel tapscriptSweepDesc

	secondLevel lfn.Option[tapscriptSweepDesc]
}

// commitNoDelaySweepDesc creates a sweep desc for a commitment output that
// resides on the remote party's commitment transaction. This output is a
// non-delay output, so we don't need to worry about the CSV delay when
// sweeping it.
func commitNoDelaySweepDesc(keyRing *lnwallet.CommitmentKeyRing,
	csvDelay uint32) lfn.Result[tapscriptSweepDescs] {

	type returnType = tapscriptSweepDescs

	// We'll make the script tree for the to remote script (we're remote as
	// this is their commitment transaction). We don't have an auxLeaf here
	// as we're on the TAP layer.
	toRemoteScriptTree, err := input.NewRemoteCommitScriptTree(
		keyRing.ToRemoteKey, input.NoneTapLeaf(),
	)
	if err != nil {
		return lfn.Errf[returnType]("unable to make remote "+
			"script tree: %w", err)
	}

	// Now that we have the script tree, we'll make the control block
	// needed to spend it.
	ctrlBlock, err := toRemoteScriptTree.CtrlBlockForPath(
		input.ScriptPathSuccess,
	)
	if err != nil {
		return lfn.Err[returnType](err)
	}
	ctrlBlockBytes, err := ctrlBlock.ToBytes()
	if err != nil {
		return lfn.Errf[returnType]("unable to encode ctrl "+
			"block: %w", err)
	}

	return lfn.Ok(tapscriptSweepDescs{
		firstLevel: tapscriptSweepDesc{
			scriptTree:     toRemoteScriptTree,
			relativeDelay:  lfn.Some(uint64(csvDelay)),
			ctrlBlockBytes: ctrlBlockBytes,
		},
	})
}

// commitDelaySweepDesc creates a sweep desc for a commitment output that
// resides on our local commitment transaction. This output is a delay output,
// so we need to mind the CSV delay when sweeping it.
func commitDelaySweepDesc(keyRing *lnwallet.CommitmentKeyRing,
	csvDelay uint32) lfn.Result[tapscriptSweepDescs] {

	type returnType = tapscriptSweepDescs

	// We'll make the script tree for the to remote script (we're remote as
	// this is their commitment transaction). We don't have an auxLeaf here
	// as we're on the TAP layer.
	toLocalScriptTree, err := input.NewLocalCommitScriptTree(
		csvDelay, keyRing.ToLocalKey, keyRing.RevocationKey,
		input.NoneTapLeaf(),
	)
	if err != nil {
		return lfn.Err[returnType](err)
	}

	// Now that we have the script tree, we'll make the control block
	// needed to spend it.
	ctrlBlock, err := toLocalScriptTree.CtrlBlockForPath(
		input.ScriptPathSuccess,
	)
	if err != nil {
		return lfn.Err[returnType](err)
	}
	ctrlBlockBytes, err := ctrlBlock.ToBytes()
	if err != nil {
		return lfn.Err[returnType](err)
	}

	return lfn.Ok(tapscriptSweepDescs{
		firstLevel: tapscriptSweepDesc{
			scriptTree:     toLocalScriptTree,
			relativeDelay:  lfn.Some(uint64(csvDelay)),
			ctrlBlockBytes: ctrlBlockBytes,
		},
	})
}

// commitRevokeSweepDesc creates a sweep desc for a commitment output that is
// the local output on the remote party's commitment transaction. We can seep
// this in the case of a revoked commitment.
func commitRevokeSweepDesc(keyRing *lnwallet.CommitmentKeyRing,
	csvDelay uint32) lfn.Result[tapscriptSweepDescs] {

	type returnType = tapscriptSweepDescs

	// To sweep their revoked output, we'll make the script tree for the
	// local tree of their commitment transaction, which is actually their
	// output.
	toLocalScriptTree, err := input.NewLocalCommitScriptTree(
		csvDelay, keyRing.ToLocalKey, keyRing.RevocationKey,
		input.NoneTapLeaf(),
	)
	if err != nil {
		return lfn.Err[returnType](err)
	}

	// Now that we have the script tree, we'll make the control block
	// needed to spend it, but taking the revoked path.
	ctrlBlock, err := toLocalScriptTree.CtrlBlockForPath(
		input.ScriptPathRevocation,
	)
	if err != nil {
		return lfn.Err[returnType](err)
	}
	ctrlBlockBytes, err := ctrlBlock.ToBytes()
	if err != nil {
		return lfn.Err[tapscriptSweepDescs](err)
	}

	return lfn.Ok(tapscriptSweepDescs{
		firstLevel: tapscriptSweepDesc{
			scriptTree:     toLocalScriptTree,
			ctrlBlockBytes: ctrlBlockBytes,
		},
	})
}

// remoteHtlcTimeoutSweepDesc creates a sweep desc for an HTLC output that is
// close to timing out on the remote party's commitment transaction.
func remoteHtlcTimeoutSweepDesc(originalKeyRing *lnwallet.CommitmentKeyRing,
	payHash []byte, csvDelay uint32, htlcExpiry uint32,
	index input.HtlcIndex) lfn.Result[tapscriptSweepDescs] {

	// We're sweeping an HTLC output, which has a tweaked script key. To be
	// able to create the correct control block, we need to tweak the key
	// ring with the index of the HTLC.
	tweakedKeyRing := TweakedRevocationKeyRing(originalKeyRing, index)

	// We're sweeping a timed out HTLC, which means that we'll need to
	// create the receiver's HTLC script tree (from the remote party's PoV).
	htlcScriptTree, err := input.ReceiverHTLCScriptTaproot(
		htlcExpiry, tweakedKeyRing.LocalHtlcKey,
		tweakedKeyRing.RemoteHtlcKey, tweakedKeyRing.RevocationKey,
		payHash, lntypes.Remote, input.NoneTapLeaf(),
	)
	if err != nil {
		return lfn.Err[tapscriptSweepDescs](err)
	}

	// Now that we have the script tree, we'll make the control block needed
	// to spend it, but taking the revoked path.
	ctrlBlock, err := htlcScriptTree.CtrlBlockForPath(
		input.ScriptPathTimeout,
	)
	if err != nil {
		return lfn.Err[tapscriptSweepDescs](err)
	}
	ctrlBlockBytes, err := ctrlBlock.ToBytes()
	if err != nil {
		return lfn.Err[tapscriptSweepDescs](err)
	}

	return lfn.Ok(tapscriptSweepDescs{
		firstLevel: tapscriptSweepDesc{
			relativeDelay:  lfn.Some(uint64(csvDelay)),
			absoluteDelay:  lfn.Some(uint64(htlcExpiry)),
			scriptTree:     htlcScriptTree,
			ctrlBlockBytes: ctrlBlockBytes,
		},
	})
}

// remoteHtlcSuccessSweepDesc creates a sweep desc for an HTLC output present on
// the remote party's commitment transaction that we can sweep with the
// preimage.
func remoteHtlcSuccessSweepDesc(originalKeyRing *lnwallet.CommitmentKeyRing,
	payHash []byte, csvDelay uint32,
	index input.HtlcIndex) lfn.Result[tapscriptSweepDescs] {

	// We're sweeping an HTLC output, which has a tweaked script key. To be
	// able to create the correct control block, we need to tweak the key
	// ring with the index of the HTLC.
	tweakedKeyRing := TweakedRevocationKeyRing(originalKeyRing, index)

	// We're planning on sweeping an HTLC that we know the preimage to,
	// which the remote party sent, so we'll construct the sender version of
	// the HTLC script tree (from their PoV, they're the sender).
	htlcScriptTree, err := input.SenderHTLCScriptTaproot(
		tweakedKeyRing.RemoteHtlcKey, tweakedKeyRing.LocalHtlcKey,
		tweakedKeyRing.RevocationKey, payHash, lntypes.Remote,
		input.NoneTapLeaf(),
	)
	if err != nil {
		return lfn.Err[tapscriptSweepDescs](err)
	}

	// Now that we have the script tree, we'll make the control block needed
	// to spend it, but taking the revoked path.
	ctrlBlock, err := htlcScriptTree.CtrlBlockForPath(
		input.ScriptPathSuccess,
	)
	if err != nil {
		return lfn.Err[tapscriptSweepDescs](err)
	}
	ctrlBlockBytes, err := ctrlBlock.ToBytes()
	if err != nil {
		return lfn.Err[tapscriptSweepDescs](err)
	}

	return lfn.Ok(tapscriptSweepDescs{
		firstLevel: tapscriptSweepDesc{
			relativeDelay:  lfn.Some(uint64(csvDelay)),
			ctrlBlockBytes: ctrlBlockBytes,
			scriptTree:     htlcScriptTree,
		},
	})
}

// localHtlcTimeoutSweepDesc creates a sweep desc for an HTLC output that is
// present on our local commitment transaction. These are second level HTLCs, so
// we'll need to perform two stages of sweeps.
func localHtlcTimeoutSweepDesc(req lnwallet.ResolutionReq,
	index input.HtlcIndex) lfn.Result[tapscriptSweepDescs] {

	const isIncoming = false

	payHash, err := req.PayHash.UnwrapOrErr(
		fmt.Errorf("no pay hash"),
	)
	if err != nil {
		return lfn.Err[tapscriptSweepDescs](err)
	}
	htlcExpiry, err := req.CltvDelay.UnwrapOrErr(
		fmt.Errorf("no htlc expiry"),
	)
	if err != nil {
		return lfn.Err[tapscriptSweepDescs](err)
	}

	// We're sweeping an HTLC output, which has a tweaked script key. To be
	// able to create the correct control block, we need to tweak the key
	// ring with the index of the HTLC.
	tweakedKeyRing := TweakedRevocationKeyRing(req.KeyRing, index)

	// We'll need to complete the control block to spend the second-level
	// HTLC, so first we'll make the script tree for the HTLC.
	htlcScriptTree, err := lnwallet.GenTaprootHtlcScript(
		isIncoming, lntypes.Local, htlcExpiry, payHash, tweakedKeyRing,
		lfn.None[txscript.TapLeaf](),
	)
	if err != nil {
		return lfn.Errf[tapscriptSweepDescs]("error creating "+
			"HTLC script: %w", err)
	}

	// Now that we have the script tree, we'll make the control block needed
	// to spend it, but taking the timeout path.
	ctrlBlock, err := htlcScriptTree.CtrlBlockForPath(
		input.ScriptPathTimeout,
	)
	if err != nil {
		return lfn.Err[tapscriptSweepDescs](err)
	}
	ctrlBlockBytes, err := ctrlBlock.ToBytes()
	if err != nil {
		return lfn.Err[tapscriptSweepDescs](err)
	}

	//  For the second level transaction, the witness looks like this:
	//
	//  <receiver sig> <sender sig> <timeout_script> <control_block>
	//
	//  We're the sender, so we'll need to insert their sig at the very
	//  front.
	sigIndex := lfn.Some(uint32(0))

	// As this is an HTLC on our local commitment transaction, we'll also
	// need to generate a sweep desc for second level HTLC.
	secondLevelScriptTree, err := input.TaprootSecondLevelScriptTree(
		tweakedKeyRing.RevocationKey, req.KeyRing.ToLocalKey,
		req.CommitCsvDelay, lfn.None[txscript.TapLeaf](),
	)
	if err != nil {
		return lfn.Errf[tapscriptSweepDescs]("error "+
			"creating second level htlc script: %w", err)
	}
	secondLevelCtrBlock, err := secondLevelScriptTree.CtrlBlockForPath(
		input.ScriptPathSuccess,
	)
	if err != nil {
		return lfn.Err[tapscriptSweepDescs](err)
	}
	secondLevelCtrlBlockBytes, err := secondLevelCtrBlock.ToBytes()
	if err != nil {
		return lfn.Err[tapscriptSweepDescs](err)
	}

	secondLevelDesc := tapscriptSweepDesc{
		scriptTree:     secondLevelScriptTree,
		relativeDelay:  lfn.Some(uint64(req.CommitCsvDelay)),
		ctrlBlockBytes: secondLevelCtrlBlockBytes,
	}

	return lfn.Ok(tapscriptSweepDescs{
		firstLevel: tapscriptSweepDesc{
			scriptTree:          htlcScriptTree,
			ctrlBlockBytes:      ctrlBlockBytes,
			relativeDelay:       lfn.Some(uint64(req.CsvDelay)),
			absoluteDelay:       lfn.Some(uint64(htlcExpiry)),
			auxSigInfo:          breachAuxSigInfo(req),
			secondLevelSigIndex: sigIndex,
		},
		secondLevel: lfn.Some(secondLevelDesc),
	})
}

// localHtlcSuccessSweepDesc creates a sweep desc for an HTLC output that is
// present on our local commitment transaction that we can sweep with a
// preimage. These sweeps take two stages, so we'll add that extra information.
func localHtlcSuccessSweepDesc(req lnwallet.ResolutionReq,
	index input.HtlcIndex) lfn.Result[tapscriptSweepDescs] {

	const isIncoming = true

	payHash, err := req.PayHash.UnwrapOrErr(
		fmt.Errorf("no pay hash"),
	)
	if err != nil {
		return lfn.Err[tapscriptSweepDescs](err)
	}
	htlcExpiry, err := req.CltvDelay.UnwrapOrErr(
		fmt.Errorf("no htlc expiry"),
	)
	if err != nil {
		return lfn.Err[tapscriptSweepDescs](err)
	}

	// We're sweeping an HTLC output, which has a tweaked script key. To be
	// able to create the correct control block, we need to tweak the key
	// ring with the index of the HTLC.
	tweakedKeyRing := TweakedRevocationKeyRing(req.KeyRing, index)

	// We'll need to complete the control block to spend the second-level
	// HTLC, so first we'll make the script tree for the HTLC.
	htlcScriptTree, err := lnwallet.GenTaprootHtlcScript(
		isIncoming, lntypes.Local, htlcExpiry, payHash, tweakedKeyRing,
		lfn.None[txscript.TapLeaf](),
	)
	if err != nil {
		return lfn.Errf[tapscriptSweepDescs]("error creating "+
			"HTLC script: %w", err)
	}

	// Now that we have the script tree, we'll make the control block needed
	// to spend it, but taking the success path.
	ctrlBlock, err := htlcScriptTree.CtrlBlockForPath(
		input.ScriptPathSuccess,
	)
	if err != nil {
		return lfn.Err[tapscriptSweepDescs](err)
	}
	ctrlBlockBytes, err := ctrlBlock.ToBytes()
	if err != nil {
		return lfn.Err[tapscriptSweepDescs](err)
	}

	//  For the second level transaction, the witness looks like this:
	//
	//  * <sender sig> <receiver sig> <preimage> <success_script>
	//    <control_block>
	//
	// In this case, we're the receiver. After we sign the witness will look
	// like this: <receiver sig> <witness script> <ctrlBlock>.
	//
	// So we'll need to insert the remote party's signature at the very
	// front.
	sigIndex := lfn.Some(uint32(0))

	// As this is an HTLC on our local commitment transaction, we'll also
	// need to generate a sweep desc for second level HTLC.
	secondLevelScriptTree, err := input.TaprootSecondLevelScriptTree(
		tweakedKeyRing.RevocationKey, req.KeyRing.ToLocalKey,
		req.CommitCsvDelay, lfn.None[txscript.TapLeaf](),
	)
	if err != nil {
		return lfn.Errf[tapscriptSweepDescs]("error "+
			"creating second level htlc script: %w", err)
	}
	secondLevelCtrBlock, err := secondLevelScriptTree.CtrlBlockForPath(
		input.ScriptPathSuccess,
	)
	if err != nil {
		return lfn.Err[tapscriptSweepDescs](err)
	}
	secondLevelCtrlBlockBytes, err := secondLevelCtrBlock.ToBytes()
	if err != nil {
		return lfn.Err[tapscriptSweepDescs](err)
	}

	secondLevelDesc := tapscriptSweepDesc{
		scriptTree:     secondLevelScriptTree,
		relativeDelay:  lfn.Some(uint64(req.CommitCsvDelay)),
		ctrlBlockBytes: secondLevelCtrlBlockBytes,
	}

	return lfn.Ok(tapscriptSweepDescs{
		firstLevel: tapscriptSweepDesc{
			scriptTree:          htlcScriptTree,
			ctrlBlockBytes:      ctrlBlockBytes,
			relativeDelay:       lfn.Some(uint64(req.CsvDelay)),
			auxSigInfo:          breachAuxSigInfo(req),
			secondLevelSigIndex: sigIndex,
		},
		secondLevel: lfn.Some(secondLevelDesc),
	})
}

// tweakHtlcScriptTree applies the HTLC index tweak to the script tree's
// internal key, returning a new HtlcScriptTree with the tweaked keys but
// the original leaves and tapscript structure preserved.
func tweakHtlcScriptTree(tree *input.HtlcScriptTree,
	index input.HtlcIndex) *input.HtlcScriptTree {

	tweakedTree := TweakHtlcTree(tree.ScriptTree, index)

	return &input.HtlcScriptTree{
		ScriptTree: input.ScriptTree{
			InternalKey:   tweakedTree.InternalKey,
			TaprootKey:    tweakedTree.TaprootKey,
			TapscriptTree: tree.TapscriptTree,
			TapscriptRoot: tree.TapscriptRoot,
		},
		SuccessTapLeaf: tree.SuccessTapLeaf,
		TimeoutTapLeaf: tree.TimeoutTapLeaf,
	}
}

// htlcOfferedRevokeSweepDesc creates a sweep descriptor for a revoked HTLC
// where htlc.Incoming=false in the remote's commitment log (meaning we're
// sending to them). We use the revocation key to keyspend immediately.
//
// IMPORTANT: Like all other HTLC sweep descriptors, we must use a TWEAKED
// keyring where the RevocationKey has the HTLC index tweak applied. This
// matches how the HTLC was created during commitment generation.
func htlcOfferedRevokeSweepDesc(originalKeyRing *lnwallet.CommitmentKeyRing,
	payHash []byte, htlcExpiry uint32,
	index input.HtlcIndex) lfn.Result[tapscriptSweepDescs] {

	type returnType = tapscriptSweepDescs

	// IMPORTANT: We must match the creation flow exactly:
	// 1. Create script tree with UNTWEAKED keyring
	// 2. Then apply HTLC index tweak to the tree's internal key
	htlcScriptTree, err := input.ReceiverHTLCScriptTaproot(
		htlcExpiry, originalKeyRing.LocalHtlcKey,
		originalKeyRing.RemoteHtlcKey, originalKeyRing.RevocationKey,
		payHash, lntypes.Remote, input.NoneTapLeaf(),
	)
	if err != nil {
		return lfn.Err[returnType](err)
	}

	// Apply the HTLC index tweak to the tree, matching how HTLCs are
	// created in commitment.go.
	tweakedHtlcTree := tweakHtlcScriptTree(htlcScriptTree, index)

	// For revoked HTLCs, we use keyspend (not scriptspend), so we don't
	// need a control block. The revocation key spend path allows immediate
	// sweep without CSV delays.
	return lfn.Ok(tapscriptSweepDescs{
		firstLevel: tapscriptSweepDesc{
			scriptTree: tweakedHtlcTree,
		},
	})
}

// htlcAcceptedRevokeSweepDesc creates a sweep descriptor for a revoked HTLC
// that was accepted by the remote party (incoming from their perspective). We
// use the revocation key to keyspend immediately.
//
// IMPORTANT: Like all other HTLC sweep descriptors, we must use a TWEAKED
// keyring where the RevocationKey has the HTLC index tweak applied. This
// matches how the HTLC was created during commitment generation.
func htlcAcceptedRevokeSweepDesc(originalKeyRing *lnwallet.CommitmentKeyRing,
	payHash []byte, index input.HtlcIndex) lfn.Result[tapscriptSweepDescs] {

	type returnType = tapscriptSweepDescs

	// IMPORTANT: We must match the creation flow exactly:
	// 1. Create script tree with UNTWEAKED keyring
	// 2. Then apply HTLC index tweak to the tree's internal key
	htlcScriptTree, err := input.SenderHTLCScriptTaproot(
		originalKeyRing.RemoteHtlcKey, originalKeyRing.LocalHtlcKey,
		originalKeyRing.RevocationKey, payHash, lntypes.Remote,
		input.NoneTapLeaf(),
	)
	if err != nil {
		return lfn.Err[returnType](err)
	}

	// Apply the HTLC index tweak to the tree, matching how HTLCs are
	// created in commitment.go.
	tweakedHtlcTree := tweakHtlcScriptTree(htlcScriptTree, index)

	// For revoked HTLCs, we use keyspend (not scriptspend), so we don't
	// need a control block. The revocation key spend path allows immediate
	// sweep without CSV delays.
	return lfn.Ok(tapscriptSweepDescs{
		firstLevel: tapscriptSweepDesc{
			scriptTree: tweakedHtlcTree,
		},
	})
}

// htlcSecondLevelRevokeSweepDesc creates a sweep descriptor for a revoked
// second-level HTLC transaction. The revocation key is the internal key of
// the second-level script tree, so we sweep via keyspend (no control block
// needed), matching the LND-side TaprootHtlcSpendRevoke witness generation.
//
// IMPORTANT: Like all other HTLC sweep descriptors, we must use a TWEAKED
// keyring where the RevocationKey has the HTLC index tweak applied. This
// matches how the HTLC was created during commitment generation.
func htlcSecondLevelRevokeSweepDesc(
	originalKeyRing *lnwallet.CommitmentKeyRing, csvDelay uint32,
	index input.HtlcIndex) lfn.Result[tapscriptSweepDescs] {

	type returnType = tapscriptSweepDescs

	// IMPORTANT: We must match the creation flow exactly:
	// 1. Create script tree with UNTWEAKED keyring and NO aux leaf
	// 2. Then apply HTLC index tweak to the tree's internal key
	//
	// The aux leaf is intentionally omitted here. During commitment
	// generation, the ASSET-level script key is derived from the tree
	// WITHOUT the aux leaf (createSecondLevelHtlcAllocations passes
	// None). The aux leaf only affects the BTC-level on-chain output,
	// not the asset-level script key derivation.
	secondLevelScriptTree, err := input.TaprootSecondLevelScriptTree(
		originalKeyRing.RevocationKey, originalKeyRing.ToLocalKey,
		csvDelay, lfn.None[txscript.TapLeaf](),
	)
	if err != nil {
		return lfn.Err[returnType](err)
	}

	// Now apply the HTLC index tweak to the tree, matching how HTLCs
	// are created in commitment.go.
	tweakedTree := TweakHtlcTree(secondLevelScriptTree.ScriptTree, index)

	// Create a new SecondLevelScriptTree with the tweaked keys.
	tweakedScriptTree := &input.SecondLevelScriptTree{
		ScriptTree: input.ScriptTree{
			InternalKey:   tweakedTree.InternalKey,
			TaprootKey:    tweakedTree.TaprootKey,
			TapscriptTree: secondLevelScriptTree.TapscriptTree,
			TapscriptRoot: secondLevelScriptTree.TapscriptRoot,
		},
	}

	// For second-level revocations, we use keyspend (the internal key
	// is the revocation key), so no control block is needed.
	return lfn.Ok(tapscriptSweepDescs{
		firstLevel: tapscriptSweepDesc{
			scriptTree: tweakedScriptTree,
		},
	})
}

// secondLevelHtlcOutputSweepDesc creates a sweep descriptor for the
// non-breach sweep of a second-level HTLC tx output (post-CSV). The
// second-level output is a taproot script-path spend over the second-level
// script tree using the success/timeout path (which the local party
// signs). The auxLeaf parameter must be the same aux leaf the channel
// peer baked into the pre-signed 2nd-level tx output at commitment
// construction time; without it the control block's merkle path won't
// reproduce the on-chain taproot output key and the sweep proof will
// fail to verify against the on-chain pkScript.
func secondLevelHtlcOutputSweepDesc(keyRing *lnwallet.CommitmentKeyRing,
	csvDelay uint32, auxLeaf lfn.Option[txscript.TapLeaf],
	htlcIndex lfn.Option[input.HtlcIndex],
	assetLevel bool) lfn.Result[tapscriptSweepDescs] {

	type returnType = tapscriptSweepDescs

	// For BTC-level (breach justice tx witness), the script tree
	// includes the asset commitment aux leaf as a sibling.
	// For ASSET-level (non-breach 2nd-level OUTPUT sweep proof
	// verification), the asset commitment was constructed with
	// auxLeaf=None (see createSecondLevelHtlcAllocations), so the
	// asset-level tree only contains the CSV leaf: no aux leaf
	// sibling.
	scriptTreeAuxLeaf := auxLeaf
	if assetLevel {
		scriptTreeAuxLeaf = lfn.None[txscript.TapLeaf]()
	}

	secondLevelScriptTree, err := input.TaprootSecondLevelScriptTree(
		keyRing.RevocationKey, keyRing.ToLocalKey, csvDelay,
		scriptTreeAuxLeaf,
	)
	if err != nil {
		return lfn.Errf[returnType]("error creating second level "+
			"htlc script: %w", err)
	}

	// For ASSET-level use, the internal key is tweaked with the HTLC
	// index: this mirrors createSecondLevelHtlcAllocations which
	// applies TweakHtlcTree to the asset-level script tree to ensure
	// uniqueness across HTLCs with the same payment hash and timeout.
	// The asset's ScriptKey on the 2nd-level output is therefore
	// tweakedTree.TaprootKey, and the asset-level proof verifier
	// compares the witness's control-block-derived key against that.
	if assetLevel {
		idx, idxErr := htlcIndex.UnwrapOrErr(
			fmt.Errorf("htlc index required for asset-level " +
				"2nd-level output sweep desc"),
		)
		if idxErr != nil {
			return lfn.Err[returnType](idxErr)
		}
		tweakedInternal := TweakPubKeyWithIndex(
			secondLevelScriptTree.InternalKey, idx,
		)
		tweakedTaprootKey := txscript.ComputeTaprootOutputKey(
			tweakedInternal, secondLevelScriptTree.TapscriptRoot,
		)
		secondLevelScriptTree.InternalKey = tweakedInternal
		secondLevelScriptTree.TaprootKey = tweakedTaprootKey
		secondLevelScriptTree.ScriptTree.InternalKey = tweakedInternal
		secondLevelScriptTree.ScriptTree.TaprootKey = tweakedTaprootKey
	}

	ctrlBlock, err := secondLevelScriptTree.CtrlBlockForPath(
		input.ScriptPathSuccess,
	)
	if err != nil {
		return lfn.Err[returnType](err)
	}
	ctrlBlockBytes, err := ctrlBlock.ToBytes()
	if err != nil {
		return lfn.Err[returnType](err)
	}

	return lfn.Ok(tapscriptSweepDescs{
		firstLevel: tapscriptSweepDesc{
			scriptTree:     secondLevelScriptTree,
			relativeDelay:  lfn.Some(uint64(csvDelay)),
			ctrlBlockBytes: ctrlBlockBytes,
		},
	})
}

// assetOutputToVPacket converts an asset outputs to the corresponding vPackets
// that can be used to complete the proof needed to import a commitment
// transaction.  This new vPacket is added to the specified map.
func assetOutputToVPacket(fundingInputProofs map[asset.ID]*proof.Proof,
	vPktsByAssetID map[asset.ID]*tappsbt.VPacket,
	assetOutput *cmsg.AssetOutput, chainParams *address.ChainParams,
	commitTx *wire.MsgTx, courierAddr *url.URL) error {

	// Make a vPacket with the input set from the funding input proof for
	// this asset ID.
	var err error
	assetID := assetOutput.AssetID.Val
	vPkt, ok := vPktsByAssetID[assetID]
	if !ok {
		fundingInputProof, ok := fundingInputProofs[assetID]
		if !ok {
			return fmt.Errorf("funding input proof not found for "+
				"asset ID: %v", assetOutput.AssetID)
		}
		vPkt, err = tappsbt.FromProofs(
			[]*proof.Proof{fundingInputProof}, chainParams,
			tappsbt.V1,
		)
		if err != nil {
			return fmt.Errorf("unable to create "+
				"vPacket: %v", err)
		}

		vPktsByAssetID[assetID] = vPkt
	}

	// With the input set, we'll now add the extra information for the
	// output to the packet to complete it.
	assetProof := assetOutput.Proof.Val
	inclusionProof := assetProof.InclusionProof

	scriptKey := asset.NewScriptKey(assetProof.Asset.ScriptKey.PubKey)
	scriptKey.TweakedScriptKey = &asset.TweakedScriptKey{
		RawKey: keychain.KeyDescriptor{
			PubKey: assetProof.Asset.ScriptKey.PubKey,
		},
	}

	vOut := &tappsbt.VOutput{
		Amount:       assetProof.Asset.Amount,
		AssetVersion: assetProof.Asset.Version,
		Type: func() tappsbt.VOutputType {
			if assetProof.Asset.SplitCommitmentRoot == nil {
				return tappsbt.TypeSimple
			}
			return tappsbt.TypeSplitRoot
		}(),
		Interactive:             true,
		AnchorOutputIndex:       inclusionProof.OutputIndex,
		AnchorOutputInternalKey: inclusionProof.InternalKey,
		//nolint:lll
		AnchorOutputTapscriptSibling: inclusionProof.CommitmentProof.TapSiblingPreimage,
		ScriptKey:                    scriptKey,
		ProofSuffix:                  &assetProof,
	}

	// Replace the transaction stored in the proof with the real
	// commitment tx, and set PrevOut to the funding outpoint (the
	// input the commitment tx spends). The virtual proof from the
	// commitment blob has placeholder values for these fields.
	vOut.ProofSuffix.AnchorTx = *commitTx
	if len(commitTx.TxIn) > 0 {
		vOut.ProofSuffix.PrevOut = commitTx.TxIn[0].PreviousOutPoint
	}

	// Finally, we'll set the delivery address to the default courier, so
	// we publish the proof in the specified Universe.
	vOut.ProofDeliveryAddress = courierAddr

	vPkt.Outputs = append(vPkt.Outputs, vOut)
	vPktsByAssetID[assetID] = vPkt

	return nil
}

// reanchorAssetOutputs updates each asset output proof so that it references
// the actual commitment transaction output. Proofs are initially built using
// a synthetic commitment template. Once the real commitment transaction is
// known, we rewrite the proof's anchor transaction and output indexes.
func reanchorAssetOutputs(ctx context.Context,
	chainBridge tapnode.ChainBridge, commitTx wire.MsgTx,
	commitTxBlockHeight uint32, outputs []*cmsg.AssetOutput) error {

	if len(outputs) == 0 {
		return nil
	}

	// Only fetch block data if any proof is missing it.
	proofBlockParams, err := proofParamsForCommitTx(
		ctx, chainBridge, commitTxBlockHeight, commitTx,
	)
	if err != nil {
		return fmt.Errorf("constructing proof block params: %w", err)
	}

	for _, output := range outputs {
		p := &output.Proof.Val

		// Derive the Taproot output script for this proof so we can
		// locate the correct output index in the real commitment
		// transaction.
		pkScript, tapKey, err := p.TaprootOutputScript()
		if err != nil {
			return err
		}

		var idx = -1
		for outIdx, txOut := range commitTx.TxOut {
			if bytes.Equal(txOut.PkScript, pkScript) {
				idx = outIdx
				break
			}
		}

		if idx < 0 {
			return fmt.Errorf("no matching commit output found "+
				"for asset %x (tap_key=%x)", output.AssetID.Val,
				schnorr.SerializePubKey(tapKey))
		}

		err = p.UpdateTransitionProof(&proofBlockParams)
		if err != nil {
			return fmt.Errorf("failed to populate proof block: %w",
				err)
		}

		// Ensure the anchor transaction actually spends the previous
		// asset outpoint. Return an error if the stored PrevOut doesn't
		// match any input.
		if len(commitTx.TxIn) == 0 {
			return fmt.Errorf("commit tx %v has no inputs",
				commitTx.TxHash())
		}
		prevMatches := false
		for _, txIn := range commitTx.TxIn {
			if txIn.PreviousOutPoint == p.PrevOut {
				prevMatches = true
				break
			}
		}
		if !prevMatches {
			return fmt.Errorf("commit tx does not spend PrevOut "+
				"(txid=%s, prev_out=%s)",
				commitTx.TxHash().String(), p.PrevOut.String())
		}

		p.AnchorTx = commitTx
		p.InclusionProof.OutputIndex = uint32(idx)
	}

	return nil
}

// commitOutputAllocations builds NoAssets allocations for the actual pure-BTC
// outputs of the real commitment transaction. This lets force-close exclusion
// proofs match the transaction that is on chain instead of assuming the first
// two outputs are always anchors. Next to the balance and anchor outputs, this
// also covers plain BTC-only HTLC outputs, whose descriptors are stashed by
// the aux leaf store when lnd fetches the leaves of the commitment.
func commitOutputAllocations(req lnwallet.ResolutionReq,
	vPackets []*tappsbt.VPacket,
	stash *CommitHtlcStash) lfn.Result[[]*tapsend.Allocation] {

	if req.CommitTx == nil {
		return lfn.Err[[]*tapsend.Allocation](
			fmt.Errorf("commit tx not set"),
		)
	}

	assetOutputs := make(map[uint32]struct{})
	for _, vPkt := range vPackets {
		for _, vOut := range vPkt.Outputs {
			assetOutputs[vOut.AnchorOutputIndex] = struct{}{}
		}
	}

	// findOutputIndex locates an output with the given pkScript that has
	// not been matched yet. Two plain HTLCs with the same payment hash
	// and timeout in the same direction (e.g. MPP shards) produce
	// identical outputs on the commitment, so each match is claimed to
	// make the next identical descriptor match the next output.
	claimed := make(map[uint32]struct{})
	findOutputIndex := func(pkScript []byte) (uint32, bool) {
		for idx, txOut := range req.CommitTx.TxOut {
			if _, ok := claimed[uint32(idx)]; ok {
				continue
			}
			if bytes.Equal(txOut.PkScript, pkScript) {
				claimed[uint32(idx)] = struct{}{}

				return uint32(idx), true
			}
		}

		return 0, false
	}

	newNoAssetAlloc := func(desc input.ScriptDescriptor) (
		*tapsend.Allocation, error) {

		sibling, scriptTree, err := LeavesFromTapscriptScriptTree(desc)
		if err != nil {
			return nil, err
		}

		pkScript, err := txscript.PayToTaprootScript(
			scriptTree.TaprootKey,
		)
		if err != nil {
			return nil, err
		}

		outputIndex, ok := findOutputIndex(pkScript)
		if !ok {
			return nil, nil
		}
		if _, hasAssets := assetOutputs[outputIndex]; hasAssets {
			return nil, nil
		}

		return &tapsend.Allocation{
			Type:        tapsend.AllocationTypeNoAssets,
			OutputIndex: outputIndex,
			BtcAmount: btcutil.Amount(
				req.CommitTx.TxOut[outputIndex].Value,
			),
			InternalKey:    scriptTree.InternalKey,
			NonAssetLeaves: sibling,
			SortTaprootKeyBytes: schnorr.SerializePubKey(
				scriptTree.TaprootKey,
			),
		}, nil
	}

	toLocalTree, err := input.NewLocalCommitScriptTree(
		req.CsvDelay, req.KeyRing.ToLocalKey, req.KeyRing.RevocationKey,
		input.NoneTapLeaf(),
	)
	if err != nil {
		return lfn.Err[[]*tapsend.Allocation](err)
	}

	toRemoteTree, err := input.NewRemoteCommitScriptTree(
		req.KeyRing.ToRemoteKey, input.NoneTapLeaf(),
	)
	if err != nil {
		return lfn.Err[[]*tapsend.Allocation](err)
	}

	localAnchorTree, err := input.NewAnchorScriptTree(
		req.KeyRing.ToLocalKey,
	)
	if err != nil {
		return lfn.Err[[]*tapsend.Allocation](err)
	}

	remoteAnchorTree, err := input.NewAnchorScriptTree(
		req.KeyRing.ToRemoteKey,
	)
	if err != nil {
		return lfn.Err[[]*tapsend.Allocation](err)
	}

	descriptors := []input.ScriptDescriptor{
		toLocalTree, toRemoteTree, localAnchorTree, remoteAnchorTree,
	}

	// Plain BTC-only HTLCs carry no assets, so they are not part of our
	// commitment blob and would otherwise be left without an exclusion
	// proof. Their descriptors are stashed by the aux leaf store when lnd
	// fetches the leaves of the commitment, which always happens before
	// it asks us to resolve an output of the commitment.
	whoseCommit, htlcs, ok := stash.Fetch(req.CommitTx.TxHash())
	if !ok {
		log.Warnf("No HTLC set stashed for commit_txid=%v, plain "+
			"HTLC outputs won't get exclusion proofs",
			req.CommitTx.TxHash())
	} else {
		for _, htlc := range htlcs {
			htlcScript, err := lnwallet.GenTaprootHtlcScript(
				htlc.Incoming, whoseCommit, htlc.Timeout,
				htlc.RHash, req.KeyRing,
				lfn.None[txscript.TapLeaf](),
			)
			if err != nil {
				return lfn.Err[[]*tapsend.Allocation](err)
			}

			descriptors = append(descriptors, htlcScript)
		}
	}

	allocations := make([]*tapsend.Allocation, 0, len(descriptors))
	for _, desc := range descriptors {
		alloc, err := newNoAssetAlloc(desc)
		if err != nil {
			return lfn.Err[[]*tapsend.Allocation](err)
		}
		if alloc != nil {
			allocations = append(allocations, alloc)
		}
	}

	return lfn.Ok(allocations)
}

// remoteCommitScriptKey creates the script key for the remote commitment
// output.
func remoteCommitScriptKey(
	remoteKey *btcec.PublicKey) lfn.Result[asset.ScriptKey] {

	remoteScriptTree, err := input.NewRemoteCommitScriptTree(
		remoteKey, input.NoneTapLeaf(),
	)
	if err != nil {
		return lfn.Err[asset.ScriptKey](err)
	}

	outputKey := asset.NewScriptKey(remoteScriptTree.TaprootKey).PubKey

	return lfn.Ok(asset.ScriptKey{
		PubKey: outputKey,
		TweakedScriptKey: &asset.TweakedScriptKey{
			RawKey: keychain.KeyDescriptor{
				PubKey: remoteScriptTree.InternalKey,
			},
			Tweak: remoteScriptTree.TapscriptRoot,
		},
	})
}

// localCommitScriptKey creates the script key for the local commitment output.
func localCommitScriptKey(localKey, revokeKey *btcec.PublicKey,
	csvDelay uint32) lfn.Result[asset.ScriptKey] {

	localScriptTree, err := input.NewLocalCommitScriptTree(
		csvDelay, localKey, revokeKey, input.NoneTapLeaf(),
	)
	if err != nil {
		return lfn.Err[asset.ScriptKey](err)
	}

	outputKey := asset.NewScriptKey(localScriptTree.TaprootKey).PubKey

	return lfn.Ok(asset.ScriptKey{
		PubKey: outputKey,
		TweakedScriptKey: &asset.TweakedScriptKey{
			RawKey: keychain.KeyDescriptor{
				PubKey: localScriptTree.InternalKey,
			},
			Tweak: localScriptTree.TapscriptRoot,
		},
	})
}

// deriveCommitKeys derives the script keys for the local and remote party.
func deriveCommitKeys(req lnwallet.ResolutionReq) (*asset.ScriptKey,
	*asset.ScriptKey, error) {

	// This might be a breach case we need to handle. In this case, our
	// output is the remote output and their output is local here.
	// Therefore, we'll try to use the BreachCsvDelay if present,
	// otherwise, we'll stick with the main one specified.
	toLocalCsvDelay := req.BreachCsvDelay.UnwrapOr(req.CsvDelay)
	localScriptTree, err := localCommitScriptKey(
		req.KeyRing.ToLocalKey, req.KeyRing.RevocationKey,
		toLocalCsvDelay,
	).Unpack()
	if err != nil {
		return nil, nil, fmt.Errorf("unable to create local "+
			"script key: %w", err)
	}

	remoteScriptTree, err := remoteCommitScriptKey(
		req.KeyRing.ToRemoteKey,
	).Unpack()
	if err != nil {
		return nil, nil, fmt.Errorf("unable to create remote "+
			"script key: %w", err)
	}

	return &localScriptTree, &remoteScriptTree, nil
}

// importCommitScriptKeys imports the script keys for the commitment outputs
// into the local addr book.
func (a *AuxSweeper) importCommitScriptKeys(req lnwallet.ResolutionReq) error {
	// Generate the local and remote script key, so we can properly import
	// into the addr book, like we did above.
	localCommitScriptKey, remoteCommitScriptKey, err := deriveCommitKeys(
		req,
	)
	if err != nil {
		return fmt.Errorf("unable to derive script keys: %w", err)
	}

	// Depending on the close type, we'll import one or both of the script
	// keys generated above.
	keysToImport := make([]asset.ScriptKey, 0, 2)
	switch {
	case req.CloseType == lnwallet.Breach:
		keysToImport = append(keysToImport, *localCommitScriptKey)
		keysToImport = append(keysToImport, *remoteCommitScriptKey)

	case req.CloseType == lnwallet.LocalForceClose:
		keysToImport = append(keysToImport, *localCommitScriptKey)

	case req.CloseType == lnwallet.RemoteForceClose:
		keysToImport = append(keysToImport, *remoteCommitScriptKey)

	default:
		return fmt.Errorf("unknown close type: %v", req.CloseType)
	}

	log.Debugf("Importing script_keys=%v", limitSpewer.Sdump(keysToImport))

	ctxb := context.Background()
	for _, key := range keysToImport {
		err := a.cfg.AddrBook.InsertScriptKey(
			ctxb, key, asset.ScriptKeyScriptPathChannel,
		)
		if err != nil {
			return fmt.Errorf("unable to insert script "+
				"key: %w", err)
		}
	}

	return nil
}

// importOutputScriptKey imports the output script key that this scriptDesc can
// spend into the local addr book.
func (a *AuxSweeper) importOutputScriptKeys(desc tapscriptSweepDescs) error {
	ctxb := context.Background()

	importScriptKey := func(desc tapscriptSweepDesc) error {
		scriptTree := desc.scriptTree.Tree()

		outputKey := asset.NewScriptKey(scriptTree.TaprootKey).PubKey
		scriptKey := asset.ScriptKey{
			PubKey: outputKey,
			TweakedScriptKey: &asset.TweakedScriptKey{
				RawKey: keychain.KeyDescriptor{
					PubKey: scriptTree.InternalKey,
				},
				Tweak: scriptTree.TapscriptRoot,
			},
		}

		log.Debugf("Importing script_keys=%v",
			limitSpewer.Sdump(scriptKey))

		return a.cfg.AddrBook.InsertScriptKey(
			ctxb, scriptKey, asset.ScriptKeyScriptPathChannel,
		)
	}

	if err := importScriptKey(desc.firstLevel); err != nil {
		return err
	}

	return lfn.MapOptionZ(
		desc.secondLevel,
		func(secondary tapscriptSweepDesc) error {
			return importScriptKey(secondary)
		},
	)
}

// fetchInputProofFiles fetches and validates the proof file for every input
// spent by an output proof. The first returned file is the output asset's
// direct lineage; the remaining files prove the merge's additional inputs.
func fetchInputProofFiles(ctx context.Context, outputProof *proof.Proof,
	courierAddr *url.URL,
	proofDispatch proof.CourierDispatch) ([]proof.File, error) {

	if outputProof == nil {
		return nil, fmt.Errorf("output proof is nil")
	}
	if len(outputProof.AdditionalInputs) != 0 {
		return nil, fmt.Errorf("output proof carries additional inputs")
	}

	prevWitnesses := outputProof.Asset.Witnesses()
	if len(prevWitnesses) == 0 {
		return nil, fmt.Errorf("asset missing previous witnesses")
	}
	if len(prevWitnesses) > maxFundingInputProofs {
		return nil, fmt.Errorf(
			"too many funding input witnesses, got %d, max is %d",
			len(prevWitnesses), maxFundingInputProofs,
		)
	}

	type inputProofRequest struct {
		prevID    asset.PrevID
		recipient proof.Recipient
		locator   proof.Locator
	}

	requests := make([]inputProofRequest, len(prevWitnesses))
	seenInputs := make(map[asset.PrevID]struct{}, len(prevWitnesses))
	for idx := range prevWitnesses {
		proofPrevID := prevWitnesses[idx].PrevID
		if proofPrevID == nil {
			return nil, fmt.Errorf(
				"funding input witness %d has no "+
					"previous ID", idx,
			)
		}
		if _, ok := seenInputs[*proofPrevID]; ok {
			return nil, fmt.Errorf("duplicate funding input %v",
				*proofPrevID)
		}
		seenInputs[*proofPrevID] = struct{}{}

		if idx == 0 && outputProof.PrevOut != proofPrevID.OutPoint {
			return nil, fmt.Errorf(
				"output proof previous outpoint %v does "+
					"not match primary input %v",
				outputProof.PrevOut,
				proofPrevID.OutPoint,
			)
		}
		spendsInput := proof.TxSpendsPrevOut(
			&outputProof.AnchorTx, &proofPrevID.OutPoint,
		)
		if !spendsInput {
			return nil, fmt.Errorf(
				"funding transaction does not spend input %v",
				*proofPrevID,
			)
		}

		scriptKey, err := proofPrevID.ScriptKey.ToPubKey()
		if err != nil {
			return nil, fmt.Errorf(
				"unable to convert input %d script key "+
					"to pubkey: %w",
				idx, err,
			)
		}

		inputProofLocator := proof.Locator{
			AssetID:   &proofPrevID.ID,
			ScriptKey: *scriptKey,
			OutPoint:  &proofPrevID.OutPoint,
		}
		if outputProof.Asset.GroupKey != nil {
			groupKey := outputProof.Asset.GroupKey.GroupPubKey
			inputProofLocator.GroupKey = &groupKey
		}

		requests[idx] = inputProofRequest{
			prevID: *proofPrevID,
			recipient: proof.Recipient{
				ScriptKey: scriptKey,
				AssetID:   proofPrevID.ID,

				// PrevID has no amount. This field is only for
				// logging, so use the output amount.
				Amount: outputProof.Asset.Amount,
			},
			locator: inputProofLocator,
		}
	}

	proofFetcher, err := proofDispatch.NewCourier(ctx, courierAddr, true)
	if err != nil {
		return nil, fmt.Errorf(
			"unable to create proof courier: %w", err,
		)
	}
	defer func() {
		_ = proofFetcher.Close()
	}()

	inputProofFiles := make([]proof.File, len(requests))
	for idx := range requests {
		request := &requests[idx]
		log.Infof(
			"Fetching funding input proof %d of %d, locator=%v",
			idx+1, len(requests),
			limitSpewer.Sdump(request.locator),
		)

		inputProof, err := proofFetcher.ReceiveProof(
			ctx, request.recipient, request.locator,
		)
		if err != nil {
			return nil, fmt.Errorf(
				"unable to fetch input proof %d (%v): %w", idx,
				request.prevID, err,
			)
		}

		err = inputProofFiles[idx].Decode(
			bytes.NewReader(inputProof.Blob),
		)
		if err != nil {
			return nil, fmt.Errorf(
				"unable to decode input proof %d (%v): %w", idx,
				request.prevID, err,
			)
		}

		lastProof, err := inputProofFiles[idx].LastProof()
		if err != nil {
			return nil, fmt.Errorf(
				"unable to read input proof %d (%v): %w", idx,
				request.prevID, err,
			)
		}
		actualPrevID := asset.PrevID{
			OutPoint: lastProof.OutPoint(),
			ID:       lastProof.Asset.ID(),
			ScriptKey: asset.ToSerialized(
				lastProof.Asset.ScriptKey.PubKey,
			),
		}
		if actualPrevID != request.prevID {
			return nil, fmt.Errorf(
				"input proof mismatch: expected %v, got %v",
				request.prevID, actualPrevID,
			)
		}

		expectedGroup := outputProof.Asset.GroupKey
		actualGroup := lastProof.Asset.GroupKey
		switch {
		case expectedGroup == nil && actualGroup != nil:
			return nil, fmt.Errorf("input proof group mismatch: " +
				"expected ungrouped asset")

		case expectedGroup != nil && actualGroup == nil:
			return nil, fmt.Errorf("input proof group mismatch: " +
				"expected grouped asset")

		case expectedGroup != nil && !expectedGroup.GroupPubKey.IsEqual(
			&actualGroup.GroupPubKey,
		):

			return nil, fmt.Errorf("input proof group mismatch: " +
				"unexpected group key")
		}
	}

	return inputProofFiles, nil
}

// importVerifiedFundingProofs retains the verified input histories and the
// completed funding output proofs in the local archive. The primary history is
// the completed file's prefix and merged histories are nested additional
// inputs. They must not be imported as independent archive entries because the
// multi-archiver would materialize the peer's pre-funding states as local
// assets.
func importVerifiedFundingProofs(ctx context.Context,
	outputProofs []*proof.Proof, inputProofFiles [][]proof.File,
	fundingParams proof.BaseProofParams,
	registrar ReceiveAnchoringRegistrar) error {

	if registrar == nil {
		return fmt.Errorf("anchoring registrar is missing")
	}
	if len(outputProofs) == 0 {
		return fmt.Errorf("funding output proofs are missing")
	}
	if len(inputProofFiles) != len(outputProofs) {
		return fmt.Errorf("funding input proof set count mismatch: "+
			"expected %d, got %d", len(outputProofs),
			len(inputProofFiles))
	}

	annotatedProofs := make([]*proof.AnnotatedProof, 0, len(outputProofs))
	for outputIdx, outputProof := range outputProofs {
		if outputProof == nil {
			return fmt.Errorf("funding output proof %d is nil",
				outputIdx)
		}
		if outputProof.Asset.ScriptKey.PubKey == nil {
			return fmt.Errorf("funding output proof %d has no "+
				"script key", outputIdx)
		}

		inputFiles := inputProofFiles[outputIdx]
		if len(inputFiles) == 0 {
			return fmt.Errorf("funding output %d has no input "+
				"proofs", outputIdx)
		}

		// Complete a copy of the peer-supplied suffix with the
		// confirmed block data. The original channel state remains
		// unchanged.
		completedProof := *outputProof
		if err := completedProof.UpdateTransitionProof(
			&fundingParams,
		); err != nil {
			return fmt.Errorf("unable to complete funding output "+
				"proof %d: %w", outputIdx, err)
		}

		// The first input is the direct proof-file lineage. The
		// remaining histories are embedded as additional inputs for VM
		// validation.
		completedProof.AdditionalInputs = slices.Clone(inputFiles[1:])
		proofBytes, err := completedProof.Bytes()
		if err != nil {
			return fmt.Errorf("unable to encode funding output "+
				"proof %d: %w", outputIdx, err)
		}
		if len(proofBytes) > proof.FileMaxProofSizeBytes {
			return fmt.Errorf("funding output proof %d is too "+
				"large: %d bytes, max is %d", outputIdx,
				len(proofBytes), proof.FileMaxProofSizeBytes)
		}

		completedFile := inputFiles[0]
		if err := completedFile.AppendProofRaw(proofBytes); err != nil {
			return fmt.Errorf("unable to append funding output "+
				"proof %d: %w", outputIdx, err)
		}

		var completedProofBuf bytes.Buffer
		if err := completedFile.Encode(&completedProofBuf); err != nil {
			return fmt.Errorf("unable to encode completed funding "+
				"proof %d: %w", outputIdx, err)
		}

		assetID := completedProof.Asset.ID()
		outPoint := completedProof.OutPoint()
		scriptKey := completedProof.Asset.ScriptKey.PubKey
		annotatedProofs = append(
			annotatedProofs, &proof.AnnotatedProof{
				Locator: proof.Locator{
					AssetID:   &assetID,
					ScriptKey: *scriptKey,
					OutPoint:  &outPoint,
				},
				Blob: completedProofBuf.Bytes(),
			},
		)
	}

	for _, annotated := range annotatedProofs {
		if err := registrar.StakeReceive(ctx, annotated); err != nil {
			return err
		}
	}

	return nil
}

// importOutputProofs imports the output proofs into the pending asset funding
// into our local database. This preps us to be able to detect force closes.
func importOutputProofs(ctx context.Context, scid lnwire.ShortChannelID,
	outputProofs []*proof.Proof, courierAddr *url.URL,
	proofDispatch proof.CourierDispatch, chainBridge tapnode.ChainBridge,
	proofArchive proof.Archiver,
	registrar ReceiveAnchoringRegistrar) error {

	// TODO(roasbeef): should be part of post confirmation funding validate
	// (chanvalidate)
	if len(outputProofs) == 0 {
		return fmt.Errorf("funding output proofs are missing")
	}

	seenInputs := make(map[asset.PrevID]struct{})
	totalInputs := 0
	for outputIdx, outputProof := range outputProofs {
		if outputProof == nil {
			return fmt.Errorf(
				"funding output proof %d is nil", outputIdx,
			)
		}
		if outputProof.Asset.ScriptKey.PubKey == nil {
			return fmt.Errorf(
				"funding output proof %d has no "+
					"script key", outputIdx,
			)
		}

		witnesses := outputProof.Asset.Witnesses()
		if len(witnesses) > maxFundingInputProofs-totalInputs {
			return fmt.Errorf("too many funding inputs, max is %d",
				maxFundingInputProofs)
		}
		totalInputs += len(witnesses)

		for _, witness := range witnesses {
			if witness.PrevID == nil {
				continue
			}
			if _, ok := seenInputs[*witness.PrevID]; ok {
				return fmt.Errorf(
					"funding output proof %d reuses "+
						"input %v",
					outputIdx, *witness.PrevID,
				)
			}
			seenInputs[*witness.PrevID] = struct{}{}
		}
	}
	log.Infof("Importing %v proofs for ChannelPoint(%v)",
		len(outputProofs), outputProofs[0].OutPoint())

	// Fetch and import the proof for each funding output.
	for _, proofToImport := range outputProofs {
		// Check if the proof is already imported to avoid redundant
		// work.
		fundingLocator := proof.Locator{
			AssetID:   fn.Ptr(proofToImport.Asset.ID()),
			ScriptKey: *proofToImport.Asset.ScriptKey.PubKey,
			OutPoint:  fn.Ptr(proofToImport.OutPoint()),
		}
		proofExists, err := proofArchive.HasProof(ctx, fundingLocator)
		if err != nil {
			return fmt.Errorf("unable to check if proof "+
				"exists: %w", err)
		}
		if proofExists {
			log.Infof("Proof already imported for %v, skipping",
				limitSpewer.Sdump(fundingLocator))
			continue
		}

		// Fetch the confirmed funding transaction before any input
		// histories are combined with the output proof.
		fundingParams, err := proofParamsForShortChanID(
			ctx, chainBridge, scid,
		)
		if err != nil {
			return fmt.Errorf("unable to fetch funding proof "+
				"parameters: %w", err)
		}

		// Bind the input checks below to the transaction that actually
		// confirmed. Keep the stored channel proof unchanged because
		// the completed proof is assembled from a local copy.
		confirmedProof := *proofToImport
		err = confirmedProof.UpdateTransitionProof(&fundingParams)
		if err != nil {
			return fmt.Errorf("unable to update funding proof: "+
				"%w", err)
		}

		inputProofFiles, err := fetchInputProofFiles(
			ctx, &confirmedProof, courierAddr, proofDispatch,
		)
		if err != nil {
			return fmt.Errorf(
				"unable to fetch funding input proofs: %w", err,
			)
		}

		log.Infof("All %d input proofs fetched, importing locator=%v",
			len(inputProofFiles), limitSpewer.Sdump(fundingLocator))

		err = importVerifiedFundingProofs(
			ctx, []*proof.Proof{&confirmedProof},
			[][]proof.File{inputProofFiles}, fundingParams,
			registrar,
		)
		if err != nil {
			return err
		}
	}

	return nil
}

// materializeAssetOutputs ensures that each of the given commitment outputs
// exists as an asset in the local database. The (re-anchored) transition
// proof of each output is appended to its input proof file, which is already
// present in the local archive, and the result is imported through the multi
// archiver, which creates the asset row as a side effect. The import is
// idempotent, so it is safe to call this for outputs that have already been
// materialized through another path.
//
// Recovery invariant. A crash between the archive import and the anchoring
// registration is recovered by LND replaying the force-close resolution on
// restart, which re-invokes this materialization. Both ImportProofs
// (idempotent via archive locator dedupe) and RegisterReceiveAnchoring
// (idempotent via the anchoring registry's (site, match_key) unique index)
// tolerate the repeat cleanly.
func (a *AuxSweeper) materializeAssetOutputs(ctx context.Context,
	outputs []*cmsg.AssetOutput) error {

	for _, out := range outputs {
		outProof := &out.Proof.Val

		locator := proof.Locator{
			AssetID:   fn.Ptr(outProof.Asset.ID()),
			ScriptKey: *outProof.Asset.ScriptKey.PubKey,
			OutPoint:  fn.Ptr(outProof.OutPoint()),
		}

		// The input proof file (typically that of the funding output)
		// was imported by importCommitTx, so we can fetch it from the
		// local archive.
		proofPrevID, err := outProof.Asset.PrimaryPrevID()
		if err != nil {
			return fmt.Errorf("unable to get primary prev ID: %w",
				err)
		}
		prevScriptKey, err := proofPrevID.ScriptKey.ToPubKey()
		if err != nil {
			return fmt.Errorf("unable to convert script key to "+
				"pubkey: %w", err)
		}
		prevLocator := proof.Locator{
			AssetID:   &proofPrevID.ID,
			ScriptKey: *prevScriptKey,
			OutPoint:  &proofPrevID.OutPoint,
		}
		if outProof.Asset.GroupKey != nil {
			groupKey := outProof.Asset.GroupKey.GroupPubKey
			prevLocator.GroupKey = &groupKey
		}

		prefixProof, err := a.cfg.ProofArchive.FetchProof(
			ctx, prevLocator,
		)
		if err != nil {
			return fmt.Errorf("unable to fetch input proof file: "+
				"%w", err)
		}

		var proofFile proof.File
		err = proofFile.Decode(bytes.NewReader(prefixProof))
		if err != nil {
			return fmt.Errorf("unable to decode input proof "+
				"file: %w", err)
		}
		if err := proofFile.AppendProof(*outProof); err != nil {
			return fmt.Errorf("unable to append proof: %w", err)
		}

		var finalProofBuf bytes.Buffer
		if err := proofFile.Encode(&finalProofBuf); err != nil {
			return fmt.Errorf("unable to encode proof file: %w",
				err)
		}

		log.Infof("Materializing commitment output asset, "+
			"outpoint=%v, script_key=%x", outProof.OutPoint(),
			outProof.Asset.ScriptKey.PubKey.SerializeCompressed())

		annotated := &proof.AnnotatedProof{
			Locator: locator,
			Blob:    finalProofBuf.Bytes(),
		}

		// The import and the stake commit together: the swept
		// output is never held without custody, and a file that
		// cannot be staked is refused rather than held.
		err = a.cfg.AnchoringRegistrar.StakeReceive(ctx, annotated)
		if err != nil {
			return fmt.Errorf("unable to stake swept proof: %w",
				err)
		}
	}

	return nil
}

// ReceiveAnchoringRegistrar stakes a received proof file on the
// re-org watcher: the import and the anchoring commit together.
type ReceiveAnchoringRegistrar interface {
	// StakeReceive verifies the proof file and commits its import
	// and its anchoring in one registration transaction. Files
	// with derivable asset-bearing triggers register the ordinary
	// way; single-proof genesis-shaped files seed the anchor tx
	// directly as the anchoring's candidate spend.
	StakeReceive(ctx context.Context, p *proof.AnnotatedProof) error
}

// importCommitTx imports the commitment transaction into the wallet. This is
// called after a force close to ensure that we can properly spend outputs
// created by the commitment transaction at a later step.
func (a *AuxSweeper) importCommitTx(req lnwallet.ResolutionReq,
	commitState *cmsg.Commitment, fundingInfo *cmsg.OpenChannel) error {

	// Just in case we don't know about it already, we'll import the
	// funding script key.
	fundingScriptTree := tapscript.NewChannelFundingScriptTree()
	fundingTaprootKey, _ := schnorr.ParsePubKey(
		schnorr.SerializePubKey(fundingScriptTree.TaprootKey),
	)
	fundingScriptKey := asset.ScriptKey{
		PubKey: fundingTaprootKey,
		TweakedScriptKey: &asset.TweakedScriptKey{
			RawKey: keychain.KeyDescriptor{
				PubKey: fundingScriptTree.InternalKey,
			},
			Tweak: fundingScriptTree.TapscriptRoot,
		},
	}

	// We'll also need to import the funding script key into the wallet so
	// the asset will be materialized in the asset table and show up in the
	// balance correctly.
	ctxb := context.Background()
	err := a.cfg.AddrBook.InsertScriptKey(
		ctxb, fundingScriptKey, asset.ScriptKeyScriptPathChannel,
	)
	if err != nil {
		return fmt.Errorf("unable to insert script key: %w", err)
	}

	// Depending on the close type, we'll import one or both of the script
	// keys generated above.
	if err := a.importCommitScriptKeys(req); err != nil {
		return fmt.Errorf("unable to import script keys: %w", err)
	}

	// To start, we'll re-create vPackets for all of the outputs of the
	// commitment transaction.
	//
	// We'll use the fundingInfo proofs to create a vIn for each of them.
	fundingInputProofs := make(map[asset.ID]*proof.Proof)
	for _, fundingInput := range fundingInfo.FundedAssets.Val.Outputs {
		inputProof := &fundingInput.Proof.Val
		fundingInputProofs[inputProof.Asset.ID()] = inputProof
	}

	// We'll always attempt to import the proof for the funding outputs.
	// It's possible that the initiator failed to do so after the funding
	// transaction confirmed.
	proofCtx, cancel := lnutils.ContextFromQuit(a.quit)
	defer cancel()
	err = importOutputProofs(
		proofCtx, req.ShortChanID, maps.Values(fundingInputProofs),
		a.cfg.DefaultCourierAddr, a.cfg.ProofFetcher,
		a.cfg.ChainBridge, a.cfg.ProofArchive,
		a.cfg.AnchoringRegistrar,
	)
	if err != nil {
		return fmt.Errorf("unable to import output "+
			"proofs: %w", err)
	}

	err = updateProofsFromShortChanID(
		proofCtx, a.cfg.ChainBridge, req.ShortChanID,
		maps.Values(fundingInputProofs),
	)
	if err != nil {
		return fmt.Errorf("unable to update funding proofs: %w", err)
	}

	// With the funding proof for each asset ID known, we can now make the
	// vPackets for each of the outputs.
	vPktsByAssetID := make(map[asset.ID]*tappsbt.VPacket)
	for _, localAsset := range commitState.LocalAssets.Val.Outputs {
		err := assetOutputToVPacket(
			fundingInputProofs, vPktsByAssetID, localAsset,
			&a.cfg.ChainParams, req.CommitTx,
			a.cfg.DefaultCourierAddr,
		)
		if err != nil {
			return err
		}
	}
	for _, remoteAsset := range commitState.RemoteAssets.Val.Outputs {
		err := assetOutputToVPacket(
			fundingInputProofs, vPktsByAssetID, remoteAsset,
			&a.cfg.ChainParams, req.CommitTx,
			a.cfg.DefaultCourierAddr,
		)
		if err != nil {
			return err
		}
	}
	//nolint:lll
	for _, outgoingHTLCs := range commitState.OutgoingHtlcAssets.Val.HtlcOutputs {
		for _, outgoingHTLC := range outgoingHTLCs.Outputs {
			err := assetOutputToVPacket(
				fundingInputProofs, vPktsByAssetID, outgoingHTLC,
				&a.cfg.ChainParams, req.CommitTx,
				a.cfg.DefaultCourierAddr,
			)
			if err != nil {
				return err
			}
		}
	}
	//nolint:lll
	for _, incomingHTLCs := range commitState.IncomingHtlcAssets.Val.HtlcOutputs {
		for _, incomingHTLC := range incomingHTLCs.Outputs {
			err := assetOutputToVPacket(
				fundingInputProofs, vPktsByAssetID, incomingHTLC,
				&a.cfg.ChainParams, req.CommitTx,
				a.cfg.DefaultCourierAddr,
			)
			if err != nil {
				return err
			}
		}
	}

	stxoFeatures := CommitmentSTXOFeatures(commitState)

	// We can now add the witness for the OP_TRUE spend of the commitment
	// output to the vPackets.
	vPackets := maps.Values(vPktsByAssetID)
	err = signCommitVirtualPackets(
		ctxb, stxoFeatures.SplitTreeVersion(), vPackets,
	)
	if err != nil {
		return fmt.Errorf("error signing commit virtual "+
			"packets: %w", err)
	}

	opts := stxoFeatures.CommitOpts()
	proofOpts := stxoFeatures.ProofOpts()

	outCommitments, err := tapsend.CreateOutputCommitments(
		vPackets, opts...,
	)
	if err != nil {
		return fmt.Errorf("unable to create output "+
			"commitments: %w", err)
	}

	// With the output commitments known, we can regenerate the proof
	// suffix for each vPkt. Recompute the non-asset allocations from the
	// real commit tx outputs so the exclusion proofs line up with what's
	// actually on chain, regardless of whether this is a symmetric or an
	// asymmetric commitment.
	anchorAllocations, err := commitOutputAllocations(
		req, vPackets, a.cfg.HtlcStash,
	).Unpack()
	if err != nil {
		return fmt.Errorf("unable to create anchor "+
			"allocations: %w", err)
	}
	exclusionCreator := tapsend.NonAssetExclusionProofs(anchorAllocations)
	for idx := range vPackets {
		vPkt := vPackets[idx]
		for outIdx := range vPkt.Outputs {
			proofSuffix, err := tapsend.CreateProofSuffixCustom(
				req.CommitTx, vPkt, outCommitments, outIdx,
				vPackets, exclusionCreator, proofOpts...,
			)
			if err != nil {
				return fmt.Errorf("unable to create "+
					"proof suffix for output "+
					"%d: %w", outIdx, err)
			}

			vPkt.Outputs[outIdx].ProofSuffix = proofSuffix
		}
	}

	// TODO(roasbeef): import proof for receiver instead?

	// With all the vPKts created, we can now ship the transaction off to
	// the porter for final delivery. We use the commitment tx's block
	// height as the height hint so that the chain notifier can find the
	// confirmation even if the transaction was confirmed while we were
	// offline.
	heightHint := fn.None[uint32]()
	if req.CommitTxBlockHeight > 0 {
		heightHint = fn.Some(req.CommitTxBlockHeight)
	}

	return shipChannelTxn(
		a.cfg.TxSender, req.CommitTx, outCommitments, vPackets,
		int64(req.CommitFee), heightHint,
	)
}

// breachAuxSigInfo returns the AuxSigDesc for non-breach resolution
// requests. For breach cases (Breach close type), AuxSigDesc contains
// the HTLC-level sig for the proof import: NOT for the justice sweep.
// Passing it to the sweep descriptor would corrupt the keyspend witness.
func breachAuxSigInfo(
	req lnwallet.ResolutionReq) lfn.Option[lnwallet.AuxSigDesc] {

	if req.CloseType == lnwallet.Breach {
		return lfn.None[lnwallet.AuxSigDesc]()
	}

	return req.AuxSigDesc
}

// secondLevelHtlcIncoming returns the direction of the HTLC a second-level
// resolution request is about, from our point of view: true if we received
// the HTLC, false if we offered it.
//
// The commitment blob indexes its HTLC asset buckets from our point of view
// by HTLC index. Both parties count the HTLCs they offer from zero, so an
// index regularly exists in both buckets and never tells the direction. For
// the second-level sweeps of our own commitment the witness type does. For
// the second-level revocation of a breach it no longer does, as the same
// type covers both directions, so lnd states the direction on the request.
func secondLevelHtlcIncoming(req lnwallet.ResolutionReq) (bool, error) {
	switch req.Type {
	case input.TaprootHtlcAcceptedSuccessSecondLevel:
		return true, nil

	case input.TaprootHtlcOfferedTimeoutSecondLevel:
		return false, nil

	case input.TaprootHtlcSecondLevelRevoke:
		return req.HtlcIncoming.UnwrapOrErr(fmt.Errorf("no HTLC "+
			"direction on %v resolution request for chan_point=%v",
			req.Type, req.ChanPoint))

	default:
		return false, fmt.Errorf("%v is not a second-level HTLC "+
			"resolution type", req.Type)
	}
}

// verifyRemoteAuxSig checks whether a remote schnorr signature is valid for
// the given witness, leaf script, and virtual transaction components, under
// the remote party's HTLC key. That key is one of the two signing keys of
// the 2-of-2 leaf being spent, and the only one the remote party can have
// signed with. The sighash is computed with the signature's recorded sighash
// type, so legacy (non SigHashDefault) signatures verify as well.
func verifyRemoteAuxSig(witness wire.TxWitness, remoteSigBytes []byte,
	sigHashType txscript.SigHashType, vIn *tappsbt.VInput,
	newAsset *asset.Asset, remoteKey *btcec.PublicKey) error {

	if len(witness) < 4 {
		return fmt.Errorf("witness has %d elements, need at least 4",
			len(witness))
	}
	if remoteKey == nil {
		return fmt.Errorf("no remote HTLC key")
	}

	sig, err := schnorr.ParseSignature(remoteSigBytes)
	if err != nil {
		return fmt.Errorf("parsing signature: %w", err)
	}

	// The key must actually be one of the keys of the leaf being spent.
	leafScript := witness[len(witness)-2]
	xOnlyKey := schnorr.SerializePubKey(remoteKey)
	var keyInLeaf bool
	tokenizer := txscript.MakeScriptTokenizer(0, leafScript)
	for tokenizer.Next() {
		if bytes.Equal(tokenizer.Data(), xOnlyKey) {
			keyInLeaf = true
		}
	}
	if err := tokenizer.Err(); err != nil {
		return fmt.Errorf("parsing leaf script: %w", err)
	}
	if !keyInLeaf {
		return fmt.Errorf("remote HTLC key %x is not part of the "+
			"spent leaf", xOnlyKey)
	}

	tapLeaf := txscript.NewBaseTapLeaf(leafScript)
	prevAsset := vIn.Asset()
	pof, err := tapscript.InputPrevOutFetcher(*prevAsset)
	if err != nil {
		return fmt.Errorf("creating prev out fetcher: %w", err)
	}

	prevID := newAsset.PrevWitnesses[0].PrevID
	virtualTx, _, err := tapscript.VirtualTx(
		newAsset, commitment.InputSet{
			*prevID: prevAsset,
		},
	)
	if err != nil {
		return fmt.Errorf("creating virtual tx: %w", err)
	}

	vtCopy := asset.VirtualTxWithInput(
		virtualTx, newAsset.LockTime,
		newAsset.RelativeLockTime, 0, witness,
	)
	sh := txscript.NewTxSigHashes(vtCopy, pof)
	sigHash, err := txscript.CalcTapscriptSignaturehash(
		sh, sigHashType, vtCopy, 0, pof, tapLeaf,
	)
	if err != nil {
		return fmt.Errorf("computing sighash: %w", err)
	}

	verifyKey, err := schnorr.ParsePubKey(xOnlyKey)
	if err != nil {
		return fmt.Errorf("parsing remote HTLC key: %w", err)
	}
	if !sig.Verify(sigHash, verifyKey) {
		return fmt.Errorf("signature does not verify under the "+
			"remote HTLC key %x", xOnlyKey)
	}

	return nil
}

// signSecondLevelImport constructs valid asset-level witnesses for
// second-level HTLC vPackets. If AuxSigDesc is present (breach case),
// it signs with our local HTLC key and inserts the remote party's
// pre-stored signature to produce a full 2-of-2 witness. If AuxSigDesc
// is absent, falls back to a placeholder witness.
func (a *AuxSweeper) signSecondLevelImport(
	req lnwallet.ResolutionReq,
	secondLevelPkts []*tappsbt.VPacket,
	commitState *cmsg.Commitment) error {

	// Without the stored AuxSigDesc (the counterparty's asset-level
	// signature) there is no way to produce a valid 2-of-2 witness, and
	// a placeholder witness would fail proof verification further down
	// anyway. Fail loudly instead of pretending: the error is returned
	// to lnd. This can only happen for channel states created before
	// the revocation AuxSigs were exchanged and persisted.
	auxSigDesc, err := req.AuxSigDesc.UnwrapOrErr(
		fmt.Errorf("no AuxSigDesc on resolution request: second-"+
			"level witness for chan_point=%v cannot be "+
			"constructed (state predates stored revocation aux "+
			"sigs)", req.ChanPoint),
	)
	if err != nil {
		return err
	}

	htlcID, idErr := req.HtlcID.UnwrapOrErr(
		fmt.Errorf("no HTLC ID for second-level sign"),
	)
	if idErr != nil {
		return idErr
	}

	// The direction of the HTLC, from our point of view, decides which
	// HTLC script it has on the commitment.
	isIncoming, dirErr := secondLevelHtlcIncoming(req)
	if dirErr != nil {
		return dirErr
	}

	// Reconstruct the HTLC script using the commitment-construction
	// perspective. The asset-level HTLC script key was created with
	// (isIncoming, whoseCommit, no aux leaf): see
	// aux_leaf_creator.go where leaves are computed per-commit. For
	// breach we look at the breaching party's commit, which is
	// REMOTE from our perspective; for our own local force-close
	// success/timeout flows the commit is LOCAL.
	whoseCommit := lntypes.Remote
	switch req.Type {
	case input.TaprootHtlcAcceptedSuccessSecondLevel,
		input.TaprootHtlcOfferedTimeoutSecondLevel:
		whoseCommit = lntypes.Local
	}

	payHash, pErr := req.PayHash.UnwrapOrErr(errNoPayHash)
	if pErr != nil {
		return pErr
	}

	htlcTimeout := req.CltvDelay.UnwrapOr(0)

	// Build the commitment-perspective HTLC script for the control
	// block and script tree. This matches the asset's script key.
	htlcScript, sErr := lnwallet.GenTaprootHtlcScript(
		isIncoming, whoseCommit, htlcTimeout, payHash,
		req.KeyRing, lfn.None[txscript.TapLeaf](),
	)
	if sErr != nil {
		return fmt.Errorf("generating HTLC script: %w", sErr)
	}

	// The AuxSig was signed by the breaching party from their LOCAL
	// perspective. Both perspectives produce the SAME leaves (just
	// mapped to different path names). The signer uses:
	//   incoming → success path (claim with preimage)
	//   outgoing → timeout path (reclaim after timeout)
	// Both perspectives produce byte-identical leaves, so we can
	// use the commitment script tree directly. We just need to
	// select the correct leaf.
	// Determine the spending path from the on-chain second-level
	// tx. The asset-level mirrors the BTC-level: if the BTC
	// witness of the input spending the commitment HTLC output
	// contains the 32-byte preimage of this HTLC's payment hash,
	// it's the success path; otherwise it's the timeout path.
	//
	// The preimage's position depends on the witness layout:
	//
	//   * Success spend:
	//     [sender_sig, receiver_sig, preimage, success_script, cb]
	//     -> preimage at witness index 2; some legacy/anchor
	//     variants place it at index 1.
	//
	// Only the input that actually spends the commitment tx is
	// inspected (a legacy sweeper tx may carry unrelated wallet
	// inputs whose witnesses are attacker-observable), and a
	// candidate element only counts as the preimage if it hashes
	// to the HTLC's payment hash.
	isSuccessPath := false
	var preimage []byte
	req.SecondLevel.WhenSome(func(sl lnwallet.SecondLevelInfo) {
		commitTxHash := req.CommitTx.TxHash()
		for _, txIn := range sl.Tx.TxIn {
			if txIn.PreviousOutPoint.Hash != commitTxHash {
				continue
			}
			if len(txIn.Witness) < 4 {
				continue
			}

			isPreimage := func(c []byte) bool {
				return len(c) == 32 &&
					sha256.Sum256(c) == payHash
			}

			// Try index 2 first (taproot success layout),
			// then the legacy variant at index 1.
			if len(txIn.Witness) >= 5 &&
				isPreimage(txIn.Witness[2]) {

				isSuccessPath = true
				preimage = txIn.Witness[2]
				break
			}
			if isPreimage(txIn.Witness[1]) {
				isSuccessPath = true
				preimage = txIn.Witness[1]
				break
			}
		}
	})

	var (
		scriptPath    input.ScriptPath
		witnessScript []byte
	)
	if isSuccessPath {
		scriptPath = input.ScriptPathSuccess
		witnessScript = htlcScript.SuccessTapLeaf.Script
	} else {
		scriptPath = input.ScriptPathTimeout
		witnessScript = htlcScript.TimeoutTapLeaf.Script
	}
	_, htlcTree, tErr := LeavesFromTapscriptScriptTree(htlcScript)
	if tErr != nil {
		return fmt.Errorf("extracting HTLC tree: %w", tErr)
	}

	tweakedTree := TweakHtlcTree(htlcTree, htlcID)
	tapscriptRoot := tweakedTree.TapscriptRoot

	ctrlBlock, cbErr := htlcScript.CtrlBlockForPath(scriptPath)
	if cbErr != nil {
		return fmt.Errorf("getting ctrl block: %w", cbErr)
	}
	ctrlBlock.InternalKey = tweakedTree.InternalKey
	ctrlBlock.OutputKeyYIsOdd = tweakedTree.TaprootKey.
		SerializeCompressed()[0] == 0x03

	ctrlBlockBytes, cbErr := ctrlBlock.ToBytes()
	if cbErr != nil {
		return fmt.Errorf("serializing ctrl block: %w", cbErr)
	}

	// Sign each vPacket with our local HTLC key and insert the
	// remote party's signature.
	signDesc := auxSigDesc.SignDetails.SignDesc
	signDesc.WitnessScript = witnessScript

	for vPktIdx, vPkt := range secondLevelPkts {
		if len(vPkt.Inputs) != 1 {
			return fmt.Errorf("expected 1 input, got %d",
				len(vPkt.Inputs))
		}

		vIn := vPkt.Inputs[0]

		// Set up the vInput for signing with our HTLC key.
		signingKey, leafToSign := applySignDescToVIn(
			signDesc, vIn, &a.cfg.ChainParams,
			tapscriptRoot, false,
		)

		if len(vIn.TaprootLeafScript) > 0 {
			vIn.TaprootLeafScript[0].ControlBlock = ctrlBlockBytes
		}

		// Sign the virtual packet with our key.
		ctxb := context.Background()
		signed, signErr := a.cfg.Signer.SignVirtualPacket(
			ctxb, vPkt,
			tapfreighter.WithValidator(
				&schnorrSigValidator{
					pubKey:  signingKey,
					tapLeaf: lfn.Some(leafToSign),
					signMethod: input.
						TaprootScriptSpendSignMethod,
				},
			),
		)
		if signErr != nil {
			return fmt.Errorf("signing vPacket %d: %w",
				vPktIdx, signErr)
		}

		if len(signed) != 1 || signed[0] != 0 {
			return fmt.Errorf("unexpected sign result for " +
				"vPacket")
		}

		// Insert the remote party's pre-stored sig (AuxSig)
		// into the witness so we end up with a valid 2-of-2
		// asset-level witness.
		//
		// After SignVirtualPacket the base witness is
		// [ourSig, script, cb] (3 elements). The destination
		// position for AuxSig depends on which role *we* play
		// in the original HTLC's local commitment script:
		//
		//   Breach (TaprootHtlcSecondLevelRevoke):
		//     We're sweeping the breaching party's revoked
		//     2nd-level tx. The original HTLC was sent by us
		//     to them: we are the SENDER. The breaching
		//     party broadcast a success/timeout tx with
		//     on-chain witness order [sender_sig, receiver_sig,
		//     …]. ourSig (sender) belongs at index 0, AuxSig
		//     (receiver) at index 1.
		//     Final witness: [ourSig, AuxSig, (preimage,) script, cb]
		//
		//   Non-breach success (TaprootHtlcAcceptedSuccessSecondLevel):
		//     We *received* the HTLC on our local commit and
		//     are sweeping via the success path. We are the
		//     RECEIVER. On-chain witness order is still
		//     [sender_sig, receiver_sig, preimage, …], so
		//     AuxSig (sender) belongs at index 0, ourSig
		//     (receiver) at index 1.
		//     Final witness: [AuxSig, ourSig, preimage, script, cb]
		//
		//   Non-breach timeout (TaprootHtlcOfferedTimeoutSecondLevel):
		//     We *sent* the HTLC on our local commit and are
		//     timing out. The sender-script timeout leaf has
		//     witness order [receiver_sig, sender_sig, …], so
		//     AuxSig (receiver) belongs at index 0, ourSig
		//     (sender) at index 1.
		//     Final witness: [AuxSig, ourSig, script, cb]
		//
		// In all three cases the *other party's* sig is the
		// AuxSig and ours is the one we just produced with
		// SignVirtualPacket; only the relative ordering on the
		// stack differs.
		isBreach := req.Type == input.TaprootHtlcSecondLevelRevoke
		auxSigInsertIdx := 0
		if isBreach {
			auxSigInsertIdx = 1
		}

		// The AuxSig is the remote party's signature for exactly
		// the path that was taken on chain: its own second-level
		// path is the only 2-of-2 path the HTLC has on the
		// commitment it sits on.
		assetSigs, decErr := cmsg.DecodeAssetSigListRecord(
			auxSigDesc.AuxSig,
		)
		if decErr != nil {
			return fmt.Errorf("decoding aux sig: %w", decErr)
		}
		if vPktIdx >= len(assetSigs.Sigs) {
			return fmt.Errorf("vPkt index %d out of range (have "+
				"%d aux sigs)", vPktIdx, len(assetSigs.Sigs))
		}

		newAsset := vPkt.Outputs[0].Asset
		basePrevWitness := newAsset.PrevWitnesses[0].TxWitness

		remoteSig := assetSigs.Sigs[vPktIdx]
		remoteSigBytes := remoteSig.Sig.Val.RawBytes()
		remoteSigHashType := txscript.SigHashType(
			remoteSig.SigHashType.Val,
		)

		// The witness element must carry the sighash byte when the
		// recorded type is not SigHashDefault (BIP 342: 64-byte
		// sigs imply default, 65-byte sigs carry the explicit
		// flag). Legacy SINGLE|ANYONECANPAY signatures would
		// otherwise fail script validation on proof import.
		witnessSig := remoteSigBytes
		if remoteSigHashType != txscript.SigHashDefault {
			sigLen := len(witnessSig)
			witnessSig = append(
				witnessSig[:sigLen:sigLen],
				byte(remoteSigHashType),
			)
		}

		bestWitness := make(wire.TxWitness, len(basePrevWitness))
		copy(bestWitness, basePrevWitness)
		bestWitness = slices.Insert(
			bestWitness, auxSigInsertIdx, witnessSig,
		)
		if isSuccessPath && len(preimage) > 0 {
			bestWitness = slices.Insert(bestWitness, 2, preimage)
		}

		// The sig was verified when we accepted it, but a witness
		// built around a sig that does not verify would only fail
		// much later, when the proof is checked. So verify it again
		// here, against the remote party's HTLC key, and fail right
		// away rather than hand out a proof we know to be invalid.
		verifyErr := verifyRemoteAuxSig(
			bestWitness, remoteSigBytes, remoteSigHashType, vIn,
			newAsset, req.KeyRing.RemoteHtlcKey,
		)
		if verifyErr != nil {
			return fmt.Errorf("aux sig of vPacket %d (htlc_id=%d, "+
				"incoming=%v) is invalid: %w", vPktIdx, htlcID,
				isIncoming, verifyErr)
		}

		if wErr := newAsset.UpdateTxWitness(
			0, bestWitness,
		); wErr != nil {
			return fmt.Errorf("updating witness: %w", wErr)
		}
	}

	return nil
}

// importSecondLevelHtlcTx imports the second-level HTLC transition
// proof into the archive with valid asset-level witnesses.
// outCommitments should be the pre-computed output commitments from
// the caller's CreateOutputCommitments call: we must NOT call
// CreateOutputCommitments again because commitPacket mutates
// vOut.AltLeaves in place (appends STXO assets), and a second call
// would produce duplicate alt leaf keys.
func (a *AuxSweeper) importSecondLevelHtlcTx(
	req lnwallet.ResolutionReq,
	secondLevelPkts []*tappsbt.VPacket,
	secondLevelAllocs []*tapsend.Allocation,
	outCommitments tappsbt.OutputCommitments,
	commitState *cmsg.Commitment) error {

	secondLevel, err := req.SecondLevel.UnwrapOrErr(
		fmt.Errorf("no second-level tx provided"),
	)
	if err != nil {
		return err
	}
	secondLevelTx := secondLevel.Tx
	secondLevelBlockHeight := secondLevel.BlockHeight

	ctx := context.Background()
	secondLevelTxHash := secondLevelTx.TxHash()

	// Check if the transfer was already shipped on a previous attempt.
	// Even if it was, we must NOT return early here: the caller works
	// with freshly reconstructed packets and relies on this function to
	// populate their ProofSuffix (via the signing and proof-suffix steps
	// below). Returning early would leave the packets without suffixes
	// and the caller without valid proofs. Only the final shipping step
	// is skipped when the parcel already exists, which makes this
	// function idempotent.
	existingParcels, err := a.cfg.TxSender.QueryParcels(
		ctx, fn.Some(secondLevelTxHash), false,
	)
	if err != nil {
		return fmt.Errorf("querying second-level parcels: %w", err)
	}
	alreadyImported := len(existingParcels) > 0

	log.Infof("Importing second-level HTLC tx %v (height=%d, "+
		"already_imported=%v)", secondLevelTxHash,
		secondLevelBlockHeight, alreadyImported)

	stxoFeatures := CommitmentSTXOFeatures(commitState)

	// NOTE: We intentionally skip PrepareOutputAssets here because
	// CreateSecondLevelHtlcPackets (the caller that produced
	// secondLevelPkts) already calls PrepareOutputAssets. Calling it
	// twice would add duplicate alt leaves and cause
	// CreateOutputCommitments to fail with ErrDuplicateAltLeafKey.

	// If the AuxSigDesc is available, construct valid asset-level
	// witnesses by signing with our local HTLC key and combining
	// with the remote party's pre-stored signature. This makes the
	// proof chain fully valid and the recovered assets spendable.
	log.Infof("Signing second-level HTLC import for tx %v",
		secondLevelTxHash)
	if err := a.signSecondLevelImport(
		req, secondLevelPkts, commitState,
	); err != nil {
		return fmt.Errorf("signing second-level import: %w", err)
	}

	// NOTE: We use the pre-computed outCommitments passed by the
	// caller. We must NOT call CreateOutputCommitments again because
	// commitPacket mutates vOut.AltLeaves in place (appends STXO
	// assets). A second call would produce duplicate alt leaf keys.
	// Similarly, AssignOutputCommitments was already called by the
	// caller.

	// The proofs must carry the same alt leaves the pre-signed
	// second-level output commits to.
	proofOpts := stxoFeatures.ProofOpts()

	// Create proof suffixes. With SIGHASH_DEFAULT, the second-level
	// tx is deterministic (1 output), so our allocations cover all
	// outputs and exclusion proofs can be properly created.
	exclusionCreator := tapsend.NonAssetExclusionProofs(
		secondLevelAllocs,
	)
	for idx := range secondLevelPkts {
		vPkt := secondLevelPkts[idx]
		for outIdx := range vPkt.Outputs {
			proofSuffix, err := tapsend.CreateProofSuffixCustom(
				secondLevelTx, vPkt, outCommitments,
				outIdx, secondLevelPkts,
				exclusionCreator, proofOpts...,
			)
			if err != nil {
				return fmt.Errorf("unable to create proof "+
					"suffix for output %d: %w",
					outIdx, err)
			}

			vPkt.Outputs[outIdx].ProofSuffix = proofSuffix

			log.Debugf("Second-level proof suffix created, "+
				"PrevOut=%v, AnchorTx=%v",
				proofSuffix.PrevOut,
				proofSuffix.AnchorTx.TxHash())
		}
	}

	// Ship the second-level tx. It's already confirmed.
	heightHint := fn.None[uint32]()
	if secondLevelBlockHeight > 0 {
		heightHint = fn.Some(secondLevelBlockHeight)
	}

	// If the parcel already exists (a previous attempt shipped it), the
	// work above still populated the fresh packets' proof suffixes, and
	// re-shipping would only fail on the duplicate.
	if alreadyImported {
		log.Infof("Second-level tx %v already imported, skipping "+
			"shipping", secondLevelTxHash)
		return nil
	}

	log.Infof("Shipping second-level HTLC tx %v (height=%d)",
		secondLevelTxHash, secondLevelBlockHeight)
	err = shipChannelTxn(
		a.cfg.TxSender, secondLevelTx, outCommitments,
		secondLevelPkts, 0, heightHint,
	)
	if err != nil {
		return fmt.Errorf("shipping second-level tx: %w", err)
	}

	log.Infof("Second-level HTLC import succeeded for tx %v",
		secondLevelTxHash)

	return nil
}

// emptyAssetResolution returns an encoded ContractResolution that carries no
// asset-level packets. It is used on breach paths when the asset-level
// resolution for a single HTLC cannot be constructed (e.g. a revocation log
// written before the HtlcIndex record existed): returning an error would
// abort lnd's NewBreachRetribution as a whole and block the BTC-level
// justice sweep for the entire channel, which is strictly worse than
// forgoing the asset leg of one HTLC.
func emptyAssetResolution() lfn.Result[tlv.Blob] {
	res := cmsg.NewContractResolution(
		nil, nil, lfn.None[cmsg.TapscriptSigDesc](), false, false,
	)

	var b bytes.Buffer
	if err := res.Encode(&b); err != nil {
		return lfn.Err[tlv.Blob](err)
	}

	return lfn.Ok(b.Bytes())
}

// htlcBucketKeys returns the sorted HTLC indices present in the given asset
// bucket, for diagnostics.
func htlcBucketKeys(bucket cmsg.HtlcAssetOutput) []uint64 {
	keys := make([]uint64, 0, len(bucket.HtlcOutputs))
	for k := range bucket.HtlcOutputs {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	return keys
}

// errNoPayHash is an error returned when no payment hash is provided.
var errNoPayHash = fmt.Errorf("no payment hash provided")

// errNoHtlcID is an error returned when no HTLC ID is provided for a keyspend
// scenario that requires it.
var errNoHtlcID = fmt.Errorf("no HTLC ID provided for keyspend")

// resolveContract takes in a resolution request and resolves it by creating a
// serialized resolution blob that contains the virtual packets needed to sweep
// the funds from the contract.
func (a *AuxSweeper) resolveContract(
	req lnwallet.ResolutionReq) lfn.Result[tlv.Blob] {

	type returnType = tlv.Blob

	// If there's no commit blob, then there's nothing to resolve.
	if req.CommitBlob.IsNone() {
		return lfn.Err[tlv.Blob](nil)
	}

	log.Infof("Generating resolution_blob for contract_type=%v, "+
		"chan_point=%v", req.Type, req.ChanPoint)

	// As we have a commit blob, we'll decode the commit blob, so we can
	// have access to all the active outputs. We'll also decode the funding
	// blob, so we can make vInt from it.
	commitState, err := tapchannelmsg.DecodeCommitment(
		req.CommitBlob.UnwrapOr(nil),
	)
	if err != nil {
		return lfn.Err[returnType](err)
	}
	fundingInfo, err := tapchannelmsg.DecodeOpenChannel(
		req.FundingBlob.UnwrapOr(nil),
	)
	if err != nil {
		return lfn.Err[returnType](err)
	}

	// Extract the HTLC ID from the request. HTLC resolution types
	// require a valid ID; commit output types don't use it. We
	// unwrap here and check the error in cases that need it,
	// rather than silently using a bogus index with
	// FilterByHtlcIndex.
	htlcID, htlcIDErr := req.HtlcID.UnwrapOrErr(
		fmt.Errorf("no HTLC ID in resolution request"),
	)

	var (
		sweepDesc        lfn.Result[tapscriptSweepDescs]
		assetOutputs     []*cmsg.AssetOutput
		needsSecondLevel bool
	)

	switch req.Type {
	// A non-delay output. This means the remote party force closed on
	// chain.
	case input.TaprootRemoteCommitSpend:
		// In this case, we'll be resolving the set of remote
		// assets, on the remote party's commitment, which are actually
		// our assets.
		assetOutputs = commitState.RemoteAssets.Val.Outputs

		// First, we'll make a sweep desc for the commitment txn. This
		// contains the tapscript tree, and also the control block
		// needed for a valid spend.
		sweepDesc = commitNoDelaySweepDesc(req.KeyRing, req.CsvDelay)

	// A normal delay output. This means we force closed, so we'll need to
	// mind the CSV when we sweep the output.
	case input.TaprootLocalCommitSpend:
		// In this case, we'll be resolving the set of local assets on
		// our commitment.
		assetOutputs = commitState.LocalAssets.Val.Outputs

		// Next, we'll make a sweep desc for this output. It's
		// dependent on the CSV delay we have in this channel, so we'll
		// pass that in as well.
		sweepDesc = commitDelaySweepDesc(req.KeyRing, req.CsvDelay)

	// The remote party has breached the channel. We'll sweep the revoked
	// key that we learned in the past.
	case input.TaprootCommitmentRevoke:
		// outputs, as they broadcast a revoked commitment. For the
		// In this case, we'll be sweeping the remote party's asset
		// remote party, this is actually their local output.
		assetOutputs = commitState.LocalAssets.Val.Outputs

		// Next, we'll make a sweep desk capable of sweeping the remote
		// party's local output.
		sweepDesc = commitRevokeSweepDesc(req.KeyRing, req.CsvDelay)

	// The remote party broadcasted a commitment transaction which held an
	// HTLC that we can timeout eventually.
	case input.TaprootHtlcOfferedRemoteTimeout:
		// In this case, we're interested in sweeping the incoming
		// assets for the remote party, which are actually the HTLCs we
		// sent outgoing. We only care about this particular HTLC, so
		// we'll filter out the rest.
		if htlcIDErr != nil {
			return lfn.Err[returnType](htlcIDErr)
		}
		htlcOutputs := commitState.OutgoingHtlcAssets.Val
		assetOutputs = htlcOutputs.FilterByHtlcIndex(htlcID)

		payHash, err := req.PayHash.UnwrapOrErr(errNoPayHash)
		if err != nil {
			return lfn.Err[tlv.Blob](err)
		}

		// Now that we know which output we'll be sweeping, we'll make a
		// sweep desc for the timeout txn.
		sweepDesc = remoteHtlcTimeoutSweepDesc(
			req.KeyRing, payHash[:], req.CsvDelay,
			req.CltvDelay.UnwrapOr(0), htlcID,
		)

	// The remote party broadcasted a commitment transaction which held an
	// outgoing HTLC that we may claim with a preimage.
	case input.TaprootHtlcAcceptedRemoteSuccess:
		// In this case, it's an outgoing HTLC from the PoV of the
		// remote party, which is incoming for us. We'll only sweep this
		// HTLC, so we'll filter out the rest.
		if htlcIDErr != nil {
			return lfn.Err[returnType](htlcIDErr)
		}
		htlcOutputs := commitState.IncomingHtlcAssets.Val
		assetOutputs = htlcOutputs.FilterByHtlcIndex(htlcID)

		payHash, err := req.PayHash.UnwrapOrErr(errNoPayHash)
		if err != nil {
			return lfn.Err[tlv.Blob](err)
		}

		// Now that we know which output we'll be sweeping, we'll make a
		// sweep desc for the timeout txn.
		sweepDesc = remoteHtlcSuccessSweepDesc(
			req.KeyRing, payHash[:], req.CsvDelay, htlcID,
		)

	// In this case, we broadcast a commitment transaction which held an
	// HTLC that we may need to time out in the future. This is the
	// second-level case, so we'll actually be creating+signing two sets of
	// vPkts later (1st + 2nd level).
	case input.TaprootHtlcLocalOfferedTimeout:
		// Like the other HTLC cases, there's only a single output we
		// care about here.
		if htlcIDErr != nil {
			return lfn.Err[returnType](htlcIDErr)
		}
		htlcOutputs := commitState.OutgoingHtlcAssets.Val
		assetOutputs = htlcOutputs.FilterByHtlcIndex(htlcID)

		// With the output and pay desc located, we'll now create the
		// sweep desc.
		sweepDesc = localHtlcTimeoutSweepDesc(req, htlcID)

		needsSecondLevel = true

	// In this case, we've broadcast a commitment, with an incoming HTLC
	// that we can sweep. We'll annotate the sweepDesc with the information
	// needed to sweep both this output, as well as the second level
	// output it creates.
	case input.TaprootHtlcAcceptedLocalSuccess:
		if htlcIDErr != nil {
			return lfn.Err[returnType](htlcIDErr)
		}
		htlcOutputs := commitState.IncomingHtlcAssets.Val
		assetOutputs = htlcOutputs.FilterByHtlcIndex(htlcID)

		// With the output and pay desc located, we'll now create the
		// sweep desc.
		sweepDesc = localHtlcSuccessSweepDesc(req, htlcID)

		needsSecondLevel = true

	// Revoked HTLC offered by remote party (outgoing HTLC from their side).
	// We sweep this using the revocation key (keyspend).
	case input.TaprootHtlcOfferedRevoke:
		// Filter for the specific HTLC we're sweeping.
		// TaprootHtlcOfferedRevoke covers an HTLC that we offered to
		// the remote party (see input/witnessgen.go), i.e. our
		// outgoing HTLC. The commitment blob indexes the HTLC asset
		// buckets from our perspective, so it lives in
		// OutgoingHtlcAssets. We sweep it using the revocation key
		// since they broadcast a revoked state.
		if htlcIDErr != nil {
			// A missing HTLC ID on the breach path must not
			// abort the whole retribution: degrade to an empty
			// asset resolution so the BTC-level justice sweep
			// can proceed.
			log.Errorf("No HTLC ID for %v resolution "+
				"(chan_point=%v, commit_height=%d), "+
				"returning empty asset resolution: %v",
				req.Type, req.ChanPoint,
				req.CommitTxBlockHeight, htlcIDErr)

			return emptyAssetResolution()
		}
		htlcOutputs := commitState.OutgoingHtlcAssets.Val
		assetOutputs = htlcOutputs.FilterByHtlcIndex(htlcID)

		if len(assetOutputs) == 0 {
			log.Errorf("HTLC ID %d not found in outgoing assets "+
				"for %v resolution (chan_point=%v, "+
				"num_outgoing=%d, num_incoming=%d), asset "+
				"leg of this HTLC will not be swept", htlcID,
				req.Type, req.ChanPoint,
				len(commitState.OutgoingHtlcAssets.Val.
					HtlcOutputs),
				len(commitState.IncomingHtlcAssets.Val.
					HtlcOutputs))
		}

		payHash, err := req.PayHash.UnwrapOrErr(errNoPayHash)
		if err != nil {
			return lfn.Err[tlv.Blob](err)
		}

		htlcExpiry := req.CltvDelay.UnwrapOr(0)

		// Create sweep descriptor for revoked offered HTLC.
		sweepDesc = htlcOfferedRevokeSweepDesc(
			req.KeyRing, payHash[:], htlcExpiry, htlcID,
		)

	// Revoked HTLC accepted by remote party (incoming HTLC from their
	// side). We sweep this using the revocation key (keyspend).
	case input.TaprootHtlcAcceptedRevoke:
		// Filter for the specific HTLC we're sweeping. We sent this
		// HTLC to the remote party (they accepted/received it), so from
		// their PoV it's incoming and stored in their
		// IncomingHtlcAssets. We sweep it using the revocation key
		// since they broadcast a revoked state.
		if htlcIDErr != nil {
			// See the TaprootHtlcOfferedRevoke case above: on the
			// breach path we degrade instead of aborting the
			// whole retribution.
			log.Errorf("No HTLC ID for %v resolution "+
				"(chan_point=%v, commit_height=%d), "+
				"returning empty asset resolution: %v",
				req.Type, req.ChanPoint,
				req.CommitTxBlockHeight, htlcIDErr)

			return emptyAssetResolution()
		}
		htlcOutputs := commitState.IncomingHtlcAssets.Val
		assetOutputs = htlcOutputs.FilterByHtlcIndex(htlcID)

		if len(assetOutputs) == 0 {
			log.Errorf("HTLC ID %d not found in incoming assets "+
				"for %v resolution (chan_point=%v, "+
				"num_outgoing=%d, num_incoming=%d), asset "+
				"leg of this HTLC will not be swept", htlcID,
				req.Type, req.ChanPoint,
				len(commitState.OutgoingHtlcAssets.Val.
					HtlcOutputs),
				len(commitState.IncomingHtlcAssets.Val.
					HtlcOutputs))
		}

		payHash, err := req.PayHash.UnwrapOrErr(errNoPayHash)
		if err != nil {
			return lfn.Err[tlv.Blob](err)
		}

		// Create sweep descriptor for revoked accepted HTLC.
		sweepDesc = htlcAcceptedRevokeSweepDesc(
			req.KeyRing, payHash[:], htlcID,
		)

	// Second-level HTLC sweeps:
	//
	//   * TaprootHtlcSecondLevelRevoke: breach justice flow.
	//   * TaprootHtlcAcceptedSuccessSecondLevel: non-breach local
	//     incoming HTLC, after we settled and our pre-signed
	//     2nd-level success tx has confirmed.
	//   * TaprootHtlcOfferedTimeoutSecondLevel: non-breach local
	//     outgoing HTLC, after timeout and our pre-signed 2nd-level
	//     timeout tx has confirmed.
	//
	// All three need the same proof-archive import side-effect for
	// the second-level tx (the htlc_success/timeout resolvers
	// re-resolve here once the 2nd-level tx confirms; the breach
	// arbitrator does it as part of justice-tx assembly). They differ
	// only in which HTLC asset bucket holds the outputs and in the
	// final sweep descriptor.
	case input.TaprootHtlcSecondLevelRevoke,
		input.TaprootHtlcAcceptedSuccessSecondLevel,
		input.TaprootHtlcOfferedTimeoutSecondLevel:

		isRevoke := req.Type == input.TaprootHtlcSecondLevelRevoke

		// Extract the optional second-level tx info once for use
		// throughout this branch. The Option is None when the
		// resolver hasn't yet observed the second-level tx on
		// chain (e.g. early breach paths).
		var (
			secondLevelTx            *wire.MsgTx
			secondLevelTxBlockHeight uint32
		)
		req.SecondLevel.WhenSome(func(sl lnwallet.SecondLevelInfo) {
			secondLevelTx = sl.Tx
			secondLevelTxBlockHeight = sl.BlockHeight
		})

		if htlcIDErr != nil {
			// On the breach path a missing HTLC ID must not
			// abort the whole retribution (see the
			// TaprootHtlcOfferedRevoke case above). The
			// non-breach second-level requests are made per HTLC
			// by the resolvers, which always know the index, so
			// a hard error there only fails that HTLC's
			// resolution.
			if isRevoke {
				log.Errorf("No HTLC ID for %v resolution "+
					"(chan_point=%v, commit_height=%d), "+
					"returning empty asset resolution: %v",
					req.Type, req.ChanPoint,
					req.CommitTxBlockHeight, htlcIDErr)

				return emptyAssetResolution()
			}

			return lfn.Err[returnType](htlcIDErr)
		}

		// These flows rest on the pre-signed, deterministic
		// second-level HTLC tx: one input, the commitment HTLC
		// output, and the HTLC output at index 0. On a commitment
		// that was built without DeterministicHTLCs the second-level
		// tx is rebuilt by the sweeper and may bundle other inputs
		// and outputs, which none of what follows accounts for.
		// lnd is told so and keeps resolving the HTLC the way it did
		// before these flows existed.
		if !commitState.SigHashDefault.Val {
			return lfn.Errf[returnType]("%v resolution is not "+
				"supported for chan_point=%v: its commitment "+
				"was built without deterministic HTLCs",
				req.Type, req.ChanPoint)
		}
		if secondLevelTx == nil {
			return lfn.Errf[returnType]("no second-level tx on "+
				"%v resolution request for chan_point=%v",
				req.Type, req.ChanPoint)
		}
		commitTxHash := req.CommitTx.TxHash()
		if len(secondLevelTx.TxIn) != 1 ||
			secondLevelTx.TxIn[0].PreviousOutPoint.Hash !=
				commitTxHash {

			return lfn.Errf[returnType]("second-level tx %v of "+
				"chan_point=%v is not a deterministic HTLC tx "+
				"spending commitment %v",
				secondLevelTx.TxHash(), req.ChanPoint,
				commitTxHash)
		}

		// The commitment blob indexes the HTLC asset buckets from
		// our point of view by HTLC index. An index regularly exists
		// in both buckets, so the bucket is picked by the HTLC's
		// direction, never by probing for the index.
		incoming, err := secondLevelHtlcIncoming(req)
		if err != nil {
			return lfn.Err[returnType](err)
		}

		auxLeaves := commitState.AuxLeaves.Val
		htlcOutputs := commitState.OutgoingHtlcAssets.Val
		htlcLeaves := auxLeaves.OutgoingHtlcLeaves.Val.HtlcAuxLeaves
		if incoming {
			htlcOutputs = commitState.IncomingHtlcAssets.Val
			htlcLeaves = auxLeaves.IncomingHtlcLeaves.Val.
				HtlcAuxLeaves
		}
		assetOutputs = htlcOutputs.FilterByHtlcIndex(htlcID)

		// The aux leaf of the second-level output commits to the
		// CLTV timeout exactly when the second-level tx is a timeout
		// tx, which is the path of the party that offered the HTLC
		// on its own commitment. See aux_leaf_creator.go, where the
		// leaves are computed per commitment. We must mirror that
		// here so the reconstructed asset commitment matches the
		// on-chain one.
		//
		//   * Breach: the commitment is the remote party's, and it
		//     offered the HTLCs that are incoming to us.
		//   * Our own commitment: we offered the outgoing HTLCs.
		var cltvTimeout fn.Option[uint32]
		if incoming == isRevoke {
			req.CltvDelay.WhenSome(func(v uint32) {
				cltvTimeout = fn.Some(v)
			})
		}

		// An HTLC that is not in its asset bucket AND has no aux leaf
		// is a BTC-only HTLC on an asset channel: it needs no
		// asset-level resolution and this is the common, legitimate
		// case. An HTLC that has an aux leaf but no bucket entry is
		// an asset HTLC we failed to locate, which means its asset
		// leg will not be swept: that is an error worth shouting
		// about.
		if len(assetOutputs) == 0 {
			_, hasLeaf := htlcLeaves[htlcID]
			if hasLeaf {
				log.Errorf("HTLC ID %d (incoming=%v) has an "+
					"aux leaf but no asset bucket entry "+
					"(chan_point=%v, bucket_ids=%v), "+
					"asset leg of this HTLC will not be "+
					"swept", htlcID, incoming,
					req.ChanPoint,
					htlcBucketKeys(htlcOutputs))
			} else {
				log.Debugf("HTLC ID %d (incoming=%v) not "+
					"found in its asset bucket and has "+
					"no aux leaf, treating as BTC-only "+
					"HTLC", htlcID, incoming)
			}
		}

		// Save the commitment-level asset outputs before they're
		// replaced, as we need them for importing the second-level
		// tx (which takes commitment-level inputs).
		commitAssetOutputs := assetOutputs

		// Re-anchor the commitment-level asset outputs to the real
		// commitment tx BEFORE creating second-level packets.
		// CreateSecondLevelHtlcPackets copies the proofs from
		// these outputs, so the proofs must have correct block
		// headers before the copy.
		//
		// A failure here is returned rather than papered over: the
		// packets built from proofs that are not anchored to the
		// real commitment tx could never yield a valid proof chain.
		// lnd then sweeps the BTC of this output without the asset
		// leg, and every other output of the channel is unaffected.
		ctxImport := context.Background()
		if err := reanchorAssetOutputs(
			ctxImport, a.cfg.ChainBridge, *req.CommitTx,
			req.CommitTxBlockHeight, commitAssetOutputs,
		); err != nil {
			return lfn.Errf[returnType]("unable to re-anchor "+
				"commit asset outputs for second-level "+
				"import: %w", err)
		}

		// Construct a minimal AuxChanState for the second-level
		// packet creation. The CSV delay here must be the
		// commitment CSV (req.CommitCsvDelay), which is what
		// createSecondLevelHtlcAllocations reads via
		// chanState.LocalChanCfg.CsvDelay. The breach path
		// historically passed req.CsvDelay because for breach
		// resolution req.CsvDelay carries the breaching party's
		// commit CSV; for the non-breach success/timeout flows
		// req.CsvDelay is the HTLC CSV and we must use
		// CommitCsvDelay instead.
		commitCsv := req.CommitCsvDelay
		if isRevoke {
			commitCsv = req.CsvDelay
		}
		//
		// The CSV delay is stated as the local one, which is the one
		// the packets are created with for whoseCommit Local below.
		auxChanState := lnwallet.AuxChanState{
			ChanType:    req.ChanType,
			IsInitiator: req.Initiator,
			LocalChanCfg: channeldb.ChannelConfig{
				CommitmentParams: channeldb.CommitmentParams{
					CsvDelay: uint16(commitCsv),
				},
			},
		}

		// Create the second-level virtual packets. This gives us
		// both the aux leaf (for the sweep descriptor) AND the
		// output assets with the correct second-level script keys.
		// The proofs from commitAssetOutputs are now re-anchored
		// with the correct block headers.
		//
		// Use the actual on-chain second-level tx output value (after
		// fee deduction) rather than the HTLC amount. The signer used
		// the fee-deducted value when creating the second-level tx.
		//
		// The pre-signed deterministic tx has its HTLC output at
		// index 0, followed by the anchor.
		secondLevelBtcAmt := btcutil.Amount(
			secondLevelTx.TxOut[0].Value,
		)
		secondLevelHasAnchor := len(secondLevelTx.TxOut) > 1

		secondLevelPkts, secondLevelAllocs, err :=
			CreateSecondLevelHtlcPackets(
				auxChanState, lntypes.Local, req.CommitTx,
				secondLevelBtcAmt, *req.KeyRing,
				&a.cfg.ChainParams, assetOutputs,
				cltvTimeout, htlcID, secondLevelHasAnchor,
			)
		if err != nil {
			return lfn.Errf[returnType]("unable to create "+
				"second-level packets: %w", err)
		}

		// Compute the aux leaf from the allocations (same as
		// CreateSecondLevelHtlcTx does), with the same alt leaves
		// the pre-signed output commits to.
		stxoFeatures := CommitmentSTXOFeatures(commitState)
		outCommitments, err := tapsend.CreateOutputCommitments(
			secondLevelPkts, stxoFeatures.CommitOpts()...,
		)
		if err != nil {
			return lfn.Errf[returnType]("unable to create "+
				"output commitments: %w", err)
		}
		err = tapsend.AssignOutputCommitments(
			secondLevelAllocs, outCommitments,
		)
		if err != nil {
			return lfn.Errf[returnType]("unable to assign "+
				"output commitments: %w", err)
		}

		// Import the second-level tx into the proof archive. This
		// creates the commitment → second-level proof transition
		// so the sweep can build a valid proof chain.
		//
		// If the import fails, so does the resolution. There is no
		// useful blob to hand out without it: a sweep built on a
		// proof we could not produce, or know to be invalid, fails
		// proof verification once it is broadcast, at which point
		// nothing can be done about it anymore. lnd handles the
		// error by sweeping the BTC of this output without the asset
		// leg.
		if len(assetOutputs) > 0 {
			err = a.importSecondLevelHtlcTx(
				req, secondLevelPkts, secondLevelAllocs,
				outCommitments, commitState,
			)
			if err != nil {
				return lfn.Errf[returnType]("unable to import "+
					"second-level HTLC tx: %w", err)
			}
		}

		// Replace the commitment-level asset outputs with the
		// second-level outputs from the vPackets. After a
		// successful import, each vPkt output has a valid
		// ProofSuffix with correct inclusion proof, block
		// header, merkle proof, and asset data. Use that
		// directly instead of building a stub from the
		// commitment-level proof.
		// Match each second-level packet back to the commitment-level
		// asset output it spends via the packet input's PrevID
		// (asset ID + script key): packet generation groups and
		// orders by asset ID, so the packet list is NOT positionally
		// aligned with the blob's output list (grouped assets or
		// multiple UTXOs per HTLC would be paired with the wrong
		// proof otherwise).
		findSourceOutput := func(
			vPkt *tappsbt.VPacket) *cmsg.AssetOutput {

			if len(vPkt.Inputs) == 0 {
				return nil
			}
			prevID := vPkt.Inputs[0].PrevID

			for _, ao := range assetOutputs {
				srcAsset := ao.Proof.Val.Asset
				srcKey := asset.ToSerialized(
					srcAsset.ScriptKey.PubKey,
				)
				if srcAsset.ID() == prevID.ID &&
					srcKey == prevID.ScriptKey {

					return ao
				}
			}

			return nil
		}

		var secondLevelAssetOutputs []*cmsg.AssetOutput
		for i, vPkt := range secondLevelPkts {
			if len(vPkt.Outputs) == 0 {
				continue
			}

			vOut := vPkt.Outputs[0]
			srcOut := findSourceOutput(vPkt)
			if srcOut == nil {
				log.Errorf("No commitment-level asset "+
					"output matches second-level "+
					"packet %d (num_outputs=%d), "+
					"skipping", i, len(assetOutputs))

				continue
			}

			if vOut.ProofSuffix == nil {
				return lfn.Errf[returnType]("second-level "+
					"packet %d has no proof suffix after "+
					"import", i)
			}

			// Use the proof suffix from the successful import:
			// it has the correct inclusion proof and taproot
			// commitment for the 2nd-level output. But the block
			// data may not be populated yet (the porter
			// finalizes asynchronously), so we add it here.
			if secondLevelTxBlockHeight > 0 {
				stxParams, err := proofParamsForCommitTx(
					ctxImport, a.cfg.ChainBridge,
					secondLevelTxBlockHeight,
					*secondLevelTx,
				)
				if err != nil {
					return lfn.Errf[returnType]("unable "+
						"to get proof params for "+
						"second-level tx: %w", err)
				}

				err = vOut.ProofSuffix.UpdateTransitionProof(
					&stxParams,
				)
				if err != nil {
					return lfn.Errf[returnType]("unable "+
						"to update second-level "+
						"proof: %w", err)
				}
			}

			secondLevelAssetOutputs = append(
				secondLevelAssetOutputs,
				cmsg.NewAssetOutput(
					vOut.Asset.ID(), vOut.Asset.Amount,
					*vOut.ProofSuffix,
				),
			)
		}

		if len(secondLevelAssetOutputs) > 0 {
			assetOutputs = secondLevelAssetOutputs
		}

		log.Infof("Second-level sweep: type=%v, htlcID=%d, "+
			"numAssetOutputs=%d, csvDelay=%d",
			req.Type, htlcID, len(assetOutputs), req.CsvDelay)

		for i, ao := range assetOutputs {
			log.Infof("  assetOutput[%d]: scriptKey=%x, "+
				"amount=%d",
				i,
				ao.Proof.Val.Asset.ScriptKey.PubKey.
					SerializeCompressed(),
				ao.Amount.Val)
		}

		// Select the sweep descriptor based on the witness type.
		// The breach path uses the revocation keyspend (the
		// 2nd-level output's tap tree's INTERNAL KEY is the
		// revocation key, so no merkle path is needed). The
		// non-breach success/timeout paths spend via the
		// CSV-delayed success leaf, so the control block must
		// commit to the full on-chain tap tree which includes
		// the asset commitment's AUX LEAF as a sibling. We get
		// the aux leaf from the allocation we just produced (it
		// matches the leaf the channel peer baked into the
		// pre-signed 2nd-level tx at commitment construction).
		switch {
		case isRevoke:
			sweepDesc = htlcSecondLevelRevokeSweepDesc(
				req.KeyRing, req.CsvDelay, htlcID,
			)
		default:
			var auxLeaf lfn.Option[txscript.TapLeaf]
			if len(secondLevelAllocs) > 0 {
				l, leafErr := secondLevelAllocs[0].AuxLeaf()
				if leafErr != nil {
					return lfn.Errf[returnType](
						"unable to derive second-"+
							"level aux leaf: %w",
						leafErr,
					)
				}
				auxLeaf = lfn.Some(l)
			}
			// For non-breach 2nd-level OUTPUT sweep (success or
			// timeout), the witness must verify against the
			// asset-level script key, which is the tweaked
			// taproot key of the asset-level tree. For breach
			// (TaprootHtlcSecondLevelRevoke), keyspend is used
			// and no control-block verification path runs -
			// keep the existing BTC-level desc to avoid
			// disturbing the breach flow.
			assetLevelDesc := !isRevoke
			sweepDesc = secondLevelHtlcOutputSweepDesc(
				req.KeyRing, req.CommitCsvDelay, auxLeaf,
				req.HtlcID, assetLevelDesc,
			)
		}

	default:
		return lfn.Errf[returnType]("unknown resolution type: %v",
			req.Type)
	}

	tapSweepDesc, err := sweepDesc.Unpack()
	if err != nil {
		return lfn.Err[tlv.Blob](err)
	}

	// Now that we know what output we're sweeping, before we proceed, we'll
	// import the relevant script key to disk. This way, we'll properly
	// recognize spends of it.
	if err := a.importOutputScriptKeys(tapSweepDesc); err != nil {
		return lfn.Errf[tlv.Blob]("unable to import output script "+
			"key: %w", err)
	}

	// To be able to construct all the proofs we need to spend later, we'll
	// make sure that this commitment transaction exists in our database. If
	// not, then we'll complete the proof, register the script keys, and
	// ship the pre-signed commitment transaction.
	ctx := context.Background()
	commitParcel, err := a.cfg.TxSender.QueryParcels(
		ctx, fn.Some(req.CommitTx.TxHash()), false,
	)
	if err != nil {
		return lfn.Err[returnType](err)
	}
	if len(commitParcel) == 0 {
		log.Infof("First time seeing commit_txid=%v, importing",
			req.CommitTx.TxHash())

		err := a.importCommitTx(req, commitState, fundingInfo)
		if err != nil {
			return lfn.Errf[returnType]("unable to import "+
				"commitment txn: %w", err)
		}
	} else {
		log.Infof("Commitment commit_txid=%v already imported, "+
			"skipping", req.CommitTx.TxHash())
	}

	// With the commitment imported, its HTLC set no longer needs to stay
	// in the stash.
	a.cfg.HtlcStash.Release(req.CommitTx.TxHash())

	// If the selected side holds no assets, the output being resolved is
	// BTC only and there is nothing for us to sweep. The commitment
	// transaction itself is still imported above, so its transfer is
	// recorded and its proofs delivered as for any other close. We return
	// an empty resolution, as we do without a commit blob, so lnd sweeps
	// the output as a plain one. Building sweep packets from an empty
	// input set would fail instead, and lnd treats that as a hard error
	// that stalls the whole close.
	if len(assetOutputs) == 0 {
		log.Infof("No asset outputs to sweep for contract_type=%v, "+
			"chan_point=%v, returning empty resolution", req.Type,
			req.ChanPoint)

		return lfn.Err[tlv.Blob](nil)
	}

	if req.CommitTx == nil {
		return lfn.Errf[returnType]("no commitment transaction "+
			"found for chan_point=%v", req.ChanPoint)
	}
	commitTx := *req.CommitTx

	// The input proofs above were made originally using the fake commit tx
	// as an anchor. We now know the real commit tx, so we'll bind each
	// proof to the actual commitment output that carries the asset.
	// For all second-level sweep flows the asset outputs have already
	// been replaced with second-level outputs (anchored to the
	// second-level tx) earlier in this function, so we skip re-anchoring
	// to the commitment tx: doing so would fail to find a matching
	// commit output.
	isSecondLevelSweep := req.Type == input.TaprootHtlcSecondLevelRevoke ||
		req.Type == input.TaprootHtlcAcceptedSuccessSecondLevel ||
		req.Type == input.TaprootHtlcOfferedTimeoutSecondLevel
	if !isSecondLevelSweep {
		// For second-level sweeps, the proof's AnchorTx and
		// OutputIndex are set above to reference the second-level
		// tx. For all other types, re-anchor to the commitment tx.
		if err := reanchorAssetOutputs(
			ctx, a.cfg.ChainBridge, commitTx,
			req.CommitTxBlockHeight, assetOutputs,
		); err != nil {
			return lfn.Errf[returnType]("unable to re-anchor "+
				"asset outputs: %w", err)
		}
	}

	// With the proofs bound to the confirmed commitment transaction, we
	// can materialize the outputs we're sweeping as assets in our local
	// database. We can't rely on the commitment transaction's own transfer
	// to create these asset rows: its output locality snapshot is taken
	// when the transfer is stored, which races the per-contract script key
	// imports above, so outputs whose resolution arrives late would never
	// be materialized. The porter marks the swept asset as spent when the
	// sweep transaction confirms and fails the transfer permanently if the
	// asset row is missing at that point.
	if err := a.materializeAssetOutputs(ctx, assetOutputs); err != nil {
		return lfn.Errf[returnType]("unable to materialize asset "+
			"outputs: %w", err)
	}

	log.Infof("Sweeping %v asset outputs (second_level=%v): %v",
		len(assetOutputs), needsSecondLevel,
		limitSpewer.Sdump(assetOutputs))

	// For the non-breach 2nd-level OUTPUT sweep types we don't have a
	// real first-level sweep to construct: the corresponding 2nd-level
	// HTLC tx was already published by lnd's resolver directly, and what
	// we're producing here is just the asset-level blob for the
	// subsequent output sweep. Construct that blob directly using the
	// placeholder secondLevelPkts pattern that the existing
	// needsSecondLevel branch relies on, so the sweeper's later
	// SetAnchorInternalKey / signSweepVpackets steps work the same way
	// they do for a normal force-close OUTPUT sweep.
	//
	// The breach revocation case (isRevoke) keeps the original
	// firstLevel-only blob shape: its OUTPUT sweep is a single keyspend
	// via the revocation key, no second-level signing layer is needed.
	isNonBreachSecondLevelOutput :=
		req.Type == input.TaprootHtlcAcceptedSuccessSecondLevel ||
			req.Type == input.TaprootHtlcOfferedTimeoutSecondLevel
	if isNonBreachSecondLevelOutput {
		return a.buildSecondLevelOutputSweepBlob(
			req, assetOutputs, tapSweepDesc,
			CommitmentSTXOFeatures(commitState),
		)
	}

	// With the sweep desc constructed above, we'll create vPackets for each
	// of the local assets, then sign them all.
	firstLevelPkts, err := a.createAndSignSweepVpackets(
		assetOutputs, req, lfn.Ok(tapSweepDesc.firstLevel),
	).Unpack()
	if err != nil {
		return lfn.Err[tlv.Blob](err)
	}

	type packetList = []*tappsbt.VPacket
	var (
		secondLevelPkts    packetList
		secondLevelSigDesc lfn.Option[cmsg.TapscriptSigDesc]
	)

	// We'll only need a set of second level packets if we're sweeping a set
	// of HTLC outputs on the local party's commitment transaction.
	if needsSecondLevel {
		log.Infof("Creating+signing 2nd level vPkts")

		// We'll make a placeholder for the second level output based
		// on the assetID+value tuples.
		secondLevelInputs := fn.Map(
			assetOutputs,
			func(a *cmsg.AssetOutput) *cmsg.AssetOutput {
				return cmsg.NewAssetOutput(
					a.AssetID.Val, a.Amount.Val,
					a.Proof.Val,
				)
			},
		)

		// Unlike the first level packets, we can't yet sign the second
		// level packets yet, as we don't know what the sweeping
		// transaction will look like. So we'll just create them.
		secondLevelPkts, err = lfn.MapOption(
			//nolint:lll
			func(desc tapscriptSweepDesc) lfn.Result[packetList] {
				return a.createSweepVpackets(
					secondLevelInputs, lfn.Ok(desc), req,
				)
			},
		)(tapSweepDesc.secondLevel).UnwrapOr(
			lfn.Ok[packetList](nil),
		).Unpack()
		if err != nil {
			return lfn.Errf[tlv.Blob]("unable to make "+
				"second level pkts: %w", err)
		}

		// We'll update some of the details of the 2nd level pkt based
		// on the first lvl packet created above (as we don't yet have
		// the full proof for the first lvl packet above).
		for pktIdx, vPkt := range secondLevelPkts {
			prevAsset := firstLevelPkts[pktIdx].Outputs[0].Asset

			for inputIdx, vIn := range vPkt.Inputs {
				//nolint:lll
				prevScriptKey := prevAsset.ScriptKey
				vIn.PrevID.ScriptKey = asset.ToSerialized(
					prevScriptKey.PubKey,
				)

				vPkt.SetInputAsset(inputIdx, prevAsset)
			}
		}

		// With the vPackets fully generated and signed above, we'll
		// serialize it into a resolution blob to return.
		secondLevelSigDesc = lfn.MapOption(
			func(d tapscriptSweepDesc) cmsg.TapscriptSigDesc {
				return cmsg.NewTapscriptSigDesc(
					d.scriptTree.TapTweak(),
					d.ctrlBlockBytes,
				)
			},
		)(tapSweepDesc.secondLevel)
	}

	// The pre-signed outputs commit to the alt leaves of the commitment
	// they belong to, which the sweeper needs to reproduce.
	stxoFeatures := CommitmentSTXOFeatures(commitState)
	res := cmsg.NewContractResolution(
		firstLevelPkts, secondLevelPkts, secondLevelSigDesc,
		stxoFeatures.STXO, stxoFeatures.Spender,
	)

	var b bytes.Buffer
	if err := res.Encode(&b); err != nil {
		return lfn.Err[tlv.Blob](err)
	}

	return lfn.Ok(b.Bytes())
}

// buildSecondLevelOutputSweepBlob constructs the resolution blob returned
// for the non-breach 2nd-level output sweep witness types
// (TaprootHtlcAcceptedSuccessSecondLevel /
// TaprootHtlcOfferedTimeoutSecondLevel).
//
// Under DeterministicHTLCs the second-level HTLC tx is published directly
// by the resolver via PublishTx; we're called from the sweep success /
// timeout resolver's re-resolve hook after it's already confirmed, with
// assetOutputs already replaced by the post-import second-level outputs.
//
// The resulting blob mirrors the *second-level half* that the original
// force-close blob would have carried under the normal needsSecondLevel
// path: a single placeholder second-level vPacket whose AnchorOutputIndex
// and AnchorOutputInternalKey are left for the sweeper to fill in at
// sweep time, plus a TapscriptSigDesc that tells the sweeper how to
// re-sign once the actual sweep tx is known.
func (a *AuxSweeper) buildSecondLevelOutputSweepBlob(req lnwallet.ResolutionReq,
	assetOutputs []*cmsg.AssetOutput, tapSweepDesc tapscriptSweepDescs,
	stxoFeatures STXOFeatures) lfn.Result[tlv.Blob] {

	type returnType = tlv.Blob

	// We carry the asset state at the 2nd-level output into the
	// sweep packets as placeholders: exactly as the
	// needsSecondLevel branch does. The sweeper later updates the
	// AnchorOutputInternalKey on each output and re-signs via
	// signSweepVpackets using the TapscriptSigDesc we attach below.
	secondLevelInputs := fn.Map(
		assetOutputs,
		func(a *cmsg.AssetOutput) *cmsg.AssetOutput {
			return cmsg.NewAssetOutput(
				a.AssetID.Val, a.Amount.Val, a.Proof.Val,
			)
		},
	)

	secondLevelPkts, err := a.createSweepVpackets(
		secondLevelInputs, lfn.Ok(tapSweepDesc.firstLevel), req,
	).Unpack()
	if err != nil {
		return lfn.Errf[returnType]("unable to build second-level "+
			"output sweep pkts: %w", err)
	}

	// Bind each vPacket input to the actual asset state at the
	// 2nd-level output (the asset whose proof we just imported).
	for pktIdx, vPkt := range secondLevelPkts {
		if pktIdx >= len(assetOutputs) {
			return lfn.Errf[returnType]("vPkt index %d out of "+
				"range (have %d assetOutputs)", pktIdx,
				len(assetOutputs))
		}
		prevAsset := assetOutputs[pktIdx].Proof.Val.Asset

		for inputIdx, vIn := range vPkt.Inputs {
			vIn.PrevID.ScriptKey = asset.ToSerialized(
				prevAsset.ScriptKey.PubKey,
			)
			vPkt.SetInputAsset(inputIdx, &prevAsset)
		}
	}

	// Synthesize the SigDesc from the same sweep descriptor we built
	// for the output spend. The sweeper uses TapTweak / CtrlBlock to
	// produce the sweep tx's spending witness once the sweep txid is
	// known.
	secondLevelSigDesc := lfn.Some(cmsg.NewTapscriptSigDesc(
		tapSweepDesc.firstLevel.scriptTree.TapTweak(),
		tapSweepDesc.firstLevel.ctrlBlockBytes,
	))

	res := cmsg.NewContractResolution(
		nil, secondLevelPkts, secondLevelSigDesc, stxoFeatures.STXO,
		stxoFeatures.Spender,
	)

	var b bytes.Buffer
	if err := res.Encode(&b); err != nil {
		return lfn.Err[tlv.Blob](err)
	}

	return lfn.Ok(b.Bytes())
}

// preimageDesc is a helper struct that contains the preimage and the witness
// index that the preimage should be placed within the witness stack. This is
// useful as in an earlier step, we've already pre-signed the witness, but will
// learn of the preimage later.
type preimageDesc struct {
	// preimage is the preimage that we'll use to update the witness stack.
	preimage lntypes.Preimage

	// witnessIndex is the index within the witness stack that the preimage
	// should be placed at.
	witnessIndex int
}

// blobWithWitnessInfo is a helper struct that contains a resolution blob, along
// with optional preimage information. If the preimage information is present,
// then we'll use this to update the witness stack of the final vPacket before
// we anchor it into the sweep output.
type blobWithWitnessInfo struct {
	// resolutionBlob is the serialized resolution blob that contains the
	// vPackets.
	resolutionBlob tlv.Blob

	// input is the sweep input that we created this blob using.
	input input.Input

	// preimageInfo is an optional field that contains the preimage and info
	// w.r.t where to place it in the witness stack.
	preimageInfo lfn.Option[preimageDesc]

	// secondLevel indicates if this is a second level sweep.
	secondLevel bool
}

// newBlobWithWitnessInfo creates a new blobWithWitnessInfo struct from a passed
// input.Input, which stores the resolution blob and other information.
func newBlobWithWitnessInfo(i input.Input) blobWithWitnessInfo {
	// If this is a success input, then we'll need to extract the preimage
	// from the inner struct, so we can update the witness stack.
	var (
		preimageInfo lfn.Option[preimageDesc]
		secondLevel  bool
	)
	switch i.WitnessType() {
	// This is the case when we're sweeping the HTLC output on our local

	// commitment transaction via a second level HTLC.
	//
	// The final witness stack is:
	//  * <sender sig> <receiver sig> <preimage> <success_script>
	//    <control_block>
	//
	// So we'll place the preimage at index 2.
	case input.TaprootHtlcAcceptedLocalSuccess:
		preimage := i.Preimage()

		preimageInfo = lfn.MapOption(
			func(p lntypes.Preimage) preimageDesc {
				return preimageDesc{
					preimage:     p,
					witnessIndex: 2,
				}
			},
		)(preimage)

	// This is the case when we're sweeping the HTLC output we received on
	// the remote party's version of the commitment transaction.
	//
	// The final witness stack is:
	//  <receiver sig> <preimage> <success_script> <control_block>
	//
	//  So we'll place the preimage at index 1.
	case input.TaprootHtlcAcceptedRemoteSuccess:
		preimage := i.Preimage()

		preimageInfo = lfn.MapOption(
			func(p lntypes.Preimage) preimageDesc {
				return preimageDesc{
					preimage:     p,
					witnessIndex: 1,
				}
			},
		)(preimage)

	// For second level sweeps, we don't need to note anything about a
	// preimage, but will note that this is a second level output.
	case input.TaprootHtlcOfferedTimeoutSecondLevel:
		fallthrough
	case input.TaprootHtlcAcceptedSuccessSecondLevel:
		secondLevel = true
	}

	// We already know this has a blob from the filter in an earlier step.
	return blobWithWitnessInfo{
		resolutionBlob: i.ResolutionBlob().UnwrapOr(nil),
		input:          i,
		preimageInfo:   preimageInfo,
		secondLevel:    secondLevel,
	}
}

// prepVpkts decodes the set of vPkts, supplementing them as needed to ensure
// all inputs can be swept properly.
func prepVpkts(bRes blobWithWitnessInfo,
	secondLevel bool) (*vPktsWithInput, error) {

	var res cmsg.ContractResolution
	err := res.Decode(bytes.NewReader(bRes.resolutionBlob))
	if err != nil {
		return nil, err
	}

	// For each vPacket, if we have a preimage to insert, then we'll we'll
	// update the witness to insert the preimage at the correct index.
	var tapSigDesc lfn.Option[cmsg.TapscriptSigDesc]
	pkts := res.Vpkts1()
	if secondLevel {
		pkts = res.Vpkts2()
		tapSigDesc = res.SigDescs()
	}

	err = lfn.MapOptionZ(bRes.preimageInfo, func(p preimageDesc) error {
		for _, pkt := range pkts {
			newAsset := pkt.Outputs[0].Asset

			prevWitness := newAsset.PrevWitnesses[0].TxWitness
			prevWitness = slices.Insert(
				prevWitness, p.witnessIndex,
				p.preimage[:],
			)
			err := newAsset.UpdateTxWitness(0, prevWitness)
			if err != nil {
				return err
			}
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	set := &vPktsWithInput{
		vPkts:      pkts,
		btcInput:   bRes.input,
		tapSigDesc: tapSigDesc,
	}

	// A pre-signed output commits to the alt leaves of the commitment it
	// belongs to. A resolution that predates the record was made for an
	// output that commits to the STXOs. Any other output is ours alone.
	set.stxoFeatures = sweepOutputSTXOFeatures
	if set.isPresigned() {
		set.stxoFeatures = STXOFeatures{
			STXO:    res.STXOLeaves().UnwrapOr(true),
			Spender: res.SpenderLeaves().UnwrapOr(false),
		}
		set.stxoFeatures.Spender = set.stxoFeatures.STXO &&
			set.stxoFeatures.Spender
	}

	return set, nil
}

// extractInputVPackets extracts the vPackets from the inputs passed in. If
// none of the inputs have any resolution blobs. Then an empty slice will be
// returned.
func extractInputVPackets(inputs []input.Input) lfn.Result[sweepVpkts] {
	// First, we'll extract the set of resolution blobs from the inputs
	// passed in.
	relevantInputs := fn.Filter(inputs, func(i input.Input) bool {
		return i.ResolutionBlob().IsSome()
	})
	resolutionInfo := fn.Map(
		relevantInputs, newBlobWithWitnessInfo,
	)

	firstLevelSweeps := lfn.Filter(
		resolutionInfo,
		func(info blobWithWitnessInfo) bool {
			return !info.secondLevel
		},
	)
	secondLevelSweeps := lfn.Filter(
		resolutionInfo,
		func(info blobWithWitnessInfo) bool {
			return info.secondLevel
		},
	)

	// With our set of resolution inputs extracted, we'll now decode them in
	// the vPackets we'll use to generate the output to addr.
	var vPkts1 []vPktsWithInput
	for _, bRes := range firstLevelSweeps {
		vpkt, err := prepVpkts(bRes, false)
		if err != nil {
			return lfn.Err[sweepVpkts](err)
		}

		vPkts1 = append(vPkts1, *vpkt)
	}

	var vPkts2 []vPktsWithInput
	for _, bRes := range secondLevelSweeps {
		vpkt, err := prepVpkts(bRes, true)
		if err != nil {
			return lfn.Err[sweepVpkts](err)
		}

		vPkts2 = append(vPkts2, *vpkt)
	}

	return lfn.Ok(sweepVpkts{
		firstLevel:  vPkts1,
		secondLevel: vPkts2,
	})
}

// sweepContracts takes a set of inputs, and the change address we'd use to
// sweep then, then maybe generate an extra sweep output that we should add to
// the sweeping transaction.
func (a *AuxSweeper) sweepContracts(inputs []input.Input,
	change lnwallet.AddrWithKey) lfn.Result[sweep.SweepOutput] {

	type returnType = sweep.SweepOutput

	// If none of the inputs have a resolution blob, then we have nothing
	// to generate.
	if fn.NotAny(inputs, func(i input.Input) bool {
		return !i.ResolutionBlob().IsNone()
	}) {

		return lfn.Err[returnType](nil)
	}

	// TODO(roasbeef): can pipline entire thing instead?

	// Now that we know we have a relevant input set, extract all the
	// vPackets from the inputs.
	sPkts, err := extractInputVPackets(inputs).Unpack()
	if err != nil {
		return lfn.Err[returnType](err)
	}

	log.Infof("Generating anchor output for vpkts=%v",
		limitSpewer.Sdump(sPkts))

	// If this is a sweep from the local commitment transaction. Then we'll
	// have both the first and second level sweeps. However for the first
	// sweep, it's a broadcast of a pre-signed transaction, so we don't need
	// an anchor output for those.
	directPkts := sPkts.directSpendPkts()

	// If there're no direct level vPkts, then we can just return a nil
	// error as we don't have a real sweep output to create.
	if len(directPkts) == 0 {
		return lfn.Err[sweep.SweepOutput](nil)
	}

	// At this point, now that we're about to generate a new output, we'll
	// need an internal key, so we can update all the vPkts.
	//
	// TODO(roasbeef); cache used internal key to prevent addr inflation
	// equiv?
	internalKey, err := a.cfg.AddrBook.NextInternalKey(
		context.Background(), asset.TaprootAssetsKeyFamily,
	)
	if err != nil {
		return lfn.Err[returnType](err)
	}
	for idx := range directPkts {
		for _, vOut := range directPkts[idx].Outputs {
			vOut.SetAnchorInternalKey(
				internalKey, a.cfg.ChainParams.HDCoinType,
			)
		}
	}

	// For any second level outputs we're sweeping, we'll need to sign for
	// it, as now we know the txid of the sweeping transaction. We'll do
	// this again when we register for the final broadcast, we we need to
	// sign the right prevIDs.
	for _, sweepSet := range sPkts.secondLevel {
		for _, vPkt := range sweepSet.vPkts {
			prevOut := sweepSet.btcInput.OutPoint()
			for _, vIn := range vPkt.Inputs {
				vIn.PrevID.OutPoint = prevOut
			}
			for _, vOut := range vPkt.Outputs {
				//nolint:lll
				vOut.Asset.PrevWitnesses[0].PrevID.OutPoint = prevOut
			}
		}
	}

	// Now that we have our set of resolutions, we'll make a new commitment
	// out of all the vPackets contained. The alt leaves of each output are
	// set by the features of its packet set.
	if err := addAltLeaves(sPkts.allVpktsWithInput()); err != nil {
		return lfn.Err[returnType](err)
	}
	outCommitments, err := tapsend.CreateOutputCommitments(
		directPkts, tapsend.WithNoSTXOProofs(),
	)
	if err != nil {
		return lfn.Errf[returnType]("unable to create "+
			"output commitments: %w", err)
	}

	// We should only have a single output commitment at this point.
	if len(outCommitments) != 1 {
		return lfn.Errf[returnType]("expected a single output "+
			"commitment, got: %v", len(outCommitments))
	}

	// With the output commitments created, we'll now create the anchor
	// output script that commits to all the sweeps we've generated.
	anchorPkScript, _, _, err := tapsend.AnchorOutputScript(
		internalKey.PubKey, nil, outCommitments[0],
	)
	if err != nil {
		return lfn.Err[returnType](err)
	}

	return lfn.Ok(sweep.SweepOutput{
		TxOut: wire.TxOut{
			PkScript: anchorPkScript,
			Value:    int64(sweepAnchorOutputAmt),
		},
		IsExtra:     true,
		InternalKey: lfn.Some(internalKey),
	})
}

// sweepExclusionProofGen returns an exclusion proof generator that covers
// all non-asset outputs of the final sweep transaction. Output roles are
// derived from the transaction itself rather than an assumed layout: lnd
// places any required outputs (pre-signed second level HTLC outputs) first,
// appends the shared asset output after those, and omits the change output
// entirely when it would be dust. The given packets are those anchored in the
// sweep transaction.
func sweepExclusionProofGen(sweepTx *wire.MsgTx,
	changeAddr lnwallet.AddrWithKey,
	vPkts []*tappsbt.VPacket) tapsend.ExclusionProofGenerator {

	changeInternalKey := changeAddr.InternalKey

	return func(target *proof.BaseProofParams,
		isAnchor tapsend.IsAnchor) error {

		for idx, txOut := range sweepTx.TxOut {
			outputIndex := uint32(idx)

			// Outputs that carry an asset commitment already get
			// their inclusion and exclusion proofs from the
			// commitment machinery.
			if isAnchor(outputIndex) {
				continue
			}

			// Only P2TR outputs are able to commit to assets, so
			// no other output type needs an exclusion proof.
			if !txscript.IsPayToTaproot(txOut.PkScript) {
				continue
			}

			// Besides the BIP-86 change output, the only non-asset
			// P2TR outputs we know how to prove exclusion for are
			// plain second level HTLC outputs that share the
			// script tree of an asset output. Any other P2TR
			// output (a foreign required output co-batched by the
			// sweeper) can't be proven, so we reject the sweep
			// instead of producing invalid proofs.
			isChange := bytes.Equal(
				txOut.PkScript, changeAddr.DeliveryAddress,
			)
			if !isChange {
				eProof, err := plainSiblingProof(
					outputIndex, txOut.PkScript, vPkts,
				)
				if err != nil {
					return err
				}

				target.ExclusionProofs = append(
					target.ExclusionProofs, *eProof,
				)

				continue
			}

			iKey, err := changeInternalKey.UnwrapOrErr(
				fmt.Errorf("change internal key not " +
					"populated"),
			)
			if err != nil {
				return err
			}

			target.ExclusionProofs = append(
				target.ExclusionProofs, proof.TaprootProof{
					OutputIndex: outputIndex,
					InternalKey: iKey.PubKey,
					TapscriptProof: &proof.TapscriptProof{
						Bip86: true,
					},
				},
			)
		}

		return nil
	}
}

// plainSiblingProof returns an exclusion proof for the sweep output with the
// given index and pkScript, if that output commits to the anchor internal key
// and tapscript sibling leaf of one of the outputs of the given packets alone.
// All second level HTLC outputs of a commitment share a script tree, and an
// asset second level output only adds its asset commitment next to the leaf
// of that tree. So this proves the plain second level output of a BTC-only
// HTLC that lnd batches with the second level output of an asset HTLC of the
// same commitment. Matching the full pkScript makes the proof exact.
func plainSiblingProof(outputIndex uint32, pkScript []byte,
	vPkts []*tappsbt.VPacket) (*proof.TaprootProof, error) {

	for _, vPkt := range vPkts {
		for _, vOut := range vPkt.Outputs {
			sibling := vOut.AnchorOutputTapscriptSibling
			if vOut.AnchorOutputInternalKey == nil ||
				sibling.IsEmpty() ||
				sibling.Type() != commitment.LeafPreimage {

				continue
			}

			eProof := proof.TaprootProof{
				OutputIndex: outputIndex,
				InternalKey: vOut.AnchorOutputInternalKey,
				TapscriptProof: &proof.TapscriptProof{
					TapPreimage1: sibling,
				},
			}
			taprootKey, err := eProof.DeriveByTapscriptProof()
			if err != nil {
				return nil, fmt.Errorf("unable to derive "+
					"plain sibling output key: %w", err)
			}
			plainScript, err := txscript.PayToTaprootScript(
				taprootKey,
			)
			if err != nil {
				return nil, err
			}

			if bytes.Equal(pkScript, plainScript) {
				return &eProof, nil
			}
		}
	}

	return nil, fmt.Errorf("unable to create exclusion proof for "+
		"unknown P2TR output %d of sweep tx", outputIndex)
}

// reanchorDirectSweeps points the direct (non pre-signed) sweep packets at
// the actual position of the shared asset output within the final sweep
// transaction. lnd places any required outputs (pre-signed second level HTLC
// outputs) before the extra sweep output it was handed, so the final position
// is only known at broadcast time. We locate it by its pkScript.
func reanchorDirectSweeps(directPkts []*tappsbt.VPacket, sweepTx *wire.MsgTx,
	assetTxOut sweep.SweepOutput, hdCoinType uint32) error {

	iKey, err := assetTxOut.InternalKey.UnwrapOrErr(
		fmt.Errorf("internal key not populated"),
	)
	if err != nil {
		return err
	}

	assetOutputIndex := -1
	for idx, txOut := range sweepTx.TxOut {
		if bytes.Equal(txOut.PkScript, assetTxOut.TxOut.PkScript) {
			assetOutputIndex = idx
			break
		}
	}
	if assetOutputIndex < 0 {
		return fmt.Errorf("unable to find asset sweep output in "+
			"sweep tx %v", sweepTx.TxHash())
	}

	// We'll also set the anchor internal key again for all the vOuts.
	// Second level packets already commit to the internal key of the
	// vOut, so they're left alone.
	for idx := range directPkts {
		for _, vOut := range directPkts[idx].Outputs {
			vOut.AnchorOutputIndex = uint32(assetOutputIndex)
			vOut.SetAnchorInternalKey(iKey, hdCoinType)
		}
	}

	return nil
}

// registerAndBroadcastSweep finalizes a sweep attempt by generating a
// transition proof for it, then registering the sweep with the porter.
func (a *AuxSweeper) registerAndBroadcastSweep(req *sweep.BumpRequest,
	sweepTx *wire.MsgTx, fee btcutil.Amount,
	outpointToTxIndex map[wire.OutPoint]int) error {

	// Replacement handling. A sweep replacement (RBF, CPFP, or an
	// input-set change on fee-bump) reaches here as a fresh call
	// with a different txid, which the porter registers as a new
	// anchoring keyed on that txid. Original and replacement live
	// side by side; when the replacement buries, the original's
	// EvaluateCandidate treats it as a foreign spend of its trigger
	// inputs, which drives the original anchoring through
	// Conflicted to Abandoned. The porter's OnAbandoned handler
	// compensates the abandoned transfer (transfer superseded,
	// UTXOs unswept, leases released, passive assets restored), so
	// no upsert-in-place is required here — form-change composition
	// handles it structurally.

	// Check if this sweep was already registered (e.g. after a
	// restart). The porter's InsertAssetTransfer is a plain INSERT,
	// so duplicate calls would create duplicate transfer rows.
	sweepTxHash := sweepTx.TxHash()

	existingParcels, err := a.cfg.TxSender.QueryParcels(
		context.Background(), fn.Some(sweepTxHash), false,
	)
	if err != nil {
		return fmt.Errorf("querying sweep parcels: %w", err)
	}
	if len(existingParcels) > 0 {
		log.Infof("Sweep tx %v already registered, skipping",
			sweepTxHash)
		return nil
	}

	log.Infof("Register broadcast of sweep_tx=%v",
		limitSpewer.Sdump(sweepTx))

	// In order to properly register the sweep, we'll need to first extra a
	// unified set of vPackets from the specified inputs.
	vPkts, err := extractInputVPackets(req.Inputs).Unpack()
	if err != nil {
		return err
	}

	// If we don't have any vPackets that had our resolution data in them,
	// then we can exit early.
	if len(vPkts.firstLevel) == 0 && len(vPkts.secondLevel) == 0 {
		log.Infof("Sweep request had no vPkts, exiting")
		return nil
	}

	// If this is a transaction that's only sweeping HTLC outputs via a
	// pre-signed transaction, then we won't actually have an extra sweep
	// output. Otherwise, we'll need the extra sweep output to re-anchor
	// the direct spend packets to its actual position in the final
	// transaction.
	directPkts := vPkts.directSpendPkts()
	if len(directPkts) > 0 && req.ExtraTxOut.IsNone() {
		return fmt.Errorf("direct sweep packets present, but no " +
			"extra sweep output")
	}
	err = lfn.MapOptionZ(
		req.ExtraTxOut,
		func(extraTxOut sweep.SweepOutput) error {
			return reanchorDirectSweeps(
				directPkts, sweepTx, extraTxOut,
				a.cfg.ChainParams.HDCoinType,
			)
		},
	)
	if err != nil {
		return err
	}

	// For first level outputs, ensure PrevID.OutPoint matches the actual
	// BTC input outpoint. This is critical for second-level revoke inputs
	// where the vPacket's PrevID.OutPoint still references the commitment
	// HTLC output, but the justice tx actually spends the second-level tx
	// output. Without this update, the Porter cannot find the input proof.
	for _, sweepSet := range vPkts.firstLevel {
		actualOutpoint := sweepSet.btcInput.OutPoint()
		for _, vPkt := range sweepSet.vPkts {
			for _, vIn := range vPkt.Inputs {
				if vIn.PrevID.OutPoint != actualOutpoint {
					log.Infof("Updating firstLevel "+
						"PrevID.OutPoint from %v "+
						"to %v",
						vIn.PrevID.OutPoint,
						actualOutpoint)

					vIn.PrevID.OutPoint = actualOutpoint
				}
			}

			for _, vOut := range vPkt.Outputs {
				prevWit := &vOut.Asset.PrevWitnesses[0]
				if prevWit.PrevID.OutPoint != actualOutpoint {
					prevWit.PrevID.OutPoint = actualOutpoint
				}
			}
		}
	}

	// A revoked HTLC that was taken to the second level is swept from its
	// second-level output, while its resolution blob may still carry the
	// commit-level proof. The second-level proof was imported when the
	// contract was resolved against the second-level transaction, so we
	// replace the stale proofs of such inputs with the latest ones from
	// the archive. Regular first-level sweeps have the right proofs in
	// their resolution blob.
	isSecondLevelRevoke := func(inp input.Input) bool {
		wt := inp.WitnessType()
		return wt == input.HtlcSecondLevelRevoke ||
			wt == input.TaprootHtlcSecondLevelRevoke
	}
	for _, sweepPkt := range vPkts.firstLevel {
		if !isSecondLevelRevoke(sweepPkt.btcInput) {
			continue
		}

		ctx := context.Background()
		for _, vPkt := range sweepPkt.vPkts {
			for _, vIn := range vPkt.Inputs {
				last, err := a.fetchInputProof(ctx, vIn)
				if err != nil {
					return err
				}

				log.Infof("Replaced input proof for %v "+
					"(AnchorTx=%v, PrevOut=%v)",
					vIn.PrevID.OutPoint,
					last.AnchorTx.TxHash(), last.PrevOut)

				vIn.Proof = last
			}
		}
	}

	// For any second level outputs we're sweeping, we'll need to sign for
	// it, as now we know the txid of the sweeping transaction.
	for _, sweepSet := range vPkts.secondLevel {
		for _, vPkt := range sweepSet.vPkts {
			prevOut := sweepSet.btcInput.OutPoint()
			for _, vIn := range vPkt.Inputs {
				vIn.PrevID.OutPoint = prevOut
			}

			for _, vOut := range vPkt.Outputs {
				//nolint:lll
				vOut.Asset.PrevWitnesses[0].PrevID.OutPoint = prevOut
			}
		}
	}

	// For pre-signed HTLC txns we'll need to make sure we update the output
	// index in the vPkt. As the ordering is only determined at broadcast
	// time.
	if outpointToTxIndex != nil {
		for _, sweepPkt := range vPkts.allVpktsWithInput() {
			op := sweepPkt.btcInput.OutPoint()
			finalOutputIndex, ok := outpointToTxIndex[op]
			if !ok {
				continue
			}

			for _, vPkt := range sweepPkt.vPkts {
				for _, vOut := range vPkt.Outputs {
					vOut.AnchorOutputIndex = uint32(
						finalOutputIndex,
					)
				}
			}
		}
	}

	// If we have second level vPkts, then we'll need to sign them here, as
	// now we know the input we're spending which was set above.
	for _, sweepSet := range vPkts.secondLevel {
		tapSigDesc, err := sweepSet.tapSigDesc.UnwrapOrErr(
			fmt.Errorf("tap sig desc not populated"),
		)
		if err != nil {
			return err
		}

		err = a.signSweepVpackets(
			sweepSet.vPkts, *sweepSet.btcInput.SignDesc(),
			tapSigDesc.TapTweak.Val, tapSigDesc.CtrlBlock.Val,
			lfn.None[lnwallet.AuxSigDesc](),
			lfn.None[uint32](),
		)
		if err != nil {
			return fmt.Errorf("unable to sign second level "+
				"vPkts: %w", err)
		}
	}

	// Now that we have our vPkts, we'll re-create the output commitments.
	// The alt leaves of each output are set by the features of its packet
	// set, as a pre-signed output must commit to what it was signed for.
	if err := addAltLeaves(vPkts.allVpktsWithInput()); err != nil {
		return err
	}
	outCommitments, err := tapsend.CreateOutputCommitments(
		vPkts.allPkts(), tapsend.WithNoSTXOProofs(),
	)
	if err != nil {
		return fmt.Errorf("unable to create output "+
			"commitments: %w", err)
	}

	// Rather than assume the position of the change output, we derive
	// the exclusion proofs we need from the outputs of the final sweep
	// transaction itself.
	exclusionCreator := sweepExclusionProofGen(
		sweepTx, req.DeliveryAddress, vPkts.allPkts(),
	)

	// Before we ship off the packet, we'll update the transition proof for
	// all the relevant outputs. We use a custom proof suffix generator as
	// the non-asset outputs aren't backed by vPackets.
	//
	// TODO(roasbeef): base off allocations? then can serialize, then
	// re-use the logic
	allVpkts := vPkts.allPkts()
	for _, set := range vPkts.allVpktsWithInput() {
		err := createSweepProofSuffixes(
			sweepTx, set, outCommitments, allVpkts,
			exclusionCreator,
		)
		if err != nil {
			return err
		}
	}

	log.Infof("Proofs generated for sweep_tx=%v",
		limitSpewer.Sdump(sweepTx))

	// Add a best-effort height hint for sweep transactions.
	heightHint := fn.None[uint32]()
	currentHeight, err := a.cfg.ChainBridge.CurrentHeight(
		context.Background(),
	)
	if err != nil {
		log.Warnf("Unable to fetch current height for sweep tx %v "+
			"height hint: %v", sweepTx.TxHash(), err)
	} else {
		heightHint = fn.Some(currentHeight)
	}

	// With the output commitments re-created, we have all we need to log
	// and ship the transaction. The broadcast of a sweep is always owned
	// by lnd, so the porter only records the transfer and watches for
	// its confirmation, whether or not the transaction already confirmed.
	return shipChannelTxn(
		a.cfg.TxSender, sweepTx, outCommitments, allVpkts, int64(fee),
		heightHint,
	)
}

// fetchInputProof fetches the latest proof of the asset a virtual input
// spends from the proof archive. The asset ID is part of the lookup: the
// assets of several tranches of a grouped asset channel sit at the same
// outpoint under the same script key, and only the asset ID tells their
// proofs apart.
//
// A failure is returned to the caller, not skipped: the proof this replaces
// is known to be stale, so going on without the lookup could only produce a
// transfer whose proofs do not verify. lnd retries the notification.
func (a *AuxSweeper) fetchInputProof(ctx context.Context,
	vIn *tappsbt.VInput) (*proof.Proof, error) {

	assetID := vIn.PrevID.ID
	locator := proof.Locator{
		AssetID:   &assetID,
		ScriptKey: *vIn.Asset().ScriptKey.PubKey,
		OutPoint:  &vIn.PrevID.OutPoint,
	}

	proofBlob, err := a.cfg.ProofArchive.FetchProof(ctx, locator)
	if err != nil {
		return nil, fmt.Errorf("unable to look up input proof for "+
			"%v (asset_id=%v): %w", vIn.PrevID.OutPoint, assetID,
			err)
	}

	var f proof.File
	if err := f.Decode(bytes.NewReader(proofBlob)); err != nil {
		return nil, fmt.Errorf("unable to decode input proof for "+
			"%v (asset_id=%v): %w", vIn.PrevID.OutPoint, assetID,
			err)
	}

	last, err := f.LastProof()
	if err != nil {
		return nil, fmt.Errorf("unable to get last input proof for "+
			"%v (asset_id=%v): %w", vIn.PrevID.OutPoint, assetID,
			err)
	}

	return last, nil
}

// createSweepProofSuffixes creates the proof suffixes of the outputs of the
// vPkts of the given packet set, for the given sweep transaction.
func createSweepProofSuffixes(sweepTx *wire.MsgTx, set vPktsWithInput,
	outCommitments tappsbt.OutputCommitments, allVpkts []*tappsbt.VPacket,
	exclusionCreator tapsend.ExclusionProofGenerator) error {

	proofOpts := set.stxoFeatures.ProofOpts()
	for _, vPkt := range set.vPkts {
		for outIdx := range vPkt.Outputs {
			proofSuffix, err := tapsend.CreateProofSuffixCustom(
				sweepTx, vPkt, outCommitments, outIdx, allVpkts,
				exclusionCreator, proofOpts...,
			)
			if err != nil {
				return fmt.Errorf("unable to create proof "+
					"suffix for output %d: %w", outIdx, err)
			}

			vPkt.Outputs[outIdx].ProofSuffix = proofSuffix
		}
	}

	return nil
}

// contractResolver is the main loop that resolves contract resolution
// requests.
//
// NOTE: This MUST be run as a goroutine.
func (a *AuxSweeper) contractResolver() {
	defer a.wg.Done()

	for {
		select {
		case req := <-a.resolutionReqs:
			req.resp <- a.resolveContract(req.req)

		case req := <-a.sweepAddrReqs:
			req.resp <- a.sweepContracts(req.inputs, req.change)

		case req := <-a.broadcastReqs:
			req.resp <- a.registerAndBroadcastSweep(
				req.req, req.tx, req.fee,
				req.outpointToTxIndex,
			)

		case <-a.quit:
			return
		}
	}
}

// hasResolutionBlobs returns true if any of the inputs carries a resolution
// blob, which is only ever the case for an output of an asset channel.
func hasResolutionBlobs(inputs []input.Input) bool {
	return fn.Any(inputs, func(i input.Input) bool {
		return i.ResolutionBlob().IsSome()
	})
}

// ResolveContract attempts to obtain a resolution blob for the specified
// contract.
func (a *AuxSweeper) ResolveContract(
	req lnwallet.ResolutionReq) lfn.Result[tlv.Blob] {

	type returnType = tlv.Blob

	// A request without a commit blob belongs to a plain BTC channel, so
	// there is nothing for us to resolve. We answer it right here instead
	// of queueing it behind the contract resolver: that goroutine serves
	// every channel in turn and may be busy fetching proofs for an asset
	// channel, and the breach arbiter and channel arbitrators of plain
	// channels must never wait on that.
	if req.CommitBlob.IsNone() {
		return lfn.Err[returnType](nil)
	}

	auxReq := &resolutionReq{
		req:  req,
		resp: make(chan lfn.Result[tlv.Blob], 1),
	}

	if !fn.SendOrQuit(a.resolutionReqs, auxReq, a.quit) {
		return lfn.Errf[returnType]("aux sweeper stopped")
	}

	resp, quitErr := fn.RecvResp(auxReq.resp, nil, a.quit)
	if quitErr != nil {
		return lfn.Err[returnType](quitErr)
	}

	return resp
}

// DeriveSweepAddr takes a set of inputs, and the change address we'd use to
// sweep them, and maybe results an extra sweep output that we should add to
// the sweeping transaction.
func (a *AuxSweeper) DeriveSweepAddr(inputs []input.Input,
	change lnwallet.AddrWithKey) lfn.Result[sweep.SweepOutput] {

	type returnType = sweep.SweepOutput

	// If none of the inputs carries a resolution blob, then this is a
	// sweep of plain BTC outputs only and there is no asset output to
	// add. Answer here so the sweeper never waits on the contract
	// resolver for a plain channel.
	if !hasResolutionBlobs(inputs) {
		return lfn.Err[returnType](nil)
	}

	auxReq := &sweepAddrReq{
		inputs: inputs,
		change: change,
		resp:   make(chan lfn.Result[sweep.SweepOutput], 1),
	}

	if !fn.SendOrQuit(a.sweepAddrReqs, auxReq, a.quit) {
		return lfn.Err[returnType](fmt.Errorf("aux sweeper stopped"))
	}

	resp, quitErr := fn.RecvResp(auxReq.resp, nil, a.quit)
	if quitErr != nil {
		return lfn.Err[returnType](quitErr)
	}

	return resp
}

// ExtraBudgetForInputs takes a set of inputs and maybe returns an extra budget
// that should be added to the sweep transaction.
func ExtraBudgetForInputs(inputs []input.Input) lfn.Result[btcutil.Amount] {
	// Asset-carrying outputs hold a token BTC amount that is unrelated to
	// the value of the assets they carry, so the sweeper generally needs
	// extra budget (pulled from wallet UTXOs) to get an asset sweep
	// confirmed.
	//
	// The exception is second-level HTLC outputs: under
	// DeterministicHTLCs they self-fund (after the pre-signed second
	// level fee and anchor are deducted they still carry enough BTC to
	// cover floor-rate sweep fees), and any positive budget drives lnd
	// to pull wallet UTXOs into the sweep tx, where the chained anchor
	// outputs make btcwallet's UTXO accounting drift from btcd's by
	// AnchorSize-sized increments and the bundled sweep is rejected from
	// the mempool. We therefore return zero budget for second-level
	// output sweeps only, and keep the regular budget for every other
	// aux input (commitment sweeps, breach keyspends, first-level HTLC
	// sweeps), whose asset value would otherwise be lost whenever fees
	// exceed the token BTC amount.
	var extraBudget btcutil.Amount
	for _, inp := range inputs {
		if inp.ResolutionBlob().IsNone() {
			continue
		}

		switch inp.WitnessType() {
		case input.TaprootHtlcAcceptedSuccessSecondLevel,
			input.TaprootHtlcAcceptedSuccessSecondLevelFinal,
			input.TaprootHtlcOfferedTimeoutSecondLevel,
			input.TaprootHtlcOfferedTimeoutSecondLevelFinal:

			continue
		}

		extraBudget += tapsend.DummyAmtSats * sweeperBudgetMultiplier
	}

	return lfn.Ok(extraBudget)
}

// ExtraBudgetForInputs takes a set of inputs and maybe returns an extra budget
// that should be added to the sweep transaction.
func (a *AuxSweeper) ExtraBudgetForInputs(
	inputs []input.Input) lfn.Result[btcutil.Amount] {

	return ExtraBudgetForInputs(inputs)
}

// NotifyBroadcast is used to notify external callers of the broadcast of a
// sweep transaction, generated by the passed BumpRequest.
func (a *AuxSweeper) NotifyBroadcast(req *sweep.BumpRequest,
	tx *wire.MsgTx, fee btcutil.Amount,
	outpointToTxIndex map[wire.OutPoint]int) error {

	// A sweep without any asset inputs has nothing for us to register or
	// anchor, so we answer here instead of queueing it behind the
	// contract resolver.
	if !hasResolutionBlobs(req.Inputs) {
		return nil
	}

	auxReq := &broadcastReq{
		req:               req,
		tx:                tx,
		fee:               fee,
		outpointToTxIndex: outpointToTxIndex,
		resp:              make(chan error, 1),
	}

	if !fn.SendOrQuit(a.broadcastReqs, auxReq, a.quit) {
		return fmt.Errorf("aux sweeper stopped")
	}

	resp, err := fn.RecvResp(auxReq.resp, nil, a.quit)
	if err != nil {
		return err
	}

	return resp
}

// TweakedRevocationKeyRing returns a new commitment key ring with the
// revocation key tweaked by the given HTLC index. The revocation key is tweaked
// in order to achieve uniqueness for each HTLC output on the asset level. This
// same tweak will need to be applied to the revocation private key in case of
// a breach.
func TweakedRevocationKeyRing(keyRing *lnwallet.CommitmentKeyRing,
	index input.HtlcIndex) *lnwallet.CommitmentKeyRing {

	return &lnwallet.CommitmentKeyRing{
		CommitPoint:         keyRing.CommitPoint,
		LocalCommitKeyTweak: keyRing.LocalCommitKeyTweak,
		LocalHtlcKeyTweak:   keyRing.LocalHtlcKeyTweak,
		LocalHtlcKey:        keyRing.LocalHtlcKey,
		RemoteHtlcKey:       keyRing.RemoteHtlcKey,
		ToLocalKey:          keyRing.ToLocalKey,
		ToRemoteKey:         keyRing.ToRemoteKey,
		RevocationKey: TweakPubKeyWithIndex(
			keyRing.RevocationKey, index,
		),
	}
}
