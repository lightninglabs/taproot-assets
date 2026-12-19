package tapchannel

import (
	"testing"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/tapscript"
	"github.com/lightningnetwork/lnd/keychain"
	"github.com/stretchr/testify/require"
)

// testFundingScriptKey derives the funding script key the initiator puts on a
// funding leaf: the shared OP_TRUE key for a single asset ID channel, the per
// asset ID unique key otherwise.
func testFundingScriptKey(t *testing.T, id asset.ID,
	uniqueKeys bool) asset.ScriptKey {

	t.Helper()

	scriptTree := tapscript.NewChannelFundingScriptTree()
	if uniqueKeys {
		var err error
		scriptTree, err = tapscript.NewChannelFundingScriptTreeUniqueID(
			id,
		)
		require.NoError(t, err)
	}

	taprootKey, err := schnorr.ParsePubKey(
		schnorr.SerializePubKey(scriptTree.TaprootKey),
	)
	require.NoError(t, err)

	return asset.ScriptKey{
		PubKey: taprootKey,
		TweakedScriptKey: &asset.TweakedScriptKey{
			RawKey: keychain.KeyDescriptor{
				PubKey: scriptTree.InternalKey,
			},
			Tweak: scriptTree.TapscriptRoot,
		},
	}
}

// sharedScriptKey always derives the shared OP_TRUE funding script key.
func sharedScriptKey(t *testing.T, id asset.ID, _ bool) asset.ScriptKey {
	return testFundingScriptKey(t, id, false)
}

// uniqueScriptKey always derives the per asset ID unique funding script key.
func uniqueScriptKey(t *testing.T, id asset.ID, _ bool) asset.ScriptKey {
	return testFundingScriptKey(t, id, true)
}

// randScriptKey derives a random BIP-86 script key, which is what a funding
// leaf must never carry.
func randScriptKey(t *testing.T, _ asset.ID, _ bool) asset.ScriptKey {
	return asset.NewScriptKeyBip86(test.PubToKeyDesc(test.RandPubKey(t)))
}

// TestValidateFundingScriptKeys checks that funding leaves are only accepted
// under the script keys the channel spend path can satisfy.
func TestValidateFundingScriptKeys(t *testing.T) {
	t.Parallel()

	assetA := asset.RandAsset(t, asset.Normal)
	assetB := asset.RandAsset(t, asset.Normal)

	withKey := func(a *asset.Asset, fn fundingScriptKeyFn) *asset.Asset {
		a = a.Copy()
		a.ScriptKey = fn(t, a.ID(), false)
		return a
	}

	testCases := []struct {
		name   string
		assets []*asset.Asset
		errStr string
	}{{
		name:   "single asset shared key",
		assets: []*asset.Asset{withKey(assetA, sharedScriptKey)},
	}, {
		name:   "single asset unique key",
		assets: []*asset.Asset{withKey(assetA, uniqueScriptKey)},
		errStr: "expected funding script key",
	}, {
		name:   "single asset random key",
		assets: []*asset.Asset{withKey(assetA, randScriptKey)},
		errStr: "expected funding script key",
	}, {
		name: "multiple assets unique keys",
		assets: []*asset.Asset{
			withKey(assetA, uniqueScriptKey),
			withKey(assetB, uniqueScriptKey),
		},
	}, {
		name: "multiple assets shared keys",
		assets: []*asset.Asset{
			withKey(assetA, sharedScriptKey),
			withKey(assetB, sharedScriptKey),
		},
		errStr: "expected funding script key",
	}, {
		name: "multiple assets one random key",
		assets: []*asset.Asset{
			withKey(assetA, uniqueScriptKey),
			withKey(assetB, randScriptKey),
		},
		errStr: "funding asset 1 carries script key",
	}, {
		name: "multiple assets swapped unique keys",
		assets: []*asset.Asset{
			func() *asset.Asset {
				a := assetA.Copy()
				a.ScriptKey = testFundingScriptKey(
					t, assetB.ID(), true,
				)
				return a
			}(),
			withKey(assetB, uniqueScriptKey),
		},
		errStr: "funding asset 0 carries script key",
	}, {
		name: "missing script key",
		assets: []*asset.Asset{func() *asset.Asset {
			a := assetA.Copy()
			a.ScriptKey = asset.ScriptKey{}
			return a
		}()},
		errStr: "has no script key",
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateFundingScriptKeys(tc.assets)
			if tc.errStr == "" {
				require.NoError(t, err)
				return
			}

			require.ErrorContains(t, err, tc.errStr)
		})
	}
}
