package tapchannelmsg

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/rfqmsg"
	"github.com/lightningnetwork/lnd/input"
	"github.com/lightningnetwork/lnd/lnrpc"
	"github.com/lightningnetwork/lnd/lnwallet"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/lightningnetwork/lnd/record"
	"github.com/lightningnetwork/lnd/tlv"
	"github.com/stretchr/testify/require"
)

var (
	hexStr       = hex.EncodeToString
	pubKeyHexStr = func(pubKey *btcec.PublicKey) string {
		return hex.EncodeToString(pubKey.SerializeCompressed())
	}
)

// TestReadChannelCustomData tests that we can read the custom data from a
// channel state response and format it as JSON, which reports whether the
// local commitment carries spender leaves.
func TestReadChannelCustomData(t *testing.T) {
	tests := []struct {
		name        string
		stxo        bool
		spender     bool
		splitTreeV1 bool
	}{
		{name: "no stxo"},
		{name: "stxo", stxo: true},
		{name: "spender", stxo: true, spender: true},
		{
			name: "split tree v1", stxo: true, spender: true,
			splitTreeV1: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			testReadChannelCustomData(
				t, tc.stxo, tc.spender, tc.splitTreeV1,
			)
		})
	}
}

// testReadChannelCustomData tests the JSON format of the custom data of a
// channel whose local commitment has the given STXO features and split tree
// version.
func testReadChannelCustomData(t *testing.T, stxo, spender,
	splitTreeV1 bool) {

	proof1 := randProof(t)
	proof2 := randProof(t)
	proof3 := randProof(t)
	proof4 := randProof(t)
	assetID1 := proof1.Asset.ID()
	assetID2 := proof2.Asset.ID()
	assetID3 := proof3.Asset.ID()
	assetID4 := proof4.Asset.ID()
	output1 := NewAssetOutput(assetID1, 1000, proof1)
	output2 := NewAssetOutput(assetID2, 2000, proof2)
	output3 := NewAssetOutput(assetID3, 3000, proof3)
	output4 := NewAssetOutput(assetID4, 4000, proof4)

	fundingState := NewOpenChannel(
		[]*AssetOutput{output1, output2}, 11, nil,
	)
	commitState := NewCommitment(
		[]*AssetOutput{output1}, []*AssetOutput{output2},
		map[input.HtlcIndex][]*AssetOutput{
			1: {output3},
		}, map[input.HtlcIndex][]*AssetOutput{
			2: {output4},
		}, lnwallet.CommitAuxLeaves{},
		stxo, spender, splitTreeV1, SigHashAll,
	)

	fundingBlob := fundingState.Bytes()
	commitBlob := commitState.Bytes()

	var customChannelData bytes.Buffer
	require.NoError(t, wire.WriteVarBytes(
		&customChannelData, 0, fundingBlob,
	))
	require.NoError(t, wire.WriteVarBytes(
		&customChannelData, 0, commitBlob,
	))

	channelJSON, err := jsonFormatChannelCustomData(
		customChannelData.Bytes(),
	)
	require.NoError(t, err)

	var formattedJSON bytes.Buffer
	err = json.Indent(&formattedJSON, channelJSON, "", "  ")
	require.NoError(t, err)

	expected := `{
  "funding_assets": [
    {
      "version": 0,
      "asset_genesis": {
        "genesis_point": "` + proof1.Asset.FirstPrevOut.String() + `",
        "name": "` + proof1.Asset.Tag + `",
        "meta_hash": "` + hexStr(proof1.Asset.MetaHash[:]) + `",
        "asset_id": "` + hexStr(assetID1[:]) + `"
      },
      "amount": 1,
      "script_key": "` + pubKeyHexStr(proof1.Asset.ScriptKey.PubKey) + `",
      "decimal_display": 11
    },
    {
      "version": 0,
      "asset_genesis": {
        "genesis_point": "` + proof2.Asset.FirstPrevOut.String() + `",
        "name": "` + proof2.Asset.Tag + `",
        "meta_hash": "` + hexStr(proof2.Asset.MetaHash[:]) + `",
        "asset_id": "` + hexStr(assetID2[:]) + `"
      },
      "amount": 1,
      "script_key": "` + pubKeyHexStr(proof2.Asset.ScriptKey.PubKey) + `",
      "decimal_display": 11
    }
  ],
  "local_assets": [
    {
      "asset_id": "` + hexStr(assetID1[:]) + `",
      "amount": 1000
    }
  ],
  "remote_assets": [
    {
      "asset_id": "` + hexStr(assetID2[:]) + `",
      "amount": 2000
    }
  ],
  "outgoing_htlcs": [
    {
      "asset_id": "` + hexStr(assetID3[:]) + `",
      "amount": 3000
    }
  ],
  "incoming_htlcs": [
    {
      "asset_id": "` + hexStr(assetID4[:]) + `",
      "amount": 4000
    }
  ],
  "capacity": 3000,
  "local_balance": 1000,
  "remote_balance": 2000,
  "outgoing_htlc_balance": 3000,
  "incoming_htlc_balance": 4000,
  "spender_leaves": ` + strconv.FormatBool(spender) + `,
  "split_tree_v1": ` + strconv.FormatBool(splitTreeV1) + `
}`
	require.Equal(t, expected, formattedJSON.String())
}

// TestReadBalanceCustomData tests that we can read the custom data from a
// channel balance response and format it as JSON.
func TestReadBalanceCustomData(t *testing.T) {
	proof1 := randProof(t)
	proof2 := randProof(t)
	proof3 := randProof(t)

	// We make it so the assets in proof 1 and proof 2 are in the same
	// group, so their balance will be combined in the output.
	groupPubKey := test.RandPubKey(t)
	proof1.Asset.GroupKey = &asset.GroupKey{
		GroupPubKey: *groupPubKey,
	}
	proof2.Asset.GroupKey = proof1.Asset.GroupKey
	groupKeyStr := hex.EncodeToString(groupPubKey.SerializeCompressed())

	assetID1 := proof1.Asset.ID()
	assetID2 := proof2.Asset.ID()
	assetID3 := proof3.Asset.ID()
	output1 := NewAssetOutput(assetID1, 1000, proof1)
	output2 := NewAssetOutput(assetID2, 2000, proof2)
	output3 := NewAssetOutput(assetID3, 3000, proof3)

	openChannel1 := NewCommitment(
		[]*AssetOutput{output1}, []*AssetOutput{output2}, nil, nil,
		lnwallet.CommitAuxLeaves{}, false, false, false,
		SigHashAll,
	)
	openChannel2 := NewCommitment(
		[]*AssetOutput{output2}, []*AssetOutput{output3}, nil, nil,
		lnwallet.CommitAuxLeaves{}, false, false, false,
		SigHashAll,
	)
	pendingChannel1 := NewCommitment(
		[]*AssetOutput{output3}, nil, nil, nil,
		lnwallet.CommitAuxLeaves{}, false, false, false,
		SigHashAll,
	)
	pendingChannel2 := NewCommitment(
		nil, []*AssetOutput{output1}, nil, nil,
		lnwallet.CommitAuxLeaves{}, false, false, false,
		SigHashAll,
	)

	var customChannelData bytes.Buffer
	require.NoError(t, wire.WriteVarInt(&customChannelData, 0, 2))
	require.NoError(t, wire.WriteVarBytes(
		&customChannelData, 0, openChannel1.Bytes(),
	))
	require.NoError(t, wire.WriteVarBytes(
		&customChannelData, 0, openChannel2.Bytes(),
	))
	require.NoError(t, wire.WriteVarInt(&customChannelData, 0, 2))
	require.NoError(t, wire.WriteVarBytes(
		&customChannelData, 0, pendingChannel1.Bytes(),
	))
	require.NoError(t, wire.WriteVarBytes(
		&customChannelData, 0, pendingChannel2.Bytes(),
	))

	channelJSON, err := jsonFormatBalanceCustomData(
		customChannelData.Bytes(),
	)
	require.NoError(t, err)

	var formattedJSON bytes.Buffer
	err = json.Indent(&formattedJSON, channelJSON, "", "  ")
	require.NoError(t, err)

	// The results are in a map, so the order can't be predicted. But we
	// have distinct balances, so we can just make sure the expected values
	// appear in the JSON.
	expectedOpen1 := `"` + hexStr(assetID1[:]) + `": {
      "asset_id": "` + hexStr(assetID1[:]) + `",
      "name": "` + proof1.Asset.Tag + `",
      "local_balance": 1000,
      "remote_balance": 0
    }`
	expectedOpen2 := `"` + hexStr(assetID2[:]) + `": {
      "asset_id": "` + hexStr(assetID2[:]) + `",
      "name": "` + proof2.Asset.Tag + `",
      "local_balance": 2000,
      "remote_balance": 2000
    }`
	expectedOpen3 := `"` + hexStr(assetID3[:]) + `": {
      "asset_id": "` + hexStr(assetID3[:]) + `",
      "name": "` + proof3.Asset.Tag + `",
      "local_balance": 0,
      "remote_balance": 3000
    }`

	expectedPending1 := `"` + hexStr(assetID1[:]) + `": {
      "asset_id": "` + hexStr(assetID1[:]) + `",
      "name": "` + proof1.Asset.Tag + `",
      "local_balance": 0,
      "remote_balance": 1000
    }`
	expectedPending2 := `"` + hexStr(assetID3[:]) + `": {
      "asset_id": "` + hexStr(assetID3[:]) + `",
      "name": "` + proof3.Asset.Tag + `",
      "local_balance": 3000,
      "remote_balance": 0
    }`

	require.Contains(t, formattedJSON.String(), expectedOpen1)
	require.Contains(t, formattedJSON.String(), expectedOpen2)
	require.Contains(t, formattedJSON.String(), expectedOpen3)
	require.Contains(t, formattedJSON.String(), expectedPending1)
	require.Contains(t, formattedJSON.String(), expectedPending2)

	// The grouped balance shouldn't show the asset ID or name, since that
	// would be confusing as it would only use the ID/name of the first
	// asset we have in the channels for that group.
	expectedOpenGroup := `"` + groupKeyStr + `": {
      "local_balance": 3000,
      "remote_balance": 2000
    }`
	expectedPendingGroup := `"` + groupKeyStr + `": {
      "local_balance": 0,
      "remote_balance": 1000
    }`
	require.Contains(t, formattedJSON.String(), expectedOpenGroup)
	require.Contains(t, formattedJSON.String(), expectedPendingGroup)
}

// TestCloseOutCustomData tests that we can read the custom data from a channel
// close response and format it as JSON.
func TestCloseOutCustomData(t *testing.T) {
	testAssetInternalKey := test.RandPubKey(t)
	testBtcInternalKey := test.RandPubKey(t)

	testScriptKeys := make(ScriptKeyMap)

	const numScriptKeys = 10
	for i := 0; i < numScriptKeys; i++ {
		testScriptKeys[[32]byte{byte(i)}] = *test.RandPubKey(t)
	}

	shutdownMsg := NewAuxShutdownMsg(
		testBtcInternalKey, testAssetInternalKey,
		testScriptKeys, nil,
	)

	var customChannelData bytes.Buffer
	require.NoError(t, shutdownMsg.Encode(&customChannelData))

	channelJSON, err := jsonFormatCloseOutCustomData(
		customChannelData.Bytes(),
	)
	require.NoError(t, err)

	var formattedJSON bytes.Buffer
	err = json.Indent(&formattedJSON, channelJSON, "", "  ")
	require.NoError(t, err)

	expectedStart := `{
  "btc_internal_key": "` + pubKeyHexStr(testBtcInternalKey) + `",
  "asset_internal_key": "` + pubKeyHexStr(testAssetInternalKey) + `",
  "script_keys": {`
	require.Contains(t, formattedJSON.String(), expectedStart)

	for id, key := range testScriptKeys {
		expected := `"` + hexStr(id[:]) + `": "` +
			pubKeyHexStr(&key) + `"`
		require.Contains(t, formattedJSON.String(), expected)
	}
}

// TestCloseOutCustomDataNoAssetKey tests that close data without an asset
// internal key, which a peer without an asset balance may leave out, formats
// with an empty asset internal key.
func TestCloseOutCustomDataNoAssetKey(t *testing.T) {
	btcKey := test.RandPubKey(t)
	btcRec := tlv.NewPrimitiveRecord[BtcKeyShutdownType](btcKey)
	keysRec := tlv.NewRecordT[ScriptKeysShutdownType](ScriptKeyMap{})

	stream, err := tlv.NewStream(btcRec.Record(), keysRec.Record())
	require.NoError(t, err)

	var customChannelData bytes.Buffer
	require.NoError(t, stream.Encode(&customChannelData))

	channelJSON, err := jsonFormatCloseOutCustomData(
		customChannelData.Bytes(),
	)
	require.NoError(t, err)

	var closeOutput rfqmsg.JsonCloseOutput
	require.NoError(t, json.Unmarshal(channelJSON, &closeOutput))
	require.Equal(t, pubKeyHexStr(btcKey), closeOutput.BtcInternalKey)
	require.Empty(t, closeOutput.AssetInternalKey)
}

// TestHtlcCustomData tests that we can read the custom data from a HTLC
// response and format it as JSON.
func TestHtlcCustomData(t *testing.T) {
	assetID1 := [32]byte{1}
	assetID2 := [32]byte{2}
	assetID3 := [32]byte{3}
	rfqID := rfqmsg.ID{0, 1, 2, 3, 4, 5, 6, 7}
	htlc := rfqmsg.NewHtlc([]*rfqmsg.AssetBalance{
		rfqmsg.NewAssetBalance(assetID1, 1000),
		rfqmsg.NewAssetBalance(assetID2, 2000),
		rfqmsg.NewAssetBalance(assetID3, 5000),
	}, fn.Some(rfqID), fn.Some([]rfqmsg.ID{rfqID}))

	var customChannelData bytes.Buffer
	require.NoError(t, htlc.Encode(&customChannelData))

	channelJSON, err := jsonFormatHtlcCustomData(customChannelData.Bytes())
	require.NoError(t, err)

	var formattedJSON bytes.Buffer
	err = json.Indent(&formattedJSON, channelJSON, "", "  ")
	require.NoError(t, err)

	expected := `{
  "balances": [
    {
      "asset_id": "` + hexStr(assetID1[:]) + `",
      "amount": 1000
    },
    {
      "asset_id": "` + hexStr(assetID2[:]) + `",
      "amount": 2000
    },
    {
      "asset_id": "` + hexStr(assetID3[:]) + `",
      "amount": 5000
    }
  ],
  "rfq_id": "` + hexStr(rfqID[:]) + `",
  "available_rfq_ids": [
    "` + hexStr(rfqID[:]) + `"
  ]
}`
	require.Equal(t, expected, formattedJSON.String())
}

// TestParseInvoiceHtlcCustomData tests that an invoice HTLC whose custom data
// can't be decoded as an asset HTLC doesn't fail the parsing of the whole
// invoice.
func TestParseInvoiceHtlcCustomData(t *testing.T) {
	var (
		amountType rfqmsg.HtlcAmountRecordType
		rfqIDType  rfqmsg.HtlcRfqIDType
	)

	// serialize encodes custom records the same way lnd does for the
	// custom channel data of an invoice HTLC.
	serialize := func(records lnwire.CustomRecords) []byte {
		blob, err := records.Serialize()
		require.NoError(t, err)

		return blob
	}

	assetHtlc := rfqmsg.NewHtlc([]*rfqmsg.AssetBalance{
		rfqmsg.NewAssetBalance([32]byte{1}, 1000),
	}, fn.None[rfqmsg.ID](), fn.None[[]rfqmsg.ID]())
	assetBlob := assetHtlc.Bytes()

	assetJSON, err := jsonFormatHtlcCustomData(assetBlob)
	require.NoError(t, err)

	// A keysend payment carries a custom record that isn't one of ours.
	keySendBlob := serialize(lnwire.CustomRecords{
		record.KeySendType: bytes.Repeat([]byte{1}, 32),
	})
	keySendJSON, err := jsonFormatHtlcCustomData(keySendBlob)
	require.NoError(t, err)

	testCases := []struct {
		name    string
		records lnwire.CustomRecords
	}{{
		name: "too many balances",
		records: lnwire.CustomRecords{
			uint64(amountType.TypeVal()): {0xfd, 0x08, 0x01},
		},
	}, {
		name: "truncated balance list",
		records: lnwire.CustomRecords{
			uint64(amountType.TypeVal()): []byte("hello"),
		},
	}, {
		name: "empty balance list record",
		records: lnwire.CustomRecords{
			uint64(amountType.TypeVal()): {},
		},
	}, {
		name: "short rfq id",
		records: lnwire.CustomRecords{
			uint64(rfqIDType.TypeVal()): {0x01},
		},
	}, {
		name: "valid balances with short rfq id",
		records: lnwire.CustomRecords{
			uint64(amountType.TypeVal()): {0x00},
			uint64(rfqIDType.TypeVal()):  {0x01},
		},
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			badBlob := serialize(tc.records)

			// Make sure the blob is in fact one we can't decode.
			_, err := jsonFormatHtlcCustomData(badBlob)
			require.Error(t, err)

			// The bad HTLC sits between HTLCs that must still be
			// formatted.
			invoice := &lnrpc.Invoice{
				Htlcs: []*lnrpc.InvoiceHTLC{{
					CustomChannelData: assetBlob,
				}, {
					CustomChannelData: badBlob,
				}, {
					CustomChannelData: nil,
				}, {
					CustomChannelData: keySendBlob,
				}, {
					CustomChannelData: badBlob,
				}, {
					CustomChannelData: assetBlob,
				}},
			}
			require.NoError(t, ParseCustomChannelData(invoice))

			htlcs := invoice.Htlcs
			require.Equal(t, assetJSON, htlcs[0].CustomChannelData)
			require.Empty(t, htlcs[1].CustomChannelData)
			require.Empty(t, htlcs[2].CustomChannelData)
			require.Equal(
				t, keySendJSON, htlcs[3].CustomChannelData,
			)
			require.Empty(t, htlcs[4].CustomChannelData)
			require.Equal(t, assetJSON, htlcs[5].CustomChannelData)
		})
	}
}
