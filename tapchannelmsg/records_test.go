package tapchannelmsg

import (
	"bytes"
	"encoding/hex"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightninglabs/taproot-assets/tappsbt"
	lfn "github.com/lightningnetwork/lnd/fn/v2"
	"github.com/lightningnetwork/lnd/input"
	"github.com/lightningnetwork/lnd/lnwallet"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/lightningnetwork/lnd/tlv"
	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"
)

const (
	// testDataFileName is the name of the directory with the test data.
	testDataFileName = "testdata"
)

var (
	// Block 100002 with 9 transactions on bitcoin mainnet.
	oddTxBlockHexFileName = filepath.Join(
		testDataFileName, "odd-block.hex",
	)
)

// randProof creates a new, random proof.
func randProof(t *testing.T) proof.Proof {
	oddTxBlockHex, err := os.ReadFile(oddTxBlockHexFileName)
	require.NoError(t, err)

	oddTxBlockBytes, err := hex.DecodeString(
		strings.Trim(string(oddTxBlockHex), "\n"),
	)
	require.NoError(t, err)

	var oddTxBlock wire.MsgBlock
	err = oddTxBlock.Deserialize(bytes.NewReader(oddTxBlockBytes))
	require.NoError(t, err)

	randGen := asset.RandGenesis(t, asset.Normal)
	scriptKey1 := test.RandPubKey(t)
	return proof.RandProof(t, randGen, scriptKey1, oddTxBlock, 0, 1)
}

// TestOpenChannel tests encoding and decoding of the OpenChannel struct.
func TestOpenChannel(t *testing.T) {
	t.Parallel()

	// Proofs don't Encode everything, so we need to do a quick Encode/
	// Decode cycle to make sure we can compare it afterward.
	originalRandProof := randProof(t)
	proofBytes, err := originalRandProof.Bytes()
	require.NoError(t, err)
	randProof, err := proof.Decode(proofBytes)
	require.NoError(t, err)
	randGroupKey := test.RandPubKey(t)

	testCases := []struct {
		name    string
		channel *OpenChannel
	}{
		{
			name:    "empty channel",
			channel: &OpenChannel{},
		},
		{
			name: "channel with funded asset",
			channel: NewOpenChannel([]*AssetOutput{
				NewAssetOutput([32]byte{1}, 1000, *randProof),
			}, 0, nil),
		},
		{
			name: "channel with multiple funded assets",
			channel: NewOpenChannel([]*AssetOutput{
				NewAssetOutput([32]byte{1}, 1000, *randProof),
				NewAssetOutput([32]byte{2}, 2000, *randProof),
			}, 11, nil),
		},
		{
			name: "channel with multiple funded assets and group " +
				"key",
			channel: NewOpenChannel([]*AssetOutput{
				NewAssetOutput([32]byte{1}, 1000, *randProof),
				NewAssetOutput([32]byte{2}, 2000, *randProof),
			}, 11, randGroupKey),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Serialize the channel and then deserialize it again.
			var b bytes.Buffer
			err := tc.channel.Encode(&b)
			require.NoError(t, err)

			deserializedChannel := &OpenChannel{}
			err = deserializedChannel.Decode(&b)
			require.NoError(t, err)

			require.Equal(t, tc.channel, deserializedChannel)
		})
	}
}

// TestAuxLeaves tests encoding and decoding of the AuxLeaves struct.
func TestAuxLeaves(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name   string
		leaves AuxLeaves
	}{
		{
			name:   "empty aux leaves",
			leaves: AuxLeaves{},
		},
		{
			name: "aux leaves with just balance",
			leaves: NewAuxLeaves(
				lfn.Some(test.RandTapLeaf(nil)),
				lfn.Some(test.RandTapLeaf(nil)),
				nil, nil,
			),
		},
		{
			name: "aux leaves with HTLCs",
			leaves: NewAuxLeaves(
				lfn.Some(test.RandTapLeaf(nil)),
				lfn.Some(test.RandTapLeaf(nil)),
				input.HtlcAuxLeaves{
					0: input.HtlcAuxLeaf{
						AuxTapLeaf: lfn.Some(
							test.RandTapLeaf(nil),
						),
					},
					999999: input.HtlcAuxLeaf{
						AuxTapLeaf: lfn.Some(
							test.RandTapLeaf(nil),
						),
						SecondLevelLeaf: lfn.Some(
							test.RandTapLeaf(nil),
						),
					},
				},
				input.HtlcAuxLeaves{
					0: input.HtlcAuxLeaf{
						AuxTapLeaf: lfn.Some(
							test.RandTapLeaf(nil),
						),
					},
					999999: input.HtlcAuxLeaf{
						AuxTapLeaf: lfn.Some(
							test.RandTapLeaf(nil),
						),
						SecondLevelLeaf: lfn.Some(
							test.RandTapLeaf(nil),
						),
					},
				},
			),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Serialize the aux leaves and then deserialize them
			// again.
			var b bytes.Buffer
			err := tc.leaves.Encode(&b)
			require.NoError(t, err)

			var deserializedLeaves AuxLeaves
			err = deserializedLeaves.Decode(&b)
			require.NoError(t, err)

			require.Equal(t, tc.leaves, deserializedLeaves)
		})
	}
}

// TestCommitment tests encoding and decoding of the Commitment struct.
func TestCommitment(t *testing.T) {
	t.Parallel()

	// Proofs don't Encode everything, so we need to do a quick Encode/
	// Decode cycle to make sure we can compare it afterward.
	originalRandProof := randProof(t)
	proofBytes, err := originalRandProof.Bytes()
	require.NoError(t, err)
	randProof, err := proof.Decode(proofBytes)
	require.NoError(t, err)

	randLeaf := lfn.Some(test.RandTapLeaf(nil))
	testCases := []struct {
		name       string
		commitment *Commitment
	}{
		{
			name:       "empty commitment",
			commitment: &Commitment{},
		},
		{
			name: "commitment with empty HTLC maps",
			commitment: NewCommitment(
				nil, nil, nil, nil, lnwallet.CommitAuxLeaves{},
				false, false, false, SigHashAll,
			),
		},
		{
			name: "commitment with balances",
			commitment: NewCommitment(
				[]*AssetOutput{
					NewAssetOutput(
						[32]byte{1}, 1000, *randProof,
					),
				}, []*AssetOutput{
					NewAssetOutput(
						[32]byte{1}, 1000, *randProof,
					),
				}, nil, nil, lnwallet.CommitAuxLeaves{}, false,
				false, false, SigHashAll,
			),
		},
		{
			name: "commitment with balances and stxo",
			commitment: NewCommitment(
				[]*AssetOutput{
					NewAssetOutput(
						[32]byte{1}, 1000, *randProof,
					),
				}, []*AssetOutput{
					NewAssetOutput(
						[32]byte{1}, 1000, *randProof,
					),
				}, nil, nil, lnwallet.CommitAuxLeaves{}, true,
				false, false, SigHashAll,
			),
		},
		{
			name: "commitment with balances, stxo and spender",
			commitment: NewCommitment(
				[]*AssetOutput{
					NewAssetOutput(
						[32]byte{1}, 1000, *randProof,
					),
				}, []*AssetOutput{
					NewAssetOutput(
						[32]byte{1}, 1000, *randProof,
					),
				}, nil, nil, lnwallet.CommitAuxLeaves{}, true,
				true, false, SigHashAll,
			),
		},
		{
			name: "commitment with multiple outputs",
			commitment: NewCommitment(
				[]*AssetOutput{
					NewAssetOutput(
						[32]byte{1}, 1000, *randProof,
					),
					NewAssetOutput(
						[32]byte{2}, 2000, *randProof,
					),
				}, []*AssetOutput{
					NewAssetOutput(
						[32]byte{1}, 1000, *randProof,
					),
					NewAssetOutput(
						[32]byte{2}, 2000, *randProof,
					),
				},
				map[input.HtlcIndex][]*AssetOutput{
					0: {
						NewAssetOutput(
							[32]byte{1}, 1000,
							*randProof,
						),
						NewAssetOutput(
							[32]byte{2}, 2000,
							*randProof,
						),
					},
					1: {
						NewAssetOutput(
							[32]byte{1}, 1000,
							*randProof,
						),
						NewAssetOutput(
							[32]byte{2}, 2000,
							*randProof,
						),
					},
				}, map[input.HtlcIndex][]*AssetOutput{
					0: {
						NewAssetOutput(
							[32]byte{1}, 1000,
							*randProof,
						),
						NewAssetOutput(
							[32]byte{2}, 2000,
							*randProof,
						),
					},
					1: {
						NewAssetOutput(
							[32]byte{1}, 1000,
							*randProof,
						),
						NewAssetOutput(
							[32]byte{2}, 2000,
							*randProof,
						),
					},
				}, lnwallet.CommitAuxLeaves{
					LocalAuxLeaf: lfn.Some(
						test.RandTapLeaf(nil),
					),
					RemoteAuxLeaf: lfn.Some(
						test.RandTapLeaf(nil),
					),
					OutgoingHtlcLeaves: input.HtlcAuxLeaves{
						0: input.HtlcAuxLeaf{
							AuxTapLeaf: randLeaf,
						},
						//nolint:lll
						999999: input.HtlcAuxLeaf{
							AuxTapLeaf:      randLeaf,
							SecondLevelLeaf: randLeaf,
						},
					},
					IncomingHtlcLeaves: input.HtlcAuxLeaves{
						0: input.HtlcAuxLeaf{
							AuxTapLeaf: randLeaf,
						},
						//nolint:lll
						999999: input.HtlcAuxLeaf{
							AuxTapLeaf:      randLeaf,
							SecondLevelLeaf: randLeaf,
						},
					},
				},
				false, false, false, SigHashAll,
			),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Serialize the commitment and then deserialize it
			// again.
			var b bytes.Buffer
			err := tc.commitment.Encode(&b)
			require.NoError(t, err)

			deserializedCommitment := &Commitment{}
			err = deserializedCommitment.Decode(&b)
			require.NoError(t, err)

			require.Equal(t, tc.commitment, deserializedCommitment)
		})
	}
}

// TestCommitSig tests encoding and decoding of the CommitSig struct.
func TestCommitSig(t *testing.T) {
	t.Parallel()

	randSig := func() lnwire.Sig {
		sig, err := lnwire.NewSigFromSchnorrRawSignature(
			test.RandBytes(64),
		)
		require.NoError(t, err)

		return sig
	}

	testCases := []struct {
		name string
		sig  *CommitSig
	}{
		{
			name: "empty CommitSig",
			sig:  &CommitSig{},
		},
		{
			name: "CommitSig with no HTLCs",
			sig:  NewCommitSig(nil),
		},
		{
			name: "CommitSig with one entry each",
			sig: NewCommitSig([][]*AssetSig{
				{
					NewAssetSig(
						[32]byte{2}, randSig(),
						txscript.SigHashNone,
					),
				},
			}),
		},
		{
			name: "CommitSig with multiple entries",
			sig: NewCommitSig([][]*AssetSig{
				{
					NewAssetSig(
						[32]byte{2}, randSig(),
						txscript.SigHashNone,
					),
					NewAssetSig(
						[32]byte{3}, randSig(),
						txscript.SigHashSingle,
					),
				},
				{
					NewAssetSig(
						[32]byte{99}, randSig(),
						txscript.SigHashNone,
					),
					NewAssetSig(
						[32]byte{88}, randSig(),
						txscript.SigHashSingle,
					),
				},
			}),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Serialize the CommitSig and then deserialize it
			// again.
			var b bytes.Buffer
			err := tc.sig.Encode(&b)
			require.NoError(t, err)

			deserializedSig := &CommitSig{}
			err = deserializedSig.Decode(&b)
			require.NoError(t, err)

			require.Equal(t, tc.sig, deserializedSig)
		})
	}
}

// TestAuxShutdownMsg tests encoding and decoding of the AuxShutdownMsg TLV
// records.
func TestAuxShutdownMsg(t *testing.T) {
	t.Parallel()

	testAssetInternalKey := test.RandPubKey(t)
	testBtcInternalKey := test.RandPubKey(t)

	testScriptKeys := make(ScriptKeyMap)

	const numScriptKeys = 10
	for i := 0; i < numScriptKeys; i++ {
		testScriptKeys[[32]byte{byte(i)}] = *test.RandPubKey(t)
	}

	dummyURL, err := url.Parse("https://example.com")
	require.NoError(t, err)

	testCases := []struct {
		name     string
		shutdown *AuxShutdownMsg
	}{
		{
			name: "AuxShutdownMsg with no URL",
			shutdown: NewAuxShutdownMsg(
				testBtcInternalKey, testAssetInternalKey,
				testScriptKeys, nil,
			),
		},
		{
			name: "AuxShutdownMsg with URL",
			shutdown: NewAuxShutdownMsg(
				testBtcInternalKey, testAssetInternalKey,
				testScriptKeys, dummyURL,
			),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Serialize the AuxShutdownMsg and then deserialize it
			// again.
			var b bytes.Buffer
			err := tc.shutdown.Encode(&b)
			require.NoError(t, err)

			newShutdownMsg := &AuxShutdownMsg{}
			err = newShutdownMsg.Decode(&b)
			require.NoError(t, err)

			require.Equal(t, tc.shutdown, newShutdownMsg)
		})
	}
}

// TestScriptKeyMapDeclaredCount ensures a short script-key record cannot use
// its declared entry count as an unbounded allocation size.
func TestScriptKeyMapDeclaredCount(t *testing.T) {
	t.Parallel()

	var (
		encoded bytes.Buffer
		scratch [8]byte
	)

	require.NoError(t, tlv.WriteVarInt(&encoded, 65541, &scratch))
	require.NoError(t, tlv.WriteVarInt(&encoded, 3, &scratch))
	require.NoError(t, tlv.WriteVarInt(&encoded, 65535, &scratch))

	var msg AuxShutdownMsg
	err := msg.Decode(&encoded)
	require.ErrorIs(t, err, ErrListInvalid)
}

// TestContractResolution tests encoding and decoding of the ContractResolution
// TLV blob.
func TestContractResolution(t *testing.T) {
	t.Parallel()

	sigDescGen := rapid.Custom(func(t *rapid.T) TapscriptSigDesc {
		byteSliceGen := rapid.SliceOfN(rapid.Byte(), 1, 256)

		return NewTapscriptSigDesc(
			byteSliceGen.Draw(t, "taptweak"),
			byteSliceGen.Draw(t, "ctrlBlock"),
		)
	})

	rapid.Check(t, func(r *rapid.T) {
		numPackets := rapid.IntRange(1, 3).Draw(r, "numPackets")

		testPkts1 := make([]*tappsbt.VPacket, numPackets)
		for i := 0; i < numPackets; i++ {
			testPkts1[i] = tappsbt.RandPacket(t, true, false)
		}

		var testPkts2 []*tappsbt.VPacket

		if rapid.Bool().Draw(r, "secondPacketSet") {
			testPkts2 = make([]*tappsbt.VPacket, numPackets)
			for i := 0; i < numPackets; i++ {
				testPkts2[i] = tappsbt.RandPacket(
					t, true, false,
				)
			}
		}

		var sigDesc lfn.Option[TapscriptSigDesc]
		if rapid.Bool().Draw(r, "sigDescSet") {
			sigDesc = lfn.Some(
				sigDescGen.Draw(r, "sigDesc"),
			)
		}

		stxoLeaves := rapid.Bool().Draw(r, "stxoLeaves")
		spenderLeaves := rapid.Bool().Draw(r, "spenderLeaves")
		testRes := NewContractResolution(
			testPkts1, testPkts2, sigDesc, stxoLeaves,
			spenderLeaves,
		)

		var b bytes.Buffer
		require.NoError(t, testRes.Encode(&b))

		var newRes ContractResolution
		require.NoError(t, newRes.Decode(&b))

		require.Equal(t, testRes, newRes)
		require.Equal(t, lfn.Some(stxoLeaves), newRes.STXOLeaves())
		require.Equal(
			t, lfn.Some(spenderLeaves), newRes.SpenderLeaves(),
		)
	})
}

// TestContractResolutionLegacy tests that a contract resolution that predates
// the alt leaf flags decodes without them.
func TestContractResolutionLegacy(t *testing.T) {
	t.Parallel()

	legacy := ContractResolution{
		firstLevelSweepVpkts: tlv.NewRecordT[tlv.TlvType0](
			NewVpktList(nil),
		),
	}

	var b bytes.Buffer
	require.NoError(t, legacy.Encode(&b))

	var decoded ContractResolution
	require.NoError(t, decoded.Decode(&b))
	require.True(t, decoded.STXOLeaves().IsNone())
	require.True(t, decoded.SpenderLeaves().IsNone())
}

// TestVpktListTrailingData tests that a VpktList record decodes from a reader
// that holds more data after the record, and that decoding stops at the end of
// the record.
func TestVpktListTrailingData(t *testing.T) {
	t.Parallel()

	list := NewVpktList([]*tappsbt.VPacket{
		tappsbt.RandPacket(t, true, false),
		tappsbt.RandPacket(t, true, false),
	})

	var b bytes.Buffer
	listRecord := list.Record()
	require.NoError(t, listRecord.Encode(&b))
	recordLen := uint64(b.Len())

	trailer := []byte{0x01, 0x02, 0x03}
	b.Write(trailer)

	r := bytes.NewReader(b.Bytes())
	var decoded VpktList
	decodedRecord := decoded.Record()
	require.NoError(t, decodedRecord.Decode(r, recordLen))
	require.Equal(t, list, decoded)

	rest, err := io.ReadAll(r)
	require.NoError(t, err)
	require.Equal(t, trailer, rest)
}

// TestProofChunk tests encoding and decoding of the ProofChunk TLV blob.
func TestProofChunk(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(r *rapid.T) {
		proofChunk := NewProofChunk(
			rapid.Make[[32]byte]().Draw(r, "chunk_sum"),
			rapid.SliceOf(rapid.Byte()).Draw(r, "chunk_data"),
			rapid.Bool().Draw(r, "chunk_offset"),
		)

		var b bytes.Buffer
		require.NoError(t, proofChunk.Encode(&b))

		var newChunk ProofChunk
		require.NoError(t, newChunk.Decode(&b))

		require.Equal(t, proofChunk, newChunk)
	})
}
