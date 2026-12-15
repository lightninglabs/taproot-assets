package universe

import (
	"bytes"
	"context"
	"fmt"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/asset/assetmock"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/internal/test/lndmock"
	"github.com/lightningnetwork/lnd/keychain"
	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"
)

// IgnoreSigGen is a custom generator for generating valid IgnoreSig objects.
var IgnoreSigGen = rapid.Custom(func(t *rapid.T) IgnoreSig {
	privKey := assetmock.PrivKeyInnerGen(t)

	msg := make([]byte, 32)
	for i := range msg {
		msg[i] = rapid.Uint8().Draw(t, "msg_byte"+string(rune(i)))
	}

	sig, err := schnorr.Sign(privKey, msg)
	if err != nil {
		t.Fatalf("Failed to generate signature: %v", err)
	}

	return IgnoreSig{Signature: *sig}
})

// IgnoreTupleGen is a custom generator for generating valid IgnoreTuple
// (PrevID) objects. It reuses the NonGenesisPrevIDGen from package assetmock.
var IgnoreTupleGen = rapid.Custom(func(t *rapid.T) IgnoreTuple {
	return IgnoreTuple{
		PrevID: assetmock.NonGenesisPrevIDGen.Draw(
			t, "ignore_tuple",
		),
		Amount:      rapid.Uint64().Draw(t, "amount"),
		BlockHeight: rapid.Uint32().Draw(t, "block_height"),
	}
})

// SignedIgnoreTupleGen is a custom generator for generating valid
// SignedIgnoreTuple objects.
var SignedIgnoreTupleGen = rapid.Custom(func(t *rapid.T) SignedIgnoreTuple {
	tuple := IgnoreTupleGen.Draw(t, "tuple")
	sig := IgnoreSigGen.Draw(t, "sig")

	return NewSignedIgnoreTuple(tuple, sig)
})

// TestIgnoreSigRecordRoundTrip tests the IgnoreSig's Record method for
// round-trip serialization.
func TestIgnoreSigRecordRoundTrip(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		// Generate a random signature
		origSig := IgnoreSigGen.Draw(t, "orig_sig")

		var buf bytes.Buffer
		err := origSig.Encode(&buf)
		require.NoError(t, err)

		var decodedSig IgnoreSig
		err = decodedSig.Decode(&buf)
		require.NoError(t, err)

		// Ensure the signatures are equal by comparing serialized form
		require.Equal(t, origSig, decodedSig)
	})
}

// TestSignedIgnoreTupleRoundTrip tests the encode/decode round-trip for
// SignedIgnoreTuple.
func TestSignedIgnoreTupleRoundTrip(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		origTuple := SignedIgnoreTupleGen.Draw(t, "orig_tuple")

		// Encode the tuple to bytes.
		tupleBytes, err := origTuple.Bytes()
		require.NoError(t, err)

		// Decode the tuple from bytes.
		decodedTuple, err := DecodeSignedIgnoreTuple(tupleBytes)
		require.NoError(t, err)

		// Check if the decoded tuple matches the original For the
		// PrevID
		require.Equal(t, origTuple, decodedTuple)
	})
}

// TestSignedIgnoreTupleEncodeDecode tests encode/decode operations directly for
// SignedIgnoreTuple.
func TestSignedIgnoreTupleEncodeDecode(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		// Generate a random SignedIgnoreTuple
		origTuple := SignedIgnoreTupleGen.Draw(t, "orig_tuple")

		// Create a buffer and encode the tuple
		var buf bytes.Buffer
		err := origTuple.Encode(&buf)
		require.NoError(t, err)

		// Create a new SignedIgnoreTuple to decode into
		var decodedTuple SignedIgnoreTuple

		// Decode the tuple from the buffer
		err = decodedTuple.Decode(bytes.NewReader(buf.Bytes()))
		require.NoError(t, err)

		// Check if the decoded tuple matches the original
		require.Equal(t, origTuple, decodedTuple)
	})
}

// TestDecodeSignedIgnoreTupleEmptyScriptKey tests that an ignore tuple with the
// all-zero empty script key, which isn't a valid public key, is refused on
// decode.
func TestDecodeSignedIgnoreTupleEmptyScriptKey(t *testing.T) {
	t.Parallel()

	tuple := IgnoreTuple{
		PrevID: asset.PrevID{
			OutPoint: test.RandOp(t),
			ID:       asset.RandID(t),
		},
		Amount:      1,
		BlockHeight: 100,
	}

	sig, err := schnorr.Sign(test.RandPrivKey(), make([]byte, 32))
	require.NoError(t, err)

	signed := NewSignedIgnoreTuple(tuple, IgnoreSig{Signature: *sig})
	rawLeaf, err := signed.Bytes()
	require.NoError(t, err)

	_, err = DecodeSignedIgnoreTuple(rawLeaf)
	require.ErrorContains(t, err, "empty key")
}

// TestGenSignedIgnore tests the GenSignedIgnore method of IgnoreTuple using a
// table-driven style.
func TestGenSignedIgnore(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name      string
		tuple     IgnoreTuple
		signature []byte
		keyLoc    keychain.KeyLocator
		expectErr bool
	}{
		{
			name: "valid signature",
			tuple: IgnoreTuple{
				PrevID: asset.PrevID{
					OutPoint:  test.RandOp(t),
					ID:        asset.RandID(t),
					ScriptKey: asset.RandSerializedKey(t),
				},
				Amount: 42,
			},
			signature: bytes.Repeat(
				[]byte{0x01}, schnorr.SignatureSize,
			),
			keyLoc:    test.RandKeyLoc(),
			expectErr: false,
		},
		{
			name: "signer returns error",
			tuple: IgnoreTuple{
				PrevID: asset.PrevID{
					OutPoint:  test.RandOp(t),
					ID:        asset.RandID(t),
					ScriptKey: asset.RandSerializedKey(t),
				},
				Amount: 99,
			},
			signature: nil,
			keyLoc:    test.RandKeyLoc(),
			expectErr: true,
		},
	}

	for _, tc := range testCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mockSigner := lndmock.NewMockSigner()
			mockSigner.Signature = tc.signature

			if tc.expectErr {
				mockSigner.SignMessageErr = fmt.Errorf(
					"mock signer error",
				)
			}

			signed, err := tc.tuple.GenSignedIgnore(
				context.Background(), mockSigner, tc.keyLoc,
			)

			if tc.expectErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)

			// Check that the signature matches what the mock signer
			// produced.
			require.Equal(
				t, tc.signature,
				signed.Sig.Val.Signature.Serialize(),
			)

			// Check that the tuple matches.
			require.Equal(t, tc.tuple, signed.IgnoreTuple.Val)
		})
	}
}
