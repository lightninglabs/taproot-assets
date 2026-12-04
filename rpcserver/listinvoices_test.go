package rpcserver

import (
	"testing"

	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/rfqmsg"
	"github.com/lightningnetwork/lnd/lnrpc"
	"github.com/lightningnetwork/lnd/record"
	"github.com/stretchr/testify/require"
)

// TestAssetAmountsFromInvoiceBadRecords tests that an invoice HTLC with custom
// records that use one of our record types without being a valid asset HTLC
// record is treated as an HTLC without assets, instead of failing the
// extraction of the invoice's asset amounts.
func TestAssetAmountsFromInvoiceBadRecords(t *testing.T) {
	var (
		amountType rfqmsg.HtlcAmountRecordType
		rfqIDType  rfqmsg.HtlcRfqIDType
		assetID    = asset.ID{1}
	)

	assetHtlc := rfqmsg.NewHtlc([]*rfqmsg.AssetBalance{
		rfqmsg.NewAssetBalance(assetID, 1000),
	}, fn.None[rfqmsg.ID](), fn.None[[]rfqmsg.ID]())
	assetRecords, err := assetHtlc.ToCustomRecords()
	require.NoError(t, err)

	settled := func(records map[uint64][]byte) *lnrpc.InvoiceHTLC {
		return &lnrpc.InvoiceHTLC{
			State:         lnrpc.InvoiceHTLCState_SETTLED,
			CustomRecords: records,
		}
	}

	testCases := []struct {
		name    string
		records map[uint64][]byte
	}{{
		name: "too many balances",
		records: map[uint64][]byte{
			uint64(amountType.TypeVal()): {0xfd, 0x08, 0x01},
		},
	}, {
		name: "truncated balance list",
		records: map[uint64][]byte{
			record.KeySendType:           make([]byte, 32),
			uint64(amountType.TypeVal()): []byte("hello"),
		},
	}, {
		name: "short rfq id",
		records: map[uint64][]byte{
			uint64(rfqIDType.TypeVal()): {0x01},
		},
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Make sure the records are in fact not decodable.
			_, err := assetBalancesFromCustomRecords(tc.records)
			require.Error(t, err)

			// On its own the HTLC doesn't make the invoice an
			// asset invoice.
			amounts, isAsset, err := assetAmountsFromInvoice(
				&lnrpc.Invoice{
					Htlcs: []*lnrpc.InvoiceHTLC{
						settled(tc.records),
					},
				},
			)
			require.NoError(t, err)
			require.False(t, isAsset)
			require.Empty(t, amounts)

			// Next to asset HTLCs it doesn't hide their amounts.
			amounts, isAsset, err = assetAmountsFromInvoice(
				&lnrpc.Invoice{
					Htlcs: []*lnrpc.InvoiceHTLC{
						settled(assetRecords),
						settled(tc.records),
						settled(assetRecords),
					},
				},
			)
			require.NoError(t, err)
			require.True(t, isAsset)
			require.Equal(
				t, map[asset.ID]uint64{assetID: 2000}, amounts,
			)
		})
	}
}
