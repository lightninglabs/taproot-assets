package taprpc

import "gopkg.in/macaroon-bakery.v2/bakery"

var (
	// RequiredPermissions is a map of all tapd RPC methods and their
	// required macaroon permissions to access tapd.
	//
	// TODO(roasbeef): re think these and go instead w/ the * approach?
	RequiredPermissions = map[string][]bakery.Op{
		"/taprpc.TaprootAssets/StopDaemon": {{
			Entity: "daemon",
			Action: "write",
		}},
		"/taprpc.TaprootAssets/DebugLevel": {{
			Entity: "daemon",
			Action: "write",
		}},
		"/taprpc.TaprootAssets/GetInfo": {{
			Entity: "daemon",
			Action: "read",
		}},
		"/taprpc.TaprootAssets/BakeMacaroon": {{
			Entity: "macaroon",
			Action: "write",
		}},
		"/taprpc.TaprootAssets/ListAssets": {{
			Entity: "assets",
			Action: "read",
		}},
		"/taprpc.TaprootAssets/FetchAsset": {{
			Entity: "assets",
			Action: "read",
		}},
		"/taprpc.TaprootAssets/ListUtxos": {{
			Entity: "assets",
			Action: "read",
		}},
		"/taprpc.TaprootAssets/ListGroups": {{
			Entity: "assets",
			Action: "read",
		}},
		"/taprpc.TaprootAssets/ListBalances": {{
			Entity: "assets",
			Action: "read",
		}},
		"/taprpc.TaprootAssets/ListTransfers": {{
			Entity: "assets",
			Action: "read",
		}},
		"/taprpc.TaprootAssets/ListAnchorings": {{
			Entity: "assets",
			Action: "read",
		}},
		"/taprpc.TaprootAssets/QueryAddrs": {{
			Entity: "addresses",
			Action: "read",
		}},
		"/taprpc.TaprootAssets/NewAddr": {{
			Entity: "addresses",
			Action: "write",
		}},
		"/taprpc.TaprootAssets/DecodeAddr": {{
			Entity: "addresses",
			Action: "read",
		}},
		"/taprpc.TaprootAssets/AddrReceives": {{
			Entity: "addresses",
			Action: "read",
		}},
		"/taprpc.TaprootAssets/VerifyProof": {{
			Entity: "proofs",
			Action: "read",
		}},
		"/taprpc.TaprootAssets/DecodeProof": {{
			Entity: "proofs",
			Action: "read",
		}},
		"/taprpc.TaprootAssets/UnpackProofFile": {{
			Entity: "proofs",
			Action: "read",
		}},
		"/taprpc.TaprootAssets/ExportProof": {{
			Entity: "proofs",
			Action: "read",
		}},
		"/taprpc.TaprootAssets/SendAsset": {{
			Entity: "assets",
			Action: "write",
		}},
		"/taprpc.TaprootAssets/BurnAsset": {{
			Entity: "assets",
			Action: "write",
		}},
		"/taprpc.TaprootAssets/ListBurns": {{
			Entity: "assets",
			Action: "read",
		}},
		"/taprpc.TaprootAssets/FetchAssetMeta": {{
			Entity: "assets",
			Action: "read",
		}},
		"/taprpc.TaprootAssets/SubscribeReceiveEvents": {{
			Entity: "assets",
			Action: "read",
		}},
		"/taprpc.TaprootAssets/SubscribeSendEvents": {{
			Entity: "assets",
			Action: "read",
		}},
		"/taprpc.TaprootAssets/RegisterTransfer": {{
			Entity: "assets",
			Action: "write",
		}, {
			Entity: "proofs",
			Action: "write",
		}},
		"/assetwalletrpc.AssetWallet/FundVirtualPsbt": {{
			Entity: "assets",
			Action: "write",
		}},
		"/assetwalletrpc.AssetWallet/SignVirtualPsbt": {{
			Entity: "assets",
			Action: "write",
		}},
		"/assetwalletrpc.AssetWallet/AnchorVirtualPsbts": {{
			Entity: "assets",
			Action: "write",
		}},
		"/assetwalletrpc.AssetWallet/CommitVirtualPsbts": {{
			Entity: "assets",
			Action: "write",
		}},
		"/assetwalletrpc.AssetWallet/PublishAndLogTransfer": {{
			Entity: "assets",
			Action: "write",
		}},
		"/assetwalletrpc.AssetWallet/NextInternalKey": {{
			Entity: "assets",
			Action: "write",
		}},
		"/assetwalletrpc.AssetWallet/NextScriptKey": {{
			Entity: "assets",
			Action: "write",
		}},
		"/assetwalletrpc.AssetWallet/QueryInternalKey": {{
			Entity: "assets",
			Action: "read",
		}},
		"/assetwalletrpc.AssetWallet/QueryScriptKey": {{
			Entity: "assets",
			Action: "read",
		}},
		"/assetwalletrpc.AssetWallet/ProveAssetOwnership": {{
			Entity: "assets",
			Action: "write",
		}},
		"/assetwalletrpc.AssetWallet/VerifyAssetOwnership": {{
			Entity: "assets",
			Action: "read",
		}},
		"/assetwalletrpc.AssetWallet/RemoveUTXOLease": {{
			Entity: "assets",
			Action: "write",
		}},
		"/assetwalletrpc.AssetWallet/DeclareScriptKey": {{
			Entity: "assets",
			Action: "write",
		}},
		"/assetwalletrpc.AssetWallet/ExportAssetWalletBackup": {{
			Entity: "assets",
			Action: "write",
		}},
		"/assetwalletrpc.AssetWallet/ImportAssetsFromBackup": {{
			Entity: "assets",
			Action: "write",
		}},
		"/mintrpc.Mint/MintAsset": {{
			Entity: "mint",
			Action: "write",
		}},
		"/mintrpc.Mint/FundBatch": {{
			Entity: "mint",
			Action: "write",
		}},
		"/mintrpc.Mint/SealBatch": {{
			Entity: "mint",
			Action: "write",
		}},
		"/mintrpc.Mint/FinalizeBatch": {{
			Entity: "mint",
			Action: "write",
		}},
		"/mintrpc.Mint/CancelBatch": {{
			Entity: "mint",
			Action: "write",
		}},
		"/mintrpc.Mint/ListBatches": {{
			Entity: "mint",
			Action: "read",
		}},
		"/mintrpc.Mint/SubscribeMintEvents": {{
			Entity: "mint",
			Action: "read",
		}},
		"/universerpc.Universe/Info": {{
			Entity: "universe",
			Action: "read",
		}},
		"/universerpc.Universe/MultiverseRoot": {{
			Entity: "universe",
			Action: "read",
		}},
		"/universerpc.Universe/AssetRoots": {{
			Entity: "universe",
			Action: "read",
		}},
		"/universerpc.Universe/QueryAssetRoots": {{
			Entity: "universe",
			Action: "read",
		}},
		"/universerpc.Universe/DeleteAssetRoot": {{
			Entity: "universe",
			Action: "write",
		}},
		"/universerpc.Universe/DeleteAssetLeaf": {{
			Entity: "universe",
			Action: "write",
		}},
		"/universerpc.Universe/AssetLeafKeys": {{
			Entity: "universe",
			Action: "read",
		}},
		"/universerpc.Universe/AssetLeaves": {{
			Entity: "universe",
			Action: "read",
		}},
		"/universerpc.Universe/QueryProof": {{
			Entity: "universe",
			Action: "read",
		}},
		"/universerpc.Universe/InsertProof": {{
			Entity: "universe",
			Action: "write",
		}},
		"/universerpc.Universe/PushProof": {{
			Entity: "universe",
			Action: "read",
		}},
		"/universerpc.Universe/SyncUniverse": {{
			Entity: "universe",
			Action: "write",
		}},
		"/universerpc.Universe/SyncDelta": {{
			Entity: "universe",
			Action: "read",
		}},
		"/universerpc.Universe/ListFederationServers": {{
			Entity: "universe",
			Action: "read",
		}},
		"/universerpc.Universe/AddFederationServer": {{
			Entity: "universe",
			Action: "write",
		}},
		"/universerpc.Universe/DeleteFederationServer": {{
			Entity: "universe",
			Action: "write",
		}},
		"/universerpc.Universe/UniverseStats": {{
			Entity: "universe",
			Action: "read",
		}},
		"/universerpc.Universe/QueryAssetStats": {{
			Entity: "universe",
			Action: "read",
		}},
		"/universerpc.Universe/QueryEvents": {{
			Entity: "universe",
			Action: "read",
		}},
		"/universerpc.Universe/SetFederationSyncConfig": {{
			Entity: "universe",
			Action: "write",
		}},
		"/universerpc.Universe/QueryFederationSyncConfig": {{
			Entity: "universe",
			Action: "read",
		}},
		"/universerpc.Universe/IgnoreAssetOutPoint": {{
			Entity: "universe",
			Action: "write",
		}},
		"/universerpc.Universe/UpdateSupplyCommit": {{
			Entity: "universe",
			Action: "write",
		}},
		"/universerpc.Universe/InsertSupplyCommit": {{
			Entity: "universe",
			Action: "write",
		}},
		"/universerpc.Universe/FetchSupplyCommit": {{
			Entity: "universe",
			Action: "read",
		}},
		"/universerpc.Universe/FetchSupplyLeaves": {{
			Entity: "universe",
			Action: "read",
		}},
		"/rfqrpc.Rfq/AddAssetBuyOrder": {{
			Entity: "rfq",
			Action: "write",
		}},
		"/rfqrpc.Rfq/AddAssetSellOrder": {{
			Entity: "rfq",
			Action: "write",
		}},
		"/rfqrpc.Rfq/AddAssetSellOffer": {{
			Entity: "rfq",
			Action: "write",
		}},
		"/rfqrpc.Rfq/AddAssetBuyOffer": {{
			Entity: "rfq",
			Action: "write",
		}},
		"/rfqrpc.Rfq/QueryPeerAcceptedQuotes": {{
			Entity: "rfq",
			Action: "read",
		}},
		"/rfqrpc.Rfq/SubscribeRfqEventNtfns": {{
			Entity: "rfq",
			Action: "write",
		}},
		"/rfqrpc.Rfq/ForwardingHistory": {{
			Entity: "rfq",
			Action: "read",
		}},
		"/tapchannelrpc.TaprootAssetChannels/FundChannel": {{
			Entity: "channels",
			Action: "write",
		}},
		"/tapchannelrpc.TaprootAssetChannels/SendPayment": {{
			Entity: "channels",
			Action: "write",
		}},
		"/tapchannelrpc.TaprootAssetChannels/AddInvoice": {{
			Entity: "channels",
			Action: "write",
		}},
		"/tapchannelrpc.TaprootAssetChannels/DecodeAssetPayReq": {{
			Entity: "channels",
			Action: "read",
		}},
		"/tapchannelrpc.TaprootAssetChannels/ListInvoices": {{
			Entity: "channels",
			Action: "read",
		}},
		"/tapchannelrpc.TaprootAssetChannels/ListPayments": {{
			Entity: "channels",
			Action: "read",
		}},
		"/tapchannelrpc.TaprootAssetChannels/SubscribeInvoices": {{
			Entity: "channels",
			Action: "read",
		}},
		"/tapchannelrpc.TaprootAssetChannels/SubscribePayments": {{
			Entity: "channels",
			Action: "read",
		}},
		"/tapchannelrpc.TaprootAssetChannels/TrackPayment": {{
			Entity: "channels",
			Action: "read",
		}},
		"/tapchannelrpc.TaprootAssetChannels/LookupInvoice": {{
			Entity: "channels",
			Action: "read",
		}},
		"/tapchannelrpc.TaprootAssetChannels/LookupPayment": {{
			Entity: "channels",
			Action: "read",
		}},
		"/tapchannelrpc.TaprootAssetChannels/EncodeCustomRecords": {
			// This RPC is completely stateless and doesn't require
			// any permissions to use.
		},
		"/tapdevrpc.TapDev/ImportProof": {{
			Entity: "proofs",
			Action: "write",
		}},
		"/tapdevrpc.TapDev/SubscribeSendAssetEventNtfns": {{
			Entity: "assets",
			Action: "write",
		}},
		"/tapdevrpc.TapDev/SubscribeReceiveAssetEventNtfns": {{
			Entity: "assets",
			Action: "write",
		}},
		"/authmailboxrpc.Mailbox/SendMessage": {{
			Entity: "mailbox",
			Action: "write",
		}},
		"/authmailboxrpc.Mailbox/ReceiveMessages": {{
			Entity: "mailbox",
			Action: "read",
		}},
		"/authmailboxrpc.Mailbox/MailboxInfo": {{
			Entity: "mailbox",
			Action: "read",
		}},
		"/authmailboxrpc.Mailbox/RemoveMessage": {{
			Entity: "mailbox",
			Action: "write",
		}},
	}
)

// MacaroonWhitelist returns the set of RPC endpoints that don't require
// macaroon authentication.
func MacaroonWhitelist(allowUniPublicAccessRead bool,
	allowUniPublicAccessWrite bool, allowPublicUniProofCourier bool,
	allowPublicStats bool) map[string]struct{} {

	whitelist := make(map[string]struct{})

	// addEndpoints adds the given endpoints to the whitelist map.
	addEndpoints := func(endpoints ...string) {
		for _, endpoint := range endpoints {
			whitelist[endpoint] = struct{}{}
		}
	}

	// Conditionally whitelist universe server read methods.
	if allowUniPublicAccessRead {
		addEndpoints(
			"/universerpc.Universe/Info",

			"/universerpc.Universe/AssetRoots",
			"/universerpc.Universe/QueryAssetRoots",
			"/universerpc.Universe/AssetLeafKeys",
			"/universerpc.Universe/AssetLeaves",
			"/universerpc.Universe/QueryProof",
			"/universerpc.Universe/SyncDelta",

			"/universerpc.Universe/FetchSupplyCommit",
			"/universerpc.Universe/FetchSupplyLeaves",

			"/authmailboxrpc.Mailbox/MailboxInfo",
			"/authmailboxrpc.Mailbox/ReceiveMessages",
		)
	}

	// Conditionally whitelist universe server write methods.
	if allowUniPublicAccessWrite {
		addEndpoints(
			"/universerpc.Universe/InsertProof",
			"/universerpc.Universe/InsertSupplyCommit",
			"/authmailboxrpc.Mailbox/SendMessage",
			"/authmailboxrpc.Mailbox/RemoveMessage",
		)
	}

	// Conditionally add public stats RPC endpoints to the whitelist.
	if allowPublicStats {
		addEndpoints(
			"/universerpc.Universe/QueryAssetStats",
			"/universerpc.Universe/UniverseStats",
			"/universerpc.Universe/QueryEvents",
		)
	}

	// Conditionally whitelist public universe server proof courier methods.
	if allowPublicUniProofCourier {
		addEndpoints(
			"/universerpc.Universe/Info",
			"/universerpc.Universe/InsertProof",
			"/universerpc.Universe/QueryProof",

			"/authmailboxrpc.Mailbox/MailboxInfo",
			"/authmailboxrpc.Mailbox/SendMessage",
			"/authmailboxrpc.Mailbox/ReceiveMessages",
			"/authmailboxrpc.Mailbox/RemoveMessage",
		)
	}

	return whitelist
}
