//go:build itest

package itest

import "github.com/lightninglabs/taproot-assets/proof"

var allTestCases = []*testCase{
	{
		name: "asset unknown odd tlv persistence",
		test: testAssetOddTLV,
	},
	{
		name: "psbt stxo exclusion proofs",
		test: testPsbtSTXOExclusionProofs,
	},
	{
		name: "mint assets",
		test: testMintAssets,
	},
	{
		name: "mint batch resume",
		test: testMintBatchResume,
	},
	{
		name: "mint batch and transfer",
		test: testMintBatchAndTransfer,
	},
	{
		name: "list assets",
		test: testListAssets,
	},
	{
		name: "fetch asset",
		test: testFetchAsset,
	},
	{
		name: "asset balances",
		test: testAssetBalances,
	},
	{
		name: "asset meta validation",
		test: testAssetMeta,
	},
	{
		name: "asset name collision raises mint error",
		test: testMintAssetNameCollisionError,
	},
	{
		name: "mint assets with tap sibling",
		test: testMintAssetsWithTapscriptSibling,
	},
	{
		name: "mint fund seal assets",
		test: testMintFundSealAssets,
	},
	{
		name: "mint external group key chantools",
		test: testMintExternalGroupKeyChantools,
	},
	{
		name: "sign and finalize psbt deterministic",
		test: testSignAndFinalizePsbtDeterministic,
	},
	{
		name: "mint asset decimal display",
		test: testMintAssetWithDecimalDisplayMetaField,
	},
	{
		name: "backup restore genesis",
		test: testBackupRestoreGenesis,
	},
	{
		name: "backup restore transferred",
		test: testBackupRestoreTransferred,
	},
	{
		name: "backup restore grouped",
		test: testBackupRestoreGrouped,
	},
	{
		name: "backup restore optimistic",
		test: testBackupRestoreOptimistic,
	},
	{
		name: "backup file updates",
		test: testBackupFileUpdates,
	},
	{
		name: "backup file reissuance",
		test: testBackupFileReissuance,
	},
	{
		name: "backup file reissuance v1",
		test: testBackupFileReissuanceV1,
	},
	{
		name: "backup file legacy anchor",
		test: testBackupFileLegacyAnchor,
	},
	{
		name: "addresses",
		test: testAddresses,
	},
	{
		name: "address receives",
		test: testAddrReceives,
	},
	{
		name: "multi address",
		test: testMultiAddress,
	},
	{
		name: "unknown TLV type",
		test: testUnknownTlvType,
	},
	{
		name: "address syncer",
		test: testAddressAssetSyncer,
	},
	{
		name: "bake macaroon permissions",
		test: testBakeMacaroonPermissions,
	},
	// For some (yet unknown) reason, the Postgres itest is much more flaky
	// if the re-org tests run last. So we run them toward the beginning to
	// reduce the flakiness of the Postgres itest.
	{
		name:           "re-org mint",
		test:           testReOrgMint,
		reOrgSafeDepth: 6,
	},
	{
		name:           "re-org send",
		test:           testReOrgSend,
		reOrgSafeDepth: 6,
	},
	{
		name:           "re-org send v2 address",
		test:           testReOrgSendV2Address,
		reOrgSafeDepth: 6,
	},
	{
		name:           "re-org mint and send",
		test:           testReOrgMintAndSend,
		reOrgSafeDepth: 6,
	},
	{
		name:           "re-org nested history",
		test:           testReOrgNestedHistory,
		reOrgSafeDepth: 6,
	},
	// The act gate itself, at a depth where it is not vacuous: the
	// rest of the suite runs at depth 1, where burial coincides with
	// the first confirmation.
	{
		name:           "act gated mint publication",
		test:           testActGatedMintPublication,
		reOrgSafeDepth: 6,
	},
	{
		name:           "act gated supply emissions",
		test:           testActGatedSupplyEmissions,
		reOrgSafeDepth: 6,
	},
	{
		name:           "re-org send conflicting spend",
		test:           testReOrgSendConflictingSpend,
		reOrgSafeDepth: 6,
	},
	{
		name:           "re-org supply commit",
		test:           testReOrgSupplyCommit,
		reOrgSafeDepth: 3,
	},
	{
		name:           "re-org genesis receive",
		test:           testReOrgGenesisReceive,
		reOrgSafeDepth: 3,
	},
	{
		name:             "basic send unidirectional hashmail courier",
		test:             testBasicSendUnidirectional,
		proofCourierType: proof.HashmailCourierType,
	},
	{
		name: "basic send unidirectional",
		test: testBasicSendUnidirectional,
	},
	{
		name: "min relay fee bump",
		test: testMinRelayFeeBump,
	},
	{
		name: "zero value anchor sweep",
		test: testZeroValueAnchorSweep,
	},
	{
		name: "zero value anchor accumulation",
		test: testZeroValueAnchorAccumulation,
	},
	{
		name: "restart receiver check balance",
		test: testRestartReceiverCheckBalance,
	},
	{
		name: "resume pending package send hashmail " +
			"courier",
		test:             testResumePendingPackageSend,
		proofCourierType: proof.HashmailCourierType,
	},
	{
		name:             "reattempt failed send hashmail courier",
		test:             testReattemptFailedSendHashmailCourier,
		proofCourierType: proof.HashmailCourierType,
	},
	{
		name: "reattempt failed send uni courier",
		test: testReattemptFailedSendUniCourier,
	},
	{
		name: "reattempt proof transfer on tapd restart",
		test: testReattemptProofTransferOnTapdRestart,
	},
	{
		name: "spend change output when proof transfer fail",
		test: testSpendChangeOutputWhenProofTransferFail,
	},
	{
		name: "reattempt failed receive uni courier",
		test: testReattemptFailedReceiveUniCourier,
	},
	{
		name: "offline receiver eventually receives " +
			"hashmail courier",
		test:             testOfflineReceiverEventuallyReceives,
		proofCourierType: proof.HashmailCourierType,
	},
	{
		name: "addr send no proof courier with local universe import",
		test: testSendNoCourierUniverseImport,
	},
	{
		name: "historical send events replay",
		test: testHistoricalSendEventsReplay,
	},
	{
		name:             "basic send passive asset hashmail courier",
		test:             testBasicSendPassiveAsset,
		proofCourierType: proof.HashmailCourierType,
	},
	{
		name: "send multiple coins",
		test: testSendMultipleCoins,
	},
	{
		name: "multi input send non-interactive single ID",
		test: testMultiInputSendNonInteractiveSingleID,
	},
	{
		name: "round trip send",
		test: testRoundTripSend,
	},
	{
		name: "full value send",
		test: testFullValueSend,
	},
	{
		name:             "collectible send hashmail courier",
		test:             testCollectibleSend,
		proofCourierType: proof.HashmailCourierType,
	},
	{
		name: "collectible send",
		test: testCollectibleSend,
	},
	{
		name: "collectible group send",
		test: testCollectibleGroupSend,
	},
	{
		name: "re-issuance",
		test: testReIssuance,
	},
	{
		name: "minting multi asset groups",
		test: testMintMultiAssetGroups,
	},
	{
		name:             "sending multi asset groups hashmail courier",
		test:             testMultiAssetGroupSend,
		proofCourierType: proof.HashmailCourierType,
	},
	{
		name: "re-issuance amount overflow",
		test: testReIssuanceAmountOverflow,
	},
	{
		name: "minting multi asset groups errors",
		test: testMintMultiAssetGroupErrors,
	},
	{
		name: "mint with group key errors",
		test: testMintWithGroupKeyErrors,
	},
	{
		name: "psbt script hash lock send",
		test: testPsbtScriptHashLockSend,
	},
	{
		name: "psbt script check sig send",
		test: testPsbtScriptCheckSigSend,
	},
	{
		name: "psbt normal interactive full value send",
		test: testPsbtNormalInteractiveFullValueSend,
	},
	{
		name: "psbt multi version send",
		test: testPsbtMultiVersionSend,
	},
	{
		name: "psbt markerv0 mixed versions",
		test: testPsbtMarkerV0MixedVersions,
	},
	{
		name: "psbt grouped interactive full value send",
		test: testPsbtGroupedInteractiveFullValueSend,
	},
	{
		name: "psbt relative lock time send",
		test: testPsbtRelativeLockTimeSend,
	},
	{
		name: "psbt lock time send",
		test: testPsbtLockTimeSend,
	},
	{
		name: "psbt relative lock time send with proof failure",
		test: testPsbtRelativeLockTimeSendProofFail,
	},
	{
		name: "psbt normal interactive split send",
		test: testPsbtNormalInteractiveSplitSend,
	},
	{
		name: "psbt grouped interactive split send",
		test: testPsbtGroupedInteractiveSplitSend,
	},
	{
		name: "psbt interactive tapscript sibling",
		test: testPsbtInteractiveTapscriptSibling,
	},
	{
		name: "psbt multi send",
		test: testPsbtMultiSend,
	},
	{
		name: "psbt sighash none",
		test: testPsbtSighashNone,
	},
	{
		name: "psbt sighash none invalid",
		test: testPsbtSighashNoneInvalid,
	},
	{
		name: "psbt trustless swap",
		test: testPsbtTrustlessSwap,
	},
	{
		name: "psbt external input",
		test: testPsbtExternalInput,
	},
	{
		name: "psbt external input restart",
		test: testPsbtExternalInputRestart,
	},
	{
		name: "psbt external input universe proof",
		test: testPsbtExternalInputUniverseProof,
	},
	{
		name: "psbt external input request proof",
		test: testPsbtExternalInputRequestProof,
	},
	{
		name: "psbt external commit",
		test: testPsbtExternalCommit,
	},
	{
		name: "psbt sign anchor inputs",
		test: testPsbtSignAnchorInputs,
	},
	{
		name: "psbt publish retry missing parent",
		test: testPsbtPublishRetryMissingParent,
	},
	{
		name: "multi input psbt single asset id",
		test: testMultiInputPsbtSingleAssetID,
	},
	{
		name: "psbt alt leaf anchoring",
		test: testPsbtInteractiveAltLeafAnchoring,
	},
	{
		name: "universe REST API",
		test: testUniverseREST,
	},
	{
		name: "universe sync",
		test: testUniverseSync,
	},
	{
		name: "universe delete leaf",
		test: testUniverseDeleteLeaf,
	},
	{
		name: "universe sync manual insert",
		test: testUniverseManualSync,
	},
	{
		name: "universe federation",
		test: testUniverseFederation,
	},
	{
		name: "fee estimation",
		test: testFeeEstimation,
	},
	{
		name: "get info",
		test: testGetInfo,
	},
	{
		name: "burn assets",
		test: testBurnAssets,
	},
	{
		name: "burn grouped assets",
		test: testBurnGroupedAssets,
	},
	{
		name: "full burn assets",
		test: testFullBurnUTXO,
	},
	{
		name: "federation sync config",
		test: testFederationSyncConfig,
	},
	{
		name: "universe pagination simple",
		test: testUniversePaginationSimple,
	},
	{
		name: "mint proof repeat fed sync attempt",
		test: testMintProofRepeatFedSyncAttempt,
	},
	{
		name: "delete universe after fed sync",
		test: testDeleteUniverseAfterFedSync,
	},

	// Request for quote (RFQ) tests.
	{
		name: "rfq asset buy htlc intercept",
		test: testRfqAssetBuyHtlcIntercept,
	},
	{
		name: "rfq asset sell htlc intercept",
		test: testRfqAssetSellHtlcIntercept,
	},
	{
		name: "rfq negotiation group key",
		test: testRfqNegotiationGroupKey,
	},
	{
		name: "rfq portfolio pilot rpc",
		test: testRfqPortfolioPilotRpc,
	},
	{
		name: "rfq limit constraints",
		test: testRfqLimitConstraints,
	},
	{
		name: "multi signature on all levels",
		test: testMultiSignature,
	},
	{
		name: "anchor multiple virtual transactions",
		test: testAnchorMultipleVirtualTransactions,
	},
	{
		name: "anchor multiple virtual split transactions",
		test: testAnchorMultipleVirtualSplitTransactions,
	},
	{
		name: "channel RPCs",
		test: testChannelRPCs,
	},
	{
		name: "ownership verification",
		test: testOwnershipVerification,
	},
	{
		name: "asset signing after lnd restore from seed",
		test: testRestoreLndFromSeed,
	},
	{
		name: "pre commit output",
		test: testPreCommitOutput,
	},
	{
		name: "supply commit ignore asset",
		test: testSupplyCommitIgnoreAsset,
	},
	{
		name: "supply commit mint burn",
		test: testSupplyCommitMintBurn,
	},
	{
		name: "supply verify peer node",
		test: testSupplyVerifyPeerNode,
	},
	{
		name: "fetch supply leaves",
		test: testFetchSupplyLeaves,
	},
	{
		name: "auth mailbox message store and fetch",
		test: testAuthMailboxStoreAndFetchMessage,
	},
	{
		name: "auth mailbox cleanup",
		test: testAuthMailboxCleanup,
	},
	{
		name: "auth mailbox remove message",
		test: testAuthMailboxRemoveMessage,
	},
	{
		name: "script key type pedersen unique",
		test: testScriptKeyTypePedersenUnique,
	},
	{
		name: "address v2 with simple asset",
		test: testAddressV2WithSimpleAsset,
	},
	{
		name: "universe tls verification",
		test: testUniverseTLSVerification,
	},
	{
		name: "address v2 with group key",
		test: testAddressV2WithGroupKey,
	},
	{
		name: "address v2 with group key multiple round trips",
		test: testAddressV2WithGroupKeyMultipleRoundTrips,
	},
	{
		name: "address v2 self send",
		test: testAddressV2SelfSend,
	},
	{
		name: "address v2 with group key restart",
		test: testAddressV2WithGroupKeyRestart,
	},
	{
		name: "address v2 import fails without courier",
		test: testAddressV2ImportFailsWithoutCourier,
	},
	{
		name: "address v2 undisclosed asset",
		test: testAddressV2UndisclosedAsset,
	},
	{
		name: "transfer group key",
		test: testTransferGroupKey,
	},
}

var optionalTestCases = []*testCase{
	{
		name: "mint batch 100 stress test",
		test: testMintBatch100StressTest,
	},
	{
		name: "mint batch 1k stress test",
		test: testMintBatch1kStressTest,
	},
	{
		name: "mint batch 10k stress test",
		test: testMintBatch10kStressTest,
	},
}
