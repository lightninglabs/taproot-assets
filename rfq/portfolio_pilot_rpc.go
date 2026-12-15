package rfq

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"time"

	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/rfqmath"
	"github.com/lightninglabs/taproot-assets/rfqmsg"
	"github.com/lightninglabs/taproot-assets/rpcutils"
	pilotrpc "github.com/lightninglabs/taproot-assets/taprpc/portfoliopilotrpc"
	"github.com/lightninglabs/taproot-assets/taptls"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/lightningnetwork/lnd/routing/route"
	"google.golang.org/grpc"
	"google.golang.org/grpc/keepalive"
)

// PortfolioPilotAddr is a type alias for a URL type that represents a
// portfolio pilot service address.
type PortfolioPilotAddr = url.URL

const (
	// PortfolioPilotRpcAddrScheme is the URL address scheme used by an RPC
	// portfolio pilot service.
	PortfolioPilotRpcAddrScheme string = "portfoliopilotrpc"
)

// ParsePortfolioPilotAddress parses a portfolio pilot service address string
// and returns a URL type instance.
func ParsePortfolioPilotAddress(addrStr string) (*PortfolioPilotAddr, error) {
	// Basic sanity check to ensure the address is not empty.
	if addrStr == "" {
		return nil, fmt.Errorf("portfolio pilot address is an " +
			"empty string")
	}

	// Parse the portfolio pilot address.
	addr, err := url.ParseRequestURI(addrStr)
	if err != nil {
		return nil, fmt.Errorf("invalid portfolio pilot service "+
			"URI address: %w", err)
	}

	// Ensure that the portfolio pilot address scheme is valid.
	if addr.Scheme != PortfolioPilotRpcAddrScheme {
		return nil, fmt.Errorf("unknown portfolio pilot protocol "+
			"(consider updating tapd): %v", addr.Scheme)
	}

	return addr, nil
}

// RpcPortfolioPilot is a portfolio pilot that uses an external RPC server to
// evaluate RFQ requests and asset rates.
type RpcPortfolioPilot struct {
	// client is the RPC client that this instance will use to interact with
	// the portfolio pilot RPC server.
	client pilotrpc.PortfolioPilotClient

	// rawConn is the raw connection to the remote gRPC service.
	rawConn *grpc.ClientConn
}

// NewRpcPortfolioPilot creates a new RPC portfolio pilot handle given the
// address of the portfolio pilot RPC server. An optional macaroon dial option
// can be provided for authentication with the pilot server.
func NewRpcPortfolioPilot(addrStr string, tlsPolicy taptls.Policy,
	macaroonOpt fn.Option[grpc.DialOption]) (*RpcPortfolioPilot, error) {

	addr, err := ParsePortfolioPilotAddress(addrStr)
	if err != nil {
		return nil, fmt.Errorf("parse portfolio pilot address: %w",
			err)
	}

	dialOpts := []grpc.DialOption{
		tlsPolicy.DialOption(),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:                30 * time.Second,
			Timeout:             20 * time.Second,
			PermitWithoutStream: true,
		}),
	}

	// If a macaroon dial option is provided, append it to the dial
	// options so that the macaroon is sent with every RPC call.
	macaroonOpt.WhenSome(func(opt grpc.DialOption) {
		dialOpts = append(dialOpts, opt)
	})

	// Formulate the server address dial string.
	serverAddr := net.JoinHostPort(addr.Hostname(), addr.Port())

	conn, err := grpc.NewClient(serverAddr, dialOpts...)
	if err != nil {
		return nil, fmt.Errorf("dial portfolio pilot RPC: %w", err)
	}

	// Create a new portfolio pilot client from the active connection.
	client := pilotrpc.NewPortfolioPilotClient(conn)

	return &RpcPortfolioPilot{
		client:  client,
		rawConn: conn,
	}, nil
}

// Close closes the underlying gRPC connection.
func (r *RpcPortfolioPilot) Close() error {
	if r == nil || r.rawConn == nil {
		return nil
	}

	err := r.rawConn.Close()
	r.rawConn = nil
	return err
}

// ResolveRequest resolves a quote request by calling the portfolio pilot RPC
// server.
func (r *RpcPortfolioPilot) ResolveRequest(ctx context.Context,
	request rfqmsg.Request) (ResolveResp, error) {

	var zero ResolveResp

	if request == nil {
		return zero, fmt.Errorf("request is nil")
	}

	rpcReq, err := rpcMarshalResolveRequest(request)
	if err != nil {
		return zero, fmt.Errorf("marshal resolve request: %w", err)
	}

	resp, err := r.client.ResolveRequest(ctx, rpcReq)
	if err != nil {
		return zero, fmt.Errorf("resolve request RPC: %w", err)
	}

	switch result := resp.GetResult().(type) {
	case *pilotrpc.ResolveRequestResponse_Accept:
		if result.Accept == nil {
			return zero, fmt.Errorf("ResolveRequest response " +
				"is successful but asset rate is nil")
		}

		assetRate, err := rpcutils.UnmarshalPortfolioAssetRate(
			result.Accept,
		)
		if err != nil {
			return zero, fmt.Errorf("unmarshal accept rate: %w",
				err)
		}

		zeroInt := rfqmath.NewBigIntFromUint64(0)
		if !assetRate.Rate.Coefficient.Gt(zeroInt) {
			return zero, fmt.Errorf("asset rate must be positive")
		}

		fillAmount := fn.None[uint64]()
		if resp.AcceptedMaxAmount > 0 {
			fillAmount = fn.Some(resp.AcceptedMaxAmount)
		}

		return NewAcceptResolveResp(*assetRate, fillAmount), nil

	case *pilotrpc.ResolveRequestResponse_Reject:
		if result.Reject == nil {
			return zero, fmt.Errorf("ResolveRequest response " +
				"is reject but reject is nil")
		}

		rejectErr := rfqmsg.RejectErr{
			Code: rpcUnmarshalRejectCode(result.Reject.Code),
			Msg:  result.Reject.Message,
		}

		return NewRejectResolveResp(rejectErr), nil

	default:
		return zero, fmt.Errorf("unexpected response type: %T",
			result)
	}
}

// VerifyAcceptQuote verifies an accepted quote by calling the portfolio pilot
// RPC server.
func (r *RpcPortfolioPilot) VerifyAcceptQuote(ctx context.Context,
	accept rfqmsg.Accept) (QuoteRespStatus, error) {

	if accept == nil {
		return PortfolioPilotErrQuoteRespStatus,
			fmt.Errorf("accept message is nil")
	}

	rpcReq, err := rpcMarshalVerifyAcceptQuoteRequest(accept)
	if err != nil {
		return PortfolioPilotErrQuoteRespStatus,
			fmt.Errorf("marshal verify accept request: %w", err)
	}

	resp, err := r.client.VerifyAcceptQuote(ctx, rpcReq)
	if err != nil {
		return PortfolioPilotErrQuoteRespStatus,
			fmt.Errorf("verify accept quote RPC: %w", err)
	}

	status, err := rpcUnmarshalQuoteRespStatus(resp.Status)
	if err != nil {
		return PortfolioPilotErrQuoteRespStatus,
			fmt.Errorf("unmarshal quote status: %w", err)
	}

	return status, nil
}

// QueryAssetRates returns current asset rate information by calling the
// portfolio pilot RPC server.
func (r *RpcPortfolioPilot) QueryAssetRates(ctx context.Context,
	query AssetRateQuery) (rfqmsg.AssetRate, error) {

	var zero rfqmsg.AssetRate

	rpcReq, err := rpcMarshalQueryAssetRatesRequest(query)
	if err != nil {
		return zero, fmt.Errorf("marshal asset rate query: %w", err)
	}

	resp, err := r.client.QueryAssetRates(ctx, rpcReq)
	if err != nil {
		return zero, fmt.Errorf("query asset rates RPC: %w", err)
	}

	if resp.AssetRate == nil {
		return zero, fmt.Errorf("QueryAssetRates response " +
			"asset rate is nil")
	}

	assetRate, err := rpcutils.UnmarshalPortfolioAssetRate(
		resp.AssetRate,
	)
	if err != nil {
		return zero, fmt.Errorf("unmarshal asset rate: %w", err)
	}

	zeroInt := rfqmath.NewBigIntFromUint64(0)
	if !assetRate.Rate.Coefficient.Gt(zeroInt) {
		return zero, fmt.Errorf("asset rate must be positive")
	}

	return *assetRate, nil
}

// Ensure that RpcPortfolioPilot implements the PortfolioPilot interface.
var _ PortfolioPilot = (*RpcPortfolioPilot)(nil)

// rpcMarshalResolveRequest converts a typed RFQ request to its RPC form.
func rpcMarshalResolveRequest(
	request rfqmsg.Request) (*pilotrpc.ResolveRequestRequest,
	error) {

	switch req := request.(type) {
	case *rfqmsg.BuyRequest:
		rpcBuyRequest, err := rpcMarshalBuyRequest(req)
		if err != nil {
			return nil, fmt.Errorf("marshal buy request: %w", err)
		}

		rpcReq := &pilotrpc.ResolveRequestRequest_BuyRequest{
			BuyRequest: rpcBuyRequest,
		}
		return &pilotrpc.ResolveRequestRequest{
			Request: rpcReq,
		}, nil

	case *rfqmsg.SellRequest:
		rpcSellRequest, err := rpcMarshalSellRequest(req)
		if err != nil {
			return nil, fmt.Errorf("marshal sell request: %w", err)
		}

		rpcReq := &pilotrpc.ResolveRequestRequest_SellRequest{
			SellRequest: rpcSellRequest,
		}
		return &pilotrpc.ResolveRequestRequest{
			Request: rpcReq,
		}, nil

	default:
		return nil, fmt.Errorf("unsupported request type %T", req)
	}
}

// rpcMarshalVerifyAcceptQuoteRequest converts an accept message to RPC.
func rpcMarshalVerifyAcceptQuoteRequest(
	accept rfqmsg.Accept) (*pilotrpc.VerifyAcceptQuoteRequest,
	error) {

	switch msg := accept.(type) {
	case *rfqmsg.BuyAccept:
		rpcRequest, err := rpcMarshalBuyRequest(&msg.Request)
		if err != nil {
			return nil, fmt.Errorf("marshal buy request: %w", err)
		}

		rpcAcceptedRate, err := rpcutils.MarshalPortfolioAssetRate(
			msg.AcceptedRate(),
		)
		if err != nil {
			return nil, fmt.Errorf("marshal accepted rate: %w", err)
		}

		peer := msg.MsgPeer()
		requestWrapper := &pilotrpc.AcceptedQuote_BuyRequest{
			BuyRequest: rpcRequest,
		}
		return &pilotrpc.VerifyAcceptQuoteRequest{
			Accept: &pilotrpc.AcceptedQuote{
				PeerId:            peer[:],
				AcceptedRate:      rpcAcceptedRate,
				Request:           requestWrapper,
				AcceptedMaxAmount: msg.AcceptedMaxAmount.UnwrapOr(0), //nolint:lll
			},
		}, nil

	case *rfqmsg.SellAccept:
		rpcRequest, err := rpcMarshalSellRequest(&msg.Request)
		if err != nil {
			return nil, fmt.Errorf("marshal sell request: %w", err)
		}

		rpcAcceptedRate, err := rpcutils.MarshalPortfolioAssetRate(
			msg.AcceptedRate(),
		)
		if err != nil {
			return nil, fmt.Errorf("marshal accepted rate: %w", err)
		}

		peer := msg.MsgPeer()
		requestWrapper := &pilotrpc.AcceptedQuote_SellRequest{
			SellRequest: rpcRequest,
		}
		return &pilotrpc.VerifyAcceptQuoteRequest{
			Accept: &pilotrpc.AcceptedQuote{
				PeerId:            peer[:],
				AcceptedRate:      rpcAcceptedRate,
				Request:           requestWrapper,
				AcceptedMaxAmount: msg.AcceptedMaxAmount.UnwrapOr(0), //nolint:lll
			},
		}, nil

	default:
		return nil, fmt.Errorf("unsupported accept type %T", msg)
	}
}

// rpcMarshalQueryAssetRatesRequest converts an asset rate query to RPC.
func rpcMarshalQueryAssetRatesRequest(query AssetRateQuery) (
	*pilotrpc.QueryAssetRatesRequest, error) {

	if len(query.OracleMetadata.UnwrapOr("")) >
		rfqmsg.MaxOracleMetadataLength {

		return nil, fmt.Errorf("metadata exceeds maximum length of %d "+
			"bytes: %d bytes", rfqmsg.MaxOracleMetadataLength,
			len(query.OracleMetadata.UnwrapOr("")))
	}

	rpcDirection, err := rpcMarshalAssetTransferDirection(
		query.Direction,
	)
	if err != nil {
		return nil, fmt.Errorf("marshal transfer direction: %w",
			err)
	}

	rpcIntent, err := rpcMarshalPortfolioIntent(query.Intent)
	if err != nil {
		return nil, fmt.Errorf("marshal intent: %w", err)
	}

	var rpcRateHint *pilotrpc.AssetRate
	var rateHintErr error
	query.RateHint.WhenSome(func(rate rfqmsg.AssetRate) {
		rpcRateHint, rateHintErr =
			rpcutils.MarshalPortfolioAssetRate(rate)
	})
	if rateHintErr != nil {
		return nil, fmt.Errorf("marshal rate hint: %w", rateHintErr)
	}

	var peerID []byte
	query.PeerID.WhenSome(func(peer route.Vertex) {
		peerID = peer[:]
	})

	var expiryTimestamp uint64
	var expiryErr error
	query.Expiry.WhenSome(func(expiry time.Time) {
		if expiry.Unix() < 0 {
			expiryErr = fmt.Errorf(
				"expiry timestamp before unix epoch",
			)
			return
		}
		expiryTimestamp = uint64(expiry.Unix())
	})
	if expiryErr != nil {
		return nil, fmt.Errorf("marshal expiry timestamp: %w",
			expiryErr)
	}

	rpcSpecifier :=
		rpcMarshalPortfolioAssetSpecifier(query.AssetSpecifier)
	paymentAmount := query.PaymentAmount.UnwrapOr(0)
	paymentSwapAmount := query.PaymentSwapAmount.UnwrapOr(0)
	return &pilotrpc.QueryAssetRatesRequest{
		AssetSpecifier:      rpcSpecifier,
		Direction:           rpcDirection,
		Intent:              rpcIntent,
		AssetAmount:         query.AssetAmount.UnwrapOr(0),
		PaymentAmount:       uint64(paymentAmount),
		PaymentSwapAmount:   uint64(paymentSwapAmount),
		AssetRateHint:       rpcRateHint,
		PriceOracleMetadata: query.OracleMetadata.UnwrapOr(""),
		PeerId:              peerID,
		ExpiryTimestamp:     expiryTimestamp,
	}, nil
}

// rpcMarshalBuyRequest converts a buy request to its RPC form.
func rpcMarshalBuyRequest(
	req *rfqmsg.BuyRequest) (*pilotrpc.BuyRequest, error) {

	if req == nil {
		return nil, fmt.Errorf("buy request is nil")
	}

	if len(req.PriceOracleMetadata) > rfqmsg.MaxOracleMetadataLength {
		return nil, fmt.Errorf("metadata exceeds maximum length of %d "+
			"bytes: %d bytes", rfqmsg.MaxOracleMetadataLength,
			len(req.PriceOracleMetadata))
	}

	var rpcRateHint *pilotrpc.AssetRate
	var err error
	req.AssetRateHint.WhenSome(func(rate rfqmsg.AssetRate) {
		rpcRateHint, err = rpcutils.MarshalPortfolioAssetRate(rate)
	})
	if err != nil {
		return nil, fmt.Errorf("marshal rate hint: %w", err)
	}

	var rpcRateLimit *pilotrpc.FixedPoint
	req.AssetRateLimit.WhenSome(
		func(fp rfqmath.BigIntFixedPoint) {
			rpcRateLimit = rpcutils.MarshalPortfolioFixedPoint(fp)
		},
	)

	peer := req.MsgPeer()
	rpcSpecifier := rpcMarshalPortfolioAssetSpecifier(
		req.AssetSpecifier,
	)
	return &pilotrpc.BuyRequest{
		AssetSpecifier:      rpcSpecifier,
		AssetMaxAmount:      req.AssetMaxAmt,
		AssetRateHint:       rpcRateHint,
		PriceOracleMetadata: req.PriceOracleMetadata,
		PeerId:              peer[:],
		AssetMinAmount:      req.AssetMinAmt.UnwrapOr(0),
		RfqId:               req.ID[:],
		AssetRateLimit:      rpcRateLimit,
		ExecutionPolicy: marshalExecutionPolicy(
			req.ExecutionPolicy,
		),
	}, nil
}

// rpcMarshalSellRequest converts a sell request to its RPC form.
func rpcMarshalSellRequest(
	req *rfqmsg.SellRequest) (*pilotrpc.SellRequest, error) {

	if req == nil {
		return nil, fmt.Errorf("sell request is nil")
	}

	if len(req.PriceOracleMetadata) > rfqmsg.MaxOracleMetadataLength {
		return nil, fmt.Errorf("metadata exceeds maximum length of %d "+
			"bytes: %d bytes", rfqmsg.MaxOracleMetadataLength,
			len(req.PriceOracleMetadata))
	}

	var rpcRateHint *pilotrpc.AssetRate
	var err error
	req.AssetRateHint.WhenSome(func(rate rfqmsg.AssetRate) {
		rpcRateHint, err = rpcutils.MarshalPortfolioAssetRate(rate)
	})
	if err != nil {
		return nil, fmt.Errorf("marshal rate hint: %w", err)
	}

	var rpcRateLimit *pilotrpc.FixedPoint
	req.AssetRateLimit.WhenSome(
		func(fp rfqmath.BigIntFixedPoint) {
			rpcRateLimit = rpcutils.MarshalPortfolioFixedPoint(fp)
		},
	)

	var paymentMinAmt uint64
	req.PaymentMinAmt.WhenSome(
		func(v lnwire.MilliSatoshi) {
			paymentMinAmt = uint64(v)
		},
	)

	peer := req.MsgPeer()
	rpcSpecifier := rpcMarshalPortfolioAssetSpecifier(
		req.AssetSpecifier,
	)
	return &pilotrpc.SellRequest{
		AssetSpecifier:      rpcSpecifier,
		PaymentMaxAmount:    uint64(req.PaymentMaxAmt),
		AssetRateHint:       rpcRateHint,
		PriceOracleMetadata: req.PriceOracleMetadata,
		PeerId:              peer[:],
		PaymentMinAmount:    paymentMinAmt,
		PaymentSwapAmount:   uint64(req.PaymentSwapAmt.UnwrapOr(0)),
		RfqId:               req.ID[:],
		AssetRateLimit:      rpcRateLimit,
		ExecutionPolicy: marshalExecutionPolicy(
			req.ExecutionPolicy,
		),
	}, nil
}

// marshalExecutionPolicy converts an optional execution policy to its
// RPC enum value.
func marshalExecutionPolicy(
	ep fn.Option[rfqmsg.ExecutionPolicy]) pilotrpc.ExecutionPolicy {

	const (
		ioc = pilotrpc.ExecutionPolicy_EXECUTION_POLICY_IOC
		fok = pilotrpc.ExecutionPolicy_EXECUTION_POLICY_FOK
	)

	return fn.MapOptionZ(
		ep,
		func(p rfqmsg.ExecutionPolicy) pilotrpc.ExecutionPolicy {
			switch p {
			case rfqmsg.ExecutionPolicyFOK:
				return fok

			default:
				return ioc
			}
		},
	)
}

// rpcMarshalPortfolioAssetSpecifier converts a specifier to its RPC form.
func rpcMarshalPortfolioAssetSpecifier(
	assetSpecifier asset.Specifier) *pilotrpc.AssetSpecifier {

	var rpcSpecifier pilotrpc.AssetSpecifier

	switch {
	case assetSpecifier.HasId():
		assetID := assetSpecifier.UnwrapIdToPtr()
		rpcSpecifier.Id = &pilotrpc.AssetSpecifier_AssetId{
			AssetId: assetID[:],
		}

	case assetSpecifier.HasGroupPubKey():
		groupKey := assetSpecifier.UnwrapGroupKeyToPtr()
		rpcSpecifier.Id = &pilotrpc.AssetSpecifier_GroupKey{
			GroupKey: groupKey.SerializeCompressed(),
		}
	}

	return &rpcSpecifier
}

// rpcMarshalPortfolioIntent converts a query intent to its RPC enum.
func rpcMarshalPortfolioIntent(
	intent PriceQueryIntent) (pilotrpc.Intent, error) {

	switch intent {
	case IntentUnspecified:
		return pilotrpc.Intent_INTENT_UNSPECIFIED, nil
	case IntentPayInvoiceHint:
		return pilotrpc.Intent_INTENT_PAY_INVOICE_HINT, nil
	case IntentPayInvoice:
		return pilotrpc.Intent_INTENT_PAY_INVOICE, nil
	case IntentPayInvoiceQualify:
		return pilotrpc.Intent_INTENT_PAY_INVOICE_QUALIFY, nil
	case IntentRecvPaymentHint:
		return pilotrpc.Intent_INTENT_RECV_PAYMENT_HINT, nil
	case IntentRecvPayment:
		return pilotrpc.Intent_INTENT_RECV_PAYMENT, nil
	case IntentRecvPaymentQualify:
		return pilotrpc.Intent_INTENT_RECV_PAYMENT_QUALIFY, nil
	default:
		return 0, fmt.Errorf("unknown price query intent: %d", intent)
	}
}

// rpcMarshalAssetTransferDirection converts a transfer direction to its RPC
// enum.
func rpcMarshalAssetTransferDirection(
	direction AssetTransferDirection) (
	pilotrpc.AssetTransferDirection, error) {

	const (
		assetDirUnspecified = pilotrpc.AssetTransferDirection(0)
		assetDirBuy         = pilotrpc.AssetTransferDirection(1)
		assetDirSell        = pilotrpc.AssetTransferDirection(2)
	)

	switch direction {
	case AssetTransferUndefined:
		return assetDirUnspecified, nil
	case AssetTransferBuy:
		return assetDirBuy, nil
	case AssetTransferSell:
		return assetDirSell, nil
	default:
		return 0, fmt.Errorf("unknown asset transfer direction: %d",
			direction)
	}
}

// rpcUnmarshalQuoteRespStatus converts an RPC quote status to the local enum.
func rpcUnmarshalQuoteRespStatus(
	status pilotrpc.QuoteRespStatus) (QuoteRespStatus, error) {

	switch status {
	case pilotrpc.QuoteRespStatus_INVALID_ASSET_RATES:
		return InvalidAssetRatesQuoteRespStatus, nil
	case pilotrpc.QuoteRespStatus_INVALID_EXPIRY:
		return InvalidExpiryQuoteRespStatus, nil
	case pilotrpc.QuoteRespStatus_PRICE_ORACLE_QUERY_ERR:
		return PriceOracleQueryErrQuoteRespStatus, nil
	case pilotrpc.QuoteRespStatus_PORTFOLIO_PILOT_ERR:
		return PortfolioPilotErrQuoteRespStatus, nil
	case pilotrpc.QuoteRespStatus_VALID_ACCEPT_QUOTE:
		return ValidAcceptQuoteRespStatus, nil
	case pilotrpc.QuoteRespStatus_MIN_FILL_NOT_MET:
		return MinFillNotMetQuoteRespStatus, nil
	case pilotrpc.QuoteRespStatus_RATE_BOUND_MISS:
		return RateBoundMissQuoteRespStatus, nil
	case pilotrpc.QuoteRespStatus_FOK_NOT_VIABLE:
		return FOKNotViableQuoteRespStatus, nil
	case pilotrpc.QuoteRespStatus_FILL_EXCEEDS_MAX:
		return FillExceedsMaxQuoteRespStatus, nil
	default:
		return 0, fmt.Errorf("unknown quote response status: %v",
			status)
	}
}

// MarshalPortfolioQuoteRespStatus converts a quote response status to
// its portfolio pilot RPC enum. A status without an RPC counterpart is
// an error.
func MarshalPortfolioQuoteRespStatus(
	status QuoteRespStatus) (pilotrpc.QuoteRespStatus, error) {

	switch status {
	case InvalidAssetRatesQuoteRespStatus:
		return pilotrpc.QuoteRespStatus_INVALID_ASSET_RATES, nil
	case InvalidExpiryQuoteRespStatus:
		return pilotrpc.QuoteRespStatus_INVALID_EXPIRY, nil
	case PriceOracleQueryErrQuoteRespStatus:
		return pilotrpc.QuoteRespStatus_PRICE_ORACLE_QUERY_ERR, nil
	case PortfolioPilotErrQuoteRespStatus:
		return pilotrpc.QuoteRespStatus_PORTFOLIO_PILOT_ERR, nil
	case ValidAcceptQuoteRespStatus:
		return pilotrpc.QuoteRespStatus_VALID_ACCEPT_QUOTE, nil
	case MinFillNotMetQuoteRespStatus:
		return pilotrpc.QuoteRespStatus_MIN_FILL_NOT_MET, nil
	case RateBoundMissQuoteRespStatus:
		return pilotrpc.QuoteRespStatus_RATE_BOUND_MISS, nil
	case FOKNotViableQuoteRespStatus:
		return pilotrpc.QuoteRespStatus_FOK_NOT_VIABLE, nil
	case FillExceedsMaxQuoteRespStatus:
		return pilotrpc.QuoteRespStatus_FILL_EXCEEDS_MAX, nil
	default:
		return 0, fmt.Errorf("quote response status has no RPC "+
			"counterpart: %d", status)
	}
}

// MarshalPortfolioRejectErr converts a reject error to its portfolio
// pilot RPC form. A reject code without an RPC counterpart maps to
// REJECT_CODE_UNSPECIFIED.
func MarshalPortfolioRejectErr(
	rejectErr rfqmsg.RejectErr) *pilotrpc.RejectErr {

	return &pilotrpc.RejectErr{
		Code:    rpcMarshalRejectCode(rejectErr.Code),
		Message: rejectErr.Msg,
	}
}

// rpcMarshalRejectCode converts a reject code to its RPC enum.
func rpcMarshalRejectCode(code rfqmsg.RejectCode) pilotrpc.RejectCode {
	switch code {
	case rfqmsg.PriceOracleUnspecifiedRejectCode:
		return pilotrpc.RejectCode_REJECT_CODE_UNSPECIFIED
	case rfqmsg.PriceOracleUnavailableRejectCode:
		return pilotrpc.RejectCode_REJECT_CODE_PRICE_ORACLE_UNAVAILABLE
	case rfqmsg.MinFillNotMetRejectCode:
		return pilotrpc.RejectCode_REJECT_CODE_MIN_FILL_NOT_MET
	case rfqmsg.PriceBoundMissRejectCode:
		return pilotrpc.RejectCode_REJECT_CODE_PRICE_BOUND_MISS
	case rfqmsg.FOKNotViableRejectCode:
		return pilotrpc.RejectCode_REJECT_CODE_FOK_NOT_VIABLE
	case rfqmsg.FillExceedsMaxRejectCode:
		return pilotrpc.RejectCode_REJECT_CODE_FILL_EXCEEDS_MAX
	default:
		return pilotrpc.RejectCode_REJECT_CODE_UNSPECIFIED
	}
}

// rpcUnmarshalRejectCode converts an RPC reject code to the local enum.
func rpcUnmarshalRejectCode(
	code pilotrpc.RejectCode) rfqmsg.RejectCode {

	switch code {
	case pilotrpc.RejectCode_REJECT_CODE_UNSPECIFIED:
		return rfqmsg.PriceOracleUnspecifiedRejectCode
	case pilotrpc.RejectCode_REJECT_CODE_PRICE_ORACLE_UNAVAILABLE:
		return rfqmsg.PriceOracleUnavailableRejectCode
	case pilotrpc.RejectCode_REJECT_CODE_MIN_FILL_NOT_MET:
		return rfqmsg.MinFillNotMetRejectCode
	case pilotrpc.RejectCode_REJECT_CODE_PRICE_BOUND_MISS:
		return rfqmsg.PriceBoundMissRejectCode
	case pilotrpc.RejectCode_REJECT_CODE_FOK_NOT_VIABLE:
		return rfqmsg.FOKNotViableRejectCode
	case pilotrpc.RejectCode_REJECT_CODE_FILL_EXCEEDS_MAX:
		return rfqmsg.FillExceedsMaxRejectCode
	default:
		return rfqmsg.PriceOracleUnspecifiedRejectCode
	}
}
