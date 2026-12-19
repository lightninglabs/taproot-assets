package rfq

import (
	"fmt"
)

const (
	MockPriceOracleServiceAddress = "use_mock_price_oracle_service_" +
		"promise_to_not_use_on_mainnet"

	// MinAssetsPerBTC is the minimum number of asset units that one BTC
	// should cost. If the value is lower, then one asset unit would cost
	// too much to be able to represent small amounts of satoshis. With this
	// value, one asset unit would still cost 1k sats.
	MinAssetsPerBTC = 100_000
)

// CliConfig is a struct that holds tapd cli configuration options for the RFQ
// service.
//
// nolint: lll
type CliConfig struct {
	PriceOracleAddress string `long:"priceoracleaddress" description:"DEPRECATED: a future release will price RFQ trades only through a portfolio pilot (see portfoliopilotaddress). Price oracle gRPC server address (rfqrpc://<hostname>:<port>), used by the built-in portfolio pilot. To use the integrated mock, use the following value: use_mock_price_oracle_service_promise_to_not_use_on_mainnet"`

	PriceOracleMacaroonPath string `long:"priceoraclemacaroonpath" description:"DEPRECATED along with priceoracleaddress. Path to the macaroon to use when connecting to the price oracle gRPC server."`

	// PortfolioPilotAddress is the portfolio pilot gRPC server address.
	PortfolioPilotAddress string `long:"portfoliopilotaddress" description:"Portfolio pilot gRPC server address (portfoliopilotrpc://<hostname>:<port>)"`

	PortfolioPilotMacaroonPath string `long:"portfoliopilotmacaroonpath" description:"Path to the macaroon to use when connecting to the portfolio pilot gRPC server."`

	// TLS holds TLS-related options shared by all RFQ gRPC client
	// connections.
	TLS TLSCliConfig `group:"tls" namespace:"tls"`

	SendPriceHint bool `long:"sendpricehint" description:"Send a price hint from the local price oracle to the RFQ peer when requesting a quote. For privacy reasons, this should only be turned on for self-hosted or trusted price oracles."`

	PriceOracleSendPeerId bool `long:"priceoraclesendpeerid" description:"DEPRECATED along with priceoracleaddress. Send the peer ID (public key of the peer) to the price oracle when requesting a price rate. For privacy reasons, this should only be turned on for self-hosted or trusted price oracles."`

	PriceOracleDisableNodeId bool `long:"priceoracledisablenodeid" description:"DEPRECATED along with priceoracleaddress. Disable sending the local node's public key to the price oracle when requesting a price rate. By default, the node's identity is sent to allow the oracle to provide more accurate quotes."`

	AcceptPriceDeviationPpm uint64 `long:"acceptpricedeviationppm" description:"The default price deviation in parts per million that is accepted by the RFQ negotiator"`

	SkipQuoteAcceptVerify bool `long:"skipquoteacceptverify" description:"Skip verification of quote accept messages returned by RFQ peer"`

	MockOracleAssetsPerBTC uint64 `long:"mockoracleassetsperbtc" description:"DEPRECATED along with priceoracleaddress. Mock price oracle static asset units per BTC rate (for example number of USD cents per BTC if one asset unit represents a USD cent); whole numbers only, use either this or mockoraclesatsperasset depending on required precision"`

	// TODO(ffranr): Remove in favour of MockOracleAssetsPerBTC.
	MockOracleSatsPerAsset uint64 `long:"mockoraclesatsperasset" description:"DEPRECATED along with priceoracleaddress. Mock price oracle static satoshis per asset unit rate (for example number of satoshis to pay for one USD cent if one asset unit represents a USD cent); whole numbers only, use either this or mockoracleassetsperbtc depending on required precision"`
}

// Validate returns an error if the configuration is invalid.
func (c *CliConfig) Validate() error {
	// If the user has specified a mock oracle USD per BTC rate but the
	// price oracle address is not the mock price oracle service address,
	// then we'll return an error.
	if (c.MockOracleAssetsPerBTC > 0 || c.MockOracleSatsPerAsset > 0) &&
		c.PriceOracleAddress != MockPriceOracleServiceAddress {

		return fmt.Errorf("mockoracleassetsperbtc or "+
			"mockoraclesatsperasset can only be used "+
			"with the mock price oracle service, set "+
			"priceoracleaddress to %s",
			MockPriceOracleServiceAddress)
	}

	// If the user has specified the mock price oracle service address but
	// has not set the mock oracle USD per BTC rate, then we'll return an
	// error.
	if c.PriceOracleAddress == MockPriceOracleServiceAddress &&
		c.MockOracleAssetsPerBTC == 0 && c.MockOracleSatsPerAsset == 0 {

		return fmt.Errorf("mockoracleassetsperbtc or " +
			"mockoraclesatsperasset must be set when " +
			"using the mock price oracle service")
	}

	// Only one of the mock oracle rates can be set.
	if c.MockOracleAssetsPerBTC > 0 && c.MockOracleSatsPerAsset > 0 {
		return fmt.Errorf("only one of mockoracleassetsperbtc or " +
			"mockoraclesatsperasset can be set")
	}

	// The MockOracleAssetsPerBTC is more precise for tracking the actual
	// BTC price but less optimal for just specifying a dummy or test rate
	// for an asset that isn't BTC. The smaller the value, the more one
	// asset costs. If we allowed a value of 1, then one asset unit would
	// cost 1 BTC, which cannot really easily be transported over the
	// network. So we require a value of at least 100k, which would still
	// mean that one asset unit costs 1k sats.
	if c.MockOracleAssetsPerBTC > 0 &&
		c.MockOracleAssetsPerBTC < MinAssetsPerBTC {

		return fmt.Errorf("mockoracleassetsperbtc must be at least "+
			"%d asset units per BTC, otherwise one asset "+
			"unit would cost more than 1k sats per unit",
			MinAssetsPerBTC)
	}

	// Ensure that if the price oracle address not the mock price oracle
	// service address then it must be a valid gRPC address.
	if c.PriceOracleAddress != "" &&
		c.PriceOracleAddress != MockPriceOracleServiceAddress {

		_, err := ParsePriceOracleAddress(c.PriceOracleAddress)
		if err != nil {
			return fmt.Errorf("invalid price oracle service URI "+
				"address: %w", err)
		}
	}

	// Ensure that if the portfolio pilot address is set, it is valid.
	if c.PortfolioPilotAddress != "" {
		_, err := ParsePortfolioPilotAddress(c.PortfolioPilotAddress)
		if err != nil {
			return fmt.Errorf("invalid portfolio pilot service "+
				"URI address: %w", err)
		}
	}

	// A macaroon path is only meaningful if the corresponding service is
	// actually configured. The mock price oracle doesn't accept macaroons
	// either, so treat that the same as no address.
	if c.PriceOracleMacaroonPath != "" &&
		(c.PriceOracleAddress == "" ||
			c.PriceOracleAddress == MockPriceOracleServiceAddress) {

		return fmt.Errorf("priceoraclemacaroonpath requires a real " +
			"price oracle address")
	}

	if c.PortfolioPilotMacaroonPath != "" &&
		c.PortfolioPilotAddress == "" {

		return fmt.Errorf("portfoliopilotmacaroonpath requires a " +
			"portfolio pilot address")
	}

	// A macaroon is a bearer token, so it requires full transport
	// security: TLS must be enabled and the server certificate must be
	// verified. Otherwise the macaroon can be intercepted by an attacker
	// who MITMs the connection (with TLS disabled) or who presents any
	// cert (with verification disabled).
	macaroonSet := c.PriceOracleMacaroonPath != "" ||
		c.PortfolioPilotMacaroonPath != ""
	if macaroonSet && (c.TLS.Disable || c.TLS.Insecure) {
		return fmt.Errorf("macaroon paths require RFQ TLS to be " +
			"enabled and the server certificate to be verified " +
			"(tls.disable=false, tls.insecure=false)")
	}

	return nil
}
