<div align="center">
  <h1>Taproot Assets</h1>

  <p>
    <strong>Assets on Bitcoin and Lightning</strong>
  </p>

  <p>
    <a href="https://github.com/lightninglabs/taproot-assets/releases"><img alt="Release" src="https://img.shields.io/github/v/release/lightninglabs/taproot-assets"/></a>
    <a href="https://github.com/lightninglabs/taproot-assets/actions/workflows/main.yaml"><img alt="CI" src="https://github.com/lightninglabs/taproot-assets/actions/workflows/main.yaml/badge.svg"/></a>
    <a href="https://pkg.go.dev/github.com/lightninglabs/taproot-assets"><img alt="Go Reference" src="https://pkg.go.dev/badge/github.com/lightninglabs/taproot-assets.svg"/></a>
    <a href="LICENSE"><img alt="MIT Licensed" src="https://img.shields.io/badge/license-MIT-blue.svg"/></a>
  </p>
</div>

`tapd` is the reference implementation of the
[Taproot Assets Protocol](https://github.com/Roasbeef/bips/blob/bip-tap/bip-tap.mediawiki).
It runs alongside [`lnd`](https://github.com/lightningnetwork/lnd) and lets
you issue, hold, send, receive, and burn assets on Bitcoin, and move them over
Lightning in asset channels.

Assets are committed to inside Taproot outputs. Many assets can share a single
bitcoin UTXO, and their witness data and provenance proofs travel off-chain.
Universe servers publish those proofs so that anyone can verify an asset's
history back to its issuance.

For building applications on `tapd`, see
[tap-sdk](https://github.com/lightninglabs/tap-sdk).

> [!WARNING]
> The `lnd` seed alone does **not** recover assets. Losing `tapd`'s data
> directory without a backup loses the assets it holds **and** the bitcoin
> anchoring them. Read the
> [Operational Safety Guidelines](docs/safety.md) before using `tapd` on
> mainnet.

## Install

Signed release binaries are published on the
[releases page](https://github.com/lightninglabs/taproot-assets/releases), and
Docker images as
[`lightninglabs/taproot-assets`](https://hub.docker.com/r/lightninglabs/taproot-assets).
See [Release Verification](docs/release.md) for how to verify them.

To build from source (requires the Go version listed in [go.mod](go.mod)):

```bash
git clone https://github.com/lightninglabs/taproot-assets.git
cd taproot-assets
make install
```

This installs `tapd` and `tapcli` to `$GOPATH/bin`. See
[Docker](docs/docker.md) to build and run a container instead.

`tapd` is also bundled with
[Lightning Terminal](https://github.com/lightninglabs/lightning-terminal)
(`litd`), which is required for asset channels.

## Compatibility

`tapd` needs a synced `lnd` on the same network, built with the `signrpc`,
`walletrpc`, `chainrpc` and `invoicesrpc` build tags.

| tapd | lnd |
|------|-----|
| `v0.9.x` | `v0.22.0-beta` |
| `v0.8.x` | `v0.21.x-beta` |
| `v0.7.x` | `v0.20.0-beta` |

The [release notes](docs/release-notes) list breaking changes between
versions.

## Quick Start

Start `tapd` against a running `lnd`:

```bash
tapd --network=testnet4 \
    --lnd.host=localhost:10009 \
    --lnd.macaroonpath=~/.lnd/data/chain/bitcoin/testnet4/admin.macaroon \
    --lnd.tlspath=~/.lnd/tls.cert
```

Mint an asset and list it:

```bash
tapcli assets mint --type normal --name fantasycoin --supply 100
tapcli assets mint finalize
tapcli assets list
```

Receive an asset by creating an address for it:

```bash
tapcli addrs new --asset_id bab08407[...]129bf6d0 --amt 21
```

Send to an address:

```bash
tapcli assets send --addr taptb1q[...]tywpre3a
```

`tapd --help` and `tapcli --help` list every option and command.

## Documentation

- [User Guides](https://docs.lightning.engineering/lightning-network-tools/taproot-assets)
- [Protocol Overview](https://docs.lightning.engineering/the-lightning-network/taproot-assets)
- [API Reference](https://lightning.engineering/api-docs/api/taproot-assets/)
- [Operational Safety](docs/safety.md)
- [Backup and Recovery](docs/backup.md)
- [RFQ and Decimal Display](docs/rfq-and-decimal-display.md)
- [Portfolio Pilot](docs/portfolio_pilot.md)
- [Asset Channels](docs/taproot-asset-channels.md)
- [Developer Deep Dive](docs/developer-deep-dive.md)
- [Transaction Flow](docs/developer-transaction-flow.md)
- [External Signing](docs/external-signing-psbt-workflow.md)
- [Hardware Wallet Support](docs/hardware-wallet-support.md)
- [Release Notes](docs/release-notes)

## Community

- Report bugs and request features on the
  [issue tracker](https://github.com/lightninglabs/taproot-assets/issues).
- Ask questions in `#taproot-assets` on the
  [Lightning Labs Slack](https://lightning.engineering/slack.html).
- Report security issues privately as described in [SECURITY.md](SECURITY.md).

## License

Licensed under the [MIT License](LICENSE).
