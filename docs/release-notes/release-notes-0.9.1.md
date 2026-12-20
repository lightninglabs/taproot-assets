# Release Notes
- [Bug Fixes](#bug-fixes)
- [New Features](#new-features)
    - [Functional Enhancements](#functional-enhancements)
    - [RPC Additions](#rpc-additions)
    - [tapcli Additions](#tapcli-additions)
- [Improvements](#improvements)
    - [Functional Updates](#functional-updates)
    - [RPC Updates](#rpc-updates)
    - [tapcli Updates](#tapcli-updates)
    - [Config Changes](#config-changes)
    - [Breaking Changes](#breaking-changes)
    - [Performance Improvements](#performance-improvements)
    - [Deprecations](#deprecations)
- [Technical and Architectural Updates](#technical-and-architectural-updates)
    - [BIP/bLIP Spec Updates](#bipblip-spec-updates)
    - [Testing](#testing)
    - [Database](#database)
    - [Code Health](#code-health)
    - [Tooling and Documentation](#tooling-and-documentation)

# Bug Fixes

- [Browser mailbox clients can now complete WebSocket
  authentication](https://github.com/lightninglabs/taproot-assets/pull/2404).
  Standalone tapd keeps the receive request open so clients can answer the
  server's challenge on the same connection. Embedding servers such as LiT
  must add `taprpc.TapClientStreamingURIs` to their WebSocket proxy's
  client-streaming routes. Browser clients require public mailbox access:
  lnd's proxy does not echo the WebSocket subprotocol needed to send a
  macaroon. Connect with `?method=POST`, encode byte fields as hex, and send
  one JSON message per WebSocket frame.

# New Features

## Functional Enhancements

## RPC Additions

## tapcli Additions

# Improvements

## Functional Updates

## RPC Updates

- [PR#2130](https://github.com/lightninglabs/taproot-assets/pull/2130)
  adds `asset_genesis` and `decimal_display` fields to `AssetGroupBalance`
  in `ListBalances`. When using `group_by=group_key` mode, clients now
  receive asset metadata (name, type, decimal display) alongside grouped
  balances without requiring additional RPC calls.

## tapcli Updates

## Config Changes

## Code Health

## Breaking Changes

## Performance Improvements

## Deprecations

# Technical and Architectural Updates

## BIP/bLIP Spec Updates

## Testing

## Database

## Code Health

## Tooling and Documentation

# Contributors (Alphabetical Order)
