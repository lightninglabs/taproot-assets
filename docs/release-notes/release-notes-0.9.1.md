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

- [Universe sync no longer stalls on a remote leaf it can't
  verify](https://github.com/lightninglabs/taproot-assets/pull/2418). A leaf
  whose predecessor isn't held is skipped instead of failing the whole sync,
  so delta sync advances past it rather than falling back to a full
  enumeration sync on every run. A transfer whose issuance predates the delta
  cursor is retried once its issuance universe is synced. Universe sync also
  no longer keeps every proof it inserts in memory until the sync completes,
  which could exhaust the memory of nodes that sync every universe. Fixes
  [#2417](https://github.com/lightninglabs/taproot-assets/issues/2417).

# New Features

## Functional Enhancements

## RPC Additions

## tapcli Additions

# Improvements

## Functional Updates

## RPC Updates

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
