# @browsercore/quic


[![npm version](https://img.shields.io/npm/v/@browsercore/quic)](https://www.npmjs.com/package/@browsercore/quic)
[![CI](https://img.shields.io/github/actions/workflow/status/jverneuer/browsercore-quic/ci.yml?label=ci)](https://github.com/jverneuer/browsercore-quic/actions/workflows/ci.yml)

QUIC transport (RFC 9000): packet headers, frames, packet protection, streams,
and connection lifecycle over a datagram (UDP) transport.

## Responsibility

QUIC version 1 (RFC 9000, version `0x00000001`) only: packet header
parse/serialization (long + short headers), the full QUIC frame set (RFC 9000
§12), variable-length integer encoding (RFC 9000 §16), per-stream state
machines, receive reassembly, and flow control (connection + stream level).
Version Negotiation is not implemented. An inbound Version Negotiation packet
is ignored. The package knows nothing about HTTP/3, TLS, or sockets. It
depends on four injected services: the `DatagramTransport`, the
`CryptoProvider`, the `EventProvider`, and the `TlsHandshakeEngine`.

## What it does NOT know about

- HTTP/3, QPACK, or any application protocol
- TLS 1.3 handshake internals: the handshake runs through an injected
  `TlsHandshakeEngine` (see below); quic has no static protocol-package
  import, and its only `@browsercore/tls` touchpoint is the deprecated
  dynamic fallback described below (key derivation lives in
  `@browsercore/crypto`)
- UDP, DNS, or sockets
- Browser fingerprints

Higher layers compose exclusively through the `QuicConnection` interface:
`@browsercore/http3` opens bidirectional + unidirectional QUIC streams and
never touches QUIC internals. The production UDP transport never calls
`node:dgram` directly. It implements `DatagramTransport`, so the backend is
replaceable (a test double, a `node:dgram` adapter, a mock).

## Install

```sh
npm install @browsercore/quic
```

Requires Node 26 or newer.

## Public API

```ts
import { connectQuic, makeConnectionId, ConnectionClosedError } from "@browsercore/quic";

const conn = await connectQuic({
    transport, // an injected DatagramTransport (UDP)
    peer: { address: "93.184.216.34", port: 443, family: 4 },
    serverName: "example.com",
    initialDcid: makeConnectionId(new Uint8Array([1, 2, 3, 4])),
    initialScid: makeConnectionId(new Uint8Array([5, 6, 7, 8])),
    // `crypto` and `events` are required (or supplied via `platform`):
    // crypto drives the QUIC key schedule, events backs the QUIC→TLS
    // transport adapter. `connectQuic` resolves the handshake before it
    // returns, so `conn` is already protected here.
    crypto,
    events,
});

// Open a bidirectional stream (request/response in HTTP/3).
const stream = await conn.openBidirectionalStream();
await stream.write(new TextEncoder().encode("hello"));
const chunk = await stream.read();
await stream.close();

// Accept a peer-opened unidirectional stream (control / QPACK / push).
const control = await conn.acceptUnidirectionalStream();

await conn.close(0x00n, "graceful shutdown");
```

## Types

| Export | Kind | Purpose |
| --- | --- | --- |
| `connectQuic` | function | Establish a QUIC connection over a datagram transport |
| `QuicConnectionImpl` | class | Concrete connection; implements `QuicConnection` |
| `QuicConnection` | interface | Public contract HTTP/3 depends on |
| `QuicStream` | interface | A reliable, ordered byte stream |
| `QuicOptions` | interface | Options for `connectQuic` |
| `DatagramTransport` | interface | Injected UDP abstraction |
| `QuicFrame` | type | Every QUIC frame variant (exhaustive union) |
| `QuicFrameType` | const | Frame type identifiers |
| `StreamId` | type | Branded 62-bit stream id |
| `ConnectionId` | type | QUIC connection id (0–255 bytes) |
| `LongPacketType` | const | Long-header packet types (Initial/Handshake/0-RTT/Retry) |
| `TransportParameter` | const | Transport-parameter identifiers |
| `QuicTransportParameters` | interface | Locally-advertised transport parameters |
| `QuicError` | class | Typed error with `kind` + `cause`. Thrown when required services are missing (`crypto`/`events` not supplied directly or via `platform`); every error class below carries its own `kind` discriminator |
| `ConnectionClosingError` | class | The connection is closing or closed; new streams and operations are rejected |
| `ConnectionClosedError` | class | Peer closed the connection |
| `ResetStreamError` | class | Peer reset a stream |
| `StopSendingError` | class | Peer asked us to stop sending |
| `FlowControlError` | class | Flow-control window violated |
| `PacketParseError` | class | Malformed packet |
| `FrameParseError` | class | Malformed frame |
| `TransportParameterError` | class | Peer violated transport parameters |
| `HandshakeTimeoutError` | class | Handshake did not complete in time |
| `TlsHandshakeError` | class | QUIC/TLS handshake failed; wraps the underlying engine error |
| `PacketProtectionError` | class | Packet protection/decryption failure |
| `createStreamManager` | function | Create the stream state machine + flow control |
| `StreamManager` / `StreamState` | interface / type | The stream manager and the per-stream states `open` / `half_closed_local` / `half_closed_remote` / `closed` |
| `serializeFrame` / `decodeFrame` / `readFrames` | functions | Frame serialization + decoding + incremental parsing |
| `encodeVarint` / `decodeVarint` / `encodeVarintInto` / `getVarintEncodedLength` / `prefixMask` / `VARINT_MAX` | functions / const | QUIC varint encoding (RFC 9000 §16) |
| `parsePacketHeader` / `serializeShortHeader` / `serializeLongHeader` | functions | Packet header parse/serialize (`PacketHeader` / `LongHeader` / `ShortHeader`) |
| `decodePacketNumber` / `encodePacketNumber` | functions | Truncated packet-number coding (RFC 9000 §17.1) |
| `protectPayload` / `unprotectPayload` / `encryptPayload` / `decryptPayload` / `constructNonce` / `applyHeaderProtection` / `removeHeaderProtection` / `computeHeaderProtectionMask` | functions | Packet protection (RFC 9001 §5); `QuicAead` names the AEAD subset |
| `deriveQuicSecrets` / `deriveInitialSecrets` / `quicHkdfExpandLabel` / `INITIAL_SALT_V1` / `QUIC_IV_LENGTH` | functions / const | QUIC key derivation (RFC 9001 §5), Initial and 1-RTT secrets |
| `runQuicHandshake` / `adaptQuicStreamToTransport` / `QuicTransportAdapter` | function / class | The RFC 9001 §4/§8 handshake driver over a QUIC crypto stream, and the QUIC-stream→`Transport` adapter it feeds |
| `encodeTransportParameters` / `decodeTransportParameters` / `toWireParameters` / `fromWireParameters` | functions | Transport-parameter codec (RFC 9000 §18); `TransportParameters` is the wire-side map |
| `makeStreamId` / `firstStreamId` / `nextStreamId` / `streamIdIsBidirectional` / `streamIdIsClientInitiated` / `makeConnectionId` | functions | Stream/connection-id arithmetic |
| `MIN_MAX_UDP_PAYLOAD_SIZE` / `EMPTY_CONNECTION_ID` / `STREAM_OFF_BIT` / `STREAM_LEN_BIT` / `STREAM_FIN_BIT` / `HEADER_FORM_LONG` / `HEADER_FORM_SHORT` | const | Wire constants (`MIN_MAX_UDP_PAYLOAD_SIZE` = 1200) |
| `systemClock` | const | Default `Clock` over the platform globals |
| `TlsHandshakeEngine` | interface | Contracts seam for the injected TLS engine (`@browsercore/contracts`) |
| `ClientHelloConfig` | interface | Canonical ClientHello offer shape (`@browsercore/contracts`) |
| `Clock` | interface | Canonical time source (`@browsercore/contracts`) |

## Architecture

```
DatagramTransport (injected UDP)
        │
        ▼
┌─────────────────────────────────────────────┐
│ connection.ts : read loop, packet I/O       │
│   packet.ts   : header parse/serialize      │
│   frame.ts    : frame parse/serialize       │
│   varint.ts   : QUIC varint (RFC 9000 §16)  │
└──────────────┬──────────────────────────────┘
               │ dispatch
               ▼
┌─────────────────────────────────────────────┐
│ stream.ts     : stream state machine,       │
│             reassembly, flow control        │
└─────────────────────────────────────────────┘
```

Frames flow up from the transport into the stream manager; the manager emits
control frames (MAX_DATA, MAX_STREAM_DATA, CONNECTION_CLOSE, …) back down to
the connection's packetizer. The connection owns the read loop and packs
outbound frames into short-header (1-RTT) packets.

## Platform threading

`QuicOptions` accepts an optional `platform?: Platform` field. When supplied,
any service not passed as an individual field is resolved from the Platform
composition root:

| Option field | Resolved from |
| --- | --- |
| `crypto` | `platform.crypto.provider` |
| `events` | `platform.events` |
| `clock` | `platform.time` (a `Clock` itself; `Time` ≡ `Clock` since contracts 0.2.6) |

Individual fields always take precedence, so callers that pass
`crypto`/`events`/`clock` directly keep working unchanged, while callers
assembled by a Platform composition root (e.g. `browsersmith`) can thread the
single Platform through instead. See `@browsercore/contracts` for the
`Platform` interface.

## TLS handshake engine injection

Per the no-hard-wires invariant ("protocol packages must never import each
other directly; all inter-package communication flows through Platform
interfaces in `@browsercore/contracts`"), quic drives the TLS 1.3 handshake
(RFC 9001 §4) through the contracts `TlsHandshakeEngine` interface,
`runHandshake` / `generateKeyShares` / `cipherSuiteToAead`, never through a
static import of `@browsercore/tls`. Every type crossing the seam
(`TlsHandshakeContext`, `ClientHelloConfig`, `ServerHello`, `TrafficSecrets`,
`CipherSuite`, …) comes from `@browsercore/contracts` as well.

**Composition-root wiring** (the pattern every `browsersmith` 0.0.19+ caller
uses): the root imports the concrete engine once and injects it, and quic only
ever sees the interface.

```ts
import { connectQuic } from "@browsercore/quic";
import { runHandshake, generateKeyShares, cipherSuiteToAead } from "@browsercore/tls";

const conn = await connectQuic({
    // …transport, peer, ids, crypto, events as usual…
    handshakeEngine: { runHandshake, generateKeyShares, cipherSuiteToAead },
});
```

**Deprecation note: the dynamic default.** When `handshakeEngine` is omitted,
the handshake falls back to ONE dynamic `import("@browsercore/tls")` wrapping
the package's three exported functions into the engine object
(`loadDefaultHandshakeEngine` in `src/handshake/quic-handshake.ts`). That
loader is the package's only remaining touchpoint on `@browsercore/tls` and
exists purely so 0.2.x callers keep working; composition roots should inject
explicitly. Engine internals are never reached.

**Certificate verification.** The QUIC handshake performs no certificate
verification: `runQuicHandshake` hands the engine the explicit unverified policy
(`certificateVerification: "none"`) when no trust anchors are supplied, and
trust anchors are not supported on this path. tls 0.5.0 made Chrome-style
verification the default and requires anchors for it, so an empty anchor list
otherwise fails with `TlsOptionsError` before any I/O. Anchored verification for
the QUIC path is tracked separately.

**Canonical Clock.** `QuicOptions.clock` and `platform.time` are the canonical
`Clock` from `@browsercore/contracts` (`now` / `monotonic` / `sleep` /
`setTimeout` / `clearTimeout`). Through `connectQuic`, the handshake reads
time from the resolved clock (`Math.floor(clock.now() / 1000)`), so the
engine's time input stays deterministic under an injected fake clock;
`runQuicHandshake` defaults its `clockNow` argument to the wall clock when a
caller omits it.

**Testing with a fake engine.** The sanctioned swap pattern (the same
structural-implementation approach as http3's `fake-quic` compatibility test)
is a local fake `TlsHandshakeEngine` that mutates the handshake context the
way a completed handshake would. See
`tests/handshake-engine-injection.test.ts`, which drives a full `connectQuic`
handshake with the engine injected and asserts the deprecated dynamic
`@browsercore/tls` fallback import is never taken.

## Known limitations

- 0-RTT, KeyUpdate, key-phase-bit handling, and connection migration beyond
  PATH_CHALLENGE / PATH_RESPONSE are out of scope, as is any congestion
  controller or liveness PING. `skipHandshake: true` returns an *unprotected*
  connection (data plane fully functional, not wire-ready).

## Contributing

Contributions are welcome: bug reports, reproductions, docs and code alike. Start with [CONTRIBUTING.md](CONTRIBUTING.md); the full guide lives in the [browsersmith repo](https://github.com/jverneuer/browsersmith/blob/main/CONTRIBUTING.md). For a first contribution, look at the [`good first issue`](https://github.com/jverneuer/browsercore-quic/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) label. Security issues: [SECURITY.md](SECURITY.md), never a public issue.

## License

MIT
