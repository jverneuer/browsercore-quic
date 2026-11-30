/**
 * Certificate-policy seam of the QUIC TLS handshake under @browsercore/tls
 * 0.5.0.
 *
 * tls 0.5.0 made Chrome-style verification the default: an engine context that
 * carries no certificate policy gets one resolved from `runHandshake`'s anchor
 * list, and empty anchors throw `TlsOptionsError` before any I/O. QUIC supplies
 * no trust anchors and performs no certificate verification on this path, so it
 * hands the engine the explicit unverified policy instead. These tests pin both
 * halves of that contract against the installed tls.
 */

import { describe, expect, it } from "vitest";
import {
    cipherSuiteToAead as tlsCipherSuiteToAead,
    generateKeyShares as tlsGenerateKeyShares,
    runHandshake as tlsRunHandshake,
    TlsHandshakeError,
    TlsOptionsError,
} from "@browsercore/tls";
import type { ClientHelloConfig, NamedGroup, TlsHandshakeEngine } from "@browsercore/contracts";
import type { Transport } from "@browsercore/transport";
import { nodeCrypto as crypto } from "./helpers/node-crypto-provider.js";
import { testEventProvider } from "./fake-transport.js";
import { QuicHandshakeContext, runQuicHandshake } from "../src/handshake/quic-handshake.js";

const INITIAL_DCID = new Uint8Array([0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]);

/** A fully-typed in-memory Transport double (no bytes are ever read or written). */
function fakeTransport(): Transport {
    const events = testEventProvider();
    return {
        id: "fake-transport",
        state: { state: "open" },
        write: () => Promise.resolve(),
        read: () => Promise.resolve(new Uint8Array(0)),
        close: () => Promise.resolve(),
        on: events.on.bind(events),
        once: events.once.bind(events),
        off: events.off.bind(events),
        removeListener: events.removeListener.bind(events),
        emit: events.emit.bind(events),
        listenerCount: events.listenerCount.bind(events),
        removeAllListeners: events.removeAllListeners.bind(events),
    };
}

function fakeProfile(supportedVersions: ClientHelloConfig["supportedVersions"]): ClientHelloConfig {
    return {
        cipherSuites: ["TLS_AES_128_GCM_SHA256"],
        extensionOrder: [],
        keyShareGroups: ["x25519"],
        signatureAlgorithms: ["ecdsa_secp256r1_sha256"],
        supportedVersions,
        serverName: "example.com",
        grease: false,
    };
}

/** Everything the recording engine observed — the assertions read from this. */
interface EngineRecord {
    context: QuicHandshakeContext | undefined;
}

/**
 * A fake engine that records the context quic built, then leaves it looking
 * like a completed handshake so `runQuicHandshake` can derive its keys.
 */
function createRecordingEngine(record: EngineRecord): TlsHandshakeEngine {
    return {
        async runHandshake(ctx): Promise<{
            client: { key: Uint8Array; iv: Uint8Array };
            server: { key: Uint8Array; iv: Uint8Array };
        }> {
            // The engine seam types the context as the contracts interface; the
            // instance quic actually builds is the concrete class.
            record.context = ctx as QuicHandshakeContext;
            ctx.cipherSuite = "TLS_AES_128_GCM_SHA256";
            ctx.aead = "AES-128-GCM";
            ctx.hash = "SHA-256";
            ctx.clientHsTrafficSecret = new Uint8Array(32).fill(0x11);
            ctx.serverHsTrafficSecret = new Uint8Array(32).fill(0x22);
            ctx.masterSecret = new Uint8Array(32).fill(0x33);
            return {
                client: { key: new Uint8Array(16), iv: new Uint8Array(12) },
                server: { key: new Uint8Array(16), iv: new Uint8Array(12) },
            };
        },
        async generateKeyShares(groups: readonly string[]): Promise<
            { algorithm: NamedGroup; privateKey: Uint8Array; publicKey: Uint8Array }[]
        > {
            return groups.map((group) => ({
                algorithm: group as NamedGroup,
                privateKey: new Uint8Array(32),
                publicKey: new Uint8Array(32),
            }));
        },
        cipherSuiteToAead: tlsCipherSuiteToAead,
    };
}

describe("QUIC handshake certificate policy", () => {
    it("hands the engine the explicit unverified policy when no anchors are supplied", async () => {
        const record: EngineRecord = { context: undefined };
        await runQuicHandshake(
            fakeTransport(),
            fakeProfile([{ name: "TLS 1.3", wire: 0x0304 }]),
            "example.com",
            INITIAL_DCID,
            [],
            0,
            crypto,
            createRecordingEngine(record),
        );
        expect(record.context?.certificatePolicy?.mode).toBe("none");
        expect(record.context?.certificatePolicy?.trustAnchors).toEqual([]);
    });

    it("leaves the policy unset when the caller supplies anchors", async () => {
        const record: EngineRecord = { context: undefined };
        await runQuicHandshake(
            fakeTransport(),
            fakeProfile([{ name: "TLS 1.3", wire: 0x0304 }]),
            "example.com",
            INITIAL_DCID,
            [new Uint8Array([0x30, 0x00])],
            0,
            crypto,
            createRecordingEngine(record),
        );
        expect(record.context?.certificatePolicy).toBeUndefined();
    });

    it("does not throw TlsOptionsError through the real tls 0.5.0 engine with empty anchors", async () => {
        const realEngine: TlsHandshakeEngine = {
            runHandshake: tlsRunHandshake,
            generateKeyShares: tlsGenerateKeyShares,
            cipherSuiteToAead: tlsCipherSuiteToAead,
        };
        // A profile advertising no TLS 1.3 version makes the real driver fail at
        // its version gate — AFTER policy resolution and before any key-share
        // generation or transport I/O — so the rejection identifies which check
        // ran first without a network or a full handshake.
        const failure = await runQuicHandshake(
            fakeTransport(),
            fakeProfile([]),
            "example.com",
            INITIAL_DCID,
            [],
            0,
            crypto,
            realEngine,
        ).then(
            () => undefined,
            (error: unknown) => error,
        );
        expect(failure).not.toBeInstanceOf(TlsOptionsError);
        expect(failure).toBeInstanceOf(TlsHandshakeError);
    });
});
