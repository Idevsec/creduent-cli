import test from "node:test";
import assert from "node:assert/strict";
import { auditDomain } from "../src/audit.js";
import { generateKeys, signDocument } from "../src/crypto.js";

function makeMockResponse(body: any, status = 200): Response {
    return new Response(typeof body === "string" ? body : JSON.stringify(body), {
        status,
        headers: { "Content-Type": "application/json" },
    });
}

test("auditDomain passes for valid creduent.json, DNSSEC TXT, protocol hint, and endpoint", async () => {
    const { privateKeyPem, publicKeyStr } = generateKeys();
    const doc = signDocument(
        {
            version: "1.0",
            agent_id: "creduent://example.com/audit-bot",
            owner: "mailto:sec@example.com",
            public_key: publicKeyStr,
            endpoint: "https://api.example.com/agent",
            capabilities: ["verify"],
            protocol: "mcp",
        },
        privateKeyPem
    );

    const mockFetch: typeof fetch = async (input) => {
        const url = String(input);
        if (url === "https://example.com/.well-known/creduent.json") {
            return makeMockResponse(doc, 200);
        }
        if (url.startsWith("https://cloudflare-dns.com/dns-query")) {
            return makeMockResponse({
                AD: true,
                Answer: [{ type: 16, data: `"k=${publicKeyStr}"` }],
            });
        }
        if (url === "https://api.example.com/agent") {
            return makeMockResponse({ ok: true }, 200);
        }
        return makeMockResponse({ detail: "Not Found" }, 404);
    };

    const report = await auditDomain("example.com", { fetchFn: mockFetch, baseUrl: "http://127.0.0.1:0" });
    assert.equal(report.passed, true);
    assert.equal(report.summary.manifestSource, "creduent.json");
    assert.equal(report.summary.protocol, "mcp");
    assert.equal(report.summary.signatureValid, true);
    assert.equal(report.summary.dnssecAd, true);
    assert.equal(report.summary.dnsTxtFound, true);
});

test("auditDomain fails on invalid protocol hint and warns on agent.json fallback", async () => {
    const { privateKeyPem, publicKeyStr } = generateKeys();
    const doc = signDocument(
        {
            version: "1.0",
            agent_id: "creduent://example.com/bad-proto",
            owner: "mailto:sec@example.com",
            public_key: publicKeyStr,
            endpoint: "https://api.example.com/agent",
            capabilities: ["verify"],
            protocol: "ftp",
        },
        privateKeyPem
    );

    const mockFetch: typeof fetch = async (input) => {
        const url = String(input);
        if (url === "https://example.com/.well-known/creduent.json") {
            return makeMockResponse({ detail: "Not Found" }, 404);
        }
        if (url === "https://example.com/.well-known/agent.json") {
            return makeMockResponse(doc, 200);
        }
        if (url.startsWith("https://cloudflare-dns.com/dns-query")) {
            return makeMockResponse({ AD: false, Answer: [] });
        }
        return makeMockResponse({ ok: true }, 200);
    };

    const report = await auditDomain("creduent://example.com/bad-proto", {
        fetchFn: mockFetch,
        baseUrl: "http://127.0.0.1:0",
    });
    assert.equal(report.passed, false);
    assert.equal(report.summary.manifestSource, "agent.json");
    const protoCheck = report.checks.find((c) => c.name === "protocol_hint");
    assert.equal(protoCheck?.status, "fail");
});

test("auditDomain fails when Ed25519 signature is tampered", async () => {
    const { privateKeyPem, publicKeyStr } = generateKeys();
    const doc = signDocument(
        {
            version: "1.0",
            agent_id: "creduent://example.com/tampered",
            owner: "mailto:sec@example.com",
            public_key: publicKeyStr,
            endpoint: "https://api.example.com/agent",
            capabilities: ["verify"],
        },
        privateKeyPem
    );
    doc.owner = "mailto:attacker@evil.com";

    const mockFetch: typeof fetch = async (input) => {
        const url = String(input);
        if (url === "https://example.com/.well-known/creduent.json") {
            return makeMockResponse(doc, 200);
        }
        return makeMockResponse({ AD: false, Answer: [] }, 200);
    };

    const report = await auditDomain("https://example.com", {
        fetchFn: mockFetch,
        baseUrl: "http://127.0.0.1:0",
    });
    assert.equal(report.passed, false);
    assert.equal(report.summary.signatureValid, false);
});

