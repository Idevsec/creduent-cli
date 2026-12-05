import { canonicalize, verifySignature } from "@idevsec/creduent";
import { normalizeAgentUri, resolveAgent } from "./client.js";
import { ClientOptions } from "./types.js";

export type AuditCheckStatus = "pass" | "warn" | "fail";

export interface AuditCheckItem {
    name: string;
    status: AuditCheckStatus;
    detail: string;
    latencyMs?: number;
}

export interface AuditReport {
    target: string;
    domain: string;
    passed: boolean;
    timestamp: string;
    summary: {
        agentId: string | null;
        version: string | null;
        manifestSource: "creduent.json" | "agent.json" | "none";
        protocol: string | null;
        endpoint: string | null;
        signatureValid: boolean;
        dnssecAd: boolean;
        dnsTxtFound: boolean;
        attestationLevel: string;
        activeKeys: number;
        revokedKeys: number;
    };
    checks: AuditCheckItem[];
}

export interface AuditOptions extends ClientOptions {
    fetchFn?: typeof fetch;
    timeoutMs?: number;
}

const VALID_PROTOCOLS = new Set(["mcp", "a2a", "openapi", "grpc", "ws"]);

function extractDomain(target: string): { domain: string; agentUri: string | null } {
    const trimmed = target.trim();
    if (trimmed.startsWith("creduent://") || trimmed.startsWith("agent://")) {
        const normalized = normalizeAgentUri(trimmed);
        const withoutScheme = normalized.replace(/^(creduent|agent):\/\//, "");
        const host = withoutScheme.split("/")[0].split(":")[0];
        return { domain: host, agentUri: normalized };
    }
    if (trimmed.startsWith("http://") || trimmed.startsWith("https://")) {
        const u = new URL(trimmed);
        return { domain: u.hostname, agentUri: null };
    }
    const host = trimmed.split("/")[0].split(":")[0];
    return { domain: host, agentUri: null };
}

function collectKeys(doc: Record<string, any>): { active: string[]; revoked: number } {
    const active: string[] = [];
    let revoked = 0;

    if (doc.version === "2.0" && doc.identity && Array.isArray(doc.identity.keys)) {
        for (const k of doc.identity.keys) {
            if (k?.status === "active" && typeof k.public_key === "string") {
                active.push(k.public_key);
            } else if (k?.status === "revoked") {
                revoked++;
            }
        }
        return { active, revoked };
    }

    if (typeof doc.public_key === "string") {
        active.push(doc.public_key);
    }
    if (Array.isArray(doc.keys)) {
        for (const k of doc.keys) {
            if (k?.status === "active" && typeof k.public_key === "string") {
                active.push(k.public_key);
            } else if (k?.status === "revoked") {
                revoked++;
            }
        }
    }
    return { active, revoked };
}

/**
 * Runs an end-to-end cryptographic and network diagnostic audit on a Creduent domain or URI.
 */
export async function auditDomain(target: string, options: AuditOptions = {}): Promise<AuditReport> {
    const fetchFn = options.fetchFn ?? globalThis.fetch;
    const { domain, agentUri: inputAgentUri } = extractDomain(target);
    const checks: AuditCheckItem[] = [];

    let manifestSource: "creduent.json" | "agent.json" | "none" = "none";
    let doc: Record<string, any> | null = null;

    // 1. Fetch /.well-known/creduent.json with fallback to /.well-known/agent.json
    const primaryUrl = `https://${domain}/.well-known/creduent.json`;
    const fallbackUrl = `https://${domain}/.well-known/agent.json`;
    const t0 = Date.now();
    try {
        let res = await fetchFn(primaryUrl, { headers: { Accept: "application/json" } });
        if (res.status === 404) {
            res = await fetchFn(fallbackUrl, { headers: { Accept: "application/json" } });
            if (res.ok) {
                manifestSource = "agent.json";
                doc = (await res.json()) as Record<string, any>;
            }
        } else if (res.ok) {
            manifestSource = "creduent.json";
            doc = (await res.json()) as Record<string, any>;
        }
        const latencyMs = Date.now() - t0;
        if (doc) {
            checks.push({
                name: "well_known_manifest",
                status: manifestSource === "creduent.json" ? "pass" : "warn",
                detail:
                    manifestSource === "creduent.json"
                        ? `Fetched ${primaryUrl} (HTTP 200)`
                        : `Fell back to legacy ${fallbackUrl} (HTTP 200)`,
                latencyMs,
            });
        } else {
            checks.push({
                name: "well_known_manifest",
                status: "fail",
                detail: `Failed to fetch ${primaryUrl} or ${fallbackUrl} (HTTP ${res.status})`,
                latencyMs,
            });
        }
    } catch (err: any) {
        checks.push({
            name: "well_known_manifest",
            status: "fail",
            detail: `Network error fetching manifest: ${err?.message || String(err)}`,
            latencyMs: Date.now() - t0,
        });
    }

    const agentId: string | null =
        (doc?.version === "2.0" ? doc?.identity?.agent_id : doc?.agent_id) ?? inputAgentUri ?? null;
    const version: string | null = typeof doc?.version === "string" ? doc.version : null;
    const endpoint: string | null =
        (doc?.version === "2.0" ? doc?.identity?.endpoint : doc?.endpoint) ?? null;
    const protocol: string | null = typeof doc?.protocol === "string" ? doc.protocol : null;
    const { active: activeKeys, revoked: revokedKeys } = doc ? collectKeys(doc) : { active: [], revoked: 0 };

    // 2. Validate optional transport protocol hint
    if (doc) {
        if (doc.protocol === undefined) {
            checks.push({
                name: "protocol_hint",
                status: "warn",
                detail: "Optional 'protocol' field not set (recommended: mcp, a2a, openapi, grpc, ws)",
            });
        } else if (typeof doc.protocol === "string" && VALID_PROTOCOLS.has(doc.protocol)) {
            checks.push({
                name: "protocol_hint",
                status: "pass",
                detail: `Valid transport protocol hint: '${doc.protocol}'`,
            });
        } else {
            checks.push({
                name: "protocol_hint",
                status: "fail",
                detail: `Invalid protocol '${String(doc.protocol)}'. Expected one of: mcp, a2a, openapi, grpc, ws`,
            });
        }
    }

    // 3. Verify Ed25519 + RFC 8785 JCS signature
    let signatureValid = false;
    if (doc) {
        if (!doc.signature || activeKeys.length === 0) {
            checks.push({
                name: "jcs_ed25519_signature",
                status: "fail",
                detail: !doc.signature ? "Missing 'signature' field" : "No active Ed25519 keys found",
            });
        } else {
            const payload = { ...doc };
            delete payload.signature;
            const canonical = canonicalize(payload);
            for (const key of activeKeys) {
                if (await verifySignature(key, doc.signature, canonical)) {
                    signatureValid = true;
                    break;
                }
            }
            checks.push({
                name: "jcs_ed25519_signature",
                status: signatureValid ? "pass" : "fail",
                detail: signatureValid
                    ? `Verified Ed25519 signature over RFC 8785 JCS (${activeKeys.length} active key(s), ${revokedKeys} revoked)`
                    : "Ed25519 signature verification failed against active keys",
            });
        }
    }

    // 4. DNSSEC + _creduent.<domain> TXT check via DoH
    let dnssecAd = false;
    let dnsTxtFound = false;
    const dnsStart = Date.now();
    try {
        const dohUrl = `https://cloudflare-dns.com/dns-query?name=_creduent.${encodeURIComponent(domain)}&type=TXT`;
        const dnsRes = await fetchFn(dohUrl, { headers: { Accept: "application/dns-json" } });
        const dnsLatency = Date.now() - dnsStart;
        if (dnsRes.ok) {
            const dnsJson = (await dnsRes.json()) as Record<string, any>;
            dnssecAd = Boolean(dnsJson.AD);
            const answers = Array.isArray(dnsJson.Answer) ? dnsJson.Answer : [];
            const txtRecords = answers
                .filter((a: any) => a.type === 16 && typeof a.data === "string")
                .map((a: any) => a.data.replace(/^"|"$/g, ""));
            dnsTxtFound = txtRecords.length > 0;
            const keyMatched = activeKeys.some((k) => txtRecords.some((txt: string) => txt.includes(k)));

            if (dnsTxtFound && dnssecAd && (activeKeys.length === 0 || keyMatched)) {
                checks.push({
                    name: "dnssec_txt_binding",
                    status: "pass",
                    detail: `DNSSEC AD=true and _creduent.${domain} TXT matches active key`,
                    latencyMs: dnsLatency,
                });
            } else if (dnsTxtFound) {
                checks.push({
                    name: "dnssec_txt_binding",
                    status: "warn",
                    detail: `_creduent.${domain} TXT found (DNSSEC AD=${dnssecAd}, keyMatched=${keyMatched})`,
                    latencyMs: dnsLatency,
                });
            } else {
                checks.push({
                    name: "dnssec_txt_binding",
                    status: "warn",
                    detail: `No _creduent.${domain} TXT record found (DNSSEC AD=${dnssecAd})`,
                    latencyMs: dnsLatency,
                });
            }
        } else {
            checks.push({
                name: "dnssec_txt_binding",
                status: "warn",
                detail: `DoH lookup returned HTTP ${dnsRes.status}`,
                latencyMs: dnsLatency,
            });
        }
    } catch (err: any) {
        checks.push({
            name: "dnssec_txt_binding",
            status: "warn",
            detail: `DNS lookup skipped/failed: ${err?.message || String(err)}`,
            latencyMs: Date.now() - dnsStart,
        });
    }

    // 5. Endpoint reachability & latency
    if (endpoint) {
        const epStart = Date.now();
        try {
            let epRes = await fetchFn(endpoint, { method: "HEAD" });
            if (epRes.status === 405) {
                epRes = await fetchFn(endpoint, { method: "GET" });
            }
            const epLatency = Date.now() - epStart;
            checks.push({
                name: "endpoint_reachability",
                status: epRes.status < 500 ? "pass" : "warn",
                detail: `${endpoint} responded HTTP ${epRes.status}`,
                latencyMs: epLatency,
            });
        } catch (err: any) {
            checks.push({
                name: "endpoint_reachability",
                status: "warn",
                detail: `Endpoint unreachable (${endpoint}): ${err?.message || String(err)}`,
                latencyMs: Date.now() - epStart,
            });
        }
    }

    // 6. Registry attestation & APH posture
    let attestationLevel = "not_checked";
    if (agentId && (agentId.startsWith("creduent://") || agentId.startsWith("agent://"))) {
        const regStart = Date.now();
        try {
            const record = await resolveAgent(agentId, options);
            attestationLevel = record.level;
            checks.push({
                name: "registry_attestation",
                status: record.level === "revoked" ? "fail" : record.level === "unverified" ? "warn" : "pass",
                detail: `Registry attestation level: '${record.level}' (issuer: ${record.issuer})`,
                latencyMs: Date.now() - regStart,
            });
        } catch (err: any) {
            attestationLevel = "not_registered";
            checks.push({
                name: "registry_attestation",
                status: "warn",
                detail: `Not attested on registry (${err?.message || "not found"})`,
                latencyMs: Date.now() - regStart,
            });
        }
    }

    const hasFail = checks.some((c) => c.status === "fail");
    return {
        target,
        domain,
        passed: Boolean(doc) && signatureValid && !hasFail,
        timestamp: new Date().toISOString(),
        summary: {
            agentId,
            version,
            manifestSource,
            protocol,
            endpoint,
            signatureValid,
            dnssecAd,
            dnsTxtFound,
            attestationLevel,
            activeKeys: activeKeys.length,
            revokedKeys,
        },
        checks,
    };
}

