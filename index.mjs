#!/usr/bin/env node
/**
 * Lukas Labs Vibe-Code App Security & Supabase RLS MCP Server (Zero-Dependency Node 20+ ESM)
 *
 * Exposes Lukas Labs' audited read-only security Apify Actor (`lukaslabs/vibe-security-rls-auditor`)
 * over standard stdio MCP (JSON-RPC 2.0), using the caller's APIFY_TOKEN.
 *
 * Hosted Remote MCP URL (no local process required):
 * https://mcp.apify.com/?tools=lukaslabs/vibe-security-rls-auditor
 */

import fs from "node:fs";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

export const SERVER_INFO = {
  name: "lukaslabs-vibe-security-mcp",
  version: "1.0.0",
};

export const SUPPORTED_PROTOCOL_VERSION = "2024-11-05";
const APIFY_API_BASE = "https://api.apify.com/v2";
const DEFAULT_WAIT_SECS = 90;

/** Strict allowlist: Lukas Labs' audited read-only app security & Supabase RLS Actor. */
export const TOOLS = [
  {
    name: "audit_vibe_app_security_rls",
    actorSlug: "lukaslabs~vibe-security-rls-auditor",
    description:
      "Vibe-Code App Security & Supabase RLS Auditor: Strictly read-only security audit for Lovable, Bolt, v0, Cursor & Next.js web apps. Scans client JS bundles for leaked Supabase service_role JWTs & API keys (strictly redacted), runs zero-PII PostgREST RLS exposure probes, CWE static/SQL migration rules, security header checks, and AI slopsquatting dependency checks.",
    inputSchema: {
      type: "object",
      properties: {
        targetUrl: {
          type: "string",
          description: "Public HTTPS URL of your own or authorized web app to audit (e.g. https://app.example.com).",
        },
        maxScripts: {
          type: "integer",
          description: "Maximum client JS bundles to scan for exposed secrets (default 10).",
        },
        checkSupabaseRls: {
          type: "boolean",
          description: "Run read-only, zero-PII PostgREST RLS exposure check when a public Supabase URL + anon key are discovered (default true).",
        },
        packageJsonText: {
          type: "string",
          description: "Optional package.json content for AI slopsquatting & phantom-package verification.",
        },
        sqlMigrationText: {
          type: "string",
          description: "Optional SQL schema/migration snippet to audit for missing ENABLE ROW LEVEL SECURITY or permissive USING (true) policies.",
        },
      },
    },
  },
];

const TOOL_BY_NAME = new Map(TOOLS.map((t) => [t.name, t]));

export async function runApifyActorTool(toolName, args, options = {}) {
  const tool = TOOL_BY_NAME.get(toolName);
  if (!tool) {
    throw new Error(`Unknown tool: ${toolName}`);
  }

  const token = (options.token ?? process.env.APIFY_TOKEN ?? process.env.APIFY_API_TOKEN ?? "").trim();
  if (!token) {
    throw new Error(
      "Missing APIFY_TOKEN environment variable. Create a free Apify API token ($5/mo free credits included) at https://console.apify.com/settings/integrations and pass APIFY_TOKEN in your MCP client config.",
    );
  }

  const fetchImpl = options.fetchImpl ?? fetch;
  const apiBase = options.apiBase ?? APIFY_API_BASE;
  const waitSecs = Math.max(10, Math.min(180, Number(options.waitSecs ?? DEFAULT_WAIT_SECS)));

  const runUrl = `${apiBase}/acts/${tool.actorSlug}/runs?waitForFinish=${waitSecs}&memory=512`;
  const runResp = await fetchImpl(runUrl, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
      Accept: "application/json",
    },
    body: JSON.stringify(args ?? {}),
  });

  if (!runResp.ok) {
    const errSnippet = (await runResp.text()).slice(0, 400);
    throw new Error(`Apify run request failed (HTTP ${runResp.status}): ${errSnippet}`);
  }

  const runJson = await runResp.json();
  const runData = runJson?.data;
  if (!runData?.id) {
    throw new Error("Unexpected Apify API response: missing run ID.");
  }
  if (runData.status !== "SUCCEEDED") {
    throw new Error(`Apify run ${runData.id} ended with status "${runData.status}".`);
  }

  let outputRecord = null;
  if (runData.defaultKeyValueStoreId) {
    const kvResp = await fetchImpl(
      `${apiBase}/key-value-stores/${runData.defaultKeyValueStoreId}/records/OUTPUT`,
      { headers: { Authorization: `Bearer ${token}`, Accept: "application/json" } },
    );
    if (kvResp.ok) {
      outputRecord = await kvResp.json();
    }
  }

  if (outputRecord == null && runData.defaultDatasetId) {
    const dsResp = await fetchImpl(
      `${apiBase}/datasets/${runData.defaultDatasetId}/items?clean=true&limit=25`,
      { headers: { Authorization: `Bearer ${token}`, Accept: "application/json" } },
    );
    if (dsResp.ok) {
      outputRecord = await dsResp.json();
    }
  }

  return {
    actor: tool.actorSlug.replace("~", "/"),
    runId: runData.id,
    status: runData.status,
    output: outputRecord,
  };
}

export async function handleJsonRpcMessage(msg, options = {}) {
  if (!msg || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    return {
      jsonrpc: "2.0",
      id: msg?.id ?? null,
      error: { code: -32600, message: "Invalid JSON-RPC 2.0 request." },
    };
  }

  const isNotification = msg.id === undefined || msg.id === null;

  if (msg.method === "notifications/initialized" || msg.method === "notifications/cancelled") {
    return null;
  }

  if (msg.method === "initialize") {
    return {
      jsonrpc: "2.0",
      id: msg.id,
      result: {
        protocolVersion: SUPPORTED_PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
      },
    };
  }

  if (msg.method === "ping") {
    return { jsonrpc: "2.0", id: msg.id, result: {} };
  }

  if (msg.method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id: msg.id,
      result: {
        tools: TOOLS.map(({ name, description, inputSchema }) => ({
          name,
          description,
          inputSchema,
        })),
      },
    };
  }

  if (msg.method === "tools/call") {
    const name = msg.params?.name;
    const args = msg.params?.arguments ?? {};
    try {
      const result = await runApifyActorTool(name, args, options);
      return {
        jsonrpc: "2.0",
        id: msg.id,
        result: {
          content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
          isError: false,
        },
      };
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      return {
        jsonrpc: "2.0",
        id: msg.id,
        result: {
          content: [{ type: "text", text: `Error: ${message}` }],
          isError: true,
        },
      };
    }
  }

  if (isNotification) return null;

  return {
    jsonrpc: "2.0",
    id: msg.id,
    error: { code: -32601, message: `Method not found: ${msg.method}` },
  };
}

export function startStdioServer() {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } })}\n`,
      );
      return;
    }
    const response = await handleJsonRpcMessage(parsed);
    if (response) {
      process.stdout.write(`${JSON.stringify(response)}\n`);
    }
  });
}

function isDirectCliRun() {
  if (!process.argv[1]) return false;
  try {
    return fs.realpathSync(fileURLToPath(import.meta.url)) === fs.realpathSync(process.argv[1]);
  } catch {
    return false;
  }
}

if (isDirectCliRun()) {
  startStdioServer();
}
