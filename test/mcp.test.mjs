import test from "node:test";
import assert from "node:assert/strict";
import { handleJsonRpcMessage, TOOLS, SERVER_INFO, SUPPORTED_PROTOCOL_VERSION } from "../index.mjs";

test("initialize returns valid MCP protocol version and server info", async () => {
  const resp = await handleJsonRpcMessage({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "test", version: "1.0" } },
  });
  assert.equal(resp.result.protocolVersion, SUPPORTED_PROTOCOL_VERSION);
  assert.deepEqual(resp.result.serverInfo, SERVER_INFO);
});

test("tools/list exposes audit_vibe_app_security_rls with valid JSON schema", async () => {
  const resp = await handleJsonRpcMessage({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} });
  assert.equal(resp.result.tools.length, 1);
  assert.equal(resp.result.tools[0].name, TOOLS[0].name);
  assert.equal(resp.result.tools[0].inputSchema.type, "object");
});

test("tools/call rejects unknown tools without leaking secrets", async () => {
  const resp = await handleJsonRpcMessage(
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "bad_tool", arguments: {} } },
    { token: "secret_never_leak" },
  );
  assert.equal(resp.result.isError, true);
  assert.doesNotMatch(resp.result.content[0].text, /secret_never_leak/);
});

test("tools/call invokes allowlisted vibe-security-rls-auditor Actor cleanly", async () => {
  const mockFetch = async (url) => {
    if (url.includes("/acts/lukaslabs~vibe-security-rls-auditor/runs")) {
      return new Response(JSON.stringify({ data: { id: "run-sec-1", status: "SUCCEEDED", defaultKeyValueStoreId: "kv-sec" } }), { status: 201 });
    }
    if (url.includes("/key-value-stores/kv-sec/records/OUTPUT")) {
      return new Response(JSON.stringify({ verdict: "CRITICAL_EXPOSURE", findings: [{ ruleId: "SUPABASE_TABLE_MISSING_RLS" }] }), { status: 200 });
    }
    return new Response("not found", { status: 404 });
  };

  const resp = await handleJsonRpcMessage(
    { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "audit_vibe_app_security_rls", arguments: { targetUrl: "https://example.com" } } },
    { token: "apify_test_tok", fetchImpl: mockFetch },
  );
  assert.equal(resp.result.isError, false);
  const payload = JSON.parse(resp.result.content[0].text);
  assert.equal(payload.actor, "lukaslabs/vibe-security-rls-auditor");
  assert.equal(payload.output.verdict, "CRITICAL_EXPOSURE");
});

test("notifications without id return null", async () => {
  const resp = await handleJsonRpcMessage({ jsonrpc: "2.0", method: "notifications/initialized" });
  assert.equal(resp, null);
});
