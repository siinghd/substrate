// Stateless MCP server over the Substrate REST API.
//
// There are no protocol sessions: sandbox and exec handles are ordinary tool
// arguments, so any replica can answer any request. Every HTTP request carries
// its own bearer token, which is passed to the API as is; this server holds no
// credentials and makes no authorization decisions.

import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import http from "node:http";
import { apiClient, callTool, describeTools } from "./tools.mjs";

export const VERSION = "1.0.0";

/**
 * An MCP server that acts with one Substrate credential. `options` holds the
 * waiting times (execWaitMs, statusWaitMs, createWaitMs), for tests.
 */
export function createServer(token, options) {
  const api = apiClient(token, VERSION);
  const server = new Server({ name: "substrate-mcp", version: VERSION }, { capabilities: { tools: {} } });
  server.setRequestHandler(ListToolsRequestSchema, () => ({ tools: describeTools(token) }));
  server.setRequestHandler(CallToolRequestSchema, async ({ params }) => {
    try {
      const text = await callTool(api, params.name, params.arguments, options);
      return { content: [{ type: "text", text }] };
    } catch (err) {
      return { content: [{ type: "text", text: `error: ${err.message}` }], isError: true };
    }
  });
  return server;
}

const METADATA_PATH = "/.well-known/oauth-protected-resource";

/**
 * Serve MCP on /mcp, plus /healthz and OAuth protected-resource metadata.
 *
 * publicUrl is this server's address as clients see it, and
 * authorizationServers the OAuth issuers whose tokens the API accepts, if any.
 * Resolves with the listening http.Server.
 */
export function startHTTP(port = 8420, { host = "127.0.0.1", publicUrl = "", authorizationServers = [] } = {}) {
  let base = publicUrl.replace(/\/+$/, "");
  const json = (res, status, body, headers = {}) => {
    res.writeHead(status, { "Content-Type": "application/json", ...headers });
    res.end(JSON.stringify(body));
  };
  const httpServer = http.createServer((req, res) => {
    const [pathname] = req.url.split("?");
    if (pathname === "/healthz") return json(res, 200, { ok: true });
    // RFC 9728 puts the resource's path behind the well-known prefix.
    if (pathname === METADATA_PATH || pathname === `${METADATA_PATH}/mcp`) {
      return json(res, 200, {
        resource: `${base}/mcp`,
        bearer_methods_supported: ["header"],
        ...(authorizationServers.length > 0 && { authorization_servers: authorizationServers }),
      });
    }
    if (pathname !== "/mcp") return json(res, 404, { error: "not found; MCP is served on /mcp" });
    const [, token] = /^Bearer +(\S+)$/i.exec(req.headers.authorization ?? "") ?? [];
    if (!token) {
      return json(res, 401, { error: "bearer token required: a sandbox token or an API key" },
        { "WWW-Authenticate": `Bearer resource_metadata="${base}${METADATA_PATH}/mcp"` });
    }
    // GET would open a stream for server-initiated messages, and DELETE end a
    // session. A stateless server has neither.
    if (req.method !== "POST") return json(res, 405, { error: "use POST" }, { Allow: "POST" });
    handleMCP(req, res, token).catch((err) => {
      console.error("substrate-mcp: request failed:", err.message);
      if (res.headersSent) res.destroy();
      else json(res, 500, { error: "internal error" });
    });
  });
  return new Promise((resolve, reject) => {
    httpServer.once("error", reject);
    httpServer.listen(port, host, () => {
      httpServer.off("error", reject);
      if (!base) {
        const { address, family, port: actual } = httpServer.address();
        base = `http://${family === "IPv6" ? `[${address}]` : address}:${actual}`;
      }
      resolve(httpServer);
    });
  });
}

async function handleMCP(req, res, token) {
  const server = createServer(token);
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  res.on("close", () => {
    transport.close();
    server.close();
  });
  await server.connect(transport);
  await transport.handleRequest(req, res);
}

/** Stop accepting requests, let the running ones finish, then close. */
export function stopHTTP(httpServer, graceMs = 25_000) {
  return new Promise((resolve) => {
    // A connection that was busy when close() ran becomes idle later.
    const idle = setInterval(() => httpServer.closeIdleConnections(), 100);
    const force = setTimeout(() => httpServer.closeAllConnections(), graceMs);
    httpServer.close(() => {
      clearInterval(idle);
      clearTimeout(force);
      resolve();
    });
    httpServer.closeIdleConnections();
  });
}
