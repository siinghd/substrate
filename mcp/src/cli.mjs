#!/usr/bin/env node
// Command line entry point. stdout belongs to the protocol in stdio mode, so
// everything meant for people goes to stderr.

import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { VERSION, createServer, startHTTP, stopHTTP } from "./index.mjs";

const USAGE = `substrate-mcp ${VERSION} - MCP server for Substrate sandboxes

Usage:
  substrate-mcp [stdio]    Speak MCP on stdin/stdout, for desktop clients
  substrate-mcp serve      Serve MCP over HTTP on /mcp
  substrate-mcp --version
  substrate-mcp --help

Environment:
  SUBSTRATE_URL            API base URL (default http://localhost:8080)
  SUBSTRATE_TIMEOUT_MS     Limit for one API call (default 30000)

  stdio:
  SUBSTRATE_TOKEN          Sandbox token or API key

  serve (each request brings its own bearer token):
  MCP_HOST                 Address to listen on (default 127.0.0.1)
  MCP_PORT                 Port to listen on (default 8420)
  MCP_PUBLIC_URL           This server's URL as clients see it
  MCP_AUTHORIZATION_SERVERS  Comma-separated OAuth issuers to advertise
`;

function fail(message) {
  console.error(`substrate-mcp: ${message}`);
  process.exit(2);
}

async function stdio() {
  const token = process.env.SUBSTRATE_TOKEN;
  if (!token) fail("SUBSTRATE_TOKEN is not set");
  await createServer(token).connect(new StdioServerTransport());
}

async function serve() {
  const env = process.env;
  const port = Number(env.MCP_PORT || 8420);
  if (!Number.isInteger(port) || port < 0 || port > 65535) fail(`MCP_PORT must be a port number, got ${env.MCP_PORT}`);
  const server = await startHTTP(port, {
    host: env.MCP_HOST || "127.0.0.1",
    publicUrl: env.MCP_PUBLIC_URL,
    authorizationServers: (env.MCP_AUTHORIZATION_SERVERS || "").split(",").map((s) => s.trim()).filter(Boolean),
  });
  const { address, port: actual } = server.address();
  console.error(`substrate-mcp: listening on ${address} port ${actual}`);
  for (const signal of ["SIGTERM", "SIGINT"]) {
    process.once(signal, async () => {
      console.error(`substrate-mcp: ${signal}, finishing running calls`);
      await stopHTTP(server);
      process.exit(0);
    });
  }
}

const [mode = "stdio", ...rest] = process.argv.slice(2);
const run = { stdio, serve }[mode];
if (rest.length > 0) fail(`unexpected argument ${rest[0]}`);
if (["--version", "version"].includes(mode)) console.log(VERSION);
else if (["--help", "-h", "help"].includes(mode)) console.log(USAGE);
else if (!run) fail(`unknown command ${mode}; try --help`);
else run().catch((err) => fail(err.message));
