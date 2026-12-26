// Compiled, never run: proves index.d.ts describes real usage, and that
// mistakes are rejected.

import Substrate, { APIError, ExecTimeoutError, type Listing, type UsageRow } from "@substrate-sh/sdk";

export async function usage(): Promise<void> {
  const c = new Substrate("http://localhost:8080", "sk_x", { timeoutMs: 1000, maxRetries: 0 });
  const sb = await c.sandboxes.create({ templateName: "demo", isolation: "hv", projectId: "p", ttlAbsoluteSecs: 60 });
  const r = await sb.exec(["cat"], { stdin: new Uint8Array([1]), onOutput: (s) => s.trim() });
  const code: number = r.exitCode;
  const bytes: Uint8Array = r.outputBytes;
  for await (const chunk of (await sb.execStart(["ls"])).stream()) chunk.byteLength;
  const listing: Listing = await sb.list("/");
  if (listing.truncated) listing[0]?.name.length;
  for await (const s of c.sandboxes.iterate({ state: "running", pageSize: 10 })) await s.wait(["paused"]);
  const rows: UsageRow[] = await c.usage("project_id", { from: new Date() });
  try {
    await c.sandbox("sb_1").closePort(code + bytes.length + rows.length);
  } catch (e) {
    if (e instanceof ExecTimeoutError) e.offset.toFixed();
    else if (e instanceof APIError) e.serverMessage.length;
  }

  // @ts-expect-error a misspelt option
  await c.sandboxes.create({ templateName: "demo", isolatoin: "hv" });
  // @ts-expect-error an unknown isolation tier
  await c.sandboxes.create({ isolation: "strong" });
  // @ts-expect-error argv is an array
  await sb.exec("ls -l");
}
