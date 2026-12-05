/**
 * The daemon's side of a trusted read-only MCP server ([mcp.<name>] in config.toml): its bearer token, a minimal
 * streamable-HTTP client, and which of its tools an agent may see. The agent never talks to the server: hib's own MCP
 * server (hib-mcp.ts) relays to the daemon, which calls this with the token the agent never sees.
 */
import { readFileSync, statSync } from "node:fs";
import type { McpUpstream } from "../config";

export interface UpstreamTool {
  name: string;
  description?: string;
  inputSchema?: unknown;
  annotations?: { readOnlyHint?: boolean; [k: string]: unknown };
}

/**
 * The server's bearer token. From token_env, or token_file: the file's only KEY=VALUE line, the line token_key names,
 * or the whole file when it has no KEY=VALUE lines. Several keys and no token_key is an error that names them: hib
 * never guesses which credential to send. Messages never carry the token itself.
 */
export function readToken(u: McpUpstream, env: Record<string, string | undefined> = process.env): string | undefined {
  if (u.tokenEnv) {
    const v = env[u.tokenEnv]?.trim();
    if (!v) throw new Error(`token_env ${u.tokenEnv} isn't set in the daemon's environment`);
    return v;
  }
  if (!u.tokenFile) return undefined;
  let text: string;
  try {
    if (statSync(u.tokenFile).size > 64 * 1024) throw new Error("larger than 64 KB");
    text = readFileSync(u.tokenFile, "utf8");
  } catch (e: any) {
    throw new Error(`can't read token_file ${u.tokenFile} (${e?.code ?? e?.message ?? e})`);
  }
  const pairs: [string, string][] = [];
  const other: string[] = [];
  for (const line of text.split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith("#")) continue;
    const m = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(t);
    if (m) pairs.push([m[1]!, unquote(m[2]!.trim())]);
    else other.push(t);
  }
  const keys = pairs.map(([k]) => k).join(", ");
  if (u.tokenKey) {
    const hit = pairs.find(([k]) => k === u.tokenKey);
    if (!hit?.[1]) throw new Error(`token_file ${u.tokenFile} has no ${u.tokenKey}${keys ? ` (it has ${keys})` : ""}`);
    return hit[1];
  }
  if (pairs.length > 1) throw new Error(`token_file ${u.tokenFile} has several keys (${keys}): set token_key to the one to send`);
  if (pairs.length === 1) {
    if (!pairs[0]![1]) throw new Error(`token_file ${u.tokenFile}: ${pairs[0]![0]} is empty`);
    return pairs[0]![1];
  }
  if (other.length !== 1) throw new Error(`token_file ${u.tokenFile} should hold the token on one line, or KEY=VALUE lines with token_key`);
  return other[0];
}

function unquote(v: string): string {
  return (v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'")) ? v.slice(1, -1) : v;
}

/** Tool names an agent can be given: Claude Code and Codex both want [A-Za-z0-9_-], 64 at most with the prefix. */
export const exposedName = (server: string, tool: string) => `${server}__${tool}`;
const NAME_OK = /^[A-Za-z0-9_-]+$/;

function glob(g: string): RegExp {
  return new RegExp(`^${g.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".")}$`);
}

/**
 * The tools an agent may call: those the server marks readOnlyHint (nothing else, whatever the config says), narrowed
 * by the config's globs, with names both CLIs accept. `note` says why some or all were left out.
 */
export function readOnlyTools(u: McpUpstream, tools: UpstreamTool[]): { tools: UpstreamTool[]; note?: string } {
  const globs = u.tools.map(glob); // never empty from config; empty would allow nothing
  const ro = tools.filter((t) => t?.annotations?.readOnlyHint === true);
  const picked = ro.filter((t) => globs.some((g) => g.test(t.name)));
  const ok = picked.filter((t) => NAME_OK.test(t.name) && `mcp__hib__${exposedName(u.name, t.name)}`.length <= 64);
  const notes: string[] = [];
  if (!ro.length) notes.push(`none of its ${tools.length} tools is marked read-only (readOnlyHint), so none is offered`);
  else if (ro.length < tools.length) notes.push(`${tools.length - ro.length} of its ${tools.length} tools aren't marked read-only and aren't offered`);
  if (ro.length && !picked.length) notes.push("no read-only tool matches its tools = [...] list");
  if (ok.length < picked.length) notes.push(`${picked.length - ok.length} tools have names an agent CLI can't take and aren't offered`);
  return { tools: ok, ...(notes.length ? { note: notes.join("; ") } : {}) };
}

export interface CallResult {
  content?: { type: string; text?: string; [k: string]: unknown }[];
  structuredContent?: unknown;
  isError?: boolean;
}

/**
 * A minimal MCP client over streamable HTTP: JSON or SSE replies, the Mcp-Session-Id header, one re-initialise when
 * the server forgets the session. Errors name the server and the HTTP status, never the URL (its query string could
 * carry a credential) or the token.
 */
const MAX_REPLY = 8_000_000; // characters of one reply; anything larger is refused, not parsed

export class McpClient {
  protected sid?: string;
  serverName?: string; // serverInfo.name from initialize
  protected ready?: Promise<void>;
  private nextId = 1;

  constructor(
    readonly upstream: McpUpstream,
    private token: () => string | undefined = () => readToken(upstream),
    private fetchImpl: typeof fetch = fetch,
  ) {}

  protected async post(body: unknown, timeoutMs: number): Promise<{ status: number; msg?: any }> {
    const token = this.token();
    const headers: Record<string, string> = { "content-type": "application/json", accept: "application/json, text/event-stream" };
    if (token) headers.authorization = `Bearer ${token}`;
    if (this.sid) headers["mcp-session-id"] = this.sid;
    let r: Response;
    try {
      r = await this.fetchImpl(this.upstream.url!, { method: "POST", headers, body: JSON.stringify(body), signal: AbortSignal.timeout(timeoutMs), redirect: "error" });
    } catch (e: any) {
      throw new Error(e?.name === "TimeoutError" ? `no answer in ${timeoutMs / 1000} s` : "can't be reached");
    }
    const sid = r.headers.get("mcp-session-id");
    if (sid) this.sid = sid;
    const id = (body as any).id;
    if (id === undefined || r.status === 202) return { status: r.status };
    const text = await r.text();
    if (!r.ok) return { status: r.status };
    if (text.length > MAX_REPLY) throw new Error(`replied with more than ${MAX_REPLY / 1_000_000} MB`);
    const msgs: any[] = [];
    if ((r.headers.get("content-type") ?? "").includes("text/event-stream")) {
      for (const ev of text.split(/\r?\n\r?\n/)) {
        const data = ev.split(/\r?\n/).filter((l) => l.startsWith("data:")).map((l) => l.slice(5).trimStart()).join("\n");
        if (data) msgs.push(...[JSON.parse(data)].flat());
      }
    } else if (text.trim()) msgs.push(...[JSON.parse(text)].flat());
    return { status: r.status, msg: msgs.find((m) => m?.id === id) };
  }

  private async rpc(method: string, params: unknown, timeoutMs: number, retry = true): Promise<any> {
    if (method !== "initialize") await this.init();
    const r = await this.post({ jsonrpc: "2.0", id: this.nextId++, method, params }, timeoutMs);
    if (r.status === 404 && this.sid && retry && method !== "initialize") {
      // The server dropped our session (restarted): start a new one, once.
      this.sid = undefined;
      this.ready = undefined;
      return this.rpc(method, params, timeoutMs, false);
    }
    if (r.status < 200 || r.status >= 300) throw new Error(`HTTP ${r.status}${r.status === 401 || r.status === 403 ? " (check its token)" : ""}`);
    if (!r.msg) throw new Error("no reply");
    if (r.msg.error) throw new Error(`error ${r.msg.error.code ?? ""}: ${String(r.msg.error.message ?? "").slice(0, 300)}`);
    return r.msg.result;
  }

  init(): Promise<void> {
    this.ready ??= (async () => {
      const r = await this.rpc("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "hib", version: "1" } }, 5_000);
      this.serverName = typeof r?.serverInfo?.name === "string" ? r.serverInfo.name : undefined;
      await this.post({ jsonrpc: "2.0", method: "notifications/initialized" }, 5_000);
    })().catch((e) => {
      this.ready = undefined;
      throw e;
    });
    return this.ready;
  }

  async listTools(timeoutMs = 5_000): Promise<UpstreamTool[]> {
    const out: UpstreamTool[] = [];
    let cursor: string | undefined;
    for (let page = 0; page < 20; page++) {
      const r = await this.rpc("tools/list", cursor ? { cursor } : {}, timeoutMs);
      out.push(...(Array.isArray(r?.tools) ? r.tools : []));
      cursor = typeof r?.nextCursor === "string" && r.nextCursor ? r.nextCursor : undefined;
      if (!cursor) break;
    }
    return out;
  }

  callTool(name: string, args: unknown, timeoutMs = 120_000): Promise<CallResult> {
    return this.rpc("tools/call", { name, arguments: args ?? {} }, timeoutMs);
  }

  /** Releases what the client holds (nothing for HTTP). */
  close(): void {}
}

/**
 * The same client over stdio: hib starts the server's command for one session, in an OS sandbox (mcp-sandbox.ts), and
 * talks JSON-RPC to it one message per line. The process starts on first use and again after it exits or stops
 * answering; the session's end closes its stdin and kills it if it lingers. Its stderr is read and dropped (never
 * shown to the agent: it isn't guarded and can hold anything). Requests from the server (sampling, roots) get "not
 * supported": hib offers it nothing.
 */
export class StdioMcpClient extends McpClient {
  private proc?: { stdin: { write(s: string): unknown; end(): unknown }; kill(sig?: number): void; exited: Promise<number> };
  private pending = new Map<number | string, (msg: any) => void>();
  private closed = false;

  constructor(
    upstream: McpUpstream,
    private start: () => { argv: string[]; env: Record<string, string> },
    private spawn: (argv: string[], env: Record<string, string>) => { stdin: any; stdout: ReadableStream<Uint8Array>; stderr: ReadableStream<Uint8Array>; kill(sig?: number): void; exited: Promise<number> } = (argv, env) =>
      Bun.spawn(argv, { cwd: "/", env, stdin: "pipe", stdout: "pipe", stderr: "pipe" }) as any,
  ) {
    super(upstream, () => undefined);
  }

  private launch() {
    if (this.closed) throw new Error("closed");
    const { argv, env } = this.start(); // throws when there's no sandbox or the program is missing: the session's note says why
    const p = this.spawn(argv, env);
    const write = (s: string) => {
      p.stdin.write(s);
      (p.stdin as any).flush?.();
    };
    const exited = p.exited; // one promise: Bun's getter may hand out a new one each time
    const proc = { stdin: { write, end: () => p.stdin.end?.() }, kill: (sig?: number) => p.kill(sig), exited };
    this.proc = proc;
    void (async () => {
      const dec = new TextDecoder();
      let buf = "";
      for await (const chunk of p.stdout as any) {
        buf += dec.decode(chunk, { stream: true });
        if (buf.length > MAX_REPLY && !buf.includes("\n")) {
          this.fail(`replied with more than ${MAX_REPLY / 1_000_000} MB`);
          p.kill();
          return;
        }
        let nl: number;
        while ((nl = buf.indexOf("\n")) >= 0) {
          const line = buf.slice(0, nl).trim();
          buf = buf.slice(nl + 1);
          if (line) this.onLine(line, write);
        }
      }
    })().catch(() => {});
    void (async () => {
      for await (const _ of p.stderr as any) {
      }
    })().catch(() => {});
    void exited.then((code) => {
      if (this.proc !== proc) return; // already replaced (killed after a timeout)
      this.proc = undefined;
      this.ready = undefined; // the next call starts it again and initialises it
      this.fail(`exited (code ${code})`);
    });
  }

  private onLine(line: string, write: (s: string) => void) {
    let m: any;
    try {
      m = JSON.parse(line);
    } catch {
      return; // not JSON-RPC (a stray print): ignored
    }
    for (const msg of [m].flat()) {
      if (msg?.method !== undefined) {
        if (msg.id !== undefined) write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, error: { code: -32601, message: "not supported by hib" } }) + "\n");
        continue;
      }
      const done = this.pending.get(msg?.id);
      if (done) {
        this.pending.delete(msg.id);
        done(msg);
      }
    }
  }

  private fail(why: string) {
    const all = [...this.pending.values()];
    this.pending.clear();
    for (const done of all) done({ error: { message: why } });
  }

  protected override async post(body: any, timeoutMs: number): Promise<{ status: number; msg?: any }> {
    if (!this.proc) this.launch();
    const line = JSON.stringify(body) + "\n";
    if (body.id === undefined) {
      this.proc!.stdin.write(line);
      return { status: 202 };
    }
    const reply = new Promise<any>((resolve) => this.pending.set(body.id, resolve));
    this.proc!.stdin.write(line);
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<"timeout">((r) => (timer = setTimeout(() => r("timeout"), timeoutMs)));
    const msg = await Promise.race([reply, timeout]);
    clearTimeout(timer);
    if (msg === "timeout") {
      // Stuck: kill it; the next call starts a fresh one.
      this.pending.delete(body.id);
      this.proc?.kill(9);
      this.proc = undefined; // forgotten now, not when it exits: the next call must not write to the dying one
      this.ready = undefined;
      this.fail("restarted after a timeout");
      throw new Error(`no answer in ${timeoutMs / 1000} s`);
    }
    if (msg?.error && msg.id === undefined) throw new Error(String(msg.error.message)); // our own failure (exited, too big)
    return { status: 200, msg };
  }

  override close() {
    this.closed = true;
    const p = this.proc;
    this.proc = undefined;
    this.fail("closed");
    if (!p) return;
    try {
      p.stdin.end();
    } catch {}
    const t = setTimeout(() => p.kill(9), 2_000);
    void p.exited.then(() => clearTimeout(t));
  }
}

/**
 * A result's parts for the guard, each on its own (a JSON part is guarded value by value): text parts as they are,
 * anything else named and withheld. Structured output only when there's no text.
 */
export function resultParts(r: CallResult): string[] {
  const parts: string[] = [];
  for (const c of Array.isArray(r?.content) ? r.content : []) {
    if (c?.type === "text" && typeof c.text === "string") parts.push(c.text);
    else parts.push(`[hib withheld a part of this result (${String(c?.type ?? "").replace(/[^A-Za-z0-9_-]/g, "").slice(0, 20) || "not text"}): only text is guarded]`);
  }
  // Structured output only when there's no text: servers send the same data both ways, and both would go through the guard.
  if (!parts.length && r?.structuredContent !== undefined) parts.push(JSON.stringify(r.structuredContent));
  return parts;
}

export const resultText = (r: CallResult) => resultParts(r).join("\n");

/**
 * Cut to `max` characters at a boundary a value is unlikely to span (a newline, space or comma), so a cut never leaves
 * half an address or key for the guard to miss.
 */
export function cutResult(text: string, max: number): { text: string; cut: boolean } {
  if (text.length <= max) return { text, cut: false };
  const at = Math.max(text.lastIndexOf("\n", max), text.lastIndexOf(" ", max), text.lastIndexOf(",", max));
  return { text: text.slice(0, at > 0 ? at : max), cut: true };
}
