import { ScriptDriver } from "./workspace/script-driver";
import { chmodSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { Engine, HibEvent, ChatInput } from "./engine";
import type { Message } from "./providers/types";
import index from "../web/index.html";
import { listFiles, readFile } from "./workspace/fs";
import * as git from "./workspace/git";
import { terminalSocket, type TermData } from "./workspace/terminal";
import { WorkspaceSessions } from "./workspace/sessions";
import { Analyzer } from "./analyze";
import { loadTable } from "./analyze/table";
import { basename } from "node:path";
import { safePath } from "./workspace/fs";
import { ClaudeDriver } from "./workspace/claude-driver";
import { CodexDriver } from "./workspace/codex-driver";
import { defaultWorktreeDir, Tasks } from "./workspace/tasks";

export function apiToken(home: string): string {
  const file = join(home, "token");
  if (!existsSync(file)) {
    writeFileSync(file, Buffer.from(crypto.getRandomValues(new Uint8Array(24))).toString("base64url"), { mode: 0o600 });
    chmodSync(file, 0o600);
  }
  return readFileSync(file, "utf8").trim();
}

const LOGIN_TTL = 15 * 60_000;
// A browser session ends after 12 idle hours, and after 7 days whatever happens; a new `/web` link starts another.
const BROWSER_SESSION_IDLE = 12 * 3600_000;
const BROWSER_SESSION_MAX = 7 * 24 * 3600_000;
const TERMINAL_TICKET_TTL = 30_000;
const json = (data: unknown, status = 200) => Response.json(data, { status });
const sse = (body: ReadableStream) => new Response(body, { headers: { "content-type": "text/event-stream", "cache-control": "no-cache", connection: "keep-alive" } });

function textOf(content: unknown): string {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) return content.map((p: any) => (typeof p === "string" ? p : p?.type === "text" ? p.text : "")).join("");
  return "";
}

function toMessages(raw: any[]): Message[] {
  return (raw ?? [])
    .map((m) => ({ role: m.role === "developer" ? "system" : m.role, content: textOf(m.content) }))
    .filter((m): m is Message => ["system", "user", "assistant"].includes(m.role) && m.content.length > 0);
}

/** Feeds engine events into an SSE stream, ending it on completion or client disconnect. */
function eventStream(engine: Engine, input: ChatInput, map: (e: HibEvent) => string[] | null, onEnd?: () => string[]): ReadableStream {
  const ac = new AbortController();
  const enc = new TextEncoder();
  return new ReadableStream({
    async start(ctrl) {
      const send = (s: string) => {
        try {
          ctrl.enqueue(enc.encode(s));
        } catch {}
      };
      const ping = setInterval(() => send(": ping\n\n"), 15_000);
      try {
        for await (const e of engine.chat(input, ac.signal)) for (const line of map(e) ?? []) send(`data: ${line}\n\n`);
      } catch (e: any) {
        send(`data: ${JSON.stringify({ type: "error", message: String(e?.message ?? e) })}\n\n`);
      } finally {
        clearInterval(ping);
        for (const line of onEnd?.() ?? []) send(`data: ${line}\n\n`);
        try {
          ctrl.close();
        } catch {}
      }
    },
    cancel() {
      ac.abort();
    },
  });
}

function openaiChunk(id: string, model: string, delta: Record<string, unknown>, finish: string | null = null) {
  return JSON.stringify({ id, object: "chat.completion.chunk", created: Math.floor(Date.now() / 1000), model, choices: [{ index: 0, delta, finish_reason: finish }] });
}

export function startServer(engine: Engine, opts: { port: number; token: string; onShutdown?: () => void }) {
  const { port, token } = opts;
  const workspaces = engine.workspaces;
  const hosts = new Set([`127.0.0.1:${port}`, `localhost:${port}`]);
  const origins = new Set([`http://127.0.0.1:${port}`, `http://localhost:${port}`]);
  const logins = new Map<string, number>(); // one-time browser login codes → expiry
  const tickets = new Map<string, { root: string; exp: number }>(); // one-time browser terminal tickets

  /**
   * Defends against browsers: the Host check stops DNS rebinding and the Origin check stops other sites; there is no
   * cookie for a cross-site request to carry. Against local processes the token is the boundary. The browser never gets
   * the token: it trades a one-time login code (which only a token holder can mint) for its own session id, kept in
   * localStorage. That is per origin, port included; a cookie on 127.0.0.1 would reach every other local server too.
   */
  const sameSite = (req: Request) => {
    const origin = req.headers.get("origin");
    return hosts.has(req.headers.get("host") ?? "") && (!origin || origins.has(origin));
  };
  /** Why a request is refused (null: it isn't): the Host check, then Origin, then the credential. */
  const siteProblem = (req: Request): "host" | "origin" | null => {
    if (!hosts.has(req.headers.get("host") ?? "")) return "host";
    const origin = req.headers.get("origin");
    return origin && !origins.has(origin) ? "origin" : null;
  };
  function rejection(req: Request): "host" | "origin" | "token" | null {
    const site = siteProblem(req);
    if (site) return site;
    const cred = req.headers.get("authorization")?.replace(/^Bearer\s+/i, "") ?? "";
    return cred && (same(cred, token) || browserSession(cred)) ? null : "token";
  }
  /** A refused request, recorded for the event log (rate-limited there per reason and peer). */
  const refused = (why: "host" | "origin" | "token", req: Request, server: any) => {
    let remote: string | undefined;
    try {
      remote = server?.requestIP?.(req)?.address;
    } catch {}
    engine.events.authFailure(why, new URL(req.url).pathname, remote);
  };
  const same = (a: string, b: string) => a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
  const sidHash = (sid: string) => new Bun.CryptoHasher("sha256").update(sid).digest("hex");
  function browserSession(sid: string): boolean {
    const h = sidHash(sid);
    const row = engine.db.query("SELECT created, last_used FROM browser_sessions WHERE hash = ?").get(h) as { created: number; last_used: number | null } | null;
    const now = Date.now();
    if (!row || row.created < now - BROWSER_SESSION_MAX || (row.last_used ?? row.created) < now - BROWSER_SESSION_IDLE) return false;
    if (now - (row.last_used ?? 0) > 60_000) engine.db.run("UPDATE browser_sessions SET last_used = ? WHERE hash = ?", [now, h]);
    return true;
  }

  const guarded = (fn: (req: Request & { params: Record<string, string> }) => Response | Promise<Response>) => async (req: any, server?: any) => {
    const why = rejection(req);
    if (why) {
      refused(why, req, server);
      return json({ error: { message: "unauthorized" } }, 401);
    }
    try {
      return await fn(req);
    } catch (e: any) {
      return json({ error: { message: String(e?.message ?? e) } }, 400);
    }
  };
  const q = (req: Request, k: string) => new URL(req.url).searchParams.get(k) ?? "";
  // Every /ws call names its folder with ?root=; only registered folders are served.
  const ws = (fn: (root: string, req: Request & { params: Record<string, string> }) => Response | Promise<Response>) =>
    guarded((req) => {
      const root = workspaces.resolve(q(req, "root"));
      return root ? fn(root, req) : json({ error: { message: "unknown workspace; run hib in that folder first" } }, 404);
    });
  const sessions = new WorkspaceSessions(engine, engine.sealer, (p) => (p === "claude" ? new ClaudeDriver() : p === "codex" ? new CodexDriver() : p === "script" && engine.cfg.testing.scriptDir ? new ScriptDriver(engine.cfg.testing.scriptDir) : null), `http://127.0.0.1:${port}`);
  const tasks = new Tasks(engine, sessions, { dir: defaultWorktreeDir() });
  // Task worktrees are registered so their sessions run like any workspace, but they aren't folders the user opened.
  // A folder's sensitive policy and, when it's inherited, the sensitive folder it comes from (so the UI can say so).
  const policyOf = (root: string) => {
    const p = workspaces.effectivePolicyWithSource(root);
    return { policy: p?.policy ?? null, policyFrom: p && p.from !== root ? p.from : null };
  };
  const userWorkspaces = () => {
    const hidden = tasks.worktrees();
    return workspaces.list().filter((w) => !hidden.has(w.root));
  };
  const analyzer = new Analyzer(engine);
  // Files for analysis: a path inside a registered workspace (web), or an absolute path from the local CLI.
  const analysisPath = (b: any) => {
    if (b.root) {
      const root = workspaces.resolve(b.root);
      if (!root) throw new Error("unknown workspace");
      return safePath(root, String(b.path ?? ""));
    }
    if (!String(b.path ?? "").startsWith("/")) throw new Error("path must be absolute");
    return String(b.path);
  };
  const sessionIn = (root: string, id: string) => {
    const snap = sessions.snapshot(id);
    return snap.row && (snap.row as any).workspace !== root ? null : snap;
  };
  process.once("exit", () => sessions.closeAll());
  engine.events.onStop(() => sessions.closeAll());



  const modelList = () => {
    const ids = ["hib/auto", ...Object.keys(engine.cfg.routes).map((r) => `hib/${r}`), ...[...engine.plugins.agents.keys()].map((a) => `hib/agent/${a}`)];
    for (const a of engine.cfg.accounts) for (const m of Object.keys(engine.cfg.models[a.provider] ?? {})) ids.push(`${a.provider}@${a.name}/${m}`);
    return ids;
  };

  return Bun.serve<TermData, any>({
    hostname: "127.0.0.1",
    port,
    idleTimeout: 255,
    websocket: terminalSocket,
    routes: {
      "/ws/tree": ws(async (root) => json({ root, files: await listFiles(root), git: await git.status(root), ...policyOf(root) })),
      "/ws/egress/:id": ws((root, req) => (sessionIn(root, req.params.id!) ? json(sessions.egress(req.params.id!)) : json({ error: { message: "not found" } }, 404))),
      "/ws/file": ws((root, req) => json(readFile(root, q(req, "path")))),
      "/ws/git/status": ws(async (root) => json(await git.status(root))),
      "/ws/git/diff": ws(async (root, req) => json({ diff: await git.diff(root, q(req, "path")) })),
      "/ws/git/discard": { POST: ws(async (root, req) => (await git.discard(root, ((await req.json()) as any).path), json({ ok: true }))) },
      "/ws/git/commit": { POST: ws(async (root, req) => json({ ok: true, summary: await git.commit(root, ((await req.json()) as any).message ?? "") })) },
      "/ws/turn": {
        POST: ws(async (root, req) => {
          const b: any = await req.json();
          if (b.sessionId && !sessionIn(root, b.sessionId)) return json({ error: { message: "session not in this workspace" } }, 404);
          const task = tasks.byWorktree(root);
          if (task && workspaces.effectivePolicy(task.root)) return json({ error: { message: "the folder this task came from is now sensitive; discard the task" } }, 403);
          const r = sessions.startTurn({ sessionId: b.sessionId || undefined, root, model: b.model || undefined, text: String(b.text ?? ""), auto: typeof b.auto === "boolean" ? b.auto : undefined, advisor: typeof b.advisor === "boolean" ? b.advisor : undefined });
          return "error" in r ? json({ error: { message: r.error } }, 409) : json(r);
        }),
      },
      // A background task started from this folder: its own worktree and session, in auto mode.
      "/ws/task": {
        POST: ws(async (root, req) => {
          const b: any = await req.json();
          return json(await tasks.create({ root, prompt: String(b.text ?? ""), model: b.model || undefined }));
        }),
      },
      "/hib/tasks": guarded((req) => {
        const root = q(req, "root") ? workspaces.resolve(q(req, "root")) : undefined;
        if (root === null) return json([]);
        return json(tasks.list({ root, all: q(req, "all") === "1" }).map((t) => ({ ...t, running: sessions.running(t.session_id) })));
      }),
      "/hib/tasks/:id": guarded(async (req) => json(await tasks.review(req.params.id!))),
      "/hib/tasks/:id/merge": { POST: guarded(async (req) => json(await tasks.merge(req.params.id!))) },
      "/hib/tasks/:id/discard": { POST: guarded(async (req) => json(await tasks.discard(req.params.id!))) },
      "/ws/sessions": ws((root) => json(sessions.list(root))),
      "/ws/sessions/:id": ws((root, req) => {
        const snap = sessionIn(root, req.params.id!);
        return snap ? json(snap) : json({ error: { message: "not found" } }, 404);
      }),
      // Live events for a session: replays everything after ?after=seq, then follows until the client leaves.
      "/ws/sessions/:id/stream": ws((root, req) => {
        const id = req.params.id!;
        if (!sessionIn(root, id)) return json({ error: { message: "not found" } }, 404);
        const after = Number(q(req, "after") || 0);
        const enc = new TextEncoder();
        let unsub = () => {};
        let ping: Timer | undefined;
        return sse(
          new ReadableStream({
            start(ctrl) {
              const send = (s: string) => {
                try {
                  ctrl.enqueue(enc.encode(s));
                } catch {
                  unsub();
                }
              };
              unsub = sessions.subscribe(id, after, (seq, e) => send(`id: ${seq}\ndata: ${JSON.stringify({ seq, ...e })}\n\n`));
              ping = setInterval(() => send(": ping\n\n"), 15_000);
            },
            cancel() {
              unsub();
              clearInterval(ping);
            },
          }),
        );
      }),
      "/ws/permission": {
        POST: ws(async (root, req) => {
          const b: any = await req.json();
          if (!sessionIn(root, b.sessionId)) return json({ error: { message: "not found" } }, 404);
          return json({ ok: sessions.answer(b.sessionId, b.id, b.choice, b.message) });
        }),
      },
      "/ws/mode": {
        POST: ws(async (root, req) => {
          const b: any = await req.json();
          if (!sessionIn(root, b.sessionId)) return json({ error: { message: "not found" } }, 404);
          sessions.setAuto(b.sessionId, !!b.auto);
          return json({ ok: true, auto: !!b.auto });
        }),
      },
      "/ws/advisor": {
        POST: ws(async (root, req) => {
          const b: any = await req.json();
          if (!sessionIn(root, b.sessionId)) return json({ error: { message: "not found" } }, 404);
          sessions.setAdvisor(b.sessionId, !!b.on);
          return json({ ok: true, on: !!b.on });
        }),
      },
      // Called by the advisor MCP server inside an agent CLI: authorized by its per-session key only, which can do nothing else.
      "/ws/advise": {
        POST: async (req, server) => {
          if (!hosts.has(req.headers.get("host") ?? "") || req.headers.get("origin")) {
            refused(hosts.has(req.headers.get("host") ?? "") ? "origin" : "host", req, server);
            return json({ error: { message: "unauthorized" } }, 401);
          }
          const b: any = await req.json();
          try {
            return json({ advice: await sessions.advise(String(b.sessionId ?? ""), req.headers.get("x-hib-advisor") ?? "", String(b.question ?? "")) });
          } catch (e: any) {
            if (e?.message === "unauthorized") refused("token", req, server);
            return json({ error: { message: String(e?.message ?? e) } }, e?.message === "unauthorized" ? 401 : 502);
          }
        },
      },
      // Called by hib's MCP server inside an agent CLI for a trusted MCP server's tools: its per-session key can do nothing else.
      "/ws/mcp": {
        POST: async (req, server) => {
          if (!hosts.has(req.headers.get("host") ?? "") || req.headers.get("origin")) {
            refused(hosts.has(req.headers.get("host") ?? "") ? "origin" : "host", req, server);
            return json({ error: { message: "unauthorized" } }, 401);
          }
          const b: any = await req.json();
          try {
            return json({ result: await sessions.mcpCall(String(b.sessionId ?? ""), req.headers.get("x-hib-mcp") ?? "", String(b.method ?? ""), b.params) });
          } catch (e: any) {
            if (e?.message === "unauthorized") refused("token", req, server);
            return json({ error: { message: String(e?.message ?? e) } }, e?.message === "unauthorized" ? 401 : 400);
          }
        },
      },
      "/ws/interrupt": {
        POST: ws(async (root, req) => {
          const id = ((await req.json()) as any).sessionId;
          if (!sessionIn(root, id)) return json({ error: { message: "not found" } }, 404);
          await sessions.interrupt(id);
          return json({ ok: true });
        }),
      },
      // A browser WebSocket can't send headers, so the terminal opens with a ticket: single use, 30 seconds, one folder.
      // No long-lived credential ends up in a URL.
      "/ws/terminal/ticket": {
        POST: ws((root) => {
          const now = Date.now();
          for (const [t, v] of tickets) if (v.exp < now) tickets.delete(t);
          const ticket = Buffer.from(crypto.getRandomValues(new Uint8Array(24))).toString("base64url");
          tickets.set(ticket, { root, exp: now + TERMINAL_TICKET_TTL });
          return json({ ticket });
        }),
      },
      "/ws/terminal": (req: Request, server: any) => {
        const t = tickets.get(q(req, "ticket"));
        tickets.delete(q(req, "ticket"));
        const root = workspaces.resolve(q(req, "root"));
        if (!sameSite(req) || !t || t.exp < Date.now() || !root || t.root !== root) {
          refused(siteProblem(req) ?? "token", req, server);
          return new Response("unauthorized", { status: 401 });
        }
        if (workspaces.effectivePolicy(root)) return new Response("the browser terminal is off in sensitive workspaces", { status: 403 });
        if (!server.upgrade(req, { data: { kind: "terminal", cwd: root } })) return new Response("upgrade failed", { status: 400 });
        engine.events.emit("terminal.open", { mode: "workspace", workspace: root });
        return undefined;
      },
      "/hib/workspaces": {
        GET: guarded(() => json(userWorkspaces())),
        POST: guarded(async (req) => json({ root: workspaces.register(String(((await req.json()) as any).root ?? "")) })),
        DELETE: guarded((req) => {
          // Forgetting a sensitive folder would drop its policy, and registering it again would bring it back unpinned.
          const root = workspaces.resolve(q(req, "root"));
          if (root && workspaces.policy(root)) return json({ error: { message: "this folder is sensitive; run `hib workspace normal` in it first" } }, 403);
          workspaces.forget(q(req, "root"));
          return json({ ok: true });
        }),
      },
      "/hib/workspaces/policy": {
        POST: guarded(async (req) => {
          const b: any = await req.json();
          // Tightening works over HTTP; lifting a policy only from the CLI, so a token alone can't switch it off.
          if (!b.policy) return json({ error: { message: "lift a sensitive policy with `hib workspace normal` in that folder" } }, 403);
          const p = { sensitive: true as const, account: String(b.policy.account ?? ""), ...(b.policy.model ? { model: String(b.policy.model) } : {}) };
          return json({ root: workspaces.setPolicy(String(b.root ?? ""), p) });
        }),
      },
      "/hib/analyze/profile": {
        POST: guarded(async (req) => {
          const b: any = await req.json();
          return json(analyzer.profileOf(analysisPath(b), b.share ?? []));
        }),
      },
      "/hib/analyze/plan": {
        POST: guarded(async (req) => {
          const b: any = await req.json();
          const paths = Array.isArray(b.paths) && b.paths.length ? b.paths.map((p: string) => analysisPath({ ...b, path: p })) : [analysisPath(b)];
          return json(await analyzer.plan({ path: paths[0], paths, question: String(b.question ?? ""), model: b.model || undefined, share: b.share ?? [] }));
        }),
      },
      "/hib/analyze/run": { POST: guarded(async (req) => json(await analyzer.run(((await req.json()) as any).id))) },
      "/hib/analyze/fix": { POST: guarded(async (req) => json(await analyzer.fix(((await req.json()) as any).id))) },
      "/hib/analyze/explain": {
        POST: guarded(async (req) => {
          const b: any = await req.json();
          return json(b.preview ? { sent: analyzer.explainPreview(b.id), leaks: analyzer.leaks(b.id) } : await analyzer.explain(b.id));
        }),
      },
      "/hib/egress": guarded((req) => json(engine.egressList({ limit: Number(q(req, "limit") || 20), cwd: q(req, "cwd") || undefined, run: q(req, "run") || undefined }))),
      "/hib/egress/:id": guarded((req) => {
        const row = engine.egressGet(req.params.id === "last" ? "last" : Number(req.params.id));
        return row ? json(row) : json({ error: { message: "not found" } }, 404);
      }),
      "/hib/shutdown": {
        POST: guarded(() => {
          setTimeout(() => {
            engine.events.stop(); // ends the agent sessions first (onStop below), so daemon.stop is the last line
            opts.onShutdown ? opts.onShutdown() : process.exit(0);
          }, 50);
          return json({ ok: true });
        }),
      },

      "/": index,
      "/favicon.ico": new Response(null, { status: 204 }),
      // A one-time code for a browser link; minting one needs the token.
      "/hib/login": {
        POST: guarded(() => {
          const now = Date.now();
          for (const [c, exp] of logins) if (exp < now) logins.delete(c);
          const code = Buffer.from(crypto.getRandomValues(new Uint8Array(18))).toString("base64url");
          logins.set(code, now + LOGIN_TTL);
          return json({ code });
        }),
      },
      // Trades a login code for a browser session id (stored hashed); the code is burnt. DELETE signs this browser out,
      // and with the daemon token (`hib web logout`) signs out every browser.
      "/hib/session": {
        DELETE: guarded((req) => {
          const cred = req.headers.get("authorization")?.replace(/^Bearer\s+/i, "") ?? "";
          if (same(cred, token)) engine.db.run("DELETE FROM browser_sessions");
          else engine.db.run("DELETE FROM browser_sessions WHERE hash = ?", [sidHash(cred)]);
          return json({ ok: true });
        }),
        POST: async (req, server) => {
          if (!hosts.has(req.headers.get("host") ?? "")) {
            refused("host", req, server);
            return new Response("bad host", { status: 400 });
          }
          const origin = req.headers.get("origin");
          if (origin && !origins.has(origin)) {
            refused("origin", req, server);
            return json({ error: { message: "unauthorized" } }, 401);
          }
          const code = String(((await req.json().catch(() => ({}))) as any).code ?? "");
          const exp = logins.get(code);
          logins.delete(code);
          if (!code || !exp || exp < Date.now()) {
            refused("token", req, server);
            return json({ error: { message: "this login link is used up or expired" } }, 401);
          }
          const sid = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url");
          const now = Date.now();
          engine.db.run("DELETE FROM browser_sessions WHERE created < ? OR coalesce(last_used, created) < ?", [now - BROWSER_SESSION_MAX, now - BROWSER_SESSION_IDLE]);
          engine.db.run("INSERT INTO browser_sessions(hash, created, last_used) VALUES (?, ?, ?)", [sidHash(sid), now, now]);
          return json({ session: sid });
        },
      },

      "/v1/models": guarded(() => json({ object: "list", data: modelList().map((id) => ({ id, object: "model", owned_by: "hib" })) })),

      "/v1/chat/completions": {
        POST: guarded(async (req) => {
          const body: any = await req.json();
          // A caller's own label for the egress log and events (aib sends "aib"). Anyone with the token can send any label:
          // it says who claims to be calling, not who is. Anything that isn't a short plain label is refused, not kept.
          const label = req.headers.get("x-hib-client");
          if (label !== null && !/^[a-z0-9_-]{1,32}$/.test(label)) return json({ error: { message: "X-Hib-Client must be 1-32 characters of a-z, 0-9, - or _" } }, 400);
          const input: ChatInput = { messages: toMessages(body.messages), model: body.model ?? "hib/auto", ...(label ? { client: label } : {}) };
          const id = `chatcmpl-${crypto.randomUUID()}`;
          let model = input.model!;
          let revising = false;

          if (body.stream) {
            let first = true;
            return sse(
              eventStream(
                engine, input,
                (e) => {
                  const out: string[] = [];
                  if (e.type === "meta") model = e.model;
                  if (first && (e.type === "text" || e.type === "error")) {
                    out.push(openaiChunk(id, model, { role: "assistant", content: "" }));
                    first = false;
                  }
                  if (e.type === "text") {
                    if (e.part === "revision" && !revising) {
                      revising = true;
                      out.push(openaiChunk(id, model, { content: "\n\n---\n_Revised after cross-provider review:_\n\n" }));
                    }
                    out.push(openaiChunk(id, model, { content: e.delta }));
                  }
                  if (e.type === "error") out.push(openaiChunk(id, model, { content: `[hib: ${e.message}]` }));
                  return out;
                },
                () => [openaiChunk(id, model, {}, "stop"), "[DONE]"],
              ),
            );
          }

          let text = "";
          let error: string | undefined;
          for await (const e of engine.chat(input, req.signal)) {
            if (e.type === "meta") model = e.model;
            if (e.type === "text") {
              if (e.part === "revision" && !revising) {
                revising = true;
                text = ""; // non-streaming clients get only the final answer
              }
              text += e.delta;
            }
            if (e.type === "error") error = e.message;
          }
          if (error && !text) return json({ error: { message: error, type: "hib_error" } }, 502);
          return json({ id, object: "chat.completion", created: Math.floor(Date.now() / 1000), model, choices: [{ index: 0, message: { role: "assistant", content: text }, finish_reason: "stop" }] });
        }),
      },

      "/hib/chat": {
        POST: guarded(async (req) => {
          const b: any = await req.json();
          const input: ChatInput = {
            conversationId: b.conversationId || undefined,
            persist: true,
            messages: toMessages(b.messages ?? [{ role: "user", content: b.prompt }]),
            model: b.model || undefined,
            mode: b.mode || undefined,
            cwd: b.cwd || undefined,
            arena: !!b.arena,
            allowArena: !b.attachments?.length,
            attachments: (b.attachments ?? []).map((a: any) => {
              const path = analysisPath(a);
              return { name: basename(path), path, table: loadTable(path), hide: a.hide ?? [], keep: a.keep ?? [] };
            }),
          };
          return sse(eventStream(engine, input, (e) => [JSON.stringify(e)]));
        }),
      },

      "/hib/conversations": guarded(() => json(engine.listConversations())),
      "/hib/conversations/:id": {
        GET: guarded((req) => {
          const c = engine.getConversation(req.params.id!);
          return c ? json(c) : json({ error: "not found" }, 404);
        }),
        DELETE: guarded((req) => {
          engine.deleteConversation(req.params.id!);
          return json({ ok: true });
        }),
      },

      "/hib/approvals": guarded(() => json(engine.pendingApprovals())),
      "/hib/approvals/:id": {
        POST: guarded(async (req) => {
          const b: any = await req.json();
          return json({ ok: engine.decideApproval(req.params.id!, !!b.approve, typeof b.edited === "string" ? b.edited : undefined) });
        }),
      },

      "/hib/feedback": {
        POST: guarded(async (req) => {
          const b: any = await req.json();
          return json({ ok: engine.feedback(b.runId, Number(b.value)) });
        }),
      },
      "/hib/arena/:id": {
        POST: guarded(async (req) => {
          const b: any = await req.json();
          return json({ ok: engine.pickArena(req.params.id!, b.winner === "b" ? "b" : "a") });
        }),
      },

      "/hib/usage": guarded(() => json(engine.usage.all())),
      "/hib/stats": guarded(() =>
        json({
          scores: engine.learner.table(),
          runs: engine.db.query("SELECT id, ts, class, model, account, pipeline, in_tok, out_tok, ms, status FROM runs ORDER BY ts DESC LIMIT 50").all(),
          audit: engine.db.query("SELECT run_id, ts, route, account, findings, action, reasons, decided_by FROM audit ORDER BY ts DESC LIMIT 50").all(),
        }),
      ),
      "/hib/info": guarded(() =>
        json({
          models: modelList(),
          routes: engine.cfg.routes,
          accounts: engine.cfg.accounts.map((a) => ({ id: a.id, env: a.env, limits: a.limits, dirs: a.dirs })),
          skills: [...engine.plugins.skills.values()].map(({ name, description, plugin }) => ({ name, description, plugin })),
          agents: [...engine.plugins.agents.values()].map(({ name, description, plugin }) => ({ name, description, plugin })),
          pluginWarnings: engine.plugins.warnings,
          agentDirs: engine.cfg.guard.agentDirs,
          workspaces: userWorkspaces().map((w) => w.root),
          policies: Object.fromEntries(userWorkspaces().map((w) => [w.root, w.policy])),
        }),
      ),
    },
    fetch() {
      return new Response("not found", { status: 404 });
    },
  });
}
