import type { ScopeTool } from "./scope";
import type { Account } from "../config";

export type ToolKind = "read" | "edit" | "command" | "search" | "web" | "other";

interface Diff {
  path: string;
  unified?: string; // unified diff when the CLI provides one
  before?: string; // otherwise old/new text (Edit) or new content (Write)
  after?: string;
}

export interface ToolCall {
  id: string;
  name: string;
  kind: ToolKind;
  title: string; // one line for the timeline, e.g. "Edit src/a.ts" or "$ bun test"
  path?: string;
  paths?: string[]; // every file an edit touches (absolute or workspace-relative)
  command?: string;
  host?: string; // a sandboxed command reaching the network
  outbound?: Outbound; // a web tool: what would leave the machine, and where to
  diff?: Diff;
}

/** A web fetch or search, shown in full before it's approved. */
export interface Outbound {
  host: string; // destination ("web search" for searches)
  url?: string; // full URL, query string included
  text?: string; // what else goes with it: the fetch prompt, or the search query
  findings?: string[]; // guard categories found in url/text (secrets, identifiers)
  placeholders?: number; // [HIB…] placeholders in it; they leave as placeholders, never as real values
}

export type AgentEvent =
  | { type: "session"; nativeId: string }
  | { type: "text"; delta: string }
  | { type: "tool_call"; call: ToolCall }
  | { type: "tool_result"; id: string; ok: boolean; output?: string }
  | { type: "permission"; id: string; call: ToolCall; ruleKey: string; input?: unknown } // driver waits for answer()
  | { type: "output"; id: string; callId: string; text: string } // a command's raw output: the driver waits for answerOutput() with what the model may see
  | { type: "usage"; in: number; out: number }
  | { type: "quota"; window: string; usedPct: number; resetsAt?: number }
  | { type: "rate_limited"; message: string; resetsAt?: number }
  | { type: "error"; message: string }
  | { type: "turn_done" };

export type Decision = { behavior: "allow"; updatedInput?: unknown } | { behavior: "deny"; message: string };

export interface StartOptions {
  cwd: string;
  model: string;
  account: Account;
  resume?: string; // native session/thread id
  system?: string;
  askReads?: boolean; // sensitive workspaces: file reads need approval too
  mcp?: McpServer; // hib's own tools (the advisor, trusted MCP servers' read-only tools), launched by the CLI
  hideMcp?: string[]; // trusted MCP servers' names: a server of the same name in the user's CLI config is switched off, so it can't be used unguarded
  sandbox?: Sandbox; // OS-level confinement for the agent's commands
  denyReads?: string[]; // absolute paths the CLI's own file tools may never read (they run outside the sandbox)
  session?: string; // hib's session id: set as HIB_SESSION on the CLI, so every process it starts can be traced to it
  scope?: { tool: ScopeTool; unit: string }; // start the CLI in this systemd user scope ([events] session_scope)
  captureDir?: string; // sensitive sessions: commands write their output here, and the model sees it only through answerOutput()
}

/** What the agent's commands (and every process they start) may not touch, whatever is approved. */
export interface Sandbox {
  denyRead: string[]; // absolute paths or globs: hib's home, credentials, other accounts' logins, data files
  allowRead?: string[]; // globs that win over denyRead (config JSON in a sensitive folder)
  denyWrite?: string[]; // never writable, even inside the workspace: hib's home (its config can name programs the daemon runs)
}

export interface McpServer {
  name: string;
  command: string;
  args: string[];
  env: Record<string, string>;
}

/** A long-lived agent CLI process for one workspace session. */
export interface AgentDriver {
  readonly provider: string;
  start(opts: StartOptions): Promise<void>;
  /** Runs one user turn; yields until turn_done. Permission events block the CLI until answer(). */
  turn(text: string): AsyncIterable<AgentEvent>;
  answer(permissionId: string, decision: Decision): void;
  /** What the model sees of a command's output (only drivers started with captureDir emit "output" events). */
  answerOutput?(id: string, text: string): void;
  interrupt(): Promise<void>;
  close(): Promise<void>;
  readonly alive: boolean;
}

/**
 * Key for "always allow" rules. A plain command is keyed by its program; anything compound
 * (pipes, chains, substitutions, redirects) only matches itself, so `cat x; rm -rf y` never rides on "cat".
 */
const RUNS_ARBITRARY = /^(python[\d.]*|pypy\d*|node|nodejs|bun|bunx|deno|npx|ruby|perl|php|lua|tclsh|osascript|sh|bash|zsh|dash|ksh|fish|env|xargs|find|awk|gawk|sed|nice|nohup|time|timeout|watch|command|exec|eval|source|busybox|sudo|doas)$/;

export function commandRuleKey(prefix: string, command: string): string {
  const cmd = command.trim();
  if (/[;&|`$<>\n\\]|\(/.test(cmd)) return `${prefix}:exact:${cmd}`;
  // Interpreters and wrappers run whatever their arguments say ("python -c …", "env sh", "xargs rm"), so a program-level
  // rule would cover arbitrary code: "always" for these matches only the exact command line.
  if (RUNS_ARBITRARY.test(cmd.split(/\s+/)[0]?.replace(/^.*\//, "") ?? "")) return `${prefix}:exact:${cmd}`;
  // Program plus subcommand ("git status", "bun test"), so allowing one subcommand never covers "git push".
  const [prog, sub] = cmd.split(/\s+/);
  return `${prefix}:${prog ?? ""}${sub && /^[a-z][\w:-]*$/i.test(sub) ? ` ${sub}` : ""}`;
}

export const short = (s: string, n = 120) => (s.length > n ? s.slice(0, n - 1) + "…" : s);

/**
 * HIB_SESSION as the first variable: Falco (modern eBPF) reads only the first 4 KB of a process's environment, so a
 * marker at the end of a large one is invisible to proc.env.
 */
export function sessionFirst(env: Record<string, string>, session?: string): Record<string, string> {
  if (!session) return env;
  const { HIB_SESSION: _, ...rest } = env;
  return { HIB_SESSION: session, ...rest };
}
