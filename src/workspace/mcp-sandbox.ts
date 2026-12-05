/**
 * The OS sandbox a stdio MCP server ([mcp.<name>] command = [...]) runs in. readOnlyHint is the server's own claim, so
 * the sandbox is what makes "read-only" true: no network, no writes, and nothing readable but the system libraries,
 * the program's own folder and the paths the config lists in `read`. There is no fallback: without bwrap (Linux) or
 * sandbox-exec (macOS) the server isn't started.
 */
import { existsSync, realpathSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { dirname } from "node:path";
import { LINUX_SYSTEM, linuxPathKind, type PathKind } from "../analyze/sandbox";

export interface SandboxedCommand {
  argv: string[];
  env: Record<string, string>;
  kind: "linux-bwrap" | "macos-sandbox";
}

/** The program's real path: a name is looked up on the daemon's PATH, a path is taken as it is; links are resolved. */
export function resolveProgram(program: string, which: (p: string) => string | null = Bun.which): string {
  const found = program.includes("/") ? program : which(program);
  if (!found || !existsSync(found)) throw new Error(`program ${JSON.stringify(program)} not found${program.includes("/") ? "" : " on the daemon's PATH"}`);
  const real = realpathSync(found);
  if (!statSync(real).isFile()) throw new Error(`program ${JSON.stringify(program)} isn't a file`);
  return real;
}

/** A `read` path as the sandbox should show it: [what to bind, where]. A symlink shows its target under the link's path. */
function readPaths(read: string[]): [string, string][] {
  return read.map((p) => {
    if (!existsSync(p)) throw new Error(`read path ${p} doesn't exist`);
    return [realpathSync(p), p];
  });
}

/** bubblewrap from an empty root, every namespace unshared (no network), everything read-only but a private /tmp. */
export function bwrapMcpArgv(cmd: string[], read: string[], pathKind: (p: string) => PathKind = linuxPathKind): string[] {
  const mounts: string[] = [];
  for (const p of LINUX_SYSTEM) {
    const k = pathKind(p);
    if (k?.link) mounts.push("--symlink", k.link, p);
    else if (k) mounts.push("--ro-bind", p, p);
  }
  const progDir = dirname(cmd[0]!);
  const own = LINUX_SYSTEM.some((s) => progDir === s || progDir.startsWith(s + "/")) ? [] : [progDir];
  return [
    "bwrap", "--die-with-parent", "--new-session", "--unshare-all",
    ...mounts,
    "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", // before the binds: a read path under /tmp stays visible
    ...own.flatMap((p) => ["--ro-bind", p, p]),
    ...readPaths(read).flatMap(([src, at]) => ["--ro-bind", src, at]),
    "--chdir", "/", ...cmd,
  ];
}

/**
 * macOS Seatbelt: no network, no writes, no reads of home folders, temp folders, mounted volumes or keychains except
 * the program's folder and the `read` paths, and no other programs started (system interpreters aside, for scripts).
 */
export function seatbeltMcp(program: string, read: string[]): string {
  const q = (p: string) => JSON.stringify(p);
  return [
    "(version 1)",
    "(allow default)",
    "(deny network*)",
    "(deny file-write*)",
    '(allow file-write* (literal "/dev/null"))',
    ...[homedir(), "/Users", "/Volumes", "/private/tmp", "/private/var/folders", "/private/var/root", "/Library/Keychains"].map((p) => `(deny file-read* (subpath ${q(p)}))`),
    "(allow file-read-metadata)",
    "(deny process-exec*)",
    `(allow process-exec* (literal ${q(program)}) (subpath "/usr/bin") (subpath "/bin"))`,
    "(deny appleevent-send)",
    "(deny mach-lookup (global-name \"com.apple.SecurityServer\"))",
    `(allow file-read* (subpath ${q(dirname(program))}))`,
    ...readPaths(read).flatMap(([src, at]) => [`(allow file-read* (subpath ${q(src)}))`, ...(src !== at ? [`(allow file-read* (literal ${q(at)}))`] : [])]),
  ].join("");
}

/** The argv and environment to start a stdio server with, or an error saying why it can't be sandboxed. */
export function sandboxedCommand(command: string[], read: string[], platform = process.platform, has: (bin: string) => boolean = (b) => !!Bun.which(b)): SandboxedCommand {
  const cmd = [resolveProgram(command[0]!), ...command.slice(1)];
  // Nothing of the daemon's environment: it can hold token_env credentials for HTTP servers.
  const env = { PATH: "/usr/bin:/bin", HOME: "/nonexistent", TMPDIR: platform === "linux" ? "/tmp" : "/nonexistent", LANG: "C.UTF-8" };
  if (platform === "linux" && has("bwrap")) return { argv: bwrapMcpArgv(cmd, read), env, kind: "linux-bwrap" };
  if (platform === "darwin" && has("sandbox-exec")) return { argv: ["sandbox-exec", "-p", seatbeltMcp(cmd[0]!, read), ...cmd], env, kind: "macos-sandbox" };
  throw new Error("no OS sandbox on this machine, so hib won't run it (Linux: install bubblewrap; Windows isn't supported)");
}
