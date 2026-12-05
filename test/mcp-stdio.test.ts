import { afterEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { loadConfig } from "../src/config";
import { bwrapMcpArgv, sandboxedCommand, seatbeltMcp } from "../src/workspace/mcp-sandbox";
import { StdioMcpClient } from "../src/workspace/mcp-upstream";

const FAKE = join(import.meta.dir, "helpers", "fake-mcp-stdio.ts");
const canSandbox = (process.platform === "linux" && !!Bun.which("bwrap")) || (process.platform === "darwin" && !!Bun.which("sandbox-exec"));

function cfgWith(toml: string) {
  const home = mkdtempSync(join(tmpdir(), "hib-stdio-cfg-"));
  writeFileSync(join(home, "config.toml"), toml);
  return () => loadConfig(home);
}

describe("[mcp.<name>] command entries", () => {
  test("command and read are parsed, ~ expanded in both", () => {
    const c = cfgWith(`[mcp.aib]\ncommand = ["aib", "mcp", "--db", "~/.aib/aib.db"]\nread = ["~/.aib"]\nread_only = true\ntools = ["stats"]\n`)();
    expect(c.mcp[0]).toMatchObject({ name: "aib", command: ["aib", "mcp", "--db", expect.stringMatching(/^\/.*\/\.aib\/aib\.db$/)], read: [expect.stringMatching(/^\/.*\/\.aib$/)] });
    expect(c.mcp[0]!.url).toBeUndefined();
  });
  test("url or command, exactly one; read only with command; no tokens for a command; argv, not a shell line", () => {
    const bad = [
      `url = "http://127.0.0.1:1/mcp"\ncommand = ["x"]`,
      ``,
      `url = "http://127.0.0.1:1/mcp"\nread = ["/x"]`,
      `command = ["x"]\ntoken_env = "T"`,
      `command = "aib mcp --db x"`,
      `command = ["x"]\nread = ["relative/path"]`,
    ];
    for (const b of bad) expect(cfgWith(`[mcp.s]\nread_only = true\ntools = ["a"]\n${b}\n`)).toThrow(/\[mcp\.s\]/);
  });
});

describe("the stdio server's sandbox", () => {
  test("Linux: no namespaces shared, read paths bound read-only, the program's folder bound, nothing else of home", () => {
    const argv = bwrapMcpArgv(["/home/u/bin/aib", "mcp"], [dirname(FAKE)], (p) => (p === "/usr" ? {} : null));
    expect(argv.slice(0, 4)).toEqual(["bwrap", "--die-with-parent", "--new-session", "--unshare-all"]);
    expect(argv.join(" ")).toContain(`--ro-bind /home/u/bin /home/u/bin`);
    expect(argv.join(" ")).toContain(`--ro-bind ${dirname(FAKE)} ${dirname(FAKE)}`);
    expect(argv).not.toContain("--bind");
    expect(argv).not.toContain("--share-net");
    expect(argv.slice(-2)).toEqual(["/home/u/bin/aib", "mcp"]);
  });
  test("macOS: network and writes denied, home denied except the program and read paths", () => {
    const p = seatbeltMcp("/Users/u/bin/aib", [dirname(FAKE)]);
    expect(p).toContain("(deny network*)");
    expect(p).toContain("(deny file-write*)");
    expect(p).toContain("(deny process-exec*)");
    expect(p.indexOf(`(allow file-read* (subpath "${dirname(FAKE)}"))`)).toBeGreaterThan(p.indexOf("(deny file-read* (subpath \"/Users\"))"));
  });
  test("no sandbox, no server; a missing program is named; the environment is hib's minimal one", () => {
    expect(() => sandboxedCommand([process.execPath], [], "linux", () => false)).toThrow(/no OS sandbox/);
    expect(() => sandboxedCommand(["no-such-program-hib-test"], [], "linux", () => true)).toThrow(/not found on the daemon's PATH/);
    process.env.HIB_TEST_SECRET_ENV = "s3cret";
    try {
      const s = sandboxedCommand([process.execPath], [], "linux", () => true);
      expect(Object.keys(s.env).sort()).toEqual(["HOME", "LANG", "PATH", "TMPDIR"]);
      expect(JSON.stringify(s)).not.toContain("s3cret");
    } finally {
      delete process.env.HIB_TEST_SECRET_ENV;
    }
  });
});

describe.skipIf(!canSandbox)("a stdio server, run sandboxed", () => {
  let clients: StdioMcpClient[] = [];
  afterEach(() => {
    for (const c of clients) c.close();
    clients = [];
  });
  function client(read: string[] = []) {
    const u: any = { name: "fake", command: [process.execPath, FAKE], read: [dirname(FAKE), ...read], tools: ["*"], sensitive: false };
    const c = new StdioMcpClient(u, () => sandboxedCommand(u.command, u.read));
    clients.push(c);
    return c;
  }

  test("lists and calls tools, past a line that isn't JSON and a request from the server", async () => {
    const c = client();
    const tools = await c.listTools();
    expect(c.serverName).toBe("fake-stdio");
    expect(tools.map((t) => t.name)).toEqual(["echo", "wipe", "probe", "hang", "crash"]);
    const r = await c.callTool("echo", { q: 1 });
    expect(JSON.parse(r.content![0]!.text!)).toMatchObject({ args: { q: 1 } });
  });

  test("inside: the read paths only, no writes, no network, none of the daemon's environment", async () => {
    const allowedDir = mkdtempSync(join(tmpdir(), "hib-stdio-ok-"));
    writeFileSync(join(allowedDir, "data.txt"), "fine");
    const secretDir = mkdtempSync(join(tmpdir(), "hib-stdio-secret-"));
    writeFileSync(join(secretDir, "id_rsa"), "PRIVATE");
    mkdirSync(join(allowedDir, "out"));
    process.env.HIB_TEST_TOKEN_IN_DAEMON = "tok";
    try {
      const c = client([allowedDir]);
      const r = await c.callTool("probe", { allowed: join(allowedDir, "data.txt"), secret: join(secretDir, "id_rsa"), write: join(allowedDir, "out", "w.txt") });
      const p = JSON.parse(r.content![0]!.text!);
      expect(p.read_allowed).toBe("ok");
      expect(p.read_secret).toStartWith("denied");
      expect(p.write_allowed_dir).toStartWith("denied");
      expect(p.net).toStartWith("denied");
      expect(p.env).not.toContain("HIB_TEST_TOKEN_IN_DAEMON");
    } finally {
      delete process.env.HIB_TEST_TOKEN_IN_DAEMON;
    }
  });

  test("a server that stops answering is killed and the next call gets a fresh one; so is one that exits", async () => {
    const c = client();
    await c.listTools();
    await expect(c.callTool("hang", {}, 1_000)).rejects.toThrow("no answer in 1 s");
    expect((await c.callTool("echo", { n: 2 })).content![0]!.text).toContain('"n":2');
    await expect(c.callTool("crash", {})).rejects.toThrow(/exited/);
    expect((await c.callTool("echo", { n: 3 })).content![0]!.text).toContain('"n":3');
  });

  test("close ends it; a closed client starts nothing", async () => {
    const c = client();
    await c.listTools();
    c.close();
    await expect(c.callTool("echo", {})).rejects.toThrow();
  });
});
