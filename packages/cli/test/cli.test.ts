import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, run, type CliIO } from "../src/index.js";

let root: string;
const ghp = () => "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";
const pwd = () => "Pw" + "9xQz7LmN4kT2!";

function io(stdin = ""): CliIO & { out: string; err: string } {
  const state = {
    out: "",
    err: "",
    cwd: root,
    stdout: (text: string) => void (state.out += text),
    stderr: (text: string) => void (state.err += text),
    readStdin: async () => stdin,
  };
  return state;
}

async function put(relative: string, content: string): Promise<void> {
  const absolute = path.join(root, ...relative.split("/"));
  await mkdir(path.dirname(absolute), { recursive: true });
  await writeFile(absolute, content);
}

beforeEach(async () => {
  root = await mkdtemp(path.join(tmpdir(), "secretshield-cli-"));
});
afterEach(async () => {
  await rm(root, { recursive: true, force: true });
});

describe("secretshield scan", () => {
  it("reports findings without values and exits with 1", async () => {
    await put("src/app.ts", `const token = "${ghp()}";\n`);
    await put("node_modules/x/index.js", `const token = "${ghp()}";\n`);
    const t = io();
    expect(await run(["scan"], t)).toBe(EXIT_FINDINGS);
    expect(t.out).toContain("src/app.ts:1:16");
    expect(t.out).toContain("node_modules/ (ignored)");
    expect(t.out).not.toContain(ghp());
    expect(t.out).not.toContain("ghp_");
  });

  it("exits with 0 when clean or below --fail-on", async () => {
    await put("a.txt", "hello world\n");
    expect(await run(["scan", "a.txt"], io())).toBe(EXIT_OK);
    await put("b.js", `const x = "${"Zq9" + "xK2mN8pL4vR7tY3wB6cD1fG5hJ0"}";\n`); // medium (entropy)
    expect(await run(["scan", "b.js", "--fail-on", "high"], io())).toBe(EXIT_OK);
    expect(await run(["scan", "b.js"], io())).toBe(EXIT_FINDINGS);
  });

  it.each(["json", "sarif", "markdown"])("writes %s reports to a file", async (format) => {
    await put("app.env", `DB_PASSWORD=${pwd()}\n`);
    const t = io();
    expect(await run(["scan", ".", "--format", format, "--output", "report.out"], t)).toBe(
      EXIT_FINDINGS,
    );
    const report = await readFile(path.join(root, "report.out"), "utf8");
    expect(report).toContain("app.env");
    expect(report).not.toContain(pwd());
  });

  it("honours --no-ignore-file and --ignore", async () => {
    await put("fixtures/a.txt", `token ${ghp()}`);
    await put(".secretshieldignore", "fixtures/\n");
    expect(await run(["scan"], io())).toBe(EXIT_OK);
    expect(await run(["scan", "--no-ignore-file"], io())).toBe(EXIT_FINDINGS);
    expect(await run(["scan", "--no-ignore-file", "--ignore", "fixtures/"], io())).toBe(EXIT_OK);
  });

  it("loads custom rules and disables rules", async () => {
    const internal = "INTERNAL_" + "ABCDEFGHIJKLMNOPQRSTUVWX";
    await put("a.txt", `key ${internal}\n`);
    await put(
      "rules.json",
      JSON.stringify([
        {
          id: "internal",
          name: "Internal",
          category: "custom",
          severity: "high",
          pattern: "INTERNAL_[A-Z0-9]{20,}",
          confidence: 95,
        },
      ]),
    );
    expect(await run(["scan", "a.txt"], io())).toBe(EXIT_OK);
    expect(await run(["scan", "a.txt", "--rules", "rules.json"], io())).toBe(EXIT_FINDINGS);
    expect(
      await run(["scan", "a.txt", "--rules", "rules.json", "--disable-rule", "internal"], io()),
    ).toBe(EXIT_OK);
  });
});

describe("secretshield redact", () => {
  it("prints a redacted copy and never modifies the original", async () => {
    const original = `const password = "${pwd()}";\n`;
    await put("a.ts", original);
    const t = io();
    expect(await run(["redact", "a.ts"], t)).toBe(EXIT_OK);
    expect(t.out).toBe('const password = "********";\n');
    expect(t.err).toContain("1 secret(s) masked");
    expect(await readFile(path.join(root, "a.ts"), "utf8")).toBe(original);
  });

  it("reads stdin", async () => {
    const t = io(`token ${ghp()}`);
    expect(await run(["redact", "-", "--strategy", "token"], t)).toBe(EXIT_OK);
    expect(t.out).toBe("token [REDACTED:api-key#1]");
  });

  it("refuses to overwrite the input or an existing file", async () => {
    await put("a.ts", `const password = "${pwd()}";\n`);
    await put("existing.ts", "keep me");
    const self = io();
    expect(await run(["redact", "a.ts", "--output", "a.ts"], self)).toBe(EXIT_ERROR);
    expect(self.err).toContain("originals are never overwritten");
    expect(await run(["redact", "a.ts", "--output", "existing.ts"], io())).toBe(EXIT_ERROR);
    expect(await readFile(path.join(root, "existing.ts"), "utf8")).toBe("keep me");
    expect(await run(["redact", "a.ts", "--output", "out.ts"], io())).toBe(EXIT_OK);
    expect(await readFile(path.join(root, "out.ts"), "utf8")).toBe(
      'const password = "********";\n',
    );
  });
});

describe("usage and errors", () => {
  it("prints help and version", async () => {
    const t = io();
    expect(await run(["--help"], t)).toBe(EXIT_OK);
    expect(t.out).toContain("Usage:");
    const v = io();
    expect(await run(["--version"], v)).toBe(EXIT_OK);
    expect(v.out).toMatch(/^\d+\.\d+\.\d+\n$/);
  });

  it("does not echo invalid arguments (they may contain secrets)", async () => {
    const t = io();
    expect(await run(["scan", `--${ghp()}`], t)).toBe(EXIT_ERROR);
    expect(t.err).not.toContain(ghp());
  });

  it("rejects invalid option values and bad rule files", async () => {
    expect(await run(["scan", "--format", "xml"], io())).toBe(EXIT_ERROR);
    expect(await run(["scan", "--min-confidence", "500"], io())).toBe(EXIT_ERROR);
    await put("bad.json", "{ not json");
    expect(await run(["scan", "--rules", "bad.json"], io())).toBe(EXIT_ERROR);
    await put(
      "evil.json",
      JSON.stringify([
        {
          id: "x",
          name: "x",
          category: "custom",
          severity: "low",
          pattern: "(?<=a)b",
          confidence: 50,
        },
      ]),
    );
    const t = io();
    expect(await run(["scan", "--rules", "evil.json"], t)).toBe(EXIT_ERROR);
    expect(t.err).toContain("INVALID_RULE");
  });

  it("lists rules", async () => {
    const t = io();
    expect(await run(["rules"], t)).toBe(EXIT_OK);
    expect(t.out).toContain("private-key-pem");
  });
});
