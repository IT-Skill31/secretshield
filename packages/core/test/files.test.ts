import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { SecretShield } from "../src/index.js";
import { fake } from "./helpers/fakes.js";

let root: string;
const shield = new SecretShield();

async function put(relative: string, content: string | Buffer): Promise<string> {
  const absolute = path.join(root, ...relative.split("/"));
  await mkdir(path.dirname(absolute), { recursive: true });
  await writeFile(absolute, content);
  return absolute;
}

beforeEach(async () => {
  root = await mkdtemp(path.join(tmpdir(), "secretshield-test-"));
});

afterEach(async () => {
  await rm(root, { recursive: true, force: true });
});

describe("scanFile / redactFile", () => {
  it("scans a file using its language and never modifies it", async () => {
    const pwd = fake.password();
    const original = `{ "password": "${pwd}" }`;
    const file = await put("config.json", original);
    const result = await shield.redactFile(file);
    expect(result.status).toBe("scanned");
    expect(result.text).toBe('{ "password": "********" }');
    expect(await readFile(file, "utf8")).toBe(original);
    const scan = await shield.scanFile(file);
    expect(scan).not.toHaveProperty("text");
    expect(scan.summary.total).toBe(1);
  });

  it.each([
    ["binary content", "data.dat", Buffer.from([0x50, 0x00, 0x01, 0x02])],
    ["binary extension", "image.png", "not really a png"],
  ])("reports %s as not scanned", async (_label, name, content) => {
    const file = await put(name, content);
    const result = await shield.scanFile(file);
    expect(result).toMatchObject({ status: "not-scanned", reason: "binary" });
  });

  it("reports oversized and missing files as not scanned", async () => {
    const file = await put("big.txt", "x".repeat(2000));
    expect(await shield.scanFile(file, { maxFileSize: 1000 })).toMatchObject({
      status: "not-scanned",
      reason: "too-large",
    });
    expect(await shield.scanFile(path.join(root, "missing.txt"))).toMatchObject({
      status: "not-scanned",
      reason: "unreadable",
    });
  });

  it("reports a directory passed as a file as not-a-file", async () => {
    await mkdir(path.join(root, "folder"));
    expect(await shield.scanFile(path.join(root, "folder"))).toMatchObject({
      status: "not-scanned",
      reason: "not-a-file",
    });
  });

  it("never reads through a file symlink", async () => {
    const outside = await mkdtemp(path.join(tmpdir(), "secretshield-outside-"));
    try {
      const target = path.join(outside, "secret.txt");
      await writeFile(target, `token ${fake.githubPat()}`);
      try {
        await symlink(target, path.join(root, "link.txt"), "file");
      } catch {
        return; // file symlinks need extra privileges on some Windows machines
      }
      expect(await shield.scanFile(path.join(root, "link.txt"))).toMatchObject({
        status: "not-scanned",
        reason: "symlink",
        findings: [],
      });
    } finally {
      await rm(outside, { recursive: true, force: true });
    }
  });
});

describe("scanDirectory", () => {
  it("finds secrets, honours default and custom exclusions, and lists them as not scanned", async () => {
    const [a, b, c] = [fake.password(), fake.githubPat(), fake.stripeLive()];
    await put(".env", `DB_PASSWORD=${a}\n`);
    await put("src/app.ts", `export const token = "${b}";\n`);
    await put("node_modules/lib/index.js", `const key = "${c}";`);
    await put("fixtures/sample.txt", `key ${c}`);
    await put("README.md", "Nothing to see here.\n");
    await put(".secretshieldignore", "# local exclusions\nfixtures/\n");

    const result = await shield.scanDirectory(root);
    expect(result.files.map((f) => f.file)).toEqual([".env", "src/app.ts"]);
    expect(result.summary.total).toBe(2);
    expect(result.scannedFiles).toBe(4); // .env, .secretshieldignore, README.md, src/app.ts
    expect(result.notScanned).toEqual(
      expect.arrayContaining([
        { file: "node_modules/", reason: "ignored" },
        { file: "fixtures/", reason: "ignored" },
      ]),
    );
    expect(JSON.stringify(result)).not.toContain(a);
    expect(JSON.stringify(result)).not.toContain(b);
  });

  it("ignores the repository ignore file in untrusted mode", async () => {
    const c = fake.stripeLive();
    await put("fixtures/sample.txt", `key ${c}`);
    await put(".secretshieldignore", "fixtures/\n");
    const result = await shield.scanDirectory(root, { useIgnoreFile: false });
    expect(result.files.map((f) => f.file)).toEqual(["fixtures/sample.txt"]);
  });

  it("supports negation to re-include a default exclusion", async () => {
    await put("dist/config.js", `const password = "${fake.password()}";`);
    await put(".secretshieldignore", "!dist/\n");
    const result = await shield.scanDirectory(root);
    expect(result.files.map((f) => f.file)).toEqual(["dist/config.js"]);
  });

  it("does not follow symbolic links", async () => {
    const outside = await mkdtemp(path.join(tmpdir(), "secretshield-outside-"));
    try {
      await writeFile(path.join(outside, "secret.txt"), `token ${fake.githubPat()}`);
      try {
        await symlink(outside, path.join(root, "link"), "junction");
      } catch {
        return; // symlinks not permitted on this machine
      }
      const result = await shield.scanDirectory(root);
      expect(result.files).toHaveLength(0);
      expect(result.notScanned).toContainEqual({ file: "link", reason: "symlink" });
    } finally {
      await rm(outside, { recursive: true, force: true });
    }
  });

  it("stops at maxFiles and reports truncation", async () => {
    for (let i = 0; i < 5; i++) await put(`f${i}.txt`, "hello");
    const result = await shield.scanDirectory(root, { maxFiles: 2 });
    expect(result.truncated).toBe(true);
    expect(result.scannedFiles).toBe(2);
    expect(result.notScanned.some((e) => e.reason === "limit-reached")).toBe(true);
  });

  it("can be cancelled", async () => {
    await put("a.txt", "hello");
    const controller = new AbortController();
    controller.abort();
    await expect(shield.scanDirectory(root, { signal: controller.signal })).rejects.toMatchObject({
      code: "ABORTED",
    });
  });

  it("rejects a root that is not a directory", async () => {
    const file = await put("a.txt", "x");
    await expect(shield.scanDirectory(file)).rejects.toMatchObject({ code: "INVALID_INPUT" });
  });

  it("is not slowed down by hostile ignore patterns", async () => {
    await put(".secretshieldignore", Array(500).fill("**/*a*a*a*a*a*a*a*a*a*b").join("\n"));
    await put(`${"a".repeat(100)}.txt`, "x");
    const started = performance.now();
    await shield.scanDirectory(root);
    expect(performance.now() - started).toBeLessThan(3000);
  });
});
