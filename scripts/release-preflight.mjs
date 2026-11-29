#!/usr/bin/env node
// Release preflight: catches every known publishing blocker BEFORE anything is
// published, and tells the release workflow which targets are already done so
// a re-run never fails on "version already exists".
//
// Usage:  node scripts/release-preflight.mjs v1.2.3
// In GitHub Actions the decisions are also written to $GITHUB_OUTPUT.
//
// Security: read-only HTTPS GET/POST to two fixed hosts (allowlist, OWASP API7),
// response shapes are validated (API10), no token is used or printed.
import { appendFileSync, readFileSync } from "node:fs";
import process from "node:process";

const ALLOWED_HOSTS = new Set(["registry.npmjs.org", "marketplace.visualstudio.com"]);
const TIMEOUT_MS = 20_000;
const NPM_PACKAGES = ["packages/core", "packages/cli"];
const VSCODE_PACKAGE = "packages/vscode";

const errors = [];
const outputs = {};

function readJson(path) {
  return JSON.parse(readFileSync(path, "utf8"));
}

async function request(url, init = {}) {
  const parsed = new URL(url);
  if (parsed.protocol !== "https:" || !ALLOWED_HOSTS.has(parsed.hostname)) {
    throw new Error(`Refusing to contact ${parsed.hostname}`);
  }
  const response = await fetch(parsed, {
    ...init,
    redirect: "error",
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  return response;
}

/** Versions already public on npm, or an empty set if the package does not exist yet. */
async function npmPublishedVersions(name) {
  const response = await request(`https://registry.npmjs.org/${name.replace("/", "%2F")}`, {
    headers: { Accept: "application/vnd.npm.install-v1+json" },
  });
  if (response.status === 404) return new Set();
  if (!response.ok) throw new Error(`npm registry answered HTTP ${response.status} for ${name}`);
  const body = await response.json();
  if (typeof body !== "object" || body === null || typeof body.versions !== "object") {
    throw new Error(`Unexpected npm registry response for ${name}`);
  }
  return new Set(Object.keys(body.versions));
}

/**
 * Searches the Marketplace. Punctuation is removed from the search text (the
 * gallery answers HTTP 400 to some characters such as ":"); callers compare
 * the returned display names exactly.
 */
async function marketplaceSearch(rawText) {
  const text = rawText
    .replace(/[^\p{L}\p{N} ]+/gu, " ")
    .replace(/\s+/g, " ")
    .trim();
  const response = await request(
    "https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json;api-version=7.2-preview.1",
      },
      body: JSON.stringify({
        filters: [
          {
            criteria: [
              { filterType: 10, value: text },
              { filterType: 8, value: "Microsoft.VisualStudio.Code" },
            ],
            pageSize: 100,
          },
        ],
        flags: 0x1, // include versions
      }),
    },
  );
  if (!response.ok) throw new Error(`Marketplace answered HTTP ${response.status}`);
  const body = await response.json();
  const extensions = body?.results?.[0]?.extensions;
  if (!Array.isArray(extensions)) throw new Error("Unexpected Marketplace response");
  return extensions.map((e) => ({
    id: `${String(e?.publisher?.publisherName)}.${String(e?.extensionName)}`.toLowerCase(),
    displayName: String(e?.displayName ?? "").trim(),
    versions: Array.isArray(e?.versions) ? e.versions.map((v) => String(v?.version)) : [],
  }));
}

function check(condition, message) {
  if (!condition) errors.push(message);
}

async function main() {
  const tag = process.argv[2] ?? process.env.GITHUB_REF_NAME ?? "";
  check(/^v\d+\.\d+\.\d+$/.test(tag), `The tag "${tag}" must look like v1.2.3.`);
  const version = tag.replace(/^v/, "");

  // 1. Tag, versions and repository metadata (provenance requires an exact match).
  const expectedRepo = process.env.GITHUB_REPOSITORY;
  for (const dir of [...NPM_PACKAGES, VSCODE_PACKAGE]) {
    const pkg = readJson(`${dir}/package.json`);
    check(pkg.version === version, `${dir} is ${pkg.version} but the tag is ${tag}.`);
    if (expectedRepo) {
      check(
        pkg.repository?.url === `git+https://github.com/${expectedRepo}.git`,
        `${dir} repository.url does not match ${expectedRepo}.`,
      );
    }
  }

  // 2. npm: skip packages whose version is already public.
  for (const dir of NPM_PACKAGES) {
    const { name } = readJson(`${dir}/package.json`);
    const published = await npmPublishedVersions(name);
    const key = `npm_skip_${dir.split("/")[1]}`;
    outputs[key] = String(published.has(version));
    console.log(
      published.has(version)
        ? `npm      ${name}@${version} is already public: will be skipped.`
        : `npm      ${name}@${version} is not public yet: will be staged.`,
    );
  }

  // 3. VS Code Marketplace: display name must be free, skip if version exists.
  const ext = readJson(`${VSCODE_PACKAGE}/package.json`);
  const ownId = `${ext.publisher}.${ext.name}`.toLowerCase();
  const matches = await marketplaceSearch(ext.displayName);
  const sameName = matches.filter(
    (e) => e.displayName.toLowerCase() === ext.displayName.toLowerCase(),
  );
  const takenBy = sameName.filter((e) => e.id !== ownId);
  check(
    takenBy.length === 0,
    `Marketplace display name "${ext.displayName}" is already used by ${takenBy.map((e) => e.id).join(", ")}. Change "displayName" in ${VSCODE_PACKAGE}/package.json.`,
  );
  const own = (await marketplaceSearch(ext.name)).find((e) => e.id === ownId);
  const vscodeDone = own?.versions.includes(version) ?? false;
  outputs.vscode_skip = String(vscodeDone);
  console.log(
    vscodeDone
      ? `vscode   ${ownId}@${version} is already on the Marketplace: will be skipped.`
      : `vscode   ${ownId}@${version} will be published ("${ext.displayName}").`,
  );

  if (process.env.GITHUB_OUTPUT) {
    appendFileSync(
      process.env.GITHUB_OUTPUT,
      Object.entries(outputs)
        .map(([k, v]) => `${k}=${v}\n`)
        .join(""),
    );
  }

  if (errors.length > 0) {
    for (const message of errors) console.error(`ERROR    ${message}`);
    console.error(
      `\nPreflight failed: nothing was published. Fix the ${errors.length} issue(s) above.`,
    );
    process.exitCode = 1;
    return;
  }
  console.log("\nPreflight passed.");
}

main().catch((error) => {
  // Generic message only: never dump response bodies (OWASP A10).
  console.error(
    `Preflight could not complete: ${error instanceof Error ? error.message : "unknown error"}`,
  );
  process.exitCode = 1;
});
