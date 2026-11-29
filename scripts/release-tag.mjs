#!/usr/bin/env node
// Creates and pushes a release tag ONLY when it is safe to do so. Release tags
// are immutable (ruleset), so a tag pushed on the wrong commit burns a version.
//
// Usage:  pnpm run release v1.2.3
//
// Refuses unless: the tag looks like v1.2.3, the current branch is main, the
// working tree is clean, local main equals origin/main, the tag does not exist
// yet, and the release preflight passes (versions match the tag, names free).
//
// Security: git is run with execFileSync and an argument array (no shell, so
// the tag can never be interpreted as a command — OWASP A05).
import { execFileSync } from "node:child_process";
import process from "node:process";

function git(...args) {
  return execFileSync("git", args, { encoding: "utf8" }).trim();
}

function fail(message) {
  console.error(`ERROR    ${message}\nNo tag was created.`);
  process.exit(1);
}

const tag = process.argv[2] ?? "";
if (!/^v\d+\.\d+\.\d+$/.test(tag)) fail(`Usage: pnpm run release v1.2.3 (got "${tag}").`);

if (git("branch", "--show-current") !== "main") {
  fail("Switch to main first: git switch main && git pull");
}
if (git("status", "--porcelain") !== "") fail("The working tree has uncommitted changes.");

git("fetch", "--quiet", "--tags", "origin", "main");
if (git("rev-parse", "HEAD") !== git("rev-parse", "origin/main")) {
  fail("Local main differs from origin/main. Run: git pull (and merge your PR first).");
}
if (git("tag", "--list", tag) !== "") fail(`The tag ${tag} already exists (tags are immutable).`);

try {
  execFileSync(process.execPath, ["scripts/release-preflight.mjs", tag], { stdio: "inherit" });
} catch {
  fail("The preflight failed (see above). Did the version bump PR get merged?");
}

git("tag", "-a", tag, "-m", tag);
execFileSync("git", ["push", "origin", tag], { stdio: "inherit" });
console.log(
  `\nPushed ${tag}. Approve the deployment in GitHub Actions, then the staged npm packages.`,
);
