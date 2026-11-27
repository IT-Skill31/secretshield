import { lstat, open, opendir, realpath } from "node:fs/promises";
import path from "node:path";
import { SecretShieldError } from "../errors.js";
import type { NotScannedEntry, NotScannedReason } from "../types.js";
import { DEFAULT_IGNORE_PATTERNS, IgnoreMatcher } from "./ignore.js";

export const DEFAULT_MAX_FILE_SIZE = 2 * 1024 * 1024;
export const HARD_MAX_FILE_SIZE = 50 * 1024 * 1024;
const BINARY_SNIFF_BYTES = 8000;
const MAX_IGNORE_FILE_SIZE = 64 * 1024;
export const IGNORE_FILE_NAME = ".secretshieldignore";

const BINARY_EXTENSIONS = new Set([
  "png",
  "jpg",
  "jpeg",
  "gif",
  "webp",
  "ico",
  "bmp",
  "tiff",
  "psd",
  "pdf",
  "zip",
  "gz",
  "tgz",
  "bz2",
  "xz",
  "7z",
  "rar",
  "jar",
  "war",
  "exe",
  "dll",
  "so",
  "dylib",
  "bin",
  "class",
  "o",
  "a",
  "wasm",
  "woff",
  "woff2",
  "ttf",
  "otf",
  "eot",
  "mp3",
  "mp4",
  "mov",
  "avi",
  "webm",
  "ogg",
  "wav",
  "flac",
  "sqlite",
  "db",
  "lockb",
  "vsix",
  "node",
  "pyc",
]);

export type ReadOutcome = { ok: true; text: string } | { ok: false; reason: NotScannedReason };

/**
 * Reads a text file defensively: symlinks are not followed, size is checked
 * on the open handle (no TOCTOU between stat and read), binaries are skipped.
 */
export async function readTextFile(filePath: string, maxFileSize: number): Promise<ReadOutcome> {
  const extension = path.extname(filePath).slice(1).toLowerCase();
  if (BINARY_EXTENSIONS.has(extension)) return { ok: false, reason: "binary" };

  let linkStats;
  try {
    linkStats = await lstat(filePath);
  } catch {
    return { ok: false, reason: "unreadable" };
  }
  if (linkStats.isSymbolicLink()) return { ok: false, reason: "symlink" };
  if (!linkStats.isFile()) return { ok: false, reason: "not-a-file" };
  if (linkStats.size > maxFileSize) return { ok: false, reason: "too-large" };

  let handle;
  try {
    handle = await open(filePath, "r");
  } catch {
    return { ok: false, reason: "unreadable" };
  }
  try {
    const stats = await handle.stat();
    if (!stats.isFile()) return { ok: false, reason: "not-a-file" };
    if (stats.size > maxFileSize) return { ok: false, reason: "too-large" };
    const buffer = Buffer.alloc(stats.size);
    let read = 0;
    while (read < stats.size) {
      const { bytesRead } = await handle.read(buffer, read, stats.size - read, read);
      if (bytesRead === 0) break;
      read += bytesRead;
    }
    const content = buffer.subarray(0, read);
    if (content.subarray(0, BINARY_SNIFF_BYTES).includes(0)) return { ok: false, reason: "binary" };
    return { ok: true, text: new TextDecoder("utf-8", { fatal: false }).decode(content) };
  } catch {
    return { ok: false, reason: "unreadable" };
  } finally {
    await handle.close().catch(() => undefined);
  }
}

export interface WalkOptions {
  useIgnoreFile: boolean;
  ignore: readonly string[];
  maxFiles: number;
  maxDepth: number;
  signal?: AbortSignal | undefined;
}

export interface WalkResult {
  root: string;
  files: string[];
  notScanned: NotScannedEntry[];
  truncated: boolean;
}

function toPosix(relative: string): string {
  return relative.split(path.sep).join("/");
}

async function loadIgnoreFile(root: string): Promise<string[]> {
  const outcome = await readTextFile(path.join(root, IGNORE_FILE_NAME), MAX_IGNORE_FILE_SIZE);
  return outcome.ok ? IgnoreMatcher.fromText(outcome.text) : [];
}

/**
 * Lists the files under `root` without following symbolic links (on Windows
 * junctions are reported as links too), so the walk can never escape the
 * root directory.
 */
export async function walkDirectory(rootInput: string, options: WalkOptions): Promise<WalkResult> {
  let root: string;
  try {
    root = await realpath(path.resolve(rootInput));
    if (!(await lstat(root)).isDirectory()) throw new SecretShieldError("INVALID_INPUT");
  } catch {
    throw new SecretShieldError("INVALID_INPUT");
  }

  const patterns = [
    ...DEFAULT_IGNORE_PATTERNS,
    ...(options.useIgnoreFile ? await loadIgnoreFile(root) : []),
    ...options.ignore,
  ];
  const matcher = new IgnoreMatcher(patterns);

  const files: string[] = [];
  const notScanned: NotScannedEntry[] = [];
  let truncated = false;
  const stack: Array<{ dir: string; depth: number }> = [{ dir: root, depth: 0 }];

  while (stack.length > 0) {
    if (options.signal?.aborted) throw new SecretShieldError("ABORTED");
    const { dir, depth } = stack.pop() as { dir: string; depth: number };
    let handle;
    try {
      handle = await opendir(dir);
    } catch {
      notScanned.push({ file: toPosix(path.relative(root, dir)) || ".", reason: "unreadable" });
      continue;
    }
    const entries = [];
    for await (const entry of handle) entries.push(entry);
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

    for (const entry of entries) {
      const absolute = path.join(dir, entry.name);
      const relative = toPosix(path.relative(root, absolute));
      const isDirectory = entry.isDirectory();

      if (entry.isSymbolicLink()) {
        notScanned.push({ file: relative, reason: "symlink" });
        continue;
      }
      if (matcher.ignores(relative, isDirectory)) {
        notScanned.push({ file: isDirectory ? `${relative}/` : relative, reason: "ignored" });
        continue;
      }
      if (isDirectory) {
        if (depth + 1 > options.maxDepth) {
          notScanned.push({ file: `${relative}/`, reason: "limit-reached" });
        } else {
          stack.push({ dir: absolute, depth: depth + 1 });
        }
        continue;
      }
      if (!entry.isFile()) {
        notScanned.push({ file: relative, reason: "not-a-file" });
        continue;
      }
      if (files.length >= options.maxFiles) {
        truncated = true;
        break;
      }
      files.push(relative);
    }
    if (truncated) {
      // Report the unvisited remainder coarsely instead of enumerating it.
      notScanned.push({
        file: `${toPosix(path.relative(root, dir)) || "."}/`,
        reason: "limit-reached",
      });
      for (const pending of stack) {
        notScanned.push({
          file: `${toPosix(path.relative(root, pending.dir))}/`,
          reason: "limit-reached",
        });
      }
      break;
    }
  }

  files.sort();
  return { root, files, notScanned, truncated };
}
