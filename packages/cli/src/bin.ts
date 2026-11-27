#!/usr/bin/env node
import { run } from "./index.js";

async function readStdin(maxLength: number): Promise<string> {
  const chunks: string[] = [];
  let length = 0;
  process.stdin.setEncoding("utf8");
  for await (const chunk of process.stdin) {
    length += (chunk as string).length;
    if (length > maxLength) throw new Error("stdin too large");
    chunks.push(chunk as string);
  }
  return chunks.join("");
}

const code = await run(process.argv.slice(2), {
  stdout: (text) => process.stdout.write(text),
  stderr: (text) => process.stderr.write(text),
  readStdin,
  cwd: process.cwd(),
});
process.exitCode = code;
