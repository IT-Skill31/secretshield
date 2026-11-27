import dns from "node:dns";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SecretShield } from "../src/index.js";
import { fake } from "./helpers/fakes.js";

/** Spec §9 / §18: zero network calls during a local scan (OWASP A02, API7). */
describe("no network access", () => {
  afterEach(() => vi.restoreAllMocks());

  it("scan() and redact() never touch the network", () => {
    const blocked = () => {
      throw new Error("network access attempted");
    };
    const spies = [
      vi.spyOn(net.Socket.prototype, "connect").mockImplementation(blocked),
      vi.spyOn(dns, "lookup").mockImplementation(blocked),
      vi.spyOn(http, "request").mockImplementation(blocked),
      vi.spyOn(https, "request").mockImplementation(blocked),
      vi.spyOn(globalThis, "fetch").mockImplementation(blocked),
    ];

    const shield = new SecretShield();
    const input = [
      `const a = "${fake.stripeLive()}";`,
      `url = "https://user:${fake.password()}@example.com/path"`,
      `token: ${fake.jwt()}`,
    ].join("\n");
    shield.scan(input);
    shield.redact(input);
    shield.redactPrompt(input);

    for (const spy of spies) expect(spy).not.toHaveBeenCalled();
  });
});
