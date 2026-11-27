import { randomInt } from "node:crypto";

/*
 * Test secrets are generated at runtime and split across string literals so
 * that the repository never contains a literal that looks like a real
 * credential (avoids GitHub push protection and scanner noise).
 */

const ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const B64URL = ALNUM + "-_";

export function randomToken(length: number, alphabet = ALNUM): string {
  let out = "";
  for (let i = 0; i < length; i++) out += alphabet[randomInt(alphabet.length)];
  return out;
}

export const fake = {
  stripeLive: () => ["sk", "live", randomToken(24)].join("_"),
  githubPat: () => "gh" + "p_" + randomToken(36),
  awsAccessKeyId: () => "AK" + "IA" + randomToken(16, BASE32),
  slackBot: () => "xo" + "xb-" + randomToken(12, "0123456789") + "-" + randomToken(24),
  googleApiKey: () => "AI" + "za" + randomToken(35, B64URL.replace("-", "")),
  jwt: () =>
    "ey" +
    "J" +
    randomToken(30, B64URL) +
    ".ey" +
    "J" +
    randomToken(60, B64URL) +
    "." +
    randomToken(43, B64URL),
  pemPrivateKey: () =>
    ["-----BEGIN RSA PRIVATE", " KEY-----"].join("") +
    "\n" +
    Array.from({ length: 6 }, () => randomToken(64, ALNUM + "+/")).join("\n") +
    "\n" +
    ["-----END RSA PRIVATE", " KEY-----"].join(""),
  password: () => "Pw" + randomToken(14) + "!9",
};
