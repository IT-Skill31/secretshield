// Register, test, disable and remove a custom rule (spec §6.4).
import { readFile } from "node:fs/promises";
import { SecretShield } from "@appystore/secret-shield";

const shield = new SecretShield();
const rules = JSON.parse(await readFile(new URL("./custom-rules.json", import.meta.url), "utf8"));

const sample = "client = Internal(" + "INTERNAL_" + "EXAMPLE0000000000000000" + ")";
for (const rule of rules) {
  console.log(`${rule.id}: ${shield.testRule(rule, sample).summary.total} match(es) in the sample`);
  shield.registerRule(rule);
}

console.log(shield.redact(sample).text);
shield.setRuleEnabled("internal-client-secret", false);
console.log(shield.redact(sample).text);
shield.removeRule("internal-client-secret");
