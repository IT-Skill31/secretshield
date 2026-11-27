// Sanitise objects before logging them or attaching them to an error report.
import { SecretShield } from "@nodesolve/secret-shield";

const shield = new SecretShield({ masking: { strategy: "token" } });

const config = {
  service: "billing",
  apiKey: ["sk", "live", "EXAMPLE0000000000000000000"].join("_"),
  database: { user: "app", password: ["Example", "Passw0rd!"].join("-") },
  headers: { Authorization: "Bearer " + "EXAMPLEtoken".repeat(3) },
};

const { value, findings } = shield.redactObject(config);
console.log(JSON.stringify(value, null, 2));
console.log(findings.map((f) => `${f.path}: ${f.category}`).join("\n"));
// The original object is untouched.
