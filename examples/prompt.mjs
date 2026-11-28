// Redact a prompt before it leaves the machine.
import { SecretShield } from "@appystore/secret-shield";

// Fake credentials, assembled at runtime so this file never contains a real-looking secret.
const fakeStripeKey = ["sk", "live", "EXAMPLE0000000000000000000"].join("_");
const fakeDbPassword = ["Example", "Passw0rd!"].join("-");

const prompt = `
Can you find the bug in this code?

\`\`\`ts
const stripe = new Stripe("${fakeStripeKey}");
const db = connect("postgres://app:${fakeDbPassword}@db.internal:5432/main");
\`\`\`
`;

const shield = new SecretShield();
const { text, summary } = shield.redactPrompt(prompt);

// Stand-in for your LLM client: only the redacted prompt is ever sent.
function sendToLlm(safePrompt) {
  console.log("Sending to the LLM:\n" + safePrompt);
}

if (summary.total > 0) {
  console.warn(`SecretShield masked ${summary.total} secret(s) (${summary.critical} critical).`);
}
sendToLlm(text);
