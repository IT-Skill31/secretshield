import * as assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import path from "node:path";
import * as vscode from "vscode";

const EXTENSION_ID = "appystore.secretshield-vscode";
// Built at runtime so the repository never contains a credential-like literal.
const SECRET = ["gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"].join("");
const PASSWORD = ["Pw", "9xQz7LmN4kT2!"].join("");

async function openDocument(content: string, language: string): Promise<vscode.TextEditor> {
  const document = await vscode.workspace.openTextDocument({ content, language });
  return vscode.window.showTextDocument(document);
}

suite("SecretShield extension", () => {
  suiteSetup(async () => {
    const extension = vscode.extensions.getExtension(EXTENSION_ID);
    assert.ok(extension, "extension is installed");
    await extension.activate();
    // Integration tests cannot click modal dialogs: disable the preview step.
    await vscode.workspace
      .getConfiguration("secretShield")
      .update("showPreview", false, vscode.ConfigurationTarget.Global);
  });

  teardown(async () => {
    await vscode.commands.executeCommand("workbench.action.closeAllEditors");
    await vscode.commands.executeCommand("secretShield.clearDiagnostics");
  });

  test("registers every command from the specification", async () => {
    const commands = await vscode.commands.getCommands(true);
    for (const id of [
      "secretShield.scanFile",
      "secretShield.scanWorkspace",
      "secretShield.secureCopy",
      "secretShield.redactSelection",
      "secretShield.previewRedaction",
      "secretShield.showReport",
      "secretShield.manageRules",
      "secretShield.securePrompt",
    ]) {
      assert.ok(commands.includes(id), `${id} is registered`);
    }
  });

  test("Secure Copy places only redacted text on the clipboard", async () => {
    await openDocument(
      `const API_KEY = "${SECRET}";\nconst password = "${PASSWORD}";\n`,
      "typescript",
    );
    await vscode.env.clipboard.writeText("");
    await vscode.commands.executeCommand("secretShield.secureCopy");
    const clipboard = await vscode.env.clipboard.readText();
    assert.equal(clipboard, 'const API_KEY = "ghp_********";\nconst password = "********";\n');
  });

  test("Secure Prompt redacts the clipboard", async () => {
    await vscode.env.clipboard.writeText(`Why does this fail?\nAuthorization: Bearer ${SECRET}`);
    await vscode.commands.executeCommand("secretShield.securePrompt");
    const clipboard = await vscode.env.clipboard.readText();
    assert.ok(!clipboard.includes(SECRET));
    assert.ok(clipboard.startsWith("Why does this fail?"));
  });

  test("Scan File publishes diagnostics that never reveal values", async () => {
    const editor = await openDocument(`const token = "${SECRET}";\n`, "javascript");
    await vscode.commands.executeCommand("secretShield.scanFile");
    const diagnostics = vscode.languages.getDiagnostics(editor.document.uri);
    assert.equal(diagnostics.length, 1);
    const [diagnostic] = diagnostics;
    assert.equal(diagnostic?.source, "SecretShield");
    assert.equal(diagnostic?.range.start.character, 15);
    assert.ok(!diagnostic?.message.includes(SECRET));
    assert.ok(!diagnostic?.message.includes("ghp_"));
  });

  test("Redact Selection replaces only the selected secret", async () => {
    const editor = await openDocument(`a = 1\npassword = "${PASSWORD}"\nb = 2\n`, "python");
    editor.selection = new vscode.Selection(1, 0, 1, editor.document.lineAt(1).text.length);
    await vscode.commands.executeCommand("secretShield.redactSelection");
    assert.equal(editor.document.getText(), 'a = 1\npassword = "********"\nb = 2\n');
  });

  test("Scan Workspace reports files from disk", async () => {
    const folder = vscode.workspace.workspaceFolders?.[0];
    assert.ok(folder, "a workspace folder is open");
    const file = path.join(folder.uri.fsPath, "config.env");
    writeFileSync(file, `DB_PASSWORD=${PASSWORD}\n`);
    await vscode.commands.executeCommand("secretShield.scanWorkspace");
    // The command resolves after the worker finishes; diagnostics are set synchronously after that.
    const diagnostics = vscode.languages.getDiagnostics(vscode.Uri.file(file));
    assert.equal(diagnostics.length, 1);
    assert.ok(!diagnostics[0]?.message.includes(PASSWORD));
  });
});
