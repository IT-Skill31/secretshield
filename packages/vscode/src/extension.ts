import * as vscode from "vscode";
import { SecretShieldController } from "./controller.js";

/**
 * SecretShield for VS Code.
 *
 * Privacy: everything runs locally inside the extension host (and a worker
 * thread for workspace scans). No network access, no telemetry, no logging of
 * analysed content. The clipboard is only accessed by explicit commands.
 */
export function activate(context: vscode.ExtensionContext): void {
  context.subscriptions.push(new SecretShieldController(context));
}

export function deactivate(): void {
  // Disposables registered in activate() are released by VS Code.
}
