import path from "node:path";
import { Worker } from "node:worker_threads";
import {
  SECRET_CATEGORIES,
  SEVERITIES,
  SecretShield,
  SecretShieldError,
  type CustomRuleDefinition,
  type DirectoryScanResult,
  type FileScanResult,
  type RedactResult,
  type ReportInput,
  type SecretCategory,
  type SecretFinding,
  type Severity,
} from "@nodesolve/secret-shield";
import * as vscode from "vscode";
import {
  createOffsetMapper,
  diagnosticMessage,
  languageFromId,
  normalizeSettings,
  summaryText,
  type ExtensionSettings,
} from "./pure.js";
import { PreviewProvider } from "./preview.js";

const SCANNABLE_SCHEMES = new Set(["file", "untitled", "vscode-notebook-cell", "vscode-remote"]);
const CHANGE_DEBOUNCE_MS = 600;

const DIAGNOSTIC_SEVERITY: Record<Severity, vscode.DiagnosticSeverity> = {
  critical: vscode.DiagnosticSeverity.Warning,
  high: vscode.DiagnosticSeverity.Warning,
  medium: vscode.DiagnosticSeverity.Information,
  low: vscode.DiagnosticSeverity.Hint,
};

function errorCode(error: unknown): string {
  return error instanceof SecretShieldError ? error.code : "INTERNAL_ERROR";
}

export class SecretShieldController implements vscode.Disposable {
  private shield!: SecretShield;
  private settings!: ExtensionSettings;
  private readonly diagnostics = vscode.languages.createDiagnosticCollection("secretShield");
  private readonly preview = new PreviewProvider();
  private readonly disposables: vscode.Disposable[] = [];
  private readonly pending = new Map<string, ReturnType<typeof setTimeout>>();
  private lastReport: ReportInput | undefined;

  constructor(private readonly context: vscode.ExtensionContext) {
    this.reload();
    this.disposables.push(
      this.diagnostics,
      this.preview,
      vscode.workspace.registerTextDocumentContentProvider(PreviewProvider.scheme, this.preview),
      vscode.workspace.onDidSaveTextDocument((doc) => {
        if (this.settings.scanOnSave) this.scanDocument(doc);
      }),
      vscode.workspace.onDidOpenTextDocument((doc) => {
        if (this.settings.scanOnOpen) this.scanDocument(doc);
      }),
      vscode.workspace.onDidCloseTextDocument((doc) => {
        this.diagnostics.delete(doc.uri);
        this.preview.forget(doc.uri);
      }),
      vscode.workspace.onDidChangeTextDocument((event) => this.onChange(event.document)),
      vscode.workspace.onDidChangeConfiguration((event) => {
        if (event.affectsConfiguration("secretShield")) this.reload();
      }),
      vscode.workspace.onDidGrantWorkspaceTrust(() => this.reload()),
    );
    this.registerCommands();
    if (this.settings.scanOnOpen)
      vscode.workspace.textDocuments.forEach((doc) => this.scanDocument(doc));
  }

  dispose(): void {
    for (const timer of this.pending.values()) clearTimeout(timer);
    this.pending.clear();
    for (const disposable of this.disposables) disposable.dispose();
  }

  // ---------------------------------------------------------------------------
  // Configuration
  // ---------------------------------------------------------------------------

  private reload(): void {
    const config = vscode.workspace.getConfiguration("secretShield");
    const probe = new SecretShield();
    const settings = normalizeSettings(
      <T>(key: string, fallback: T) => config.get<T>(key, fallback),
      vscode.workspace.isTrusted,
      (rule) => {
        try {
          probe.registerRule(rule);
          return true;
        } catch {
          return false;
        }
      },
    );
    try {
      this.shield = new SecretShield(settings.engine);
    } catch {
      this.shield = new SecretShield();
    }
    this.settings = settings;
    if (!settings.enabled) this.diagnostics.clear();
    if (settings.invalidRuleCount > 0) {
      void vscode.window.showWarningMessage(
        vscode.l10n.t(
          "SecretShield ignored {0} invalid custom rule(s). Check the id, category, severity, confidence and RE2 pattern.",
          settings.invalidRuleCount,
        ),
      );
    }
  }

  // ---------------------------------------------------------------------------
  // Commands
  // ---------------------------------------------------------------------------

  private registerCommands(): void {
    const commands: Record<string, () => Promise<void> | void> = {
      "secretShield.scanFile": () => this.scanActiveFile(),
      "secretShield.scanSelection": () => this.scanSelection(),
      "secretShield.scanWorkspace": () => this.scanWorkspace(),
      "secretShield.secureCopy": () => this.secureCopy(),
      "secretShield.securePrompt": () => this.securePrompt(),
      "secretShield.redactSelection": () => this.redactSelection(),
      "secretShield.previewRedaction": () => this.previewRedaction(),
      "secretShield.showReport": () => this.showReport(),
      "secretShield.manageRules": () => this.manageRules(),
      "secretShield.clearDiagnostics": () => this.diagnostics.clear(),
    };
    for (const [id, handler] of Object.entries(commands)) {
      this.disposables.push(vscode.commands.registerCommand(id, () => this.safely(handler)));
    }
  }

  /** Runs a command; failures show a generic message and never include content. */
  private async safely(handler: () => Promise<void> | void): Promise<void> {
    try {
      await handler();
    } catch (error) {
      void vscode.window.showErrorMessage(
        vscode.l10n.t(
          "SecretShield could not complete the operation ({0}). Nothing was copied or changed.",
          errorCode(error),
        ),
      );
    }
  }

  private activeEditor(): vscode.TextEditor | undefined {
    const editor = vscode.window.activeTextEditor;
    if (!editor) {
      void vscode.window.showInformationMessage(
        vscode.l10n.t("Open a file or select some code first."),
      );
    }
    return editor;
  }

  private redactFor(document: vscode.TextDocument, text: string): RedactResult {
    return this.shield.redact(text, { language: languageFromId(document.languageId) });
  }

  /** Selection if any, otherwise the whole document. */
  private target(editor: vscode.TextEditor): { text: string; range: vscode.Range } {
    const selection = editor.selection;
    if (!selection.isEmpty) return { text: editor.document.getText(selection), range: selection };
    const document = editor.document;
    const range = new vscode.Range(
      document.positionAt(0),
      document.positionAt(document.getText().length),
    );
    return { text: document.getText(), range };
  }

  private scanActiveFile(): void {
    const editor = this.activeEditor();
    if (!editor) return;
    const result = this.scanDocument(editor.document, true);
    if (result)
      void vscode.window.showInformationMessage(`SecretShield: ${summaryText(result.summary)}`);
  }

  private scanSelection(): void {
    const editor = this.activeEditor();
    if (!editor) return;
    const { text, range } = this.target(editor);
    const result = this.shield.scan(text, { language: languageFromId(editor.document.languageId) });
    const base = editor.document.offsetAt(range.start);
    const toOffset = createOffsetMapper(text);
    this.diagnostics.set(
      editor.document.uri,
      result.findings.map((f) => this.toDiagnostic(editor.document, f, base, toOffset)),
    );
    void vscode.window.showInformationMessage(`SecretShield: ${summaryText(result.summary)}`);
  }

  /** Spec §7.3: select → analyse locally → preview → confirm → only redacted text reaches the clipboard. */
  private async secureCopy(): Promise<void> {
    const editor = this.activeEditor();
    if (!editor) return;
    const { text } = this.target(editor);
    const result = this.redactFor(editor.document, text);
    if (!(await this.confirm(result, editor.document, "copy"))) return;
    await vscode.env.clipboard.writeText(result.text);
    void vscode.window.showInformationMessage(
      vscode.l10n.t("Redacted text copied to the clipboard. {0}", summaryText(result.summary)),
    );
  }

  /** Redacts the clipboard content (explicit user action only). */
  private async securePrompt(): Promise<void> {
    const clipboard = await vscode.env.clipboard.readText();
    if (clipboard.length === 0) {
      void vscode.window.showInformationMessage(vscode.l10n.t("The clipboard is empty."));
      return;
    }
    const result = this.shield.redactPrompt(clipboard);
    if (result.findings.length === 0) {
      void vscode.window.showInformationMessage(
        vscode.l10n.t("No secrets detected in the clipboard."),
      );
      return;
    }
    if (!(await this.confirm(result, undefined, "replace-clipboard"))) return;
    await vscode.env.clipboard.writeText(result.text);
    void vscode.window.showInformationMessage(
      vscode.l10n.t(
        "The clipboard now contains the redacted prompt. {0}",
        summaryText(result.summary),
      ),
    );
  }

  private async redactSelection(): Promise<void> {
    const editor = this.activeEditor();
    if (!editor) return;
    const selections = editor.selections.filter((s) => !s.isEmpty);
    if (selections.length === 0) {
      void vscode.window.showInformationMessage(vscode.l10n.t("Select the code to redact first."));
      return;
    }
    const results = selections.map((s) => ({
      selection: s,
      result: this.redactFor(editor.document, editor.document.getText(s)),
    }));
    const total = results.reduce((n, r) => n + r.result.findings.length, 0);
    if (total === 0) {
      void vscode.window.showInformationMessage(
        vscode.l10n.t("No secrets detected in the selection."),
      );
      return;
    }
    const combined: RedactResult = {
      text: results.map((r) => r.result.text).join("\n\n"),
      findings: results.flatMap((r) => r.result.findings),
      summary: results.reduce(
        (acc, r) => ({
          total: acc.total + r.result.summary.total,
          critical: acc.critical + r.result.summary.critical,
          high: acc.high + r.result.summary.high,
          medium: acc.medium + r.result.summary.medium,
          low: acc.low + r.result.summary.low,
        }),
        { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
      ),
    };
    if (!(await this.confirm(combined, editor.document, "replace"))) return;
    const applied = await editor.edit((builder) => {
      for (const { selection, result } of results) builder.replace(selection, result.text);
    });
    if (!applied) throw new SecretShieldError("INTERNAL_ERROR");
  }

  private async previewRedaction(): Promise<void> {
    const editor = this.activeEditor();
    if (!editor) return;
    const result = this.redactFor(editor.document, this.target(editor).text);
    await this.preview.show(result.text, editor.document);
    void vscode.window.showInformationMessage(`SecretShield: ${summaryText(result.summary)}`);
  }

  /**
   * Shows the redacted text (never the original) and asks for confirmation.
   * Returns true when the user confirms.
   */
  private async confirm(
    result: RedactResult,
    document: vscode.TextDocument | undefined,
    action: "copy" | "replace" | "replace-clipboard",
  ): Promise<boolean> {
    if (!this.settings.showPreview) return true;
    await this.preview.show(result.text, document);
    const button =
      action === "copy"
        ? vscode.l10n.t("Copy Redacted Text")
        : action === "replace"
          ? vscode.l10n.t("Replace Selection")
          : vscode.l10n.t("Replace Clipboard");
    const choice = await vscode.window.showInformationMessage(
      vscode.l10n.t("SecretShield: {0}", summaryText(result.summary)),
      {
        modal: true,
        detail: vscode.l10n.t(
          "Review the redacted preview. Detection is heuristic: check that nothing sensitive remains before sharing.",
        ),
      },
      button,
    );
    return choice === button;
  }

  // ---------------------------------------------------------------------------
  // Workspace scan (worker thread)
  // ---------------------------------------------------------------------------

  private async scanWorkspace(): Promise<void> {
    const folders = (vscode.workspace.workspaceFolders ?? []).filter(
      (f) => f.uri.scheme === "file",
    );
    if (folders.length === 0) {
      void vscode.window.showInformationMessage(
        vscode.l10n.t("Open a folder on disk to scan the workspace."),
      );
      return;
    }
    const combined: FileScanResult[] = [];
    let scannedFiles = 0;
    let findings = 0;

    const completed = await vscode.window.withProgress(
      {
        location: vscode.ProgressLocation.Notification,
        title: vscode.l10n.t("SecretShield: scanning workspace"),
        cancellable: true,
      },
      async (progress, token) => {
        for (const folder of folders) {
          if (token.isCancellationRequested) return false;
          const result = await this.runWorker(folder.uri.fsPath, token, (scanned) =>
            progress.report({
              message: vscode.l10n.t("{0} file(s) scanned in {1}", scanned, folder.name),
            }),
          );
          if (!result) return false;
          scannedFiles += result.scannedFiles;
          const prefix = folders.length > 1 ? `${folder.name}/` : "";
          for (const file of result.files) {
            findings += file.findings.length;
            const uri = vscode.Uri.joinPath(folder.uri, ...file.file.split("/"));
            this.diagnostics.set(
              uri,
              file.findings.map((f) => this.toDiagnosticAt(f)),
            );
            combined.push({ ...file, file: prefix + file.file });
          }
          for (const entry of result.notScanned) {
            combined.push({
              file: prefix + entry.file,
              status: "not-scanned",
              reason: entry.reason,
              findings: [],
              summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
            });
          }
        }
        return true;
      },
    );

    if (!completed) {
      void vscode.window.showWarningMessage(
        vscode.l10n.t("Workspace scan cancelled. Results may be incomplete."),
      );
      return;
    }
    this.lastReport = combined;
    const notScanned = combined.filter((r) => r.status === "not-scanned").length;
    const action = vscode.l10n.t("Show Report");
    // Not awaited: a notification stays open until dismissed.
    void vscode.window
      .showInformationMessage(
        vscode.l10n.t(
          "SecretShield scanned {0} file(s): {1} possible secret(s). {2} path(s) were not scanned.",
          scannedFiles,
          findings,
          notScanned,
        ),
        action,
      )
      .then((choice) => (choice === action ? this.safely(() => this.showReport()) : undefined));
  }

  private runWorker(
    root: string,
    token: vscode.CancellationToken,
    onProgress: (scanned: number) => void,
  ): Promise<DirectoryScanResult | undefined> {
    return new Promise((resolve, reject) => {
      const worker = new Worker(path.join(this.context.extensionPath, "dist", "scanWorker.js"), {
        workerData: {
          root,
          engine: this.settings.engine,
          scan: {
            useIgnoreFile: this.settings.useIgnoreFile,
            maxFileSize: this.settings.maxFileSize,
          },
        },
        resourceLimits: { maxOldGenerationSizeMb: 512 },
      });
      const cancel = token.onCancellationRequested(() => {
        void worker.terminate();
        resolve(undefined);
      });
      const finish = () => cancel.dispose();
      worker.on(
        "message",
        (message: {
          type: string;
          scanned?: number;
          result?: DirectoryScanResult;
          code?: string;
        }) => {
          if (message.type === "progress" && message.scanned !== undefined)
            onProgress(message.scanned);
          if (message.type === "result") {
            finish();
            resolve(message.result);
            void worker.terminate();
          }
          if (message.type === "error") {
            finish();
            reject(
              new SecretShieldError(message.code === "ABORTED" ? "ABORTED" : "INTERNAL_ERROR"),
            );
            void worker.terminate();
          }
        },
      );
      worker.on("error", () => {
        finish();
        reject(new SecretShieldError("INTERNAL_ERROR"));
      });
    });
  }

  // ---------------------------------------------------------------------------
  // Report
  // ---------------------------------------------------------------------------

  private async showReport(): Promise<void> {
    const input = this.lastReport ?? this.activeFileReport();
    if (!input) {
      const scan = vscode.l10n.t("Scan Workspace");
      const choice = await vscode.window.showInformationMessage(
        vscode.l10n.t("No scan results yet. Run a workspace scan first."),
        scan,
      );
      if (choice === scan) await this.scanWorkspace();
      return;
    }
    const markdown = this.shield.generateReport(input, "markdown");
    const uri = await this.preview.register(markdown, "SecretShield Report.md");
    await vscode.commands.executeCommand("markdown.showPreview", uri);
  }

  private activeFileReport(): ReportInput | undefined {
    const editor = vscode.window.activeTextEditor;
    if (!editor) return undefined;
    const result = this.shield.scan(editor.document.getText(), {
      language: languageFromId(editor.document.languageId),
    });
    return { ...result, file: vscode.workspace.asRelativePath(editor.document.uri) };
  }

  // ---------------------------------------------------------------------------
  // Rules
  // ---------------------------------------------------------------------------

  private async manageRules(): Promise<void> {
    const config = vscode.workspace.getConfiguration("secretShield");
    const custom = (
      config.inspect<CustomRuleDefinition[]>("customRules")?.globalValue ?? []
    ).slice();
    const items: Array<vscode.QuickPickItem & { action: string }> = [
      { label: `$(checklist) ${vscode.l10n.t("Enable or disable rules…")}`, action: "toggle" },
      { label: `$(add) ${vscode.l10n.t("Add a custom rule…")}`, action: "add" },
    ];
    if (custom.length > 0) {
      items.push({ label: `$(trash) ${vscode.l10n.t("Remove a custom rule…")}`, action: "remove" });
    }
    const picked = await vscode.window.showQuickPick(items, {
      title: vscode.l10n.t("SecretShield Rules"),
    });
    if (!picked) return;

    if (picked.action === "toggle") {
      const rules = this.shield.listRules();
      const selection = await vscode.window.showQuickPick(
        rules.map((rule) => ({
          label: rule.name,
          description: `${rule.id} · ${rule.severity} · ${rule.source}`,
          picked: rule.enabled,
          id: rule.id,
        })),
        { canPickMany: true, title: vscode.l10n.t("Enabled rules") },
      );
      if (!selection) return;
      const enabled = new Set(selection.map((s) => s.id));
      const disabled = rules.filter((r) => !enabled.has(r.id)).map((r) => r.id);
      await config.update("disabledRules", disabled, vscode.ConfigurationTarget.Global);
      return;
    }

    if (picked.action === "remove") {
      const choice = await vscode.window.showQuickPick(
        custom.map((rule) => ({ label: rule.name, description: rule.id, id: rule.id })),
        { title: vscode.l10n.t("Remove a custom rule") },
      );
      if (!choice) return;
      await config.update(
        "customRules",
        custom.filter((rule) => rule.id !== choice.id),
        vscode.ConfigurationTarget.Global,
      );
      return;
    }

    await this.addRuleWizard(custom, config);
  }

  private async addRuleWizard(
    existing: CustomRuleDefinition[],
    config: vscode.WorkspaceConfiguration,
  ): Promise<void> {
    const id = await vscode.window.showInputBox({
      title: vscode.l10n.t("Rule id"),
      prompt: vscode.l10n.t("Lowercase letters, digits, '.', '_' or '-' (max 64)."),
      validateInput: (value) =>
        /^[a-z0-9][a-z0-9._-]{0,63}$/.test(value) && !existing.some((r) => r.id === value)
          ? undefined
          : vscode.l10n.t("Invalid or duplicate id."),
    });
    if (!id) return;
    const name = await vscode.window.showInputBox({ title: vscode.l10n.t("Rule name"), value: id });
    if (!name) return;
    const pattern = await vscode.window.showInputBox({
      title: vscode.l10n.t("RE2 pattern"),
      prompt: vscode.l10n.t(
        "Example: INTERNAL_[A-Z0-9]{20,} — lookarounds and backreferences are not supported.",
      ),
      validateInput: (value) => {
        try {
          new SecretShield().testRule(
            {
              id,
              name: name.slice(0, 100),
              category: "custom",
              severity: "high",
              pattern: value,
              confidence: 90,
            },
            "",
          );
          return undefined;
        } catch {
          return vscode.l10n.t("Invalid RE2 pattern.");
        }
      },
    });
    if (!pattern) return;
    const category = await vscode.window.showQuickPick([...SECRET_CATEGORIES], {
      title: vscode.l10n.t("Category"),
    });
    if (!category) return;
    const severity = await vscode.window.showQuickPick([...SEVERITIES].reverse(), {
      title: vscode.l10n.t("Severity"),
    });
    if (!severity) return;

    const rule: CustomRuleDefinition = {
      id,
      name: name.slice(0, 100),
      category: category as SecretCategory,
      severity: severity as Severity,
      pattern,
      confidence: 90,
    };

    const editor = vscode.window.activeTextEditor;
    if (editor) {
      const matches = new SecretShield().testRule(rule, editor.document.getText()).summary.total;
      const save = vscode.l10n.t("Save Rule");
      const choice = await vscode.window.showInformationMessage(
        vscode.l10n.t("The rule matches {0} item(s) in the current file.", matches),
        { modal: true },
        save,
      );
      if (choice !== save) return;
    }
    // Saved to user settings only: rules are never written into the workspace.
    await config.update("customRules", [...existing, rule], vscode.ConfigurationTarget.Global);
  }

  // ---------------------------------------------------------------------------
  // Diagnostics
  // ---------------------------------------------------------------------------

  /** Scans a document and publishes diagnostics. Returns the result when scanned. */
  scanDocument(document: vscode.TextDocument, force = false) {
    if (!force && !this.settings.enabled) return undefined;
    if (!SCANNABLE_SCHEMES.has(document.uri.scheme)) return undefined;
    const text = document.getText();
    if (text.length > this.settings.maxFileSize) {
      this.diagnostics.delete(document.uri);
      if (force) {
        void vscode.window.showWarningMessage(
          vscode.l10n.t("This file is larger than secretShield.maxFileSizeKB and was not scanned."),
        );
      }
      return undefined;
    }
    try {
      const result = this.shield.scan(text, { language: languageFromId(document.languageId) });
      const toOffset = createOffsetMapper(text);
      this.diagnostics.set(
        document.uri,
        result.findings.map((f) => this.toDiagnostic(document, f, 0, toOffset)),
      );
      return result;
    } catch (error) {
      this.diagnostics.delete(document.uri);
      if (force) throw error;
      return undefined;
    }
  }

  private onChange(document: vscode.TextDocument): void {
    // Diagnostics do not move with edits: rescan documents that already have some.
    if (!this.diagnostics.has(document.uri)) return;
    const key = document.uri.toString();
    const existing = this.pending.get(key);
    if (existing) clearTimeout(existing);
    this.pending.set(
      key,
      setTimeout(() => {
        this.pending.delete(key);
        this.scanDocument(document);
      }, CHANGE_DEBOUNCE_MS),
    );
  }

  private toDiagnostic(
    document: vscode.TextDocument,
    finding: SecretFinding,
    baseOffset: number,
    toOffset: (line: number, column: number) => number,
  ): vscode.Diagnostic {
    const start = document.positionAt(baseOffset + toOffset(finding.line, finding.column));
    const end = document.positionAt(baseOffset + toOffset(finding.endLine, finding.endColumn));
    return this.makeDiagnostic(new vscode.Range(start, end), finding);
  }

  /** For workspace scans (file not necessarily open): positions come straight from the finding. */
  private toDiagnosticAt(finding: SecretFinding): vscode.Diagnostic {
    const range = new vscode.Range(
      finding.line - 1,
      finding.column - 1,
      finding.endLine - 1,
      finding.endColumn - 1,
    );
    return this.makeDiagnostic(range, finding);
  }

  private makeDiagnostic(range: vscode.Range, finding: SecretFinding): vscode.Diagnostic {
    const diagnostic = new vscode.Diagnostic(
      range,
      diagnosticMessage(finding),
      DIAGNOSTIC_SEVERITY[finding.severity],
    );
    diagnostic.source = "SecretShield";
    diagnostic.code = finding.ruleId;
    return diagnostic;
  }
}
