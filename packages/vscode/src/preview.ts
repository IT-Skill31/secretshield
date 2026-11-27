import path from "node:path";
import * as vscode from "vscode";

const MAX_PREVIEWS = 10;

/**
 * Read-only virtual documents holding REDACTED text only (spec §7.4: previews
 * never reveal original values). Content lives in memory and is dropped when
 * the document is closed or when newer previews push it out.
 */
export class PreviewProvider implements vscode.TextDocumentContentProvider, vscode.Disposable {
  static readonly scheme = "secretshield-preview";
  private readonly contents = new Map<string, string>();
  private readonly emitter = new vscode.EventEmitter<vscode.Uri>();
  private counter = 0;
  readonly onDidChange = this.emitter.event;

  provideTextDocumentContent(uri: vscode.Uri): string {
    return this.contents.get(uri.toString()) ?? "";
  }

  async register(text: string, fileName: string): Promise<vscode.Uri> {
    const safeName = fileName.replace(/[^\w. -]/g, "_").slice(0, 80) || "preview.txt";
    const uri = vscode.Uri.from({
      scheme: PreviewProvider.scheme,
      path: `/${++this.counter}/${safeName}`,
    });
    this.contents.set(uri.toString(), text);
    while (this.contents.size > MAX_PREVIEWS) {
      const oldest = this.contents.keys().next().value;
      if (oldest === undefined) break;
      this.contents.delete(oldest);
    }
    return uri;
  }

  /** Opens the redacted text beside the editor, highlighted like the source document. */
  async show(text: string, source: vscode.TextDocument | undefined): Promise<void> {
    const extension = source ? path.extname(source.fileName) : ".txt";
    const uri = await this.register(text, `Redacted Preview${extension || ".txt"}`);
    const document = await vscode.workspace.openTextDocument(uri);
    if (source && document.languageId !== source.languageId) {
      await vscode.languages.setTextDocumentLanguage(document, source.languageId);
    }
    await vscode.window.showTextDocument(document, {
      viewColumn: vscode.ViewColumn.Beside,
      preview: true,
      preserveFocus: true,
    });
  }

  forget(uri: vscode.Uri): void {
    if (uri.scheme === PreviewProvider.scheme) this.contents.delete(uri.toString());
  }

  dispose(): void {
    this.contents.clear();
    this.emitter.dispose();
  }
}
