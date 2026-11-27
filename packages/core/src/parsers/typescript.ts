import ts from "typescript";
import type { AssignedLiteral } from "./types.js";

/**
 * JavaScript / TypeScript analysis with the TypeScript Compiler API (spec §4.2).
 *
 * Only `createSourceFile` is used: the code is parsed, never type-checked,
 * transpiled or executed. Results carry source offsets so replacements never
 * reformat the file.
 */

function propertyNameText(name: ts.Node | undefined): string | undefined {
  if (!name) return undefined;
  if (ts.isIdentifier(name) || ts.isPrivateIdentifier(name)) return name.text;
  if (ts.isStringLiteralLike(name) || ts.isNumericLiteral(name)) return name.text;
  if (ts.isComputedPropertyName(name) && ts.isStringLiteralLike(name.expression)) {
    return name.expression.text;
  }
  return undefined;
}

/** Name of an assignment target: `a`, `obj.password`, `obj["api-key"]`. */
function targetName(node: ts.Expression): string | undefined {
  if (ts.isIdentifier(node)) return node.text;
  if (ts.isPropertyAccessExpression(node)) return node.name.text;
  if (ts.isElementAccessExpression(node) && ts.isStringLiteralLike(node.argumentExpression)) {
    return node.argumentExpression.text;
  }
  return undefined;
}

const ASSIGNMENT_OPERATORS = new Set<ts.SyntaxKind>([
  ts.SyntaxKind.EqualsToken,
  ts.SyntaxKind.EqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
  ts.SyntaxKind.QuestionQuestionEqualsToken,
  ts.SyntaxKind.BarBarEqualsToken,
]);

/** Walks up through wrappers that do not change which name a literal belongs to. */
function effectiveChild(node: ts.Node): ts.Node {
  let current = node;
  for (;;) {
    const parent = current.parent;
    if (!parent) return current;
    const transparent =
      ts.isParenthesizedExpression(parent) ||
      ts.isAsExpression(parent) ||
      ts.isSatisfiesExpression(parent) ||
      ts.isTypeAssertionExpression(parent) ||
      ts.isNonNullExpression(parent) ||
      (ts.isBinaryExpression(parent) &&
        parent.right === current &&
        (parent.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken ||
          parent.operatorToken.kind === ts.SyntaxKind.BarBarToken)) ||
      (ts.isConditionalExpression(parent) && parent.condition !== current);
    if (!transparent) return current;
    current = parent;
  }
}

/** Finds the name a string literal is assigned or compared to. */
function nameForLiteral(literal: ts.Node): string | undefined {
  const child = effectiveChild(literal);
  const parent = child.parent;
  if (!parent) return undefined;

  if (ts.isVariableDeclaration(parent) && parent.initializer === child) {
    return ts.isIdentifier(parent.name) ? parent.name.text : undefined;
  }
  if (
    (ts.isPropertyAssignment(parent) ||
      ts.isPropertyDeclaration(parent) ||
      ts.isEnumMember(parent) ||
      ts.isParameter(parent) ||
      ts.isBindingElement(parent)) &&
    parent.initializer === child
  ) {
    return propertyNameText(parent.name);
  }
  if (ts.isBinaryExpression(parent) && ASSIGNMENT_OPERATORS.has(parent.operatorToken.kind)) {
    const other = parent.right === child ? parent.left : parent.right;
    return targetName(other);
  }
  if (ts.isJsxAttribute(parent) && parent.initializer === child) {
    return propertyNameText(parent.name);
  }
  // headers.set("Authorization", "Bearer …"), setHeader("x-api-key", "…")
  if (ts.isCallExpression(parent) || ts.isNewExpression(parent)) {
    const args = parent.arguments ?? ts.factory.createNodeArray();
    const index = args.findIndex((arg) => arg === child);
    const previous = index > 0 ? args[index - 1] : undefined;
    if (previous && ts.isStringLiteralLike(previous)) return previous.text;
  }
  // new Map([["apiKey", "…"]])
  if (ts.isArrayLiteralExpression(parent) && parent.elements.length === 2) {
    const [key, value] = parent.elements;
    if (value === child && key && ts.isStringLiteralLike(key)) return key.text;
  }
  return undefined;
}

export function analyzeTypeScript(
  text: string,
  offset: number,
  kind: "javascript" | "typescript",
  fileName = kind === "typescript" ? "input.tsx" : "input.jsx",
): AssignedLiteral[] {
  const scriptKind = kind === "typescript" ? ts.ScriptKind.TSX : ts.ScriptKind.JSX;
  const sourceFile = ts.createSourceFile(
    fileName,
    text,
    ts.ScriptTarget.Latest,
    /* setParentNodes */ true,
    scriptKind,
  );
  const results: AssignedLiteral[] = [];

  const visit = (node: ts.Node): void => {
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
      const name = nameForLiteral(node);
      if (name !== undefined) {
        const start = node.getStart(sourceFile) + 1;
        const end = node.getEnd() - 1;
        if (end > start) {
          results.push({ name, value: node.text, start: offset + start, end: offset + end });
        }
      }
      return;
    }
    ts.forEachChild(node, visit);
  };
  visit(sourceFile);
  return results;
}
