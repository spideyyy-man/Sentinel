import type { CodeEvidenceLocation, IngestedFile } from '../../shared/types';

export function redactSecretsInText(input: string): string {
  return input
    // Registry authentication values, including contextual evidence lines.
    .replace(/(_authToken\s*=\s*)[^\r\n]+/gi, '$1[REDACTED]')
    // Stripe keys
    .replace(/\b(sk|rk)_(live|test)_[A-Za-z0-9]{12,}\b/g, (m) => `${m.slice(0, 10)}********${m.slice(-4)}`)
    // AWS access keys
    .replace(/\b(AKIA|ASIA)[0-9A-Z]{16}\b/g, (m) => `${m.slice(0, 6)}**********${m.slice(-2)}`)
    // GitHub tokens
    .replace(/\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g, (m) => `${m.slice(0, 8)}********`)
    .replace(/\bgithub_pat_[A-Za-z0-9_]{22,}\b/g, 'github_pat_********')
    // Generic URL credentials postgres://user:pass@host
    .replace(/([a-zA-Z]+:\/\/[^:\s/]+:)([^@\s/]+)(@)/g, '$1********$3')
    // Long quoted secrets on secret-named assignments
    .replace(
      /((?:secret|password|passwd|api_?key|token|private_?key|jwt_?secret)\s*[:=]\s*["'`])([^"'`]{8,})(["'`])/gi,
      (_full, prefix: string, val: string, suffix: string) =>
        `${prefix}${val.slice(0, 4)}********${val.slice(-2)}${suffix}`,
    );
}

export function buildCodeEvidence(
  file: IngestedFile,
  line: number,
  engine: string,
  options?: { column?: number; endLine?: number; note?: string; redact?: boolean },
): CodeEvidenceLocation {
  const lines = file.content.split(/\r?\n/);
  const safeLine = Math.max(1, Math.min(line, lines.length));
  const shouldRedact = options?.redact !== false;

  const formatLine = (raw: string) => {
    const safe = shouldRedact ? redactSecretsInText(raw) : raw;
    return safe.slice(0, 240);
  };

  const contextBefore: { line: number; text: string }[] = [];
  for (let i = Math.max(1, safeLine - 2); i < safeLine; i++) {
    contextBefore.push({ line: i, text: formatLine(lines[i - 1] ?? '') });
  }

  const contextAfter: { line: number; text: string }[] = [];
  const endLine = options?.endLine ? Math.min(lines.length, options.endLine) : safeLine;
  for (let i = endLine + 1; i <= Math.min(lines.length, endLine + 2); i++) {
    contextAfter.push({ line: i, text: formatLine(lines[i - 1] ?? '') });
  }

  return {
    file: file.path,
    line: safeLine,
    column: options?.column,
    endLine: options?.endLine,
    snippet: formatLine(lines[safeLine - 1] ?? ''),
    contextBefore,
    contextAfter,
    engine,
    note: options?.note,
  };
}
