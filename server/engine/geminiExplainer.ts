import { GoogleGenAI, Type } from '@google/genai';
import type { Finding } from '../../shared/types';
import { maskReportSecrets } from '../../shared/reportBuilder';
import { redactSecretsInText } from './evidenceHelper';

const GEMINI_MODEL = 'gemini-4-hydrogen';
const DEFAULT_GEMINI_TIMEOUT_MS = 15_000;

export function isGeminiConfigured(): boolean {
  const key = process.env.GEMINI_API_KEY?.trim();
  return Boolean(key && key !== 'MY_GEMINI_API_KEY');
}

export interface GeminiExplainOptions {
  timeoutMs?: number;
  generateTextFn?: (promptPayload: Record<string, unknown>) => Promise<string>;
}

export function buildRedactedGeminiPayload(finding: Finding): Record<string, unknown> {
  const safeEvidence = finding.evidence.slice(0, 3).map((ev) => ({
    file: ev.file,
    line: ev.line,
    engine: ev.engine,
    snippet: maskReportSecrets(redactSecretsInText(ev.snippet)),
  }));

  const safeTaint = finding.taintPath?.map((step) => ({
    role: step.role,
    label: step.label,
    file: step.file,
    line: step.line,
    snippet: maskReportSecrets(redactSecretsInText(step.snippet)),
  }));

  return {
    findingId: finding.id,
    title: finding.title,
    category: finding.vulnerabilityCategory,
    cweId: finding.cweId,
    owaspCategory: finding.owaspCategory,
    severity: finding.severity,
    confidence: finding.confidence,
    verificationStatus: finding.verificationStatus,
    primaryFile: finding.primaryFile,
    primaryLine: finding.primaryLine,
    evidence: safeEvidence,
    taintPath: safeTaint,
  };
}

function withTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error('Gemini explanation request timed out. Deterministic guidance remains available.'));
    }, timeoutMs);
    promise.then(
      (val) => {
        clearTimeout(timer);
        resolve(val);
      },
      (err) => {
        clearTimeout(timer);
        reject(err);
      },
    );
  });
}

export async function enrichFindingWithGemini(
  finding: Finding,
  options?: GeminiExplainOptions,
): Promise<NonNullable<Finding['aiEnriched']>> {
  const timeoutMs = options?.timeoutMs ?? DEFAULT_GEMINI_TIMEOUT_MS;
  const promptPayload = buildRedactedGeminiPayload(finding);

  let rawText: string;

  if (options?.generateTextFn) {
    rawText = await withTimeout(options.generateTextFn(promptPayload), timeoutMs);
  } else {
    if (!isGeminiConfigured()) {
      throw new Error(
        'Gemini explanation service is not configured in this environment. Deterministic explanations remain available.',
      );
    }

    const ai = new GoogleGenAI({
      apiKey: process.env.GEMINI_API_KEY,
      httpOptions: {
        headers: {
          'User-Agent': 'aistudio-build',
        },
      },
    });

    const response = await withTimeout(
      ai.models.generateContent({
        model: GEMINI_MODEL,
        contents: `Explain this verified static security finding clearly for both beginner builders and senior engineers using ONLY the structured evidence provided below:\n\n${JSON.stringify(promptPayload, null, 2)}`,
        config: {
          systemInstruction:
            'You are Sentinel Security Intelligence. Ground every statement strictly in the supplied JSON detection evidence. NEVER invent file paths, line numbers, source code, or claim runtime exploitation occurred. Keep tone calm, factual, and developer-empowering. Return concise structured JSON.',
          responseMimeType: 'application/json',
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              plainEnglish: {
                type: Type.STRING,
                description: '2-3 sentence beginner-friendly explanation of what the code does wrong and why it matters.',
              },
              technicalDeepDive: {
                type: Type.STRING,
                description: 'Concise technical root-cause analysis referencing only the provided evidence and CWE/OWASP class.',
              },
              impactSummary: {
                type: Type.STRING,
                description: 'Realistic impact if this finding is reachable in production, without fear-mongering.',
              },
              remediationSteps: {
                type: Type.ARRAY,
                items: { type: Type.STRING },
                description: '3 to 4 concrete, actionable steps a developer should take to fix and verify this issue.',
              },
            },
            required: ['plainEnglish', 'technicalDeepDive', 'impactSummary', 'remediationSteps'],
          },
        },
      }),
      timeoutMs,
    );

    rawText = (response.text ?? '').trim();
  }

  const trimmed = (rawText ?? '').trim();
  if (!trimmed) {
    throw new Error('Gemini returned an empty explanation payload.');
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    throw new Error('Gemini returned a malformed explanation response. Deterministic guidance remains available.');
  }

  if (!parsed || typeof parsed !== 'object') {
    throw new Error('Gemini returned an invalid explanation structure. Deterministic guidance remains available.');
  }

  const record = parsed as Record<string, unknown>;
  const plainEnglish = typeof record.plainEnglish === 'string' ? record.plainEnglish.trim() : '';
  const technicalDeepDive =
    typeof record.technicalDeepDive === 'string' ? record.technicalDeepDive.trim() : '';
  const impactSummary = typeof record.impactSummary === 'string' ? record.impactSummary.trim() : '';
  const remediationSteps = Array.isArray(record.remediationSteps)
    ? record.remediationSteps
        .filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
        .map((s) => maskReportSecrets(redactSecretsInText(s.trim())))
    : [];

  if (!plainEnglish || !technicalDeepDive || !impactSummary) {
    throw new Error('Gemini response was missing required explanation fields. Deterministic guidance remains available.');
  }

  return {
    generatedAt: new Date().toISOString(),
    model: GEMINI_MODEL,
    plainEnglish: maskReportSecrets(redactSecretsInText(plainEnglish)),
    technicalDeepDive: maskReportSecrets(redactSecretsInText(technicalDeepDive)),
    impactSummary: maskReportSecrets(redactSecretsInText(impactSummary)),
    remediationSteps,
  };
}
