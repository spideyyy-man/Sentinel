import assert from 'node:assert/strict';
import test from 'node:test';
import type { Finding } from '../../shared/types';
import {
  computeCategoryDistribution,
  countActiveFilters,
  DEFAULT_FINDING_FILTERS,
  extractFacetOptions,
  filterFindings,
  groupFindings,
  normalizeFindingLanguage,
  sortFindings,
} from './findingFilters';

function makeFinding(overrides: Partial<Finding>): Finding {
  return {
    id: 'SNT-0001',
    fingerprint: 'fp-1',
    title: 'SQL Injection via string concatenation',
    description: 'User input concatenated directly into SQL query.',
    vulnerabilityCategory: 'SQL Injection',
    cweId: 'CWE-89',
    owaspCategory: 'A03:2021 Injection',
    perspectives: [{ perspective: 'hacker', categoryCode: 'H01', categoryName: 'Injection' }],
    severity: 'Critical',
    confidence: 'High',
    verificationStatus: 'Confirmed',
    verificationRationale: 'Direct source-to-sink trace.',
    detectionMethods: ['taint'],
    primaryFile: 'src/routes/orders.ts',
    primaryLine: 42,
    evidence: [],
    userFriendlyExplanation: '',
    technicalExplanation: '',
    attackScenario: '',
    potentialImpact: '',
    recommendedRemediation: '',
    verificationMethod: '',
    references: [],
    affectedComponents: [],
    relatedFindingIds: [],
    language: 'typescript',
    framework: 'Express',
    ruleId: 'BE-SQLI-CONCAT',
    ...overrides,
  };
}

const FIXTURES: Finding[] = [
  makeFinding({
    id: 'SNT-0001',
    severity: 'Critical',
    confidence: 'High',
    primaryFile: 'src/routes/orders.ts',
    primaryLine: 42,
    language: 'typescript',
    framework: 'Express',
    vulnerabilityCategory: 'SQL Injection',
    perspectives: [{ perspective: 'hacker', categoryCode: 'H01', categoryName: 'Injection' }],
  }),
  makeFinding({
    id: 'SNT-0002',
    title: 'Flask Debug Mode Enabled in Production',
    ruleId: 'PY-CFG-FLASK-DEBUG',
    severity: 'High',
    confidence: 'Medium',
    verificationStatus: 'Strong Evidence',
    primaryFile: 'app/main.py',
    primaryLine: 18,
    language: 'python',
    framework: 'Flask',
    vulnerabilityCategory: 'Security Misconfiguration',
    perspectives: [{ perspective: 'infrastructure', categoryCode: 'I01', categoryName: 'Config Exposure' }],
  }),
  makeFinding({
    id: 'SNT-0003',
    title: 'DOM XSS via innerHTML',
    ruleId: 'FE-DOM-XSS',
    severity: 'Medium',
    confidence: 'High',
    verificationStatus: 'Needs Review',
    primaryFile: 'src/components/Banner.tsx',
    primaryLine: 11,
    language: 'typescript',
    framework: 'React',
    vulnerabilityCategory: 'Cross-Site Scripting',
    perspectives: [{ perspective: 'user', categoryCode: 'U01', categoryName: 'Client XSS' }],
  }),
  makeFinding({
    id: 'SNT-0004',
    title: 'Django Template Event Handler XSS',
    ruleId: 'PY-TMPL-EVENT-XSS',
    severity: 'High',
    confidence: 'High',
    verificationStatus: 'Confirmed',
    primaryFile: 'templates/profile.html',
    primaryLine: 9,
    language: 'html',
    framework: 'Django',
    vulnerabilityCategory: 'Cross-Site Scripting',
    perspectives: [{ perspective: 'user', categoryCode: 'U01', categoryName: 'Template XSS' }],
  }),
];

test('normalizeFindingLanguage maps languages and infers extensions cleanly', () => {
  assert.equal(normalizeFindingLanguage(FIXTURES[0]), 'JavaScript / TypeScript');
  assert.equal(normalizeFindingLanguage(FIXTURES[1]), 'Python');
  assert.equal(normalizeFindingLanguage(FIXTURES[3]), 'Template');
  assert.equal(
    normalizeFindingLanguage(makeFinding({ language: undefined, primaryFile: 'Dockerfile' })),
    'Configuration',
  );
});

test('filterFindings combines search, severity, confidence, language, framework, perspective, and verification', () => {
  assert.equal(filterFindings(FIXTURES, DEFAULT_FINDING_FILTERS).length, 4);

  const pyFlask = filterFindings(FIXTURES, {
    ...DEFAULT_FINDING_FILTERS,
    language: 'Python',
    framework: 'Flask',
    severity: 'High',
  });
  assert.deepEqual(
    pyFlask.map((f) => f.id),
    ['SNT-0002'],
  );

  const searchByRule = filterFindings(FIXTURES, {
    ...DEFAULT_FINDING_FILTERS,
    search: 'py-tmpl-event-xss',
  });
  assert.deepEqual(
    searchByRule.map((f) => f.id),
    ['SNT-0004'],
  );

  const byPerspective = filterFindings(FIXTURES, {
    ...DEFAULT_FINDING_FILTERS,
    perspective: 'user',
    confidence: 'High',
  });
  assert.deepEqual(
    byPerspective.map((f) => f.id),
    ['SNT-0003', 'SNT-0004'],
  );
});

test('sortFindings orders deterministically across severity, confidence, file, and id', () => {
  assert.deepEqual(
    sortFindings(FIXTURES, 'severity_desc').map((f) => f.id),
    ['SNT-0001', 'SNT-0004', 'SNT-0002', 'SNT-0003'],
  );
  assert.deepEqual(
    sortFindings(FIXTURES, 'confidence_desc').map((f) => f.id),
    ['SNT-0001', 'SNT-0004', 'SNT-0003', 'SNT-0002'],
  );
  assert.deepEqual(
    sortFindings(FIXTURES, 'file_asc').map((f) => f.id),
    ['SNT-0002', 'SNT-0003', 'SNT-0001', 'SNT-0004'],
  );
});

test('groupFindings groups by severity, file, perspective, and language', () => {
  const bySev = groupFindings(FIXTURES, 'severity');
  assert.deepEqual(
    bySev.map((g) => g.key),
    ['Critical', 'High', 'Medium'],
  );

  const byLang = groupFindings(FIXTURES, 'language');
  assert.equal(byLang[0].key, 'JavaScript / TypeScript');
  assert.equal(byLang[0].findings.length, 2);

  const byPersp = groupFindings(FIXTURES, 'perspective');
  assert.equal(byPersp[0].key, 'user');
  assert.equal(byPersp[0].findings.length, 2);
});

test('extractFacetOptions, countActiveFilters, and computeCategoryDistribution return accurate values', () => {
  const facets = extractFacetOptions(FIXTURES);
  assert.deepEqual(facets.frameworks, ['Django', 'Express', 'Flask', 'React']);
  assert.equal(facets.languages.includes('Python'), true);
  assert.equal(facets.languages.includes('JavaScript / TypeScript'), true);

  assert.equal(countActiveFilters(DEFAULT_FINDING_FILTERS), 0);
  assert.equal(
    countActiveFilters({ ...DEFAULT_FINDING_FILTERS, search: 'sql', severity: 'Critical' }),
    2,
  );

  const dist = computeCategoryDistribution(FIXTURES);
  assert.equal(dist[0].category, 'Cross-Site Scripting');
  assert.equal(dist[0].count, 2);
  assert.equal(dist[0].highestSeverity, 'High');
});
