/**
 * Node.js 22.5–22.12 and 23.0–23.3 expose node:sqlite behind
 * --experimental-sqlite. Add the flag only for those runtimes so the same
 * launcher works on newer stable Node releases without unnecessary flags.
 */
export function requiresExperimentalSqlite(version = process.versions.node) {
  const match = String(version).match(/^v?(\d+)\.(\d+)\.(\d+)/);
  if (!match) return false;
  const major = Number(match[1]);
  const minor = Number(match[2]);
  if (major === 22) return minor >= 5 && minor < 13;
  if (major === 23) return minor < 4;
  return false;
}

export function applyNodeSqliteCompat(env = process.env, version = process.versions.node) {
  const current = String(env.NODE_OPTIONS || '').trim();
  if (!requiresExperimentalSqlite(version)) {
    return { required: false, applied: false, nodeOptions: current };
  }

  const alreadyPresent = /(?:^|\s)--experimental-sqlite(?:\s|$)/.test(current);
  if (!alreadyPresent) {
    env.NODE_OPTIONS = current ? `${current} --experimental-sqlite` : '--experimental-sqlite';
  }
  return {
    required: true,
    applied: true,
    nodeOptions: String(env.NODE_OPTIONS || ''),
  };
}
