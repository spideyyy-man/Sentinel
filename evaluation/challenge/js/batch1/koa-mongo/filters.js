export function pickFilter({ username, password }) {
  return { username, password };
}

export function stringFilter({ username, password }) {
  return { username: String(username), password: String(password) };
}

export function escapeRegex(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}
