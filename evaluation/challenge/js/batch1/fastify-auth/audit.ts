export function audit(event: string, detail: unknown) {
  console.log(event, detail);
}

export function redact(headers: Record<string, unknown>) {
  const { authorization, cookie, ...rest } = headers;
  return rest;
}
