import type { DomainVerification, VerificationStore } from '../verification';

export function memoryStore(): VerificationStore & { rows: Map<string, DomainVerification> } {
  const rows = new Map<string, DomainVerification>();
  return { rows, get: async (d) => rows.get(d) ?? null, save: async (r) => { rows.set(r.domain, r); } };
}
