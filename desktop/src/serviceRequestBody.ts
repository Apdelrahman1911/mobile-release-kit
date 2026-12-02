// Compact service controls carry JSON data across the native boundary.
import { copyBoundedComparisonData } from './offlinePreflightProtocol.ts';

export function encodeServiceRequest(value: unknown, maxBytes: number): Uint8Array {
  const data = copyBoundedComparisonData(value, maxBytes, 256);
  const body = new TextEncoder().encode(JSON.stringify(data));
  if (body.length > maxBytes) throw new Error('Service request exceeds its size limit.');
  return body;
}
