import { copyBoundedComparisonData } from './offlinePreflightProtocol.ts';

export function encodeMetadataServiceRequest(value: unknown, failure: () => unknown): Uint8Array {
  try {
    // Keep the existing 96-byte allowance for the native command envelope.
    const data = copyBoundedComparisonData(value, 4096 - 96);
    return new TextEncoder().encode(JSON.stringify(data));
  } catch {
    throw failure();
  }
}
