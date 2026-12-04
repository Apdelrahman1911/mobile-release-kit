import type { NativeInvoke } from './bridge.ts';

export const capabilityRefusalEvent = 'mrk-capability-refusal';
export function reportCapabilityRefusals(invoke: NativeInvoke): NativeInvoke {
  return function<T>(command: string, args?: Record<string, unknown> | Uint8Array): Promise<T> {
    return invoke<T>(command, args).catch(error => {
    if (error && typeof error === 'object' && Object.getOwnPropertyDescriptor(error, 'code')?.value === 'capability_disabled') {
      window.dispatchEvent(new Event(capabilityRefusalEvent));
    }
    throw error;
    });
  };
}
