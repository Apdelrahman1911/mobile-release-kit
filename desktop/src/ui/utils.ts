export type ClassValue = string | number | false | null | undefined;

export function cn(...values: ClassValue[]): string {
  return values.filter(Boolean).join(' ');
}

export function stateAttribute(open: boolean): 'open' | 'closed' {
  return open ? 'open' : 'closed';
}
