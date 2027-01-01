export function workspaceVersion(cargoToml: string): string;
export function mergeManifest(
  base: Record<string, unknown>,
  target: Record<string, unknown>,
  version: string,
): Record<string, unknown>;
export function entriesFor(target: string): { entry: string; file: string; format: string }[];
export function selectTargets(names: string[]): string[];
