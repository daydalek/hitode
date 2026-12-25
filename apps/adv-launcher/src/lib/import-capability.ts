// Single-folder import has always allowed manual selection of unclassified
// executables. Preserve that escape hatch rather than treating "other" as x64.
import type { ExeCandidate } from "./host";

type Candidate = Pick<ExeCandidate, "arch">;

export const selectableProgram = (candidate: Candidate): boolean => candidate.arch !== "x64";

export function win64Only(candidates: readonly Candidate[]): boolean {
  return candidates.length > 0 && candidates.every((e) => e.arch === "x64");
}

export function initialProgram(candidates: readonly Candidate[], suggested: number | null): number {
  if (suggested !== null && candidates[suggested] && selectableProgram(candidates[suggested])) return suggested;
  return candidates.findIndex(selectableProgram);
}
