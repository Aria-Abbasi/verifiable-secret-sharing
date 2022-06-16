import type { CeremonyState } from "../lib/ceremony";
import { ShareCard } from "./ShareCard";

interface ShareGridProps {
  readonly state: CeremonyState;
  readonly onToggle: (index: number) => void;
  readonly onFlip: (index: number) => void;
  readonly onRestore: (index: number) => void;
  readonly onCopy: (value: string) => void;
}

export function ShareGrid({ state, onToggle, onFlip, onRestore, onCopy }: ShareGridProps) {
  return (
    <div className="share-grid">
      {state.shares.map((entry) => (
        <ShareCard
          key={entry.share.index}
          entry={entry}
          selected={state.selected.includes(entry.share.index)}
          onToggle={() => onToggle(entry.share.index)}
          onFlip={() => onFlip(entry.share.index)}
          onRestore={() => onRestore(entry.share.index)}
          onCopy={() => onCopy(entry.share.value.toString())}
        />
      ))}
    </div>
  );
}
