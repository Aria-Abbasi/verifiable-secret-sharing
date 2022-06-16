import type { ShareState } from "../lib/ceremony";
import { truncateMiddle } from "../lib/format";

interface ShareCardProps {
  readonly entry: ShareState;
  readonly selected: boolean;
  readonly onToggle: () => void;
  readonly onFlip: () => void;
  readonly onRestore: () => void;
  readonly onCopy: () => void;
}

export function ShareCard({ entry, selected, onToggle, onFlip, onRestore, onCopy }: ShareCardProps) {
  const value = entry.share.value.toString();
  return (
    <article className={"share-card" + (entry.ok ? "" : " share-card--bad")}>
      <header className="share-card__header">
        <h3>Share {entry.share.index}</h3>
        <span className={"badge " + (entry.ok ? "badge--ok" : "badge--bad")}>
          {entry.ok ? "valid" : "faulty"}
        </span>
      </header>
      <label className="share-card__select">
        <input type="checkbox" checked={selected} onChange={onToggle} />
        use for reconstruction
      </label>
      <code className="share-value" title={value}>
        {truncateMiddle(value, 18, 12)}
      </code>
      <div className="share-card__actions">
        <button type="button" className="button button--small" onClick={onFlip}>
          Flip bit
        </button>
        <button type="button" className="button button--small" onClick={onRestore} disabled={entry.ok}>
          Restore
        </button>
        <button type="button" className="button button--small" onClick={onCopy}>
          Copy
        </button>
      </div>
      {!entry.ok ? (
        <p className="share-card__error">Feldman check failed: {entry.reason}</p>
      ) : (
        <p className="share-card__ok">g^y equals the commitment product</p>
      )}
    </article>
  );
}
