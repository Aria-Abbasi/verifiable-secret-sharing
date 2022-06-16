import type { CeremonyState, ReconstructionOutcome } from "../lib/ceremony";
import { formatPercent, truncateMiddle } from "../lib/format";

interface ReconstructPanelProps {
  readonly state: CeremonyState;
  readonly outcome: ReconstructionOutcome | null;
  readonly onReconstruct: () => void;
}

export function ReconstructPanel({ state, outcome, onReconstruct }: ReconstructPanelProps) {
  const selectedCount = state.selected.length;
  const enough = selectedCount >= state.threshold;

  return (
    <div className="panel-stack">
      <section className="panel">
        <div className="panel-heading">
          <div>
            <p className="eyebrow">lagrange interpolation at x = 0</p>
            <h2>Reconstruct</h2>
          </div>
          <span className={"badge " + (enough ? "badge--ok" : "badge--bad")}>
            {selectedCount}/{state.threshold} selected
          </span>
        </div>
        <div className="progress" aria-hidden="true">
          <span
            style={{
              width: formatPercent(Math.min(selectedCount, state.threshold), state.threshold),
            }}
          />
        </div>
        <p className="hint">
          Selected indices: {state.selected.length > 0 ? state.selected.join(", ") : "none"}. Toggle
          shares on the Shares tab. Shares that fail Feldman verification are rejected before any
          interpolation happens.
        </p>
        <div className="actions">
          <button type="button" className="button button--primary" onClick={onReconstruct}>
            Reconstruct secret
          </button>
        </div>
        <div aria-live="polite">
          {outcome === null ? (
            <p className="hint">Reconstruction results appear here.</p>
          ) : outcome.ok ? (
            <div className="result result--ok">
              <p className="eyebrow">recovered secret</p>
              {outcome.validUtf8 ? (
                <pre className="secret-output">{outcome.secretText}</pre>
              ) : (
                <p className="inline-error">
                  The recovered bytes are not valid UTF-8, so the hex representation is shown.
                </p>
              )}
              <p className="hint">
                secret hex: <code>{truncateMiddle(outcome.secretHex, 32, 16)}</code>
              </p>
            </div>
          ) : (
            <div className="result result--bad" role="alert">
              <p className="eyebrow">reconstruction refused</p>
              <p>{outcome.error}</p>
            </div>
          )}
        </div>
      </section>

      {outcome !== null ? (
        <section className="panel">
          <h2>Lagrange coefficients</h2>
          <p className="hint">
            L_i(0) = the product over j != i of x_j / (x_j - x_i) mod q, and the secret is the sum of
            L_i(0) * y_i mod q.
          </p>
          <table className="lagrange-table">
            <thead>
              <tr>
                <th scope="col">Share</th>
                <th scope="col">Coefficient mod q</th>
              </tr>
            </thead>
            <tbody>
              {outcome.lagrange.map((term) => (
                <tr key={term.index}>
                  <td>{term.index}</td>
                  <td>
                    <code title={term.coefficient}>
                      {truncateMiddle(term.coefficient, 20, 10)}
                    </code>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      ) : null}
    </div>
  );
}
