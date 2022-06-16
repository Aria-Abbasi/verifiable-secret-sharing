import type { CeremonyState } from "../lib/ceremony";
import { formatBytes, shortChecksum, truncateMiddle } from "../lib/format";

interface CommitmentsPanelProps {
  readonly state: CeremonyState;
  readonly onNotice: (message: string) => void;
}

export function CommitmentsPanel({ state, onNotice }: CommitmentsPanelProps) {
  const intact = state.currentChecksum === state.checksum;

  function handleDownload(): void {
    const blob = new Blob([state.payloadJson + "\n"], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "vss-ceremony-" + shortChecksum(state.checksum) + ".json";
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    onNotice("Downloaded the ceremony payload");
  }

  async function handleCopyCommitments(): Promise<void> {
    const text = JSON.stringify(state.commitments.map((commitment) => commitment.toString()));
    try {
      await navigator.clipboard.writeText(text);
      onNotice("Commitments copied to the clipboard");
    } catch {
      onNotice("Clipboard is unavailable in this context");
    }
  }

  return (
    <div className="panel-stack">
      <section className="panel">
        <div className="panel-heading">
          <div>
            <p className="eyebrow">dealer-side view</p>
            <h2>Polynomial coefficients</h2>
          </div>
          <span className="badge">f(x) = sum a_k x^k</span>
        </div>
        <p className="hint">
          The dealer samples a_0 = s and random a_1 through a_(t-1). These coefficients stay in this
          tab; only their commitments are public and only public metadata can be registered in the
          ledger. Open the disclosure to inspect the actual polynomial.
        </p>
        <details className="payload-details">
          <summary>Show dealer coefficients (secret material)</summary>
          <ol className="commitment-list">
            {state.coefficients.map((coefficient, position) => {
              const value = coefficient.toString();
              return (
                <li key={position}>
                  <span className="commitment-index">a_{position}</span>
                  <code title={value}>{truncateMiddle(value, 26, 14)}</code>
                </li>
              );
            })}
          </ol>
        </details>
      </section>

      <section className="panel">
        <div className="panel-heading">
          <div>
            <p className="eyebrow">public verification key</p>
            <h2>Polynomial commitments</h2>
          </div>
          <span className="badge">C_k = g^a_k mod p</span>
        </div>
        <ol className="commitment-list">
          {state.commitments.map((commitment, position) => {
            const value = commitment.toString();
            return (
              <li key={position}>
                <span className="commitment-index">C_{position}</span>
                <code title={value}>{truncateMiddle(value, 26, 14)}</code>
              </li>
            );
          })}
        </ol>
        <div className="actions">
          <button type="button" className="button" onClick={handleCopyCommitments}>
            Copy commitments
          </button>
          <button type="button" className="button button--primary" onClick={handleDownload}>
            Download payload
          </button>
        </div>
      </section>

      <section className="panel">
        <h2>Payload integrity</h2>
        <div className={"banner " + (intact ? "banner--ok" : "banner--warn")} role="status">
          {intact
            ? "The current shares hash to the stored checksum."
            : "Checksum mismatch: the tampered shares no longer match the payload that was created. A verifier sees both the checksum failure and the Feldman failure."}
        </div>
        <dl className="hash-list">
          <div>
            <dt>Stored checksum</dt>
            <dd>
              <code>{state.checksum}</code>
            </dd>
          </div>
          <div>
            <dt>Current checksum</dt>
            <dd>
              <code>{state.currentChecksum}</code>
            </dd>
          </div>
          <div>
            <dt>Secret length</dt>
            <dd>{state.secretLength} bytes</dd>
          </div>
          <div>
            <dt>Payload size</dt>
            <dd>{formatBytes(state.payloadJson.length)}</dd>
          </div>
        </dl>
        <details className="payload-details">
          <summary>Canonical payload JSON (computed at creation)</summary>
          <pre className="payload-json">{state.payloadJson}</pre>
        </details>
      </section>
    </div>
  );
}