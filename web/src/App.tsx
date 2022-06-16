import { useEffect, useState } from "react";

import { CeremonyForm } from "./components/CeremonyForm";
import { CommitmentsPanel } from "./components/CommitmentsPanel";
import { LedgerPanel } from "./components/LedgerPanel";
import { ReconstructPanel } from "./components/ReconstructPanel";
import { ShareGrid } from "./components/ShareGrid";
import {
  createCeremony,
  flipShareBit,
  reconstructSelected,
  restoreShare,
  selectFirstShares,
  toggleSelected,
  type CeremonyInput,
  type CeremonyState,
  type ReconstructionOutcome,
} from "./lib/ceremony";
import { formatBytes, shortChecksum } from "./lib/format";

type TabId = "shares" | "commitments" | "reconstruct" | "ledger";

const TABS: ReadonlyArray<{ readonly id: TabId; readonly label: string }> = [
  { id: "shares", label: "Shares" },
  { id: "commitments", label: "Polynomial" },
  { id: "reconstruct", label: "Reconstruct" },
  { id: "ledger", label: "Ledger" },
];

export function App() {
  const [ceremony, setCeremony] = useState<CeremonyState | null>(null);
  const [tab, setTab] = useState<TabId>("shares");
  const [outcome, setOutcome] = useState<ReconstructionOutcome | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    if (notice === null) {
      return;
    }
    const timer = window.setTimeout(() => setNotice(null), 3600);
    return () => window.clearTimeout(timer);
  }, [notice]);

  function showNotice(message: string): void {
    setNotice(message);
  }

  function handleCreate(input: CeremonyInput): void {
    const state = createCeremony(input);
    setCeremony(state);
    setOutcome(null);
    setTab("shares");
    showNotice("Created a " + String(state.threshold) + "-of-" + String(state.total) + " ceremony");
  }

  function handleFlip(index: number): void {
    if (ceremony === null) {
      return;
    }
    setCeremony(flipShareBit(ceremony, index));
    setOutcome(null);
    showNotice("Flipped a bit in share " + String(index) + "; verifiers now reject it");
  }

  function handleRestore(index: number): void {
    if (ceremony === null) {
      return;
    }
    setCeremony(restoreShare(ceremony, index));
    setOutcome(null);
    showNotice("Share " + String(index) + " restored from the dealer's original output");
  }

  function handleToggle(index: number): void {
    if (ceremony === null) {
      return;
    }
    setCeremony(toggleSelected(ceremony, index));
    setOutcome(null);
  }

  function handleReconstruct(): void {
    if (ceremony === null) {
      return;
    }
    setOutcome(reconstructSelected(ceremony));
  }

  function handleResetSelection(): void {
    if (ceremony === null) {
      return;
    }
    setCeremony(selectFirstShares(ceremony));
    setOutcome(null);
    showNotice("Selection reset to the first " + String(ceremony.threshold) + " shares");
  }

  function handleNewCeremony(): void {
    setCeremony(null);
    setOutcome(null);
    setTab("shares");
    showNotice("Workbench cleared; configure a new ceremony");
  }

  function handleCopy(value: string): void {
    navigator.clipboard
      .writeText(value)
      .then(() => showNotice("Copied to clipboard"))
      .catch(() => showNotice("Clipboard is unavailable in this context"));
  }

  const validCount = ceremony === null ? 0 : ceremony.shares.filter((entry) => entry.ok).length;

  return (
    <div className="app">
      <header className="app-header">
        <div>
          <p className="eyebrow">threshold cryptography · feldman vss</p>
          <h1>Verifiable Secret Sharing</h1>
          <p className="lede">
            Split a secret into shares that reconstruct only at the threshold, and let anyone check
            each share against public commitments before trusting it.
          </p>
        </div>
        <span className="badge badge--local">runs in your browser</span>
      </header>

      <main className="workspace">
        <CeremonyForm onCreate={handleCreate} />

        <section className="workbench" aria-label="Ceremony workbench">
          {ceremony === null ? (
            <div className="panel empty-state">
              <p className="eyebrow">empty workbench</p>
              <h2>Start a ceremony</h2>
              <ol>
                <li>Pick a safe-prime group and a threshold t of n shares.</li>
                <li>Type a secret; it is encoded into a field element locally.</li>
                <li>Inspect the commitments, flip bits in a share, and watch verification fail.</li>
              </ol>
              <p className="hint">
                Everything is computed in this tab by the zero-dependency TypeScript SDK. The demo
                group keeps the browser quick; switch to rfc3526-2048 for a production-sized group.
              </p>
            </div>
          ) : (
            <>
              <div className="workbench-header">
                <div>
                  <p className="eyebrow">active ceremony</p>
                  <h2>
                    {ceremony.threshold} of {ceremony.total} shares
                  </h2>
                </div>
                <div className="actions">
                  <button type="button" className="button button--small" onClick={handleResetSelection}>
                    Select first t
                  </button>
                  <button type="button" className="button button--small" onClick={handleNewCeremony}>
                    New ceremony
                  </button>
                </div>
              </div>

              {ceremony.tampered.length > 0 ? (
                <div className="banner banner--warn" role="status">
                  <strong>{ceremony.tampered.length} share(s) fail Feldman verification.</strong> The
                  polynomial commitments no longer match the listed shares; reconstruction refuses
                  them.
                </div>
              ) : null}

              <div className="stat-grid">
                <div className="stat">
                  <span className="stat-label">Group</span>
                  <strong>{ceremony.group.name}</strong>
                  <span className="stat-meta">{ceremony.group.p.toString(2).length}-bit modulus</span>
                </div>
                <div className="stat">
                  <span className="stat-label">Threshold</span>
                  <strong>
                    {ceremony.threshold} of {ceremony.total}
                  </strong>
                  <span className="stat-meta">{ceremony.selected.length} selected</span>
                </div>
                <div className="stat">
                  <span className="stat-label">Feldman valid</span>
                  <strong>
                    {validCount} / {ceremony.total}
                  </strong>
                  <span className="stat-meta">{ceremony.tampered.length} faulty</span>
                </div>
                <div className="stat">
                  <span className="stat-label">Payload</span>
                  <strong>{formatBytes(ceremony.payloadJson.length)}</strong>
                  <span className="stat-meta">checksum {shortChecksum(ceremony.checksum)}</span>
                </div>
              </div>

              <nav className="tabs" role="tablist" aria-label="Ceremony views">
                {TABS.map((candidate) => (
                  <button
                    key={candidate.id}
                    type="button"
                    role="tab"
                    id={"tab-" + candidate.id}
                    aria-selected={tab === candidate.id}
                    aria-controls={"panel-" + candidate.id}
                    className={"tab" + (tab === candidate.id ? " tab--active" : "")}
                    onClick={() => setTab(candidate.id)}
                  >
                    {candidate.label}
                  </button>
                ))}
              </nav>

              <div
                className="tab-panel"
                role="tabpanel"
                id={"panel-" + tab}
                aria-labelledby={"tab-" + tab}
              >
                {tab === "shares" ? (
                  <ShareGrid
                    state={ceremony}
                    onToggle={handleToggle}
                    onFlip={handleFlip}
                    onRestore={handleRestore}
                    onCopy={handleCopy}
                  />
                ) : null}
                {tab === "commitments" ? (
                  <CommitmentsPanel state={ceremony} onNotice={showNotice} />
                ) : null}
                {tab === "reconstruct" ? (
                  <ReconstructPanel state={ceremony} outcome={outcome} onReconstruct={handleReconstruct} />
                ) : null}
                {tab === "ledger" ? (
                  <LedgerPanel state={ceremony} onNotice={showNotice} />
                ) : null}
              </div>
            </>
          )}
        </section>
      </main>

      <footer className="app-footer">
        <p>
          Shamir (t, n) sharing with Feldman commitments. Share values live in Z_q, commitments and
          verification in Z_p where p = 2q + 1 is a safe prime.
        </p>
        <p className="hint">
          MIT licensed. The demo-256 group is for tests and this playground only; use
          rfc3526-2048 for real secrets.
        </p>
      </footer>

      {notice !== null ? (
        <div className="toast" role="status">
          {notice}
        </div>
      ) : null}
    </div>
  );
}
