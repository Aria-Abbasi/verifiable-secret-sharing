import { useCallback, useEffect, useState } from "react";

import type { CeremonyState } from "../lib/ceremony";
import {
  createLedgerClient,
  type AuditVerifyResult,
  type CeremonyRecord,
} from "../lib/api";
import { describeError, shortChecksum } from "../lib/format";

interface LedgerPanelProps {
  readonly state: CeremonyState | null;
  readonly onNotice: (message: string) => void;
}

type Phase = "loading" | "ready" | "error";

export function LedgerPanel({ state, onNotice }: LedgerPanelProps) {
  const [client] = useState(() => createLedgerClient());
  const [phase, setPhase] = useState<Phase>("loading");
  const [error, setError] = useState<string | null>(null);
  const [records, setRecords] = useState<CeremonyRecord[]>([]);
  const [total, setTotal] = useState(0);
  const [audit, setAudit] = useState<AuditVerifyResult | null>(null);
  const [registering, setRegistering] = useState(false);
  const [checking, setChecking] = useState(false);

  const refresh = useCallback(async (): Promise<void> => {
    setPhase("loading");
    setError(null);
    try {
      const page = await client.listCeremonies(8, 0);
      setRecords([...page.items]);
      setTotal(page.total);
      setPhase("ready");
    } catch (caught) {
      setError(describeError(caught));
      setPhase("error");
    }
  }, [client]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  async function register(): Promise<void> {
    if (state === null) {
      return;
    }
    setRegistering(true);
    try {
      await client.registerCeremony({
        group: state.group.name,
        threshold: state.threshold,
        total: state.total,
        secretLength: state.secretLength,
        commitments: state.commitments.map((commitment) => commitment.toString()),
      });
      onNotice("Ceremony metadata registered in the ledger");
      await refresh();
    } catch (caught) {
      setError(describeError(caught));
      setPhase("error");
    } finally {
      setRegistering(false);
    }
  }

  async function checkAudit(): Promise<void> {
    setChecking(true);
    try {
      const result = await client.verifyAudit();
      setAudit(result);
      onNotice(result.ok ? "Audit hash chain verified" : "Audit hash chain is broken");
    } catch (caught) {
      setError(describeError(caught));
    } finally {
      setChecking(false);
    }
  }

  return (
    <div className="panel-stack">
      <section className="panel">
        <div className="panel-heading">
          <div>
            <p className="eyebrow">optional service</p>
            <h2>Ceremony ledger</h2>
          </div>
          <span className="badge">{client.baseUrl}</span>
        </div>
        <p className="hint">
          The ledger stores public metadata only: group, threshold, commitment list and secret
          length. Secrets and share values never leave this tab. Start the API with
          <code> make run </code> to use it.
        </p>
        <div className="actions">
          <button type="button" className="button" onClick={() => void refresh()}>
            Refresh
          </button>
          <button
            type="button"
            className="button button--primary"
            onClick={() => void register()}
            disabled={state === null || registering}
          >
            {registering ? "Registering..." : "Register this ceremony"}
          </button>
          <button
            type="button"
            className="button"
            onClick={() => void checkAudit()}
            disabled={checking}
          >
            {checking ? "Verifying..." : "Verify audit chain"}
          </button>
        </div>

        {phase === "loading" ? <p className="hint">Loading ledger records...</p> : null}
        {phase === "error" ? (
          <div className="banner banner--warn" role="alert">
            <strong>Ledger unavailable.</strong> {error}
            <div className="actions">
              <button type="button" className="button button--small" onClick={() => void refresh()}>
                Retry
              </button>
            </div>
          </div>
        ) : null}
        {phase === "ready" && records.length === 0 ? (
          <p className="empty-note">No ceremonies registered yet. Create one above and register it.</p>
        ) : null}
        {records.length > 0 ? (
          <ul className="record-list">
            {records.map((record) => (
              <li key={record.id}>
                <div>
                  <strong>{record.group}</strong>
                  <span className="record-meta">
                    {record.threshold} of {record.total} shares, {record.secretLength} secret bytes
                  </span>
                </div>
                <div className="record-side">
                  <code>{shortChecksum(record.id)}</code>
                  <span className="record-meta">{record.createdAt.replace("T", " ").replace("Z", " UTC")}</span>
                </div>
              </li>
            ))}
          </ul>
        ) : null}
        {phase === "ready" ? <p className="hint">Ledger total: {total} record(s).</p> : null}
      </section>

      {audit !== null ? (
        <section className="panel">
          <h2>Audit chain</h2>
          <div className={"banner " + (audit.ok ? "banner--ok" : "banner--warn")} role="status">
            {audit.ok
              ? "Hash chain intact across " + String(audit.entries) + " entries."
              : "Hash chain broken at entry " + String(audit.firstBadSeq) + " (" + String(audit.reason) + ")."}
          </div>
          <dl className="hash-list">
            <div>
              <dt>Entries</dt>
              <dd>{audit.entries}</dd>
            </div>
            <div>
              <dt>Head</dt>
              <dd>
                <code>{audit.head}</code>
              </dd>
            </div>
          </dl>
        </section>
      ) : null}
    </div>
  );
}