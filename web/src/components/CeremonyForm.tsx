import { useState, type ChangeEvent, type FormEvent } from "react";
import { getGroup, listGroups } from "vss-sdk";

import { DEFAULT_SECRET, type CeremonyInput } from "../lib/ceremony";
import { describeError, encodeSecretText } from "../lib/format";

interface CeremonyFormProps {
  readonly onCreate: (input: CeremonyInput) => void;
}

const MAX_VISUAL_SHARES = 20;

export function CeremonyForm({ onCreate }: CeremonyFormProps) {
  const groups = listGroups();
  const [groupName, setGroupName] = useState("demo-256");
  const [threshold, setThreshold] = useState(3);
  const [total, setTotal] = useState(5);
  const [secretText, setSecretText] = useState(DEFAULT_SECRET);
  const [error, setError] = useState<string | null>(null);

  const group = getGroup(groupName);
  const secretBytes = encodeSecretText(secretText).length;
  const overCapacity = secretBytes > group.maxSecretBytes;

  function handleTotalChange(event: ChangeEvent<HTMLInputElement>): void {
    const value = Number(event.target.value);
    setTotal(value);
    if (value < threshold) {
      setThreshold(value);
    }
  }

  function handleThresholdChange(event: ChangeEvent<HTMLInputElement>): void {
    const value = Number(event.target.value);
    setThreshold(Math.min(value, total));
  }

  function handleSubmit(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    try {
      onCreate({ secretText, threshold, total, groupName });
      setError(null);
    } catch (caught) {
      setError(describeError(caught));
    }
  }

  function handleReset(): void {
    setGroupName("demo-256");
    setThreshold(3);
    setTotal(5);
    setSecretText(DEFAULT_SECRET);
    setError(null);
  }

  return (
    <form className="panel ceremony-form" onSubmit={handleSubmit}>
      <div className="panel-heading">
        <div>
          <p className="eyebrow">dealer configuration</p>
          <h2>Ceremony</h2>
        </div>
        <span className="badge badge--local">local</span>
      </div>

      <label className="field">
        <span>Safe-prime group</span>
        <select
          value={groupName}
          onChange={(event) => setGroupName(event.target.value)}
          aria-describedby="group-hint"
        >
          {groups.map((candidate) => (
            <option key={candidate.name} value={candidate.name}>
              {candidate.name}
              {candidate.production ? " (production)" : " (demo)"}
            </option>
          ))}
        </select>
      </label>
      <p className="hint" id="group-hint">
        p is {group.p.toString(2).length} bits; a secret may be up to {group.maxSecretBytes} bytes.{" "}
        {group.description}
      </p>

      <div className="slider-grid">
        <label className="field">
          <span>
            Threshold <strong>{threshold}</strong>
          </span>
          <input
            type="range"
            min={1}
            max={MAX_VISUAL_SHARES}
            value={threshold}
            onChange={handleThresholdChange}
          />
        </label>
        <label className="field">
          <span>
            Shares <strong>{total}</strong>
          </span>
          <input
            type="range"
            min={1}
            max={MAX_VISUAL_SHARES}
            value={total}
            onChange={handleTotalChange}
          />
        </label>
      </div>
      <p className="hint">
        Any {threshold} of the {total} shares reconstruct the secret. The SDK supports up to 255
        shares; the playground caps the grid at {MAX_VISUAL_SHARES}.
      </p>

      <label className="field">
        <span>Secret</span>
        <textarea
          value={secretText}
          onChange={(event) => setSecretText(event.target.value)}
          rows={3}
          maxLength={1024}
          spellCheck={false}
        />
      </label>
      <p className={"byte-counter" + (overCapacity ? " byte-counter--bad" : "")}>
        {secretBytes} / {group.maxSecretBytes} bytes
      </p>
      {overCapacity ? (
        <p className="inline-error" role="alert">
          This secret is too large for {group.name}. Shorten it or switch to rfc3526-2048.
        </p>
      ) : null}
      {error !== null ? (
        <p className="inline-error" role="alert">
          {error}
        </p>
      ) : null}

      <div className="actions">
        <button type="submit" className="button button--primary" disabled={overCapacity}>
          Generate shares
        </button>
        <button type="button" className="button" onClick={handleReset}>
          Reset form
        </button>
      </div>
    </form>
  );
}
