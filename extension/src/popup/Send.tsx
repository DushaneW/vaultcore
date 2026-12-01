import { useEffect, useState } from "react";
import { formatSats } from "../core/amount";
import type { Esplora, FeeEstimates, Network } from "../core/esplora";
import type { ScanResult } from "../core/scan";
import { prepareSend, type PreparedSend } from "../core/send";
import type { WalletHandle } from "../core/wallet";

interface Props {
  wallet: WalletHandle;
  esplora: Esplora;
  network: Network;
  funds: ScanResult;
  onClose(): void;
}

type Step =
  | { kind: "form" }
  | { kind: "review"; prepared: PreparedSend }
  | { kind: "sent"; txid: string };

export function Send({ wallet, esplora, network, funds, onClose }: Props) {
  const [step, setStep] = useState<Step>({ kind: "form" });
  const [fees, setFees] = useState<FeeEstimates | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    esplora.fees().then(setFees, () => setFees(null));
  }, [esplora]);

  if (step.kind === "sent") {
    return (
      <section>
        <h2>Sent</h2>
        <p className="muted">Transaction ID</p>
        <code>{step.txid}</code>
        <a href={`https://mempool.space/${network}/tx/${step.txid}`} target="_blank" rel="noreferrer">
          View on mempool.space
        </a>
        <button onClick={onClose}>Done</button>
      </section>
    );
  }

  if (step.kind === "review") {
    const { review, built } = step.prepared;
    return (
      <section>
        <h2>Review</h2>
        <ul className="outputs">
          {review.outputs.map((o, i) => (
            <li key={i} className={o.destination}>
              <span className="tag">
                {o.destination === "external" ? "Pay" : o.destination === "change" ? "Change (verified)" : "To self"}
              </span>
              <code>{o.address ?? "non-standard script"}</code>
              <strong>{formatSats(o.value)}</strong>
            </li>
          ))}
        </ul>
        <dl>
          <dt>Network fee</dt>
          <dd>
            {formatSats(review.fee)} ({review.feeRateSatVb.toFixed(1)} sat/vB)
          </dd>
          <dt>Total leaving wallet</dt>
          <dd>{formatSats(-review.balanceChange)}</dd>
          <dt>Coin selection</dt>
          <dd>{built.strategy}</dd>
        </dl>
        {review.warnings.map((w) => (
          <p key={w} className="warning">
            {w}
          </p>
        ))}
        {error && <p className="error">{error}</p>}
        <button
          disabled={busy}
          onClick={async () => {
            setBusy(true);
            setError("");
            try {
              const signed = wallet.signAndFinalize(built.psbt);
              const txid = await esplora.broadcast(signed.hex);
              if (txid !== signed.txid) {
                throw new Error(`Server reported txid ${txid}, expected ${signed.txid}`);
              }
              setStep({ kind: "sent", txid });
            } catch (e) {
              setError(e instanceof Error ? e.message : String(e));
            } finally {
              setBusy(false);
            }
          }}
        >
          {busy ? "Signing…" : "Sign and send"}
        </button>
        <button className="secondary" onClick={() => setStep({ kind: "form" })}>
          Back
        </button>
      </section>
    );
  }

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        const data = new FormData(e.currentTarget);
        setError("");
        try {
          const prepared = prepareSend(wallet, funds, {
            address: String(data.get("address")),
            amount: String(data.get("amount")),
            feeRate: Number(data.get("feeRate")),
          });
          setStep({ kind: "review", prepared });
        } catch (err) {
          setError(err instanceof Error ? err.message : String(err));
        }
      }}
    >
      <h2>Send</h2>
      <p className="muted">Available {formatSats(funds.confirmed)} tBTC</p>
      <label>
        Recipient address
        <input name="address" autoComplete="off" spellCheck={false} placeholder="tb1q…" />
      </label>
      <label>
        Amount (tBTC)
        <input name="amount" inputMode="decimal" autoComplete="off" placeholder="0.0001" />
      </label>
      <label>
        Fee rate (sat/vB)
        <input name="feeRate" type="number" min={1} step={1} defaultValue={fees?.halfHour ?? 2} key={fees?.halfHour} />
      </label>
      {fees && (
        <p className="muted small">
          Next block {fees.fastest} · 30 min {fees.halfHour} · 1 hour {fees.hour}
        </p>
      )}
      {error && <p className="error">{error}</p>}
      <button type="submit">Review</button>
      <button type="button" className="secondary" onClick={onClose}>
        Cancel
      </button>
    </form>
  );
}
