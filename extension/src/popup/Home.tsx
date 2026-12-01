import { useCallback, useEffect, useMemo, useState } from "react";
import { formatSats } from "../core/amount";
import { Esplora, type Network } from "../core/esplora";
import { scan, type ScanResult } from "../core/scan";
import type { WalletHandle } from "../core/wallet";
import { Send } from "./Send";

interface Props {
  wallet: WalletHandle;
  network: Network;
  onLock(): void;
}

export function Home({ wallet, network, onLock }: Props) {
  const esplora = useMemo(() => Esplora.forNetwork(network), [network]);
  const [funds, setFunds] = useState<ScanResult | null>(null);
  const [error, setError] = useState("");
  const [sending, setSending] = useState(false);
  const [copied, setCopied] = useState(false);

  const refresh = useCallback(async () => {
    setError("");
    try {
      setFunds(await scan(wallet, esplora));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, [wallet, esplora]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  if (sending && funds) {
    return (
      <Send
        wallet={wallet}
        esplora={esplora}
        network={network}
        funds={funds}
        onClose={() => {
          setSending(false);
          void refresh();
        }}
      />
    );
  }

  const receive = funds ? wallet.address(false, funds.nextReceive) : null;

  return (
    <section>
      <header className="row">
        <span className="badge">{network}</span>
        <button className="link" onClick={onLock}>
          Lock
        </button>
      </header>

      <div className="balance">
        {funds ? (
          <>
            <strong>{formatSats(funds.confirmed)} tBTC</strong>
            {funds.unconfirmed !== 0 && (
              <span className="muted">+{formatSats(funds.unconfirmed)} pending</span>
            )}
          </>
        ) : (
          <span className="muted">Scanning addresses…</span>
        )}
      </div>
      {error && <p className="error">{error}</p>}

      {receive && (
        <div className="receive">
          <span className="muted">Receive address</span>
          <code>{receive}</code>
          <button
            className="secondary"
            onClick={async () => {
              await navigator.clipboard.writeText(receive);
              setCopied(true);
              setTimeout(() => setCopied(false), 1500);
            }}
          >
            {copied ? "Copied" : "Copy"}
          </button>
        </div>
      )}

      <div className="row">
        <button disabled={!funds || funds.utxos.length === 0} onClick={() => setSending(true)}>
          Send
        </button>
        <button className="secondary" onClick={() => void refresh()}>
          Refresh
        </button>
      </div>
      <p className="muted small">Fingerprint {wallet.masterFingerprint()}</p>
    </section>
  );
}
