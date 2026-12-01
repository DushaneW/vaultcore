import { useEffect, useState } from "react";
import type { Network } from "../core/esplora";
import { forgetWallet, loadWallet, saveWallet, type KeyValueArea } from "../core/storage";
import { loadCore, type Core, type WalletHandle } from "../core/wallet";
import { Home } from "./Home";
import { Onboarding } from "./Onboarding";
import { Unlock } from "./Unlock";

type State =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "onboarding"; core: Core }
  | { kind: "locked"; core: Core; vault: Uint8Array; network: Network }
  | { kind: "unlocked"; core: Core; wallet: WalletHandle; network: Network };

const area: KeyValueArea = chrome.storage.local;

export function App() {
  const [state, setState] = useState<State>({ kind: "loading" });

  useEffect(() => {
    (async () => {
      const core = await loadCore();
      const stored = await loadWallet(area);
      setState(stored ? { kind: "locked", core, ...stored } : { kind: "onboarding", core });
    })().catch((e: unknown) => setState({ kind: "error", message: String(e) }));
  }, []);

  // Free the WebAssembly copy of the keys when the popup closes.
  useEffect(() => {
    if (state.kind !== "unlocked") return;
    const wallet = state.wallet;
    const free = () => wallet.free();
    window.addEventListener("pagehide", free);
    return () => window.removeEventListener("pagehide", free);
  }, [state]);

  switch (state.kind) {
    case "loading":
      return <p className="muted">Loading…</p>;
    case "error":
      return <p className="error">{state.message}</p>;
    case "onboarding":
      return (
        <Onboarding
          core={state.core}
          onDone={async (phrase, password, network) => {
            const vault = state.core.sealVault(phrase, password);
            await saveWallet(area, { vault, network });
            setState({
              kind: "unlocked",
              core: state.core,
              wallet: state.core.openWallet(phrase, network),
              network,
            });
          }}
        />
      );
    case "locked":
      return (
        <Unlock
          onUnlock={(password) => {
            const phrase = state.core.openVault(state.vault, password);
            setState({
              kind: "unlocked",
              core: state.core,
              wallet: state.core.openWallet(phrase, state.network),
              network: state.network,
            });
          }}
          onForget={async () => {
            await forgetWallet(area);
            setState({ kind: "onboarding", core: state.core });
          }}
        />
      );
    case "unlocked":
      return (
        <Home
          wallet={state.wallet}
          network={state.network}
          onLock={async () => {
            state.wallet.free();
            const stored = await loadWallet(area);
            if (stored) setState({ kind: "locked", core: state.core, ...stored });
          }}
        />
      );
  }
}
