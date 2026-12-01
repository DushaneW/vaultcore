import { useState } from "react";

interface Props {
  onUnlock(password: string): void;
  onForget(): Promise<void>;
}

export function Unlock({ onUnlock, onForget }: Props) {
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [confirmForget, setConfirmForget] = useState(false);

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        const password = String(new FormData(e.currentTarget).get("password"));
        setBusy(true);
        // Let the button repaint before Argon2 blocks the thread.
        setTimeout(() => {
          try {
            onUnlock(password);
          } catch {
            setError("Wrong password");
            setBusy(false);
          }
        }, 0);
      }}
    >
      <h1>VaultCore</h1>
      <label>
        Password
        <input name="password" type="password" autoFocus autoComplete="current-password" />
      </label>
      {error && <p className="error">{error}</p>}
      <button type="submit" disabled={busy}>
        {busy ? "Unlocking…" : "Unlock"}
      </button>
      {confirmForget ? (
        <div className="danger">
          <p>Remove the wallet from this browser? Only your recovery phrase can bring it back.</p>
          <button type="button" className="secondary" onClick={() => setConfirmForget(false)}>
            Cancel
          </button>
          <button type="button" className="destructive" onClick={() => void onForget()}>
            Remove wallet
          </button>
        </div>
      ) : (
        <button type="button" className="link" onClick={() => setConfirmForget(true)}>
          Forgot password?
        </button>
      )}
    </form>
  );
}
