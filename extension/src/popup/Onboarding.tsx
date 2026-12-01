import { useMemo, useState } from "react";
import type { Network } from "../core/esplora";
import type { Core } from "../core/wallet";

interface Props {
  core: Core;
  onDone(phrase: string, password: string, network: Network): Promise<void>;
}

type Step = "choose" | "show" | "confirm" | "import" | "password";

const MIN_PASSWORD = 10;

export function Onboarding({ core, onDone }: Props) {
  const [step, setStep] = useState<Step>("choose");
  const [phrase, setPhrase] = useState("");
  const [network, setNetwork] = useState<Network>("testnet4");
  const [error, setError] = useState("");

  const words = phrase.split(" ");
  // Ask for three positions so a skipped backup is caught before funds arrive.
  const quiz = useMemo(() => pickPositions(phrase.split(" ").length, 3), [phrase]);

  if (step === "choose") {
    return (
      <section>
        <h1>VaultCore</h1>
        <p className="muted">Bitcoin test-network wallet. Never send real bitcoin here.</p>
        <label>
          Network
          <select value={network} onChange={(e) => setNetwork(e.target.value as Network)}>
            <option value="testnet4">testnet4</option>
            <option value="signet">signet</option>
          </select>
        </label>
        <button
          onClick={() => {
            setPhrase(core.generateMnemonic(12));
            setStep("show");
          }}
        >
          Create a new wallet
        </button>
        <button className="secondary" onClick={() => setStep("import")}>
          Import a recovery phrase
        </button>
      </section>
    );
  }

  if (step === "show") {
    return (
      <section>
        <h2>Write down these words</h2>
        <p className="muted">They are the only way to recover this wallet.</p>
        <ol className="words">
          {words.map((w, i) => (
            <li key={i}>{w}</li>
          ))}
        </ol>
        <button onClick={() => setStep("confirm")}>I wrote them down</button>
      </section>
    );
  }

  if (step === "confirm") {
    return (
      <form
        onSubmit={(e) => {
          e.preventDefault();
          const data = new FormData(e.currentTarget);
          const ok = quiz.every((pos) => String(data.get(`w${pos}`)).trim().toLowerCase() === words[pos]);
          if (ok) {
            setError("");
            setStep("password");
          } else {
            setError("Those words do not match. Check your backup.");
          }
        }}
      >
        <h2>Check your backup</h2>
        {quiz.map((pos) => (
          <label key={pos}>
            Word #{pos + 1}
            <input name={`w${pos}`} autoComplete="off" spellCheck={false} />
          </label>
        ))}
        {error && <p className="error">{error}</p>}
        <button type="submit">Continue</button>
        <button type="button" className="secondary" onClick={() => setStep("show")}>
          Show the words again
        </button>
      </form>
    );
  }

  if (step === "import") {
    return (
      <form
        onSubmit={(e) => {
          e.preventDefault();
          const normalized = phrase.trim().toLowerCase().split(/\s+/).join(" ");
          if (!core.validateMnemonic(normalized)) {
            setError("Not a valid recovery phrase. Check spelling and word order.");
            return;
          }
          setPhrase(normalized);
          setError("");
          setStep("password");
        }}
      >
        <h2>Import a recovery phrase</h2>
        <textarea
          rows={4}
          value={phrase}
          onChange={(e) => setPhrase(e.target.value)}
          autoComplete="off"
          spellCheck={false}
        />
        {error && <p className="error">{error}</p>}
        <button type="submit">Continue</button>
        <button type="button" className="secondary" onClick={() => setStep("choose")}>
          Back
        </button>
      </form>
    );
  }

  return (
    <form
      onSubmit={async (e) => {
        e.preventDefault();
        const data = new FormData(e.currentTarget);
        const password = String(data.get("password"));
        if (password.length < MIN_PASSWORD) {
          setError(`Use at least ${MIN_PASSWORD} characters.`);
          return;
        }
        if (password !== String(data.get("repeat"))) {
          setError("Passwords do not match.");
          return;
        }
        setError("");
        await onDone(phrase, password, network);
      }}
    >
      <h2>Set a password</h2>
      <p className="muted">It encrypts the phrase on this device. It cannot recover the wallet.</p>
      <label>
        Password
        <input name="password" type="password" autoComplete="new-password" />
      </label>
      <label>
        Repeat
        <input name="repeat" type="password" autoComplete="new-password" />
      </label>
      {error && <p className="error">{error}</p>}
      <button type="submit">Create wallet</button>
    </form>
  );
}

function pickPositions(length: number, count: number): number[] {
  const picked = new Set<number>();
  const random = new Uint32Array(1);
  while (picked.size < Math.min(count, length)) {
    crypto.getRandomValues(random);
    picked.add(random[0]! % length);
  }
  return [...picked].sort((a, b) => a - b);
}
