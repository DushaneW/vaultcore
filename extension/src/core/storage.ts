// Persistent state. The only secret stored is the sealed vault blob; the
// mnemonic and the unlocked wallet live in popup memory and vanish with it.

import type { Network } from "./esplora";

export interface StoredWallet {
  vault: Uint8Array;
  network: Network;
}

/** The subset of chrome.storage.StorageArea this module uses. */
export interface KeyValueArea {
  get(key: string): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(key: string): Promise<void>;
}

const KEY = "wallet";

export async function loadWallet(area: KeyValueArea): Promise<StoredWallet | null> {
  const value = (await area.get(KEY))[KEY];
  if (value === undefined) return null;
  if (
    typeof value !== "object" ||
    value === null ||
    typeof (value as { vault?: unknown }).vault !== "string" ||
    !["testnet4", "signet"].includes((value as { network?: unknown }).network as string)
  ) {
    throw new Error("stored wallet is corrupted");
  }
  const { vault, network } = value as { vault: string; network: Network };
  return { vault: fromBase64(vault), network };
}

export async function saveWallet(area: KeyValueArea, wallet: StoredWallet): Promise<void> {
  await area.set({ [KEY]: { vault: toBase64(wallet.vault), network: wallet.network } });
}

export async function forgetWallet(area: KeyValueArea): Promise<void> {
  await area.remove(KEY);
}

function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

function fromBase64(text: string): Uint8Array {
  const binary = atob(text);
  return Uint8Array.from(binary, (c) => c.charCodeAt(0));
}
