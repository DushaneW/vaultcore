// Address discovery with a BIP-44 style gap limit.
//
// Each chain (receive, change) is walked until `gapLimit` consecutive
// addresses have never been used. Lookups run a batch at a time so a fresh
// wallet costs one round of parallel requests per chain.

import type { AddressUtxo } from "./esplora";

export interface AddressSource {
  address(change: boolean, index: number): string;
}

export interface ChainLookup {
  activity(address: string): Promise<{ txCount: number }>;
  utxos(address: string): Promise<AddressUtxo[]>;
}

export interface WalletUtxo extends AddressUtxo {
  address: string;
  change: boolean;
  index: number;
}

export interface ScanResult {
  utxos: WalletUtxo[];
  confirmed: number;
  unconfirmed: number;
  /** First receive index that has never been used. */
  nextReceive: number;
  /** First change index that has never been used. */
  nextChange: number;
}

export const DEFAULT_GAP_LIMIT = 20;

export async function scan(
  wallet: AddressSource,
  chain: ChainLookup,
  gapLimit = DEFAULT_GAP_LIMIT,
): Promise<ScanResult> {
  if (!Number.isInteger(gapLimit) || gapLimit < 1) {
    throw new Error("gap limit must be a positive integer");
  }
  const [receive, change] = await Promise.all([
    scanChain(wallet, chain, false, gapLimit),
    scanChain(wallet, chain, true, gapLimit),
  ]);
  const utxos = [...receive.utxos, ...change.utxos];
  let confirmed = 0;
  let unconfirmed = 0;
  for (const u of utxos) {
    if (u.confirmed) confirmed += u.value;
    else unconfirmed += u.value;
  }
  return {
    utxos,
    confirmed,
    unconfirmed,
    nextReceive: receive.lastUsed + 1,
    nextChange: change.lastUsed + 1,
  };
}

async function scanChain(
  wallet: AddressSource,
  chain: ChainLookup,
  change: boolean,
  gapLimit: number,
): Promise<{ lastUsed: number; utxos: WalletUtxo[] }> {
  let lastUsed = -1;
  let start = 0;
  const utxos: WalletUtxo[] = [];
  // Keep going until the `gapLimit` addresses after the last used one are checked.
  while (start < lastUsed + gapLimit + 1) {
    const end = lastUsed + gapLimit + 1;
    const indexes = Array.from({ length: end - start }, (_, i) => start + i);
    const results = await Promise.all(
      indexes.map(async (index) => {
        const address = wallet.address(change, index);
        const { txCount } = await chain.activity(address);
        return { index, address, used: txCount > 0 };
      }),
    );
    const used = results.filter((r) => r.used);
    const found = await Promise.all(
      used.map(async ({ index, address }) =>
        (await chain.utxos(address)).map((u) => ({ ...u, address, change, index })),
      ),
    );
    utxos.push(...found.flat());
    for (const r of used) lastUsed = Math.max(lastUsed, r.index);
    start = end;
  }
  return { lastUsed, utxos };
}
