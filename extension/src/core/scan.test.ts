import { describe, expect, it } from "vitest";
import type { AddressUtxo } from "./esplora";
import { scan, type AddressSource, type ChainLookup } from "./scan";

const wallet: AddressSource = {
  address: (change, index) => `${change ? "c" : "r"}${index}`,
};

function chain(used: Record<string, AddressUtxo[]>) {
  const asked: string[] = [];
  const lookup: ChainLookup = {
    activity: async (address) => {
      asked.push(address);
      return { txCount: address in used ? 1 : 0 };
    },
    utxos: async (address) => used[address] ?? [],
  };
  return { lookup, asked };
}

const utxo = (value: number, confirmed = true): AddressUtxo => ({
  txid: "b".repeat(64),
  vout: 0,
  value,
  confirmed,
});

describe("scan", () => {
  it("checks exactly one gap of addresses on an empty wallet", async () => {
    const { lookup, asked } = chain({});
    const result = await scan(wallet, lookup, 5);
    expect(result).toMatchObject({ nextReceive: 0, nextChange: 0, confirmed: 0 });
    expect(asked.filter((a) => a.startsWith("r")).sort()).toEqual(["r0", "r1", "r2", "r3", "r4"]);
  });

  it("follows used addresses past the first batch", async () => {
    const { lookup, asked } = chain({ r3: [utxo(1000)], r7: [utxo(2000)] });
    const result = await scan(wallet, lookup, 5);
    expect(result.nextReceive).toBe(8);
    // After r7 it still has to confirm r8..r12 are empty.
    expect(asked).toContain("r12");
    expect(asked).not.toContain("r13");
    expect(result.confirmed).toBe(3000);
  });

  it("stops at the gap", async () => {
    const { lookup } = chain({ r0: [utxo(1)], r6: [utxo(1)] });
    // r1..r5 is a gap of 5, so r6 is never reached.
    const result = await scan(wallet, lookup, 5);
    expect(result.nextReceive).toBe(1);
    expect(result.utxos).toHaveLength(1);
  });

  it("tracks change separately and tags UTXOs with their slot", async () => {
    const { lookup } = chain({ r0: [utxo(500)], c2: [utxo(300, false)] });
    const result = await scan(wallet, lookup, 5);
    expect(result.nextChange).toBe(3);
    expect(result.unconfirmed).toBe(300);
    expect(result.utxos).toContainEqual(
      expect.objectContaining({ address: "c2", change: true, index: 2, value: 300 }),
    );
  });

  it("counts a used but emptied address", async () => {
    const { lookup } = chain({ r0: [] });
    const result = await scan(wallet, lookup, 3);
    expect(result.nextReceive).toBe(1);
    expect(result.utxos).toEqual([]);
  });

  it("rejects a nonsensical gap limit", async () => {
    await expect(scan(wallet, chain({}).lookup, 0)).rejects.toThrow();
  });
});
