import { describe, expect, it } from "vitest";
import { forgetWallet, loadWallet, saveWallet, type KeyValueArea } from "./storage";

function memoryArea(): KeyValueArea & { data: Record<string, unknown> } {
  const data: Record<string, unknown> = {};
  return {
    data,
    get: async (key) => (key in data ? { [key]: data[key] } : {}),
    set: async (items) => {
      Object.assign(data, items);
    },
    remove: async (key) => {
      delete data[key];
    },
  };
}

describe("wallet storage", () => {
  it("is empty at first", async () => {
    expect(await loadWallet(memoryArea())).toBeNull();
  });

  it("round-trips every byte value", async () => {
    const area = memoryArea();
    const vault = Uint8Array.from({ length: 256 }, (_, i) => i);
    await saveWallet(area, { vault, network: "signet" });
    expect(await loadWallet(area)).toEqual({ vault, network: "signet" });
  });

  it("stores the vault as text, not raw bytes", async () => {
    const area = memoryArea();
    await saveWallet(area, { vault: new Uint8Array([1, 2, 3]), network: "testnet4" });
    expect(area.data.wallet).toEqual({ vault: "AQID", network: "testnet4" });
  });

  it("rejects corrupted entries", async () => {
    const area = memoryArea();
    area.data.wallet = { vault: 5, network: "testnet4" };
    await expect(loadWallet(area)).rejects.toThrow(/corrupted/);
    area.data.wallet = { vault: "AQID", network: "bitcoin" };
    await expect(loadWallet(area)).rejects.toThrow(/corrupted/);
  });

  it("forgets", async () => {
    const area = memoryArea();
    await saveWallet(area, { vault: new Uint8Array([1]), network: "testnet4" });
    await forgetWallet(area);
    expect(await loadWallet(area)).toBeNull();
  });
});
