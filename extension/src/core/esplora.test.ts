import { describe, expect, it, vi } from "vitest";
import { Esplora, EsploraError } from "./esplora";

const TXID = "a".repeat(64);

function server(routes: Record<string, unknown>, status = 200) {
  return vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
    const path = String(url).replace("https://example.test/api", "");
    if (init?.method === "POST") {
      return new Response(String(routes[path]), { status });
    }
    if (!(path in routes)) {
      return new Response("not found", { status: 404 });
    }
    return new Response(JSON.stringify(routes[path]), { status });
  });
}

const client = (routes: Record<string, unknown>, status?: number) =>
  new Esplora("https://example.test/api", server(routes, status) as unknown as typeof fetch);

describe("Esplora", () => {
  it("adds confirmed and mempool transaction counts", async () => {
    const e = client({
      "/address/tb1qx": {
        chain_stats: { tx_count: 3 },
        mempool_stats: { tx_count: 1 },
      },
    });
    expect(await e.activity("tb1qx")).toEqual({ txCount: 4 });
  });

  it("parses UTXOs", async () => {
    const e = client({
      "/address/tb1qx/utxo": [
        { txid: TXID, vout: 1, value: 5000, status: { confirmed: true } },
        { txid: TXID, vout: 2, value: 700, status: { confirmed: false } },
      ],
    });
    expect(await e.utxos("tb1qx")).toEqual([
      { txid: TXID, vout: 1, value: 5000, confirmed: true },
      { txid: TXID, vout: 2, value: 700, confirmed: false },
    ]);
  });

  it.each([
    [{ txid: TXID, vout: 0, value: -1, status: {} }],
    [{ txid: TXID, vout: 0, value: 1.5, status: {} }],
    [{ txid: "zz", vout: 0, value: 1, status: {} }],
    [{ txid: TXID, vout: "0", value: 1, status: {} }],
  ])("rejects a malformed UTXO %j", async (bad) => {
    const e = client({ "/address/tb1qx/utxo": [bad] });
    await expect(e.utxos("tb1qx")).rejects.toBeInstanceOf(EsploraError);
  });

  it("reads fee estimates", async () => {
    const e = client({
      "/v1/fees/recommended": {
        fastestFee: 20,
        halfHourFee: 10,
        hourFee: 5,
        economyFee: 2,
        minimumFee: 1,
      },
    });
    expect(await e.fees()).toEqual({ fastest: 20, halfHour: 10, hour: 5, economy: 2, minimum: 1 });
  });

  it("broadcasts and returns the txid", async () => {
    const e = client({ "/tx": TXID });
    expect(await e.broadcast("0200")).toBe(TXID);
  });

  it("surfaces broadcast rejections", async () => {
    const e = client({ "/tx": "bad-txns-inputs-missingorspent" }, 400);
    await expect(e.broadcast("0200")).rejects.toThrow(/missingorspent/);
  });

  it("refuses to send non-hex", async () => {
    await expect(client({}).broadcast("not hex")).rejects.toBeInstanceOf(EsploraError);
  });

  it("reports HTTP errors", async () => {
    await expect(client({}).activity("tb1qx")).rejects.toThrow(/404/);
  });
});
