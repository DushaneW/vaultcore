import { describe, expect, it, vi } from "vitest";
import type { ScanResult } from "./scan";
import { checkReview, prepareSend } from "./send";
import type { Review, WalletHandle } from "./wallet";

const BOB = "tb1qbob";

function review(overrides: Partial<Review> = {}): Review {
  return {
    inputs: [{ value: 100_000, owned: true }],
    outputs: [
      { address: BOB, value: 50_000, destination: "external", index: null },
      { address: "tb1qchange", value: 49_800, destination: "change", index: 2 },
    ],
    fee: 200,
    sent: 50_000,
    balanceChange: -50_200,
    feeRateSatVb: 1.4,
    warnings: [],
    ...overrides,
  };
}

function fakeWallet(r: Review = review()) {
  const createPsbt = vi.fn(() => ({
    psbt: "cHNidP8=",
    fee: r.fee,
    hasChange: true,
    strategy: "largest-first" as const,
  }));
  const wallet: WalletHandle = {
    address: () => "tb1qx",
    masterFingerprint: () => "00000000",
    createPsbt,
    review: () => r,
    signAndFinalize: () => ({ hex: "", txid: "", vsize: 0 }),
    free: () => {},
  };
  return { wallet, createPsbt };
}

const funds: ScanResult = {
  utxos: [
    { txid: "a".repeat(64), vout: 0, value: 100_000, confirmed: true, address: "r0", change: false, index: 0 },
    { txid: "b".repeat(64), vout: 1, value: 7_000, confirmed: false, address: "r1", change: false, index: 1 },
    { txid: "c".repeat(64), vout: 0, value: 3_000, confirmed: false, address: "c1", change: true, index: 1 },
  ],
  confirmed: 100_000,
  unconfirmed: 10_000,
  nextReceive: 2,
  nextChange: 2,
};

describe("prepareSend", () => {
  it("spends confirmed coins and our own unconfirmed change", () => {
    const { wallet, createPsbt } = fakeWallet();
    prepareSend(wallet, funds, { address: ` ${BOB} `, amount: "0.0005", feeRate: 2 });
    const [utxos, recipients, rate, changeIndex] = createPsbt.mock.calls[0] as unknown as [
      { txid: string }[],
      unknown,
      number,
      number,
    ];
    expect(utxos.map((u) => u.txid[0])).toEqual(["a", "c"]);
    expect(recipients).toEqual([{ address: BOB, value: 50_000 }]);
    expect(rate).toBe(2);
    expect(changeIndex).toBe(2);
  });

  it.each([
    [{ address: "", amount: "0.1", feeRate: 2 }, /recipient/],
    [{ address: BOB, amount: "0", feeRate: 2 }, /more than zero/],
    [{ address: BOB, amount: "0.1", feeRate: 0 }, /Fee rate/],
    [{ address: BOB, amount: "0.1", feeRate: 1.5 }, /Fee rate/],
  ])("validates %j", (request, message) => {
    expect(() => prepareSend(fakeWallet().wallet, funds, request)).toThrow(message);
  });

  it("refuses when nothing is spendable", () => {
    const pending = { ...funds, utxos: funds.utxos.filter((u) => !u.confirmed && !u.change) };
    expect(() =>
      prepareSend(fakeWallet().wallet, pending, { address: BOB, amount: "0.0001", feeRate: 1 }),
    ).toThrow(/confirmed/);
  });
});

describe("checkReview", () => {
  it("accepts a matching review", () => {
    expect(() => checkReview(review(), BOB, 50_000)).not.toThrow();
  });

  it("catches a swapped recipient", () => {
    expect(() => checkReview(review(), "tb1qmallory", 50_000)).toThrow(/does not pay/);
  });

  it("catches a changed amount", () => {
    expect(() => checkReview(review(), BOB, 40_000)).toThrow(/does not pay/);
  });

  it("catches change redirected to an outsider", () => {
    const r = review();
    r.outputs[1] = { ...r.outputs[1]!, destination: "external" };
    expect(() => checkReview(r, BOB, 50_000)).toThrow(/one payment/);
  });

  it("catches foreign inputs", () => {
    const r = review({ inputs: [{ value: 100_000, owned: false }] });
    expect(() => checkReview(r, BOB, 50_000)).toThrow(/not in this wallet/);
  });
});
