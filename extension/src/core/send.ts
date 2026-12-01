// Turning a send form into a reviewed PSBT, and checking the review against
// what the user typed before anything is signed.

import { parseBtc } from "./amount";
import type { ScanResult } from "./scan";
import type { BuiltPsbt, Review, WalletHandle } from "./wallet";

export interface SendRequest {
  address: string;
  amount: string;
  feeRate: number;
}

export interface PreparedSend {
  built: BuiltPsbt;
  review: Review;
  address: string;
  value: number;
}

export function prepareSend(
  wallet: WalletHandle,
  funds: ScanResult,
  request: SendRequest,
): PreparedSend {
  const address = request.address.trim();
  if (address === "") throw new Error("Enter a recipient address");
  const value = parseBtc(request.amount);
  if (value === 0) throw new Error("Amount must be more than zero");
  if (!Number.isInteger(request.feeRate) || request.feeRate < 1 || request.feeRate > 10_000) {
    throw new Error("Fee rate must be a whole number of sat/vB between 1 and 10000");
  }
  // Unconfirmed coins from other people could still be double-spent away;
  // our own unconfirmed change is safe to build on.
  const spendable = funds.utxos
    .filter((u) => u.confirmed || u.change)
    .map(({ txid, vout, value, change, index }) => ({ txid, vout, value, change, index }));
  if (spendable.length === 0) throw new Error("No confirmed funds to spend yet");

  const built = wallet.createPsbt(spendable, [{ address, value }], request.feeRate, funds.nextChange);
  const review = wallet.review(built.psbt);
  checkReview(review, address, value);
  return { built, review, address, value };
}

/**
 * The review comes from the same core that built the PSBT, but it is derived
 * from the PSBT bytes alone. Matching it against the form catches a PSBT that
 * pays someone other than the person the user typed.
 */
export function checkReview(review: Review, address: string, value: number): void {
  const external = review.outputs.filter((o) => o.destination === "external");
  if (external.length !== 1) {
    throw new Error(`Expected one payment, the transaction has ${external.length}`);
  }
  const [payment] = external;
  if (payment?.address !== address || payment.value !== value) {
    throw new Error("The transaction does not pay the address and amount you entered");
  }
  if (review.inputs.some((i) => !i.owned)) {
    throw new Error("The transaction spends coins that are not in this wallet");
  }
  if (review.sent !== value) {
    throw new Error("Amount leaving the wallet does not match the payment");
  }
}
