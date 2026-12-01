// Amounts stay in integer satoshis. BTC strings are parsed digit by digit so
// "0.1" never turns into 9999999.999 sats through floating point.

const SATS_PER_BTC = 100_000_000;
const MAX_SATS = 21_000_000 * SATS_PER_BTC;

export function parseBtc(input: string): number {
  const text = input.trim();
  const match = /^(\d+)(?:\.(\d{0,8}))?$/.exec(text);
  if (!match) {
    throw new Error("Enter an amount like 0.0015 (at most 8 decimals)");
  }
  const whole = Number(match[1]);
  const fraction = Number((match[2] ?? "").padEnd(8, "0"));
  const sats = whole * SATS_PER_BTC + fraction;
  if (!Number.isSafeInteger(sats) || sats > MAX_SATS) {
    throw new Error("Amount is larger than the 21M BTC supply");
  }
  return sats;
}

export function formatSats(sats: number): string {
  if (!Number.isSafeInteger(sats)) {
    throw new Error(`not a whole number of sats: ${sats}`);
  }
  const sign = sats < 0 ? "-" : "";
  const abs = Math.abs(sats);
  const whole = Math.floor(abs / SATS_PER_BTC);
  const fraction = String(abs % SATS_PER_BTC).padStart(8, "0");
  return `${sign}${whole}.${fraction}`;
}
