// Minimal client for the Esplora HTTP API as served by mempool.space.
//
// Responses are checked before use: a server that returns a negative or
// fractional value, or a malformed txid, is an error rather than a balance.

export type Network = "testnet4" | "signet";

export const ESPLORA_URLS: Record<Network, string> = {
  testnet4: "https://mempool.space/testnet4/api",
  signet: "https://mempool.space/signet/api",
};

export interface AddressUtxo {
  txid: string;
  vout: number;
  value: number;
  confirmed: boolean;
}

export interface AddressActivity {
  /** Transactions touching the address, confirmed or not. */
  txCount: number;
}

export interface FeeEstimates {
  fastest: number;
  halfHour: number;
  hour: number;
  economy: number;
  minimum: number;
}

type Fetch = typeof fetch;

export class EsploraError extends Error {}

export class Esplora {
  constructor(
    private readonly baseUrl: string,
    private readonly fetchImpl: Fetch = (...args) => fetch(...args),
  ) {}

  static forNetwork(network: Network, fetchImpl?: Fetch): Esplora {
    return new Esplora(ESPLORA_URLS[network], fetchImpl);
  }

  async activity(address: string): Promise<AddressActivity> {
    const body = await this.json(`/address/${encodeURIComponent(address)}`);
    const chain = record(record(body).chain_stats);
    const mempool = record(record(body).mempool_stats);
    return { txCount: count(chain.tx_count) + count(mempool.tx_count) };
  }

  async utxos(address: string): Promise<AddressUtxo[]> {
    const body = await this.json(`/address/${encodeURIComponent(address)}/utxo`);
    if (!Array.isArray(body)) {
      throw new EsploraError("expected a list of UTXOs");
    }
    return body.map((item) => {
      const u = record(item);
      return {
        txid: txid(u.txid),
        vout: count(u.vout),
        value: count(u.value),
        confirmed: record(u.status).confirmed === true,
      };
    });
  }

  async fees(): Promise<FeeEstimates> {
    // mempool.space extension to Esplora; served next to it under /v1.
    const f = record(await this.json("/v1/fees/recommended"));
    return {
      fastest: count(f.fastestFee),
      halfHour: count(f.halfHourFee),
      hour: count(f.hourFee),
      economy: count(f.economyFee),
      minimum: count(f.minimumFee),
    };
  }

  /** Broadcast a raw transaction; resolves to the txid the server reports. */
  async broadcast(hex: string): Promise<string> {
    if (!/^([0-9a-f]{2})+$/i.test(hex)) {
      throw new EsploraError("transaction is not hex");
    }
    const response = await this.fetchImpl(`${this.baseUrl}/tx`, {
      method: "POST",
      headers: { "Content-Type": "text/plain" },
      body: hex,
    });
    const text = (await response.text()).trim();
    if (!response.ok) {
      throw new EsploraError(`broadcast rejected: ${text.slice(0, 200)}`);
    }
    return txid(text);
  }

  private async json(path: string): Promise<unknown> {
    const response = await this.fetchImpl(`${this.baseUrl}${path}`);
    if (!response.ok) {
      throw new EsploraError(`${path}: HTTP ${response.status}`);
    }
    return response.json();
  }
}

function record(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new EsploraError("unexpected response shape");
  }
  return value as Record<string, unknown>;
}

function count(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new EsploraError(`expected a non-negative integer, got ${String(value)}`);
  }
  return value;
}

function txid(value: unknown): string {
  if (typeof value !== "string" || !/^[0-9a-f]{64}$/.test(value)) {
    throw new EsploraError("malformed txid");
  }
  return value;
}
