// Wallets, as far as signing in goes.

import { generateKeyPairSync, sign } from "node:crypto";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { keccak_256 } from "@noble/hashes/sha3.js";

const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");

export class EthereumWallet {
  #key = secp256k1.utils.randomSecretKey();
  /** As EIP-55 writes it. */
  address: string;

  constructor() {
    const point = secp256k1.getPublicKey(this.#key, false).slice(1);
    const plain = hex(keccak_256(point).slice(12));
    const sum = hex(keccak_256(Buffer.from(plain)));
    const digits = [...plain].map((digit, at) => (sum[at] >= "8" ? digit.toUpperCase() : digit));
    this.address = `0x${digits.join("")}`;
  }

  sign(message: string) {
    const bytes = Buffer.from(message);
    const prefix = Buffer.from(`\x19Ethereum Signed Message:\n${bytes.length}`);
    const digest = keccak_256(Buffer.concat([prefix, bytes]));
    const options = { prehash: false, format: "recovered" } as const;
    const [recovery, ...signature] = secp256k1.sign(digest, this.#key, options);
    return `0x${hex(Uint8Array.from([...signature, recovery + 27]))}`;
  }

  /** As a browser extension offers itself. */
  request = async ({ method, params }: { method: string; params?: any }): Promise<any> => {
    if (method === "eth_requestAccounts") return [this.address];
    if (method === "eth_chainId") return "0x1";
    return this.sign(Buffer.from(params[0].slice(2), "hex").toString());
  };
}

const DIGITS = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

export class SolanaWallet {
  #keys = generateKeyPairSync("ed25519");
  key: Buffer;
  address = "";

  constructor() {
    this.key = Buffer.from(this.#keys.publicKey.export({ format: "jwk" }).x!, "base64url");
    for (let rest = BigInt(`0x${hex(this.key)}`); rest > 0n; rest /= 58n)
      this.address = DIGITS[Number(rest % 58n)] + this.address;
    for (const byte of this.key) {
      if (byte !== 0) break;
      this.address = `1${this.address}`;
    }
  }

  sign(message: string | Buffer): Uint8Array {
    return sign(null, Buffer.from(message as string), this.#keys.privateKey);
  }

  /** What a Ledger shows and signs instead. */
  signOffChain(message: string, domain: string) {
    const text = Buffer.from(message);
    const place = Buffer.alloc(32);
    place.write(domain);
    const length = Buffer.from([text.length & 255, text.length >> 8]);
    const head = Buffer.from("\xffsolana offchain\0", "latin1");
    return this.sign(Buffer.concat([head, place, Buffer.from([0, 1]), this.key, length, text]));
  }

  publicKey = { toBase58: () => this.address };
  signMessage = async (message: Uint8Array) => this.sign(Buffer.from(message));
}
