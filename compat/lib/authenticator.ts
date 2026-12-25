// An authenticator app: RFC 6238 with the settings every such app assumes.

import { createHmac } from "node:crypto";

const STEP = 30;
const step = () => Math.floor(Date.now() / 1000 / STEP);

export class Authenticator {
  #key: Buffer;
  #last = 0;

  constructor(secret: string) {
    const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    const bits = [...secret].map((c) => letters.indexOf(c).toString(2).padStart(5, "0")).join("");
    this.#key = Buffer.from(bits.match(/.{8}/g)!.map((byte) => parseInt(byte, 2)));
  }

  at(count: number): string {
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(count));
    const digest = createHmac("sha1", this.#key).update(counter).digest();
    const code = digest.readUInt32BE(digest.at(-1)! & 15) & 0x7fffffff;
    return String(code % 1e6).padStart(6, "0");
  }

  /** A code not given before, as early as a server still takes it; waits for time to pass when there is none. */
  async code(): Promise<string> {
    const next = Math.max(this.#last + 1, step());
    while (next > step() + 1) await new Promise((done) => setTimeout(done, 250));
    this.#last = next;
    return this.at(next);
  }

  /** The last one, again. */
  again = () => this.at(this.#last);
  /** One that is wrong now. */
  wrong = () => this.at(step() + 1000);
}
