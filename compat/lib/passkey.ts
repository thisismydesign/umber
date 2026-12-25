// An authenticator and the browser in front of it: makes credentials and signs with them, as WebAuthn has it.

import { type KeyObject, createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";

type Options = { challenge: string; user?: { id: string }; rp?: { id?: string }; rpId?: string };
/** What an honest browser and authenticator would not say. */
export type Lies = Partial<{
  origin: string;
  type: string;
  challenge: string;
  crossOrigin: boolean;
  site: string;
  flags: number;
  count: number;
  userHandle: string;
}>;

const PRESENT = 1;
const VERIFIED = 4;
const SYNCED = 8 | 16;
const ATTESTED = 64;
export const FLAGS = { PRESENT, VERIFIED, SYNCED, ATTESTED };

const hash = (data: Buffer | string) => createHash("sha256").update(data).digest();
const text = (data: Buffer) => data.toString("base64url");

/** As much of CBOR as is needed. */
export function cbor(value: unknown): Buffer {
  const head = (kind: number, size: number) => {
    if (size < 24) return Buffer.from([(kind << 5) | size]);
    if (size < 256) return Buffer.from([(kind << 5) | 24, size]);
    return Buffer.from([(kind << 5) | 25, size >> 8, size & 255]);
  };
  if (typeof value === "number") return value < 0 ? head(1, -1 - value) : head(0, value);
  if (typeof value === "string") {
    const bytes = Buffer.from(value);
    return Buffer.concat([head(3, bytes.length), bytes]);
  }
  if (Buffer.isBuffer(value)) return Buffer.concat([head(2, value.length), value]);
  const pairs = [...(value as Map<unknown, unknown>)];
  return Buffer.concat([head(5, pairs.length), ...pairs.flatMap((pair) => pair.map(cbor))]);
}

const MAKE = {
  ES256: () => generateKeyPairSync("ec", { namedCurve: "P-256" }),
  ES384: () => generateKeyPairSync("ec", { namedCurve: "P-384" }),
  EdDSA: () => generateKeyPairSync("ed25519"),
  RS256: () => generateKeyPairSync("rsa", { modulusLength: 2048 }),
};
export type Algorithm = keyof typeof MAKE;

export class Passkey {
  id = randomBytes(32);
  algorithm: Algorithm;
  count = 0;
  /** Touched by its owner, who showed who they are. */
  flags = PRESENT | VERIFIED | SYNCED;
  model = Buffer.alloc(16);
  #origin: string;
  #keys: { privateKey: KeyObject; publicKey: KeyObject };
  #user = "";

  constructor(origin: string, algorithm: Algorithm = "ES256") {
    this.#origin = origin;
    this.algorithm = algorithm;
    this.#keys = MAKE[algorithm]();
  }

  #publicKey() {
    const jwk = this.#keys.publicKey.export({ format: "jwk" });
    const part = (name: "x" | "y" | "n" | "e") => Buffer.from(jwk[name]!, "base64url");
    const point = () => [[-2, part("x")], [-3, part("y")]] as const; // prettier-ignore
    const fields = {
      ES256: () => [[1, 2], [3, -7], [-1, 1], ...point()], // prettier-ignore
      ES384: () => [[1, 2], [3, -35], [-1, 2], ...point()], // prettier-ignore
      EdDSA: () => [[1, 1], [3, -8], [-1, 6], [-2, part("x")]], // prettier-ignore
      RS256: () => [[1, 3], [3, -257], [-1, part("n")], [-2, part("e")]], // prettier-ignore
    }[this.algorithm]();
    return cbor(new Map(fields as [number, unknown][]));
  }

  #statement(site: string, lies: Lies, attested: Buffer[] = []) {
    const flags = lies.flags ?? this.flags | (attested.length ? ATTESTED : 0);
    const head = Buffer.alloc(5);
    head.writeUInt8(flags);
    head.writeUInt32BE(lies.count ?? this.count, 1);
    return Buffer.concat([hash(lies.site ?? site), head, ...attested]);
  }

  #clientData(type: string, options: Options, lies: Lies) {
    const { challenge, crossOrigin = false, origin = this.#origin } = lies;
    const said = { type: lies.type ?? type, challenge: challenge ?? options.challenge, origin };
    return Buffer.from(JSON.stringify({ ...said, crossOrigin }));
  }

  #answer(response: Record<string, unknown>): any {
    const id = text(this.id);
    return { id, rawId: id, type: "public-key", clientExtensionResults: {}, response };
  }

  /** What `navigator.credentials.create` comes back with. */
  create(options: Options, lies: Lies = {}) {
    this.#user = options.user!.id;
    const length = Buffer.from([this.id.length >> 8, this.id.length & 255]);
    const attested = [this.model, length, this.id, this.#publicKey()];
    const attestation = new Map<string, unknown>([
      ["fmt", "none"],
      ["attStmt", new Map()],
      ["authData", this.#statement(options.rp!.id!, lies, attested)],
    ]);
    return this.#answer({
      clientDataJSON: text(this.#clientData("webauthn.create", options, lies)),
      attestationObject: text(cbor(attestation)),
      transports: ["internal", "hybrid"],
    });
  }

  /** What `navigator.credentials.get` does. */
  get(options: Options, lies: Lies = {}) {
    const statement = this.#statement(options.rpId!, lies);
    const clientData = this.#clientData("webauthn.get", options, lies);
    const message = Buffer.concat([statement, hash(clientData)]);
    const digest = { ES256: "sha256", ES384: "sha384", EdDSA: null, RS256: "sha256" };
    return this.#answer({
      clientDataJSON: text(clientData),
      authenticatorData: text(statement),
      signature: text(sign(digest[this.algorithm], message, this.#keys.privateKey)),
      userHandle: lies.userHandle ?? this.#user,
    });
  }
}
