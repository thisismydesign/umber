// Signing in with a wallet.

import assert from "node:assert/strict";
import { test } from "node:test";
import { type Bench, onBoth } from "../lib/auth.ts";
import { claims } from "../lib/claims.ts";
import { EthereumWallet, SolanaWallet } from "../lib/wallet.ts";

const url = "http://localhost:4000/enter";
const settings = {
  signup: true,
  gotrue: {
    GOTRUE_EXTERNAL_WEB3_ETHEREUM_ENABLED: "true",
    GOTRUE_EXTERNAL_WEB3_SOLANA_ENABLED: "true",
    GOTRUE_RATE_LIMIT_WEB3: "1000",
    GOTRUE_URI_ALLOW_LIST: "http://localhost:4000/**,https://app.test/**",
  },
  ferrumbase: {
    FERRUMBASE_WALLETS: "ethereum,solana",
    FERRUMBASE_REDIRECT_URLS: "http://localhost:4000/*,https://app.test/*",
  },
};

type Fields = Record<string, string | undefined>;
const minutes = (from: number) => new Date(Date.now() + from * 60_000).toISOString();
/** A message as wallets show it; `undefined` leaves a line out. */
function message(chain: "Ethereum" | "Solana", address: string, own: Fields = {}) {
  const { domain = "app.test", statement, ...given } = own;
  const fields: Fields = {
    ...{ URI: "https://app.test/", Version: "1" },
    ...{ "Chain ID": chain === "Ethereum" ? "1" : "solana:mainnet", "Issued At": minutes(0) },
    ...given,
  };
  const lines = Object.entries(fields).filter(([, value]) => value !== undefined);
  return [
    `${domain} wants you to sign in with your ${chain} account:`,
    ...[address, "", ...(statement ? [statement, ""] : [])],
    ...lines.map(([name, value]) => `${name}: ${value}`),
  ].join("\n");
}
const enter = async (bench: Bench, body: Record<string, unknown>) => {
  const { status, body: said } = await bench.post("/token?grant_type=web3", body);
  return { status, said: said.error_description ?? said.msg, ...said };
};
const base64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64");

onBoth("wallets", settings, (bench) => {
  test("let somebody in, and know them again", async () => {
    const wallet = new EthereumWallet();
    const options = { url };
    const credentials = { chain: "ethereum", wallet, statement: "Hello", options } as any;
    const { data, error } = await bench.client().auth.signInWithWeb3(credentials);
    assert.equal(error, null);
    const { user, session } = data;
    assert.deepEqual(
      claims(session!.access_token).amr.map((entry: any) => entry.method),
      ["web3"],
    );
    const address = wallet.address.toLowerCase();
    const sub = `web3:ethereum:${address}`;
    const { identities, app_metadata, user_metadata, email, is_anonymous } = user!;
    assert.deepEqual([email, is_anonymous], ["", false]);
    assert.deepEqual(app_metadata, { provider: "web3", providers: ["web3"] });
    const custom_claims = {
      ...{ address, chain: "ethereum", domain: "localhost:4000" },
      ...{ network: "1", statement: "Hello" },
    };
    const known = { sub, custom_claims, email_verified: false, phone_verified: false };
    assert.deepEqual(user_metadata, known);
    assert.deepEqual(identities![0].identity_data, known);
    assert.equal(identities![0].id, sub);
    const again = await bench.client().auth.signInWithWeb3(credentials);
    assert.equal(again.data.user!.id, user!.id);
    const { rows } = await bench.sql("select payload from auth.audit_log_entries order by created_at"); // prettier-ignore
    const plainly = ({ uri, ...traits }: any) => ({ ...traits, ...(uri && { uri: "given" }) });
    const own = { address, chain: "ethereum", domain: "localhost:4000", network: "1" };
    const plain = { provider: "web3" };
    const logins = [plain, { ...plain, ...own, uri: "given" }];
    assert.deepEqual(
      rows.map(({ payload }) => plainly(payload.traits)),
      [...logins, ...logins],
    );
    // GoTrue has the first as one who comes back.
    const [first, ...others] = rows.map(({ payload }) => payload.action);
    assert.equal(first, bench.onGotrue ? "login" : "user_signedup");
    assert.deepEqual(others, ["login", "login", "login"]);
  });

  test("of Solana do too, also from a Ledger", async () => {
    const wallet = new SolanaWallet();
    const options = { url };
    const credentials = { chain: "solana", wallet, statement: "Hello", options } as any;
    const { data, error } = await bench.client().auth.signInWithWeb3(credentials);
    assert.equal(error, null);
    assert.equal(data.user!.identities![0].id, `web3:solana:${wallet.address}`);
    const { address, domain } = data.user!.user_metadata.custom_claims;
    assert.deepEqual([address, domain], [wallet.address, "localhost:4000"]);
    const text = message("Solana", wallet.address);
    const signature = base64(wallet.signOffChain(text, "app.test"));
    const ledger = await enter(bench, { chain: "solana", message: text, signature });
    assert.equal(ledger.user?.id, data.user!.id, ledger.said);
    const plain = message("Solana", wallet.address, { "Chain ID": undefined });
    const url_safe = Buffer.from(wallet.sign(plain)).toString("base64url");
    const other = await enter(bench, { chain: "solana", message: plain, signature: url_safe });
    assert.equal(other.user?.id, data.user!.id, other.said);
    assert.equal(other.user.user_metadata.custom_claims.network, "");
  });

  for (const chain of ["Ethereum", "Solana"] as const)
    test(`take a message of ${chain} only if it is for this site, and for now`, async () => {
      const wallet = chain === "Ethereum" ? new EthereumWallet() : new SolanaWallet();
      const signed = (text: string) => {
        const signature = wallet.sign(text);
        return typeof signature === "string" ? signature : base64(signature);
      };
      const other = chain === "Ethereum" ? new EthereumWallet() : new SolanaWallet();
      const GRANT = 400;
      const attempts: [Fields, RegExp][] = [
        [{ URI: "https://evil.test/", domain: "evil.test" }, /not allowed on this server/],
        [{ domain: "evil.test" }, /Domain that does not match/],
        [{ URI: "http://app.test/" }, /does not use HTTPS/],
        [{ "Issued At": minutes(-11) }, /issued too long ago/],
        [{ "Issued At": minutes(11) }, /too far in the future/],
        [{ "Not Before": minutes(5) }, /becomes valid in the future/],
        [
          {
            ...{ "Issued At": minutes(-5), "Not Before": minutes(-4) },
            "Expiration Time": minutes(-1),
          },
          /is expired/,
        ],
        [{ Version: "2" }, /Version value is not supported/],
        [{ "Issued At": undefined }, /Issued At is not specified/],
        [{ "Issued At": "yesterday" }, /Issued At is not a valid/],
        [{ URI: undefined }, /URI is not specified/],
        [{ URI: "app" }, /URI is not valid/],
        [{ "Chain ID": "nowhere" }, /Chain ID is not valid/],
      ];
      for (const [fields, wanted] of attempts) {
        const text = message(chain, wallet.address, fields);
        const body = { chain: chain.toLowerCase(), message: text, signature: signed(text) };
        const { status, said } = await enter(bench, body);
        assert.equal(status, GRANT, JSON.stringify([fields, said]));
        assert.match(said, wanted, JSON.stringify(fields));
      }
      const text = message(chain, other.address);
      const own = { chain: chain.toLowerCase(), message: text, signature: signed(text) };
      assert.match((await enter(bench, own)).said, /Signature does not match address/);
      const good = message(chain, wallet.address);
      const changed = { ...own, message: good.replace("Version", "Request ID: 1\nVersion") };
      const signature = signed(good);
      assert.match((await enter(bench, { ...changed, signature })).said, /does not match address/);
      for (const [body, wanted] of [
        [{ message: "short", signature }, /too short/],
        [{ message: "x".repeat(20_481), signature }, /must not exceed 20KB/],
        [{ message: good, signature: "0x12" }, /signature must be/],
        [{ message: good.replace("\n\n", "\nx\n"), signature }, /third/],
        [{ message: good.replace(wallet.address, "me"), signature }, /address is not/],
        [{ message: good.replace("wants you", "asks you"), signature }, /first line does not end/],
        [{ message: `${good}\nand so on`, signature }, /unparsable line/],
        [{ message: `${good.split("\n", 4).join("\n")}${" ".repeat(64)}`, signature }, /6 lines/],
      ] as const) {
        const { status, said } = await enter(bench, { chain: chain.toLowerCase(), ...body });
        assert.equal(status, GRANT);
        assert.match(said, wanted);
      }
    });

  test("are of a chain that is known", async () => {
    const { status, error_code } = await enter(bench, { chain: "dogecoin" });
    assert.deepEqual([status, error_code], [400, "web3_unsupported_chain"]);
  });
});

onBoth(
  "one kind of wallet",
  {
    gotrue: { GOTRUE_EXTERNAL_WEB3_SOLANA_ENABLED: "true" },
    ferrumbase: { FERRUMBASE_WALLETS: "solana" },
  },
  (bench) =>
    test("lets no other in, nor anybody new", async () => {
      const other = await enter(bench, { chain: "ethereum" });
      assert.deepEqual([other.status, other.error_code], [422, "web3_provider_disabled"]);
      const wallet = new SolanaWallet();
      const own = { domain: "localhost:3000", URI: "http://localhost:3000/" };
      const text = message("Solana", wallet.address, own);
      const signature = base64(wallet.sign(text));
      const { status, error_code } = await enter(bench, {
        ...{ chain: "solana", message: text, signature },
      });
      assert.deepEqual([status, error_code], [422, "signup_disabled"]);
    }),
);

onBoth("wallets nobody asked for", {}, (bench) =>
  test("are off", async () => {
    const { status, error_code } = await enter(bench, { chain: "ethereum" });
    assert.deepEqual([status, error_code], [422, "web3_provider_disabled"]);
  }),
);
