// Writes what was measured into bench/results.json and between the marks in the documents. By itself, `node
// bench/report.ts` writes the tables again from the results there are.

import { readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const ROOT = resolve(import.meta.dirname, "..");
const RESULTS = join(import.meta.dirname, "results.json");

export const TARGETS = {
  ferrumbase: "Ferrumbase",
  supabase: "Supabase",
  ferrumbase_basic: "Ferrumbase, basic",
  supabase_basic: "Supabase, basic",
} as const;
export type Target = keyof typeof TARGETS;

/** MiB by part. */
type Sizes = Record<string, number>;
export type Measured = {
  startSeconds: number;
  idle: Sizes;
  peak: Sizes;
  download: Sizes;
  installed: Sizes;
  load: Record<string, { perSecond: number; p50: number; p95: number; spreadPercent: number }>;
};
export type Results = {
  date: string;
  machine: { processor: string; threads: number; memoryGib: number; kernel: string };
  versions: Record<"supabase" | "postgres" | "deno" | "oha", string>;
  method: { rounds: number; seconds: number; concurrency: number };
  targets: Record<Target, Measured>;
};

const number = (value: number) =>
  value.toLocaleString("en", { maximumFractionDigits: value < 10 ? 1 : 0 });
const servicesOf = ({ postgres, ...services }: Sizes) =>
  Object.values(services).reduce((sum, each) => sum + each, 0);

export function report(results: Results) {
  const { machine, versions, method } = results;
  const targets = Object.keys(TARGETS) as Target[];
  const row = (name: string, cell: (measured: Measured) => string) =>
    `| ${name} | ${targets.map((target) => cell(results.targets[target])).join(" | ")} |`;
  const table = (...rows: string[]) =>
    [`| | ${Object.values(TARGETS).join(" | ")} |`, "| --- |" + " ---: |".repeat(4), ...rows].join(
      "\n",
    );
  const loads = Object.keys(results.targets.ferrumbase.load);
  const size = (which: "idle" | "peak" | "download" | "installed") => (measured: Measured) =>
    `${number(servicesOf(measured[which]))} + ${number(measured[which].postgres)}`;
  const machineIs = `${machine.processor}, ${machine.threads} threads, ${machine.memoryGib} GiB, Linux ${machine.kernel}`;

  const sizes = table(
    row("Memory, idle", size("idle")),
    row("Memory, peak under load", size("peak")),
    row("Download", size("download")),
    row("Installed", size("installed")),
    row("From nothing to the first answer", ({ startSeconds }) => `${number(startSeconds)} s`),
  );
  const requests = table(
    ...loads.map((load) =>
      row(load, (measured) => {
        const each = measured.load[load];
        return each ? `${number(each.perSecond)}<br>${each.p50} / ${each.p95}` : "–";
      }),
    ),
  );
  const parts = (["ferrumbase", "supabase"] as const).map((target) => {
    const { idle, peak, download, installed } = results.targets[target];
    const rows = Object.keys(idle).map((part) => {
      const cells = [idle, peak, download, installed].map((sizes) => number(sizes[part]));
      return `| ${TARGETS[target]}: ${part} | ${cells.join(" | ")} |`;
    });
    return rows.join("\n");
  });
  fill("docs/benchmarks.md", "machine", [
    `- Machine: ${machineIs}. The load generator shares it.`,
    `- Date: ${results.date}.`,
    `- Ferrumbase as a release build of the commit these results came with, with PostgreSQL ${versions.postgres} and Deno ${versions.deno}.`,
    `- Supabase CLI ${versions.supabase}, with the images it brings.`,
    `- oha ${versions.oha}: the median of ${method.rounds} rounds of ${method.seconds} seconds, ${method.concurrency} connections, 4 for signing in and for photos.`,
  ]);
  fill("docs/benchmarks.md", "sizes", [sizes]);
  fill("docs/benchmarks.md", "requests", [requests]);
  fill("docs/benchmarks.md", "parts", [
    "| | Idle | Peak | Download | Installed |",
    "| --- | ---: | ---: | ---: | ---: |",
    ...parts,
  ]);
  const only = (which: "idle" | "peak" | "download") => (measured: Measured) =>
    `${number(servicesOf(measured[which]))} MiB`;
  fill("README.md", "benchmarks", [
    table(
      row("Memory, idle", only("idle")),
      row("Memory, peak under load", only("peak")),
      row("Download", only("download")),
      ...loads.map((load) =>
        row(`${load}, per second`, (measured) =>
          measured.load[load] ? number(measured.load[load].perSecond) : "–",
        ),
      ),
    ),
    "",
    `Measured on ${results.date}: ${machineIs}.`,
  ]);
  writeFileSync(RESULTS, JSON.stringify(results, null, 2) + "\n");
}

function fill(document: string, mark: string, lines: string[]) {
  const path = join(ROOT, document);
  const text = readFileSync(path, "utf8");
  const [begin, end] = [`<!-- bench: ${mark} -->\n`, `<!-- /bench -->`];
  const from = text.indexOf(begin) + begin.length;
  const to = text.indexOf(end, from);
  if (from < begin.length || to < 0) throw new Error(`${document} has no marks for ${mark}`);
  writeFileSync(path, `${text.slice(0, from)}\n${lines.join("\n")}\n\n${text.slice(to)}`);
}

if (import.meta.main) report(JSON.parse(readFileSync(RESULTS, "utf8")));
