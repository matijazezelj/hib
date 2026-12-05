/**
 * Measures name detection with the real model over the labelled set in test/fixtures/names.ts and fails if it drops
 * below the floors. It needs the pinned model (`hib guard ner setup`, or HIB_NER_MODELS=<dir> pointing at a cache);
 * without it the test is skipped, so plain CI runs don't download 180 MB.
 *
 * What is counted, per group:
 *   hidden     a labelled name whose every letter is covered by some finding (NER or regex, any category) at `standard`
 *   partial    some of its letters covered, some not: "Ivana [PERSON-1]" still gives the first name away
 *   person FP  a PERSON finding that touches no labelled name (precision is over PERSON findings only: a place or
 *              company found is neither credited nor charged)
 */
import { describe, expect, test } from "bun:test";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { detect } from "../src/guard/detectors";
import { NerModel, nerScan, NER_MODEL } from "../src/guard/ner";
import { labelled } from "./fixtures/names";

const dir = process.env.HIB_NER_MODELS ?? join(process.env.HIB_HOME ?? join(homedir(), ".hib"), "models");
const installed = existsSync(join(dir, NER_MODEL));
if (!installed) console.log(`names-metrics: skipped, no NER model in ${dir} (hib guard ner setup, or HIB_NER_MODELS=<dir>)`);

/**
 * Gates per group, as counts (groups are small, so a percentage floor would be noise): at most `miss` names not fully
 * hidden by regex + NER, at most `nerMiss` not fully covered by NER alone (so a path or URL rule can't mask an NER
 * regression), at most `fp` PERSON findings on text that isn't a person. Set from the measured numbers plus one of
 * slack, since the quantised model can differ by a token across CPUs. Groups not listed are reported, not gated.
 * Measured 2026-12-05 on linux-arm64: 89 of 91 gated names hidden (misses: a Greek and an Arabic name), 3 PERSON false
 * positives ("Molim", "Lozinku", "Пароль": a capitalised first word), none on the negative texts. Before the ALL-CAPS,
 * half-lowercase and camelCase-path passes, 77 of the first 82.
 */
const GATE: Record<string, { miss: number; nerMiss: number; fp: number }> = {
  cased: { miss: 1, nerMiss: 1, fp: 3 },
  lower: { miss: 1, nerMiss: 1, fp: 1 },
  oddcase: { miss: 1, nerMiss: 1, fp: 1 },
  scripts: { miss: 3, nerMiss: 3, fp: 2 },
  clients: { miss: 1, nerMiss: 1, fp: 1 },
  logs: { miss: 1, nerMiss: 1, fp: 1 },
  slugs: { miss: 1, nerMiss: 1, fp: 1 },
  negative: { miss: 0, nerMiss: 0, fp: 1 },
};

interface Tally {
  names: number;
  hidden: number;
  partial: number;
  nerHidden: number;
  tp: number;
  fp: number;
  misses: string[];
  fps: string[];
}
const empty = (): Tally => ({ names: 0, hidden: 0, partial: 0, nerHidden: 0, tp: 0, fp: 0, misses: [], fps: [] });

/** How many of the name's letters the findings cover. */
function coverage(text: string, n: { start: number; end: number }, spans: { start: number; end: number }[]) {
  const covered = new Uint8Array(text.length);
  for (const f of spans) covered.fill(1, f.start, f.end);
  const letters = [...Array(n.end - n.start).keys()].map((i) => n.start + i).filter((i) => /\p{L}/u.test(text[i]!));
  return { got: letters.filter((i) => covered[i]).length, of: letters.length };
}

describe.skipIf(!installed)("name detection metrics (real model)", () => {
  test(
    "misses and false positives per group stay within the gates",
    async () => {
      const model = new NerModel(dir);
      await model.load(false);
      const by = new Map<string, Tally>();
      for (const c of labelled()) {
        const t = by.get(c.group) ?? empty();
        by.set(c.group, t);
        const ner = (await nerScan(c.text, model.infer)).findings;
        const all = detect(c.text, { level: "standard", extra: ner });
        const short = c.text.replace(/\n/g, "⏎").slice(0, 90);
        for (const n of c.names) {
          t.names++;
          const both = coverage(c.text, n, all);
          if (coverage(c.text, n, ner).got === both.of) t.nerHidden++;
          if (both.got === both.of) t.hidden++;
          else {
            if (both.got) t.partial++;
            t.misses.push(`[${c.group}] ${n.value}${both.got ? " (partly)" : ""}  ← ${short}`);
          }
        }
        for (const f of ner.filter((f) => f.category === "PERSON")) {
          if (c.names.some((n) => f.start < n.end && f.end > n.start)) t.tp++;
          else {
            t.fp++;
            t.fps.push(`[${c.group}] ${f.value}  ← ${short}`);
          }
        }
      }
      const pct = (a: number, b: number) => (b ? ((100 * a) / b).toFixed(1) : "-");
      const row = (g: string, t: Tally) =>
        [g.padEnd(10), t.names, t.hidden, t.partial, pct(t.hidden, t.names), t.nerHidden, t.fp, pct(t.tp, t.tp + t.fp)].map((v, i) => (i ? String(v).padStart(9) : v)).join("");
      const rows = [["group".padEnd(10), "names", "hidden", "partial", "recall%", "nerOnly", "personFP", "precis%"].map((v, i) => (i ? v.padStart(9) : v)).join("")];
      const gated = empty();
      for (const [g, t] of by) {
        rows.push(row(g, t));
        if (GATE[g]) for (const k of ["names", "hidden", "partial", "nerHidden", "tp", "fp"] as const) gated[k] += t[k];
      }
      rows.push(row("gated all", gated));
      const misses = [...by.values()].flatMap((t) => t.misses);
      const fps = [...by.values()].flatMap((t) => t.fps);
      console.log(`\n${rows.join("\n")}\n\nnot fully hidden:\n  ${misses.join("\n  ") || "none"}\n\nPERSON findings on no name:\n  ${fps.join("\n  ") || "none"}\n`);

      for (const g of Object.keys(GATE)) expect(by.has(g), `group ${g} has cases`).toBe(true);
      for (const [g, t] of by) {
        const gate = GATE[g];
        if (!gate) continue;
        expect(t.names - t.hidden, `${g}: names not hidden`).toBeLessThanOrEqual(gate.miss);
        expect(t.names - t.nerHidden, `${g}: names NER alone missed`).toBeLessThanOrEqual(gate.nerMiss);
        expect(t.fp, `${g}: PERSON false positives`).toBeLessThanOrEqual(gate.fp);
      }
    },
    300_000,
  );
});
