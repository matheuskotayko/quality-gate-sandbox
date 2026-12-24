#!/usr/bin/env node
// quality-gate.mjs — ratchet quality gate. Zero dependencies, Node >= 18, ESM.
//
// A PR may add code but must never regress a metric. Metric may only hold or
// improve; when it improves, `update` advances the ratchet and locks the gain.
//
//   collect   build metrics.json from the current tree + tool reports
//   check     compare metrics.json against baseline.json; exit 1 on any regression
//   update    rewrite baseline.json with the improved values (run on merge to main)
//   guard     on a PR, exit 1 if it changes the ruler (baseline, config, gate, CI) without approval
//   code      judge two Semgrep reports: --all=<full scan> --new=<scan with --baseline-commit>;
//             exit 1 on a new security finding or an incomplete analysis
//   --selftest run inline asserts and exit
//
//   --base=<ref>        (collect, check, code) read config and baseline from that git ref, so a PR is
//                       judged by the target branch's ruler and not by the one it brings
//   --ruler-approved    with --base: a person approved the ruler change, use the PR's copy
//   --preset=lite|full  pick which metrics run without editing the config:
//                       lite = the five fundamentals, full = everything.
//                       An explicit `metrics` list in the config always wins.
//
// Config: qualitygate.config.json (see qualitygate.config.example.json).

import { readFileSync, writeFileSync, existsSync, readdirSync, statSync, mkdtempSync, rmSync, appendFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { basename, join, relative } from "node:path";
import { tmpdir } from "node:os";
import { isDeepStrictEqual } from "node:util";

// --- metric directions -------------------------------------------------------
// higher_is_better: regresses when it DROPS. otherwise: regresses when it RISES.
// `security` is special-cased (critical blocks, high warns).
const DIRECTION = {
  coverage: "higher_is_better",
  duplication: "lower_is_better",
  lint: "lower_is_better",
  largeFiles: "lower_is_better",
  complexity: "lower_is_better",   // functions over the cyclomatic limit
  dependencies: "lower_is_better", // circular dependency count
  mutation: "higher_is_better",    // mutation score % (killed mutants)
  suppressions: "lower_is_better", // comments/annotations that silence a tool
  skippedTests: "lower_is_better", // tests that exist but don't run
};

// --- presets -----------------------------------------------------------------
// lite = the five fundamentals a project can adopt without extra tooling.
// full = everything, including the slower/heavier metrics.
const PRESETS = {
  lite: ["coverage", "duplication", "lint", "largeFiles", "security"],
  full: [...Object.keys(DIRECTION), "security", "benchmark"],
};

// --- helpers -----------------------------------------------------------------
const readJSON = (p) => JSON.parse(readFileSync(p, "utf8"));
const writeJSON = (p, o) => writeFileSync(p, JSON.stringify(o, null, 2) + "\n");
const round = (n) => Math.round(n * 100) / 100;
// Significant digits, not decimals: a benchmark mean can be 0.0012 ms, which
// round() would flatten to 0.
const sig = (n, digits = 4) => Number(Number(n).toPrecision(digits));

function git(...args) {
  return execFileSync("git", args, { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
}

// Read a ruler file (config or baseline) from git ref `base`, or from the working tree without one.
// An unknown ref stops the gate. A file the ref doesn't have means the PR is the one adopting the
// gate: there is no ruler to protect yet, so its own copy is used. null = exists nowhere.
function readRuler(path, base) {
  if (base) {
    try {
      git("rev-parse", "--verify", "--quiet", `${base}^{commit}`);
    } catch {
      console.error(`--base: unknown git ref: ${base}`);
      process.exit(2);
    }
    // ls-tree separates "not there" from a failed read; both paths are relative to the cwd
    if (git("ls-tree", "--name-only", base, "--", path).trim()) return JSON.parse(git("show", `${base}:./${path}`));
    console.warn(`${path} is not in ${base}: using the working tree copy`);
  }
  return existsSync(path) ? readJSON(path) : null;
}

function loadConfig(path = "qualitygate.config.json", base) {
  const cfg = readRuler(path, base);
  if (!cfg) {
    console.error(`config not found: ${path} (see qualitygate.config.example.json)`);
    process.exit(2);
  }
  return cfg;
}

// Text of every source file under cfg.root, honoring exclude names and includeExt.
function* sourceFiles(cfg) {
  const root = cfg.root || ".";
  const exclude = (cfg.exclude || ["node_modules", ".git", "dist", "build", "target", "coverage"]);
  const include = cfg.includeExt || [".js", ".jsx", ".ts", ".tsx", ".java", ".py", ".rb"];
  if (!existsSync(root)) {
    console.error(`config.root does not exist: ${root}`);
    process.exit(2);
  }
  const walk = function* (dir) {
    for (const name of readdirSync(dir)) {
      if (exclude.includes(name)) continue;
      const full = join(dir, name);
      if (statSync(full).isDirectory()) yield* walk(full);
      else if (include.some((e) => name.endsWith(e))) yield readFileSync(full, "utf8");
    }
  };
  yield* walk(root);
}

// Count files whose line count exceeds cfg.maxFileLines.
function countLargeFiles(cfg) {
  const max = cfg.maxFileLines || 300;
  let count = 0;
  for (const text of sourceFiles(cfg)) if (text.split("\n").length > max) count++;
  return count;
}

// Silencing a tool lowers `lint` or hides a finding without fixing it, so each one is counted.
// ponytail: plain text match, so a mention inside a string counts too. Harmless for a ratchet.
const SUPPRESSION = /\b(?:eslint|oxlint)-disable|\/\*\s*eslint\s|\bjscpd:ignore-start\b|\bbiome-ignore\b|@ts-(?:ignore|expect-error|nocheck)\b|@SuppressWarnings\b|@SuppressFBWarnings\b|\bNOSONAR\b|\bNOPMD\b|CHECKSTYLE:OFF|#\s*noqa\b|#\s*type:\s*ignore\b|\bpylint:\s*disable\b|\brubocop:disable\b|\bnosem(?:grep)?\b|\b(?:istanbul|c8|v8) ignore\b/g;
// `.only` is here because it skips every other test in the file.
const SKIPPED_TEST = /\b(?:it|test|describe|suite)(?:\.\w+)*\.(?:skip|skipIf|only|todo|fixme)\b|\bx(?:it|test|describe)\s*\(|@(?:Disabled|Ignore)\b|\bpytest\.mark\.skip|\bunittest\.skip/g;
export const countSuppressions = (text) => (text.match(SUPPRESSION) || []).length;
export const countSkippedTests = (text) => (text.match(SKIPPED_TEST) || []).length;

function sumSources(cfg, count) {
  let total = 0;
  for (const text of sourceFiles(cfg)) total += count(text);
  return total;
}

// Run jscpd and read its json report for the duplication percentage.
// cfg.duplicationIgnore: globs excluded from this metric only (jscpd honors neither
// cfg.exclude nor a .jscpdignore file here, so the patterns go through --ignore).
// cfg.duplicationFormats: jscpd format names to measure. Without it jscpd scans every format
// it recognizes (markdown, xml, json...) and cfg.includeExt only applies to largeFiles — editing
// a .md would move the code-duplication metric. jscpd format names are not extensions
// (.ts is "typescript"), so the key is explicit instead of derived from includeExt.
function collectDuplication(cfg) {
  const root = cfg.root || ".";
  const ignore = (cfg.duplicationIgnore || []).join(",");
  const formats = (cfg.duplicationFormats || []).join(",");
  try {
    execFileSync(
      "npx",
      [
        "--yes", "jscpd@5.2.1", root, "--silent", "--reporters", "json", "--output", ".jscpd",
        ...(ignore ? ["--ignore", ignore] : []),
        ...(formats ? ["--format", formats] : []),
      ],
      { stdio: "ignore" },
    );
    const rep = readJSON(join(".jscpd", "jscpd-report.json"));
    return round(rep.statistics.total.percentage);
  } catch {
    return null; // jscpd unavailable → metric absent, never counts as improvement
  }
}

// reports.coverage / reports.lint accept a path or a list of paths — multi-module builds (Maven
// modules, monorepo packages) emit one report per module. Missing files are skipped; none present
// = metric absent, same as a single missing path.
export function reportPaths(p, exists = existsSync) {
  const paths = (Array.isArray(p) ? p : [p]).filter((x) => x && exists(x));
  return paths.length ? paths : null;
}

// jacoco CSV: sum INSTRUCTION_MISSED / INSTRUCTION_COVERED across every row of every file, so
// multi-module coverage is weighted by size, not an average of percentages.
export function jacocoCoverage(csvs) {
  let missed = 0, covered = 0;
  for (const csv of csvs) {
    for (const r of csv.trim().split("\n").slice(1)) {
      const c = r.split(",");
      missed += Number(c[3]) || 0;
      covered += Number(c[4]) || 0;
    }
  }
  const total = missed + covered;
  return total ? round((covered / total) * 100) : null;
}

// jest json-summary: one report = its pct; several = summed covered/total lines (size-weighted).
export function jestCoverage(reports) {
  if (reports.length === 1) {
    const t = reports[0].total;
    return round(t?.lines?.pct ?? t?.statements?.pct ?? null);
  }
  let covered = 0, total = 0;
  for (const r of reports) {
    covered += r.total?.lines?.covered || 0;
    total += r.total?.lines?.total || 0;
  }
  return total ? round((covered / total) * 100) : null;
}

// coverage: jest json-summary (total.lines.pct) or jacoco CSV path(s).
function collectCoverage(cfg) {
  const paths = reportPaths(cfg.reports?.coverage);
  if (!paths) return null;
  const p = paths[0];
  if (p.endsWith(".json")) return jestCoverage(paths.filter((x) => x.endsWith(".json")).map(readJSON));
  if (p.endsWith(".csv")) return jacocoCoverage(paths.map((x) => readFileSync(x, "utf8")));
  return null;
}

// lint: eslint json (count messages) or checkstyle xml (count <error> tags).
// With the complexity metric active, its violations live in the same
// report — counting them here too would make one complex function regress two metrics, and
// turning the rule on would regress lint by the whole backlog. `complexityRule` = rule to skip
// (eslint ruleId; checkstyle is matched by "Cyclomatic" in the source, as in countComplexity).
export function countLint(raw, ext, complexityRule = null) {
  if (ext === ".json") {
    const results = JSON.parse(raw);
    return results.reduce(
      (n, f) => n + (f.messages?.filter((m) => !complexityRule || m.ruleId !== complexityRule).length || 0),
      0,
    );
  }
  if (ext === ".xml") {
    const errors = raw.match(/<error\b[^>]*>/g) || [];
    return complexityRule ? errors.filter((e) => !/\bsource="[^"]*Cyclomatic/.test(e)).length : errors.length;
  }
  return null;
}

// Sum `count` over every lint report (one per module); null if none exists or a format is unknown.
function sumLintReports(cfg, count) {
  const paths = reportPaths(cfg.reports?.lint);
  if (!paths) return null;
  let total = 0;
  for (const p of paths) {
    const ext = p.endsWith(".json") ? ".json" : p.endsWith(".xml") ? ".xml" : null;
    const n = ext ? count(readFileSync(p, "utf8"), ext) : null;
    if (n == null) return null;
    total += n;
  }
  return total;
}

function collectLint(cfg, skipComplexity) {
  const rule = skipComplexity ? cfg.complexityRule || "complexity" : null;
  return sumLintReports(cfg, (raw, ext) => countLint(raw, ext, rule));
}

// complexity: count violations of the cyclomatic-complexity rule in the lint report.
// Pure so --selftest can exercise it. eslint json: messages with ruleId === rule.
// checkstyle xml: <error> whose source mentions "Cyclomatic".
export function countComplexity(raw, ext, rule = "complexity") {
  if (ext === ".json") {
    const results = JSON.parse(raw);
    return results.reduce(
      (n, f) => n + (f.messages?.filter((m) => m.ruleId === rule).length || 0),
      0,
    );
  }
  if (ext === ".xml") {
    return (raw.match(/<error\b[^>]*\bsource="[^"]*Cyclomatic[^"]*"/g) || []).length;
  }
  return null;
}

function collectComplexity(cfg) {
  // reuse the lint report(s) (eslint `complexity` / checkstyle CyclomaticComplexity)
  return sumLintReports(cfg, (raw, ext) => countComplexity(raw, ext, cfg.complexityRule || "complexity"));
}

// dependencies: number of circular dependency cycles, via madge (JS/TS). madge only reads .js by
// default — a TS project needs a .madgerc next to the config ({"fileExtensions": ["ts","tsx"]}),
// otherwise it reports 0 cycles without complaining.
function collectDependencies(cfg) {
  const root = cfg.root || ".";
  try {
    const out = execFileSync("npx", ["--yes", "madge@8.0.0", "--circular", "--json", root], { encoding: "utf8" });
    const cycles = JSON.parse(out);
    return Array.isArray(cycles) ? cycles.length : Object.keys(cycles).length;
  } catch {
    return null; // madge unavailable / non-JS project → absent, never faked
  }
}

// mutation: mutation score % from a stryker json or pitest xml report. Pure
// helpers so --selftest can exercise them. Score = detected / valid * 100.
export function mutationScoreStryker(report) {
  let detected = 0, valid = 0;
  for (const f of Object.values(report.files || {})) {
    for (const m of f.mutants || []) {
      if (m.status === "Killed" || m.status === "Timeout") { detected++; valid++; }
      else if (m.status === "Survived" || m.status === "NoCoverage") { valid++; }
      // Ignored / CompileError / RuntimeError are excluded from the denominator
    }
  }
  return valid ? round((detected / valid) * 100) : null;
}

export function mutationScorePitest(xml) {
  const tags = xml.match(/<mutation\b[^>]*>/g) || [];
  if (!tags.length) return null;
  const detected = tags.filter((t) => /detected=['"]true['"]/.test(t)).length;
  return round((detected / tags.length) * 100);
}

function collectMutation(cfg) {
  const p = cfg.reports?.mutation;
  if (!p || !existsSync(p)) return null;
  if (p.endsWith(".json")) return mutationScoreStryker(readJSON(p));
  if (p.endsWith(".xml")) return mutationScorePitest(readFileSync(p, "utf8"));
  return null;
}

// benchmark: {name: value} from a bench report. Pure so --selftest covers it.
// Understands JMH, vitest bench, tinybench, and a plain {name: number} object.
// Values are time-per-op (lower is better) unless benchmarkHigherIsBetter is set.
export function parseBenchmarks(json) {
  const out = {};
  const add = (name, value) => {
    if (name != null && typeof value === "number" && isFinite(value)) out[String(name)] = sig(value);
  };

  // JMH (-rf json): [{ benchmark, primaryMetric: { score } }]
  if (Array.isArray(json) && json[0]?.primaryMetric) {
    for (const b of json) add(b.benchmark, b.primaryMetric?.score);
    return out;
  }
  // vitest bench --outputJson: { files: [{ groups: [{ benchmarks: [{ name, mean }] }] }] }
  if (json?.files) {
    for (const f of json.files)
      for (const g of f.groups || [])
        for (const b of g.benchmarks || []) add(b.name, b.mean ?? b.result?.mean);
    return out;
  }
  // tinybench: [{ name, mean | result.latency.mean | result.mean }]
  if (Array.isArray(json)) {
    for (const t of json) add(t.name, t.mean ?? t.result?.latency?.mean ?? t.result?.mean ?? t.value);
    return out;
  }
  // generic: { "parseInvoice": 1.2 }
  if (json && typeof json === "object") for (const [k, v] of Object.entries(json)) add(k, v);
  return out;
}

function collectBenchmark(cfg) {
  const p = cfg.reports?.benchmark;
  if (!p || !existsSync(p)) return null;
  const parsed = parseBenchmarks(readJSON(p));
  return Object.keys(parsed).length ? parsed : null;
}

// security: npm audit --json → vulnerability counts by severity.
function collectSecurity(cfg) {
  const p = cfg.reports?.audit;
  if (!p || !existsSync(p)) return null;
  return countAuditVulns(readJSON(p), ignoredAdvisories(cfg.securityIgnore));
}

// Exceptions (securityIgnore, codeIgnore) need every key in `required` plus `reason` and `until`
// (YYYY-MM-DD, inclusive, UTC). An incomplete or expired entry excuses nothing, so the finding
// counts again and someone has to review it.
const isActive = (e, required, today = new Date().toISOString().slice(0, 10)) =>
  [...required, "reason"].every((k) => e[k]) && /^\d{4}-\d{2}-\d{2}$/.test(e.until) && e.until >= today;

// cfg.securityIgnore: advisories with no published fix, as [{ advisory, until, reason }].
export function ignoredAdvisories(entries = [], today) {
  return entries.filter((e) => isActive(e, ["advisory"], today)).map((e) => e.advisory);
}

// A package drops out only if every advisory behind it is ignored. Pure so --selftest can exercise it.
export function countAuditVulns(audit, ignored = []) {
  const totals = audit.metadata?.vulnerabilities || {};
  const count = { critical: totals.critical || 0, high: totals.high || 0 };
  const vulns = audit.vulnerabilities;
  if (!ignored.length || !vulns) return count; // no per-package detail → keep the audit totals
  for (const [name, { severity }] of Object.entries(vulns)) {
    const ids = [...rootAdvisories(name, vulns)];
    if (severity in count && ids.length && ids.every((id) => ignored.includes(id))) count[severity]--;
  }
  return count;
}

// `via` holds either the advisory itself (object with url) or the name of another vulnerable
// package that leads to it. A cause that can't be traced yields "", which no entry matches.
function rootAdvisories(name, vulns, seen = new Set(), ids = new Set()) {
  if (seen.has(name)) return ids;
  seen.add(name);
  for (const cause of vulns[name]?.via ?? [""]) {
    if (cause && typeof cause === "string") rootAdvisories(cause, vulns, seen, ids);
    else ids.add(String(cause.url || "").split("/").pop());
  }
  return ids;
}

// Which metrics run: explicit config list > --preset > full.
export function activeMetrics(cfg, preset) {
  if (cfg.metrics) return cfg.metrics;
  if (preset) {
    if (!PRESETS[preset]) {
      console.error(`unknown preset: ${preset} (use lite or full)`);
      process.exit(2);
    }
    return PRESETS[preset];
  }
  return PRESETS.full;
}

function collect(cfg, preset) {
  const metrics = {};
  const active = activeMetrics(cfg, preset);
  if (active.includes("coverage")) metrics.coverage = collectCoverage(cfg);
  if (active.includes("duplication")) metrics.duplication = collectDuplication(cfg);
  if (active.includes("lint")) metrics.lint = collectLint(cfg, active.includes("complexity"));
  if (active.includes("largeFiles")) metrics.largeFiles = countLargeFiles(cfg);
  if (active.includes("suppressions")) metrics.suppressions = sumSources(cfg, countSuppressions);
  if (active.includes("skippedTests")) metrics.skippedTests = sumSources(cfg, countSkippedTests);
  if (active.includes("complexity")) metrics.complexity = collectComplexity(cfg);
  if (active.includes("dependencies")) metrics.dependencies = collectDependencies(cfg);
  if (active.includes("mutation")) metrics.mutation = collectMutation(cfg);
  if (active.includes("benchmark")) metrics.benchmark = collectBenchmark(cfg);
  if (active.includes("security")) metrics.security = collectSecurity(cfg);
  return { generatedAt: new Date().toISOString(), maxFileLines: cfg.maxFileLines || 300, metrics };
}

// --- benchmark comparison (tolerant ratchet) ---------------------------------
// CI runners are noisy: the same code varies run to run, so a strict ratchet
// would fail PRs at random. Judge by PERCENT change against a tolerance band.
//
// The band is SYMMETRIC on purpose: an improvement inside it does not advance
// the baseline either. Ratcheting to a lucky-fast run would make every ordinary
// run afterwards look like a regression — the gate would eat itself.
export function compareBenchmarks(base = {}, cur = {}, opts = {}) {
  const { tolerance = 10, higherIsBetter = false, unit = "ms" } = opts;
  const regressions = [], improvements = [], rows = [];
  const next = { ...base };

  for (const [name, value] of Object.entries(cur)) {
    const b = base?.[name];
    if (b == null || b === 0) {
      // new benchmark (or unusable baseline): start tracking it without comparing
      next[name] = value;
      rows.push({ label: `benchmark: ${name}`, base: b ?? null, cur: value, delta: null, deltaText: "new", status: "absent", unit });
      continue;
    }
    const pct = ((value - b) / b) * 100;
    const worsePct = higherIsBetter ? -pct : pct; // positive = worse, whichever direction
    let status = "same";
    if (worsePct > tolerance) {
      regressions.push({ key: `benchmark.${name}`, base: b, cur: value });
      status = "regress";
    } else if (worsePct < -tolerance) {
      improvements.push({ key: `benchmark.${name}`, base: b, cur: value });
      next[name] = value;
      status = "improve";
    } // else: inside the band — noise. Baseline stays put.
    const shown = sig(pct, 3);
    rows.push({ label: `benchmark: ${name}`, base: b, cur: value, delta: shown, deltaText: `${shown > 0 ? "+" : ""}${shown}%`, status, unit });
  }
  return { regressions, improvements, next, rows };
}

// --- comparison (the ratchet) ------------------------------------------------
// Returns { regressions, improvements, warnings, nextBaseline, rows }.
// opts.active: metrics that must be present. One with a baseline value and no current value blocks,
// otherwise deleting the report would be enough to get past the gate.
// `rows` is every active metric (base/cur/delta/status) for the summary table.
function compare(baseline, current, opts = {}) {
  const b = baseline.metrics || {};
  const c = current.metrics || {};
  const regressions = [], improvements = [], warnings = [], rows = [];
  const nextBaseline = { ...b };
  const isMissing = (key) => b[key] != null && c[key] == null && (c[key] === null || opts.active?.includes(key));
  const missing = (key) => regressions.push({ key, base: b[key], cur: null, missing: true });

  for (const [key, dir] of Object.entries(DIRECTION)) {
    const cur = c[key], base = b[key];
    if (cur == null && base == null) continue; // metric not in play at all
    let status = "same";
    if (cur != null && base != null) {
      // cfg.tolerances: percentage metrics (coverage, duplication) carry real noise — a field added
      // to one module nudges them by hundredths of a point just by resembling its siblings more
      // closely (common with per-entity CRUD boilerplate). A tolerance
      // band — same idea as the benchmark band below, just an absolute-point width instead of
      // a percent-of-value one — keeps the ratchet reacting to real regressions instead of
      // that noise floor. Baseline still only ever advances on genuine improvement.
      const tol = (opts.tolerances && opts.tolerances[key]) || 0;
      const worse = dir === "higher_is_better" ? cur < base - tol : cur > base + tol;
      const better = dir === "higher_is_better" ? cur > base : cur < base;
      if (worse) { regressions.push({ key, base, cur }); status = "regress"; }
      else if (better) { improvements.push({ key, base, cur }); nextBaseline[key] = cur; status = "improve"; }
    } else if (cur != null) {
      // Metric newly turned on — start tracking it from this value, never
      // judge it (same as a new benchmark). Without this, `update` never records it and the metric
      // stays unratcheted forever.
      nextBaseline[key] = cur;
      status = "absent";
    } else {
      status = "absent"; // measured before, not part of this run
      if (isMissing(key)) { missing(key); status = "regress"; }
    }
    const delta = (cur != null && base != null) ? round(cur - base) : null;
    rows.push({ label: key, base, cur, delta, status });
  }

  // security: critical > 0 always blocks; high > 0 warns. Not ratcheted.
  // cfg.securityBlockLevel: "high" makes high block too (same cut as CVSS >= 7). Unset keeps the
  // default: critical blocks, high only warns.
  // Counts aren't ratcheted, but the first ones are recorded: they mark the metric as in use, so a
  // report that disappears later blocks.
  if (isMissing("security")) {
    missing("security");
    rows.push({ label: "security", base: null, cur: null, delta: null, status: "regress" });
  }
  if (c.security) {
    nextBaseline.security ??= c.security;
    const highBlocks = opts.securityBlockLevel === "high";
    if (c.security.critical > 0)
      regressions.push({ key: "security.critical", base: 0, cur: c.security.critical });
    if (c.security.high > 0)
      (highBlocks ? regressions : warnings).push({ key: "security.high", base: 0, cur: c.security.high });
    const highStatus = c.security.high > 0 ? (highBlocks ? "regress" : "warn") : "same";
    rows.push({ label: "security (critical)", base: 0, cur: c.security.critical, delta: c.security.critical, status: c.security.critical > 0 ? "regress" : "same" });
    rows.push({ label: "security (high)", base: 0, cur: c.security.high, delta: c.security.high, status: highStatus });
  }

  // benchmark: per-named-bench, percentage change against a tolerance band.
  if (isMissing("benchmark")) {
    missing("benchmark");
    rows.push({ label: "benchmark", base: null, cur: null, delta: null, status: "regress" });
  }
  if (c.benchmark) {
    const r = compareBenchmarks(b.benchmark, c.benchmark, opts.benchmark);
    regressions.push(...r.regressions);
    improvements.push(...r.improvements);
    rows.push(...r.rows);
    nextBaseline.benchmark = r.next;
  }
  return { regressions, improvements, warnings, nextBaseline, rows };
}

// Where each metric comes from, to say what is missing.
const REPORT = { coverage: "coverage", lint: "lint", complexity: "lint", mutation: "mutation", benchmark: "benchmark", security: "audit" };
function missingSource(key, cfg) {
  const report = REPORT[key];
  if (report) return `report \`reports.${report}\` (${[cfg.reports?.[report] ?? "not set"].flat().join(", ")}) not found or not readable`;
  return { duplication: "jscpd did not run", dependencies: "madge did not run" }[key] ?? "not collected";
}

function markdownSummary({ regressions, improvements, warnings, rows }, { cfg = {}, deletedTests = [] } = {}) {
  const ICON = { regress: "❌", improve: "✅", same: "➖", warn: "⚠️", absent: "·" };
  const fmt = (v, unit) => (v == null ? "—" : unit ? `${v} ${unit}` : String(v));
  const fmtDelta = (r) => {
    if (r.deltaText) return r.deltaText;      // benchmarks report percent
    if (r.delta == null) return "—";
    if (r.delta === 0) return "±0";
    return (r.delta > 0 ? "+" : "") + r.delta;
  };

  const n = regressions.length;
  const title = n ? `❌ ${n} regression${n > 1 ? "s" : ""} — blocking` : "✅ No regressions";
  let md = `## Quality Gate — ${title}\n\n`;
  md += "| Metric | Baseline | Current | Δ | |\n|---|---:|---:|---:|:-:|\n";
  for (const r of rows)
    md += `| ${r.label} | ${fmt(r.base, r.unit)} | ${fmt(r.cur, r.unit)} | ${fmtDelta(r)} | ${ICON[r.status] || ""} |\n`;

  for (const r of regressions.filter((x) => x.missing))
    md += `\n> ❌ ${r.key} has a baseline but no value in this run: ${missingSource(r.key, cfg)}.\n`;
  const improved = improvements.length;
  if (improved) md += `\n_🎉 ${improved} metric${improved > 1 ? "s" : ""} improved — ratchet advances on merge._\n`;
  if (warnings.length) md += `\n> ⚠️ ${warnings.map((w) => `${w.key}: ${w.cur}`).join(", ")} (warning, not blocking)\n`;
  if (deletedTests.length) md += `\n> ⚠️ Test files deleted (warning, not blocking): ${deletedTests.map((f) => `\`${f}\``).join(", ")}\n`;
  return md;
}

const TEST_FILE = /(?:^|\/)(?:__tests__|tests?|specs?|e2e)\/|\.(?:test|spec)\.\w+$|Tests?\.(?:java|kt)$|(?:^|\/)test_[^/]*\.py$|_(?:test|spec)\.\w+$/;
export const isTestFile = (path) => TEST_FILE.test(path);

// Test files the PR removes. A moved file is a rename, not a deletion.
function deletedTestFiles(base) {
  return git("diff", "-M", "--diff-filter=D", "--name-only", "-z", `${base}...HEAD`).split("\0").filter(isTestFile);
}

// --- code: security findings in the PR's own code ----------------------------
// Pass/fail, outside the ratchet, like osv-gate. Semgrep separates new from old: `all` is the full
// scan, `fresh` the same scan with --baseline-commit. A security rule of severity WARNING or above
// blocks if its confidence reaches cfg.codeMinConfidence (default MEDIUM); a new one below it warns.
const BLOCKING_SEVERITY = ["WARNING", "ERROR", "MEDIUM", "HIGH", "CRITICAL"];
const isSecurity = ({ extra: { severity, metadata = {} } }) =>
  metadata.category === "security" && BLOCKING_SEVERITY.includes(severity);
const CONFIDENCE = ["LOW", "MEDIUM", "HIGH"];
// check_id is prefixed with the folder the rules were loaded from; the rule's own id comes last.
const ruleId = (r) => r.check_id.split(".").pop();

// changed: source files the PR touches. Returns { blocking, known, weak, problems }.
export function judgeCode(all, fresh, { changed = [], ignore = [], minConfidence = "MEDIUM", today } = {}) {
  const problems = [];
  if (!CONFIDENCE.includes(minConfidence)) problems.push(`codeMinConfidence must be ${CONFIDENCE.join(", ")}: ${minConfidence}`);
  for (const [name, rep] of [["--all", all], ["--new", fresh]]) {
    if (!Array.isArray(rep?.results) || !Array.isArray(rep?.errors)) { problems.push(`${name}: not a Semgrep report`); continue; }
    for (const e of rep.errors) {
      const type = [e.type].flat()[0];
      if (e.level === "error" || /timeout|memory/i.test(type)) problems.push(`${name}: ${type} ${e.path ?? ""}`.trim());
    }
  }
  if (problems.length) return { blocking: [], known: [], weak: [], problems };
  const scanned = new Set(all.paths?.scanned);
  if (!scanned.size) problems.push("--all: no file was analyzed");
  for (const f of changed) if (!scanned.has(f)) problems.push(`changed file not analyzed: ${f}`);

  const entriesFor = (r) => ignore.filter((e) => e.rule === ruleId(r) && e.path === r.path);
  const excused = (r) => entriesFor(r).some((e) => isActive(e, ["rule", "path"], today));
  const id = (r) => [r.check_id, r.path, r.start.line, r.start.col].join("\0");
  const isNew = new Set(fresh.results.map(id));
  const strong = (r) => CONFIDENCE.indexOf(r.extra.metadata.confidence) >= CONFIDENCE.indexOf(minConfidence);
  const security = all.results.filter((r) => isSecurity(r) && !excused(r));
  const open = security.filter(strong);
  const weak = security.filter((r) => !strong(r) && isNew.has(id(r)));
  // An old finding with an exception that lapsed blocks too, or the deadline would mean nothing
  // once the PR that added it is merged.
  const blocks = (r) => isNew.has(id(r)) || entriesFor(r).length > 0;
  return { blocking: open.filter(blocks), known: open.filter((r) => !blocks(r)), weak, problems };
}

function codeSummary({ blocking, known, weak, problems }) {
  const table = (rows) => "| Rule | Where |\n|---|---|\n" + rows.map((r) => `| ${ruleId(r)} | \`${r.path}:${r.start.line}\` |\n`).join("");
  const failed = blocking.length + problems.length > 0;
  let md = `## Code security: ${failed ? "❌ blocking" : "✅ no new findings"}\n`;
  if (problems.length) md += `\n**Incomplete analysis:**\n${problems.map((p) => `- ${p}\n`).join("")}`;
  if (blocking.length) md += `\n**New findings, or an exception that expired:**\n\n${table(blocking)}`;
  if (weak.length) md += `\n**⚠️ New, low confidence (warning, not blocking):**\n\n${table(weak)}`;
  if (known.length) md += `\n<details><summary>${known.length} finding(s) already in the target branch (not blocking)</summary>\n\n${table(known)}\n</details>\n`;
  return md;
}

function cmdCode(cfg, base, { all, fresh }) {
  if (!base || !all || !fresh) {
    console.error("usage: quality-gate.mjs code --base=<ref> --all=<semgrep.json> --new=<semgrep-new.json>");
    process.exit(2);
  }
  const read = (p) => { try { return readJSON(p); } catch { return null; } };
  const exts = cfg.codeExt || [".java", ".js", ".jsx", ".ts", ".tsx"];
  const changed = git("diff", "--relative", "--diff-filter=d", "--name-only", "-z", `${base}...HEAD`).split("\0")
    .filter((f) => exts.some((e) => f.endsWith(e)) && !isTestFile(f));
  const result = judgeCode(read(all), read(fresh), { changed, ignore: cfg.codeIgnore, minConfidence: cfg.codeMinConfidence });
  const md = codeSummary(result);
  console.log(md);
  writeFileSync(cfg.codeSummaryFile || "code-security-summary.md", md);
  if (result.blocking.length || result.problems.length) process.exit(1);
}

// --- guard: who may change the ruler -----------------------------------------
// Always protected; cfg.protectedPaths adds to it. "dir/" = everything inside; no slash = that file
// name in any folder; anything else = that exact path from the repo root.
const PROTECTED = [
  "baseline.json", "qualitygate.config.json", "quality-gate.mjs", "osv-gate.mjs", "oxlint-report.mjs",
  "secret-scan.mjs", ".semgrepignore", "osv-scanner.toml", "CODEOWNERS", ".github/",
  // read from the PR's tree by the tools behind a metric; each can lower it without touching code
  ".madgerc", ".jscpd.json", "eslint-suppressions.json",
];
const isProtected = (path, list) => list.some((p) =>
  p.endsWith("/") ? path.startsWith(p) : p.includes("/") ? path === p : basename(path) === p);

// Pure decision. pr = the event's pull_request, files/reviews = GitHub API lists (reviews oldest first).
export function judgeGuard({ pr, sender, files, reviews, cfg = {} }) {
  if (files.length !== pr.changed_files) return { ok: false, reason: `read ${files.length} of ${pr.changed_files} changed files` };
  const list = [...PROTECTED, ...(cfg.protectedPaths || [])];
  const paths = files.flatMap((f) => [f.filename, f.previous_filename].filter(Boolean));
  const touched = paths.filter((p) => isProtected(p, list));
  if (!touched.length) return { ok: true, reason: "the ruler was not changed" };

  // The baseline PR: opened by the App, and the push being judged came from the App too.
  const bot = cfg.baselineBot;
  if (bot && pr.user.login === bot && sender === bot && paths.every((p) => basename(p) === "baseline.json"))
    return { ok: true, reason: `baseline advanced by ${bot}` };

  // Latest verdict per person, on the commit being judged. A plain comment doesn't change a verdict.
  const verdict = {};
  for (const r of reviews) if (r.state !== "COMMENTED") verdict[r.user?.login] = r;
  const approver = (cfg.rulerApprovers || []).find((who) =>
    who !== pr.user.login && verdict[who]?.state === "APPROVED" && verdict[who].commit_id === pr.head.sha);
  if (approver) return { ok: true, approved: true, reason: `ruler change approved by ${approver}` };
  const who = (cfg.rulerApprovers || []).filter((x) => x !== pr.user.login).join(", ") || "nobody (set rulerApprovers)";
  return { ok: false, reason: `changes the ruler (${touched.join(", ")}) without approval of the latest commit. Can approve: ${who}` };
}

function cmdGuard(cfg) {
  const { pull_request: pr, sender, repository } = readJSON(process.env.GITHUB_EVENT_PATH);
  const list = (what) => JSON.parse(execFileSync("gh",
    ["api", "--paginate", "--slurp", `repos/${repository.full_name}/pulls/${pr.number}/${what}?per_page=100`],
    { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 })).flat();
  const result = judgeGuard({ pr, sender: sender.login, files: list("files"), reviews: list("reviews"), cfg });
  console.log(`guard: ${result.ok ? "OK" : "BLOCKED"}: ${result.reason}`);
  if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `approved=${result.approved === true}\n`);
  if (!result.ok) process.exit(1);
}

// --- commands ----------------------------------------------------------------
// Comparison options drawn from config (benchmark tolerance band & direction).
const compareOpts = (cfg) => ({
  benchmark: {
    tolerance: cfg.benchmarkTolerance ?? 10,
    higherIsBetter: cfg.benchmarkHigherIsBetter === true,
    unit: cfg.benchmarkUnit ?? "ms",
  },
  tolerances: cfg.tolerances ?? {},
  securityBlockLevel: cfg.securityBlockLevel,
});

function cmdCollect(cfg, preset, out = "metrics.json") {
  const m = collect(cfg, preset);
  writeJSON(out, m);
  console.log(`wrote ${out}`);
}

function cmdCheck(cfg, preset, { base, approved } = {}, baselinePath = "baseline.json", metricsPath = "metrics.json") {
  const baseline = readRuler(baselinePath, approved ? undefined : base);
  if (!baseline) {
    console.error(`no ${baselinePath} — run \`collect\` then commit it as the baseline first`);
    process.exit(2);
  }
  const metrics = existsSync(metricsPath) ? readJSON(metricsPath) : collect(cfg, preset);
  const result = compare(baseline, metrics, { ...compareOpts(cfg), active: activeMetrics(cfg, preset) });
  const md = markdownSummary(result, { cfg, deletedTests: base ? deletedTestFiles(base) : [] });
  console.log(md);
  const summaryFile = cfg.summaryFile || "quality-gate-summary.md";
  writeFileSync(summaryFile, md);
  if (result.regressions.length) process.exit(1);
}

function cmdUpdate(cfg, preset, baselinePath = "baseline.json", metricsPath = "metrics.json") {
  const metrics = existsSync(metricsPath) ? readJSON(metricsPath) : collect(cfg, preset);
  const base = existsSync(baselinePath)
    ? readJSON(baselinePath)
    : { metrics: {} };
  const { nextBaseline } = compare(base, metrics, compareOpts(cfg));
  // Leave the file alone when nothing moved: a new updatedAt alone would open a baseline PR, whose
  // merge runs this again, forever.
  if (isDeepStrictEqual(nextBaseline, base.metrics)) {
    console.log(`baseline unchanged: ${baselinePath}`);
    return;
  }
  writeJSON(baselinePath, { updatedAt: new Date().toISOString(), metrics: nextBaseline });
  console.log(`ratchet advanced → ${baselinePath}`);
}

// --- selftest ----------------------------------------------------------------
function selftest() {
  const assert = (cond, msg) => { if (!cond) { console.error("FAIL:", msg); process.exit(1); } };
  const base = { metrics: { coverage: 7, duplication: 2.2, lint: 483, largeFiles: 19, complexity: 12, dependencies: 3, security: { critical: 0, high: 0 } } };

  // (a) coverage drops → regression
  let r = compare(base, { metrics: { ...base.metrics, coverage: 6 } });
  assert(r.regressions.some((x) => x.key === "coverage"), "coverage drop must regress");

  // (b) duplication rises → regression
  r = compare(base, { metrics: { ...base.metrics, duplication: 3.0 } });
  assert(r.regressions.some((x) => x.key === "duplication"), "duplication rise must regress");

  // (c) everything improves → no regression, ratchet advances
  r = compare(base, { metrics: { coverage: 12, duplication: 1.0, lint: 400, largeFiles: 15, security: { critical: 0, high: 0 } } });
  assert(r.regressions.length === 0, "all-better must not regress");
  assert(r.nextBaseline.coverage === 12 && r.nextBaseline.lint === 400, "ratchet must advance to improved values");

  // (d) critical vuln blocks; high only warns
  r = compare(base, { metrics: { ...base.metrics, security: { critical: 1, high: 4 } } });
  assert(r.regressions.some((x) => x.key === "security.critical"), "critical vuln must block");
  assert(r.warnings.some((x) => x.key === "security.high"), "high vuln must warn, not block");

  // (e) a metric with a baseline that comes back empty blocks and keeps its baseline
  for (const key of ["coverage", "security", "benchmark"]) {
    const had = { metrics: { ...base.metrics, benchmark: { a: 1 } } };
    r = compare(had, { metrics: { ...had.metrics, [key]: null } });
    assert(r.regressions.length === 1 && r.regressions[0].key === key, `${key}: a missing report must block`);
    assert(r.nextBaseline[key] === had.metrics[key], `${key}: a missing report must keep the baseline`);
    r = compare(had, { metrics: { ...had.metrics, [key]: undefined } }, { active: [key] });
    assert(r.regressions.length === 1, `${key}: an active metric that was not collected must block`);
    r = compare(had, { metrics: { ...had.metrics, [key]: undefined } }, { active: [] });
    assert(r.regressions.length === 0, `${key}: a metric that is off must not block`);
  }
  r = compare({ metrics: {} }, { metrics: { coverage: null, security: null, benchmark: null } });
  assert(r.regressions.length === 0, "a metric that never had a value must not block");
  r = compare({ metrics: {} }, { metrics: { security: { critical: 0, high: 1 } } });
  assert(r.nextBaseline.security.high === 1, "security: first counts are recorded");
  const lost = compare(base, { metrics: { ...base.metrics, coverage: null } });
  assert(markdownSummary(lost, { cfg: { reports: { coverage: ["a.csv", "b.csv"] } } }).includes("(a.csv, b.csv)"), "summary names the missing report");

  // (f) complexity rise → regression; dependencies rise → regression
  r = compare(base, { metrics: { ...base.metrics, complexity: 15 } });
  assert(r.regressions.some((x) => x.key === "complexity"), "complexity rise must regress");
  r = compare(base, { metrics: { ...base.metrics, dependencies: 5 } });
  assert(r.regressions.some((x) => x.key === "dependencies"), "circular deps rise must regress");

  // (g) complexity parsing: eslint json counts only the `complexity` rule
  const eslintJson = JSON.stringify([
    { messages: [{ ruleId: "complexity" }, { ruleId: "no-unused-vars" }, { ruleId: "complexity" }] },
    { messages: [{ ruleId: "complexity" }] },
  ]);
  assert(countComplexity(eslintJson, ".json", "complexity") === 3, "must count only complexity-rule messages");
  // multiple reports per metric
  const header = "GROUP,PACKAGE,CLASS,INSTRUCTION_MISSED,INSTRUCTION_COVERED\n";
  assert(jacocoCoverage([header + "g,p,A,10,90\n", header + "g,p,B,90,10\n"]) === 50, "jacoco sums instructions across modules");
  assert(jacocoCoverage([header + "g,p,A,0,300\n", header + "g,p,B,100,0\n"]) === 75, "larger module weighs more");
  assert(reportPaths(["a", "b"], (x) => x === "b")?.join() === "b", "missing report is skipped");
  assert(reportPaths(["a"], () => false) === null, "no report = metric absent");
  const jr = (c, t) => ({ total: { lines: { covered: c, total: t, pct: (c / t) * 100 } } });
  assert(jestCoverage([jr(50, 100)]) === 50, "single jest report uses pct");
  assert(jestCoverage([jr(0, 300), jr(100, 100)]) === 25, "jest reports weighted by lines");
  assert(reportPaths("a", () => true)?.join() === "a", "single path still works");

  // (h) mutation score drops → regression (higher_is_better)
  const mbase = { metrics: { ...base.metrics, mutation: 60 } };
  r = compare(mbase, { metrics: { ...mbase.metrics, mutation: 55 } });
  assert(r.regressions.some((x) => x.key === "mutation"), "mutation score drop must regress");

  // (i) mutation parsing: stryker (2 killed, 1 survived → 66.67) and pitest
  const stryker = { files: { "a.ts": { mutants: [{ status: "Killed" }, { status: "Killed" }, { status: "Survived" }] } } };
  assert(mutationScoreStryker(stryker) === 66.67, "stryker score = detected/valid*100");
  const pit = `<mutations><mutation detected='true' status='KILLED'/><mutation detected='false' status='SURVIVED'/></mutations>`;
  assert(mutationScorePitest(pit) === 50, "pitest score = detected/total*100");

  // (j) summary table: every metric is a row with a signed delta
  r = compare(base, { metrics: { ...base.metrics, coverage: 12, duplication: 3.0 } });
  const md = markdownSummary(r);
  assert(md.includes("| coverage | 7 | 12 | +5 |"), "coverage row shows signed positive delta");
  assert(md.includes("| duplication | 2.2 | 3 | +0.8 |"), "duplication row shows delta");
  assert(md.includes("Baseline | Current | Δ"), "table has Baseline/Current/Δ header");
  assert(r.rows.length >= 6, "rows cover all active metrics, not just changed ones");

  // (k) presets: lite is the five fundamentals, full is everything, config wins
  const lite = activeMetrics({}, "lite");
  assert(lite.length === 5 && !lite.includes("mutation") && lite.includes("coverage"), "lite = five fundamentals, no mutation");
  const full = activeMetrics({}, "full");
  assert(full.includes("mutation") && full.includes("complexity") && full.includes("security"), "full includes the heavy metrics");
  assert(activeMetrics({}, undefined).length === full.length, "no preset defaults to full");
  assert(activeMetrics({ metrics: ["lint"] }, "full")[0] === "lint", "explicit config metrics override the preset");

  // (l) benchmark tolerance band, both directions
  const bb = { parseInvoice: 1.2, renderTable: 45, hashToken: 0.8 };
  let bench = compareBenchmarks(bb, { parseInvoice: 1.24, renderTable: 58.5, hashToken: 0.62 });
  assert(!bench.regressions.some((x) => x.key === "benchmark.parseInvoice"), "+3.3% is inside the band — noise, not a regression");
  assert(bench.regressions.some((x) => x.key === "benchmark.renderTable"), "+30% must regress");
  assert(bench.improvements.some((x) => x.key === "benchmark.hashToken"), "-22.5% must count as an improvement");
  assert(bench.next.parseInvoice === 1.2, "in-band value must NOT advance the baseline");
  assert(bench.next.hashToken === 0.62, "real improvement advances the baseline");

  // the symmetric half: a lucky-fast run inside the band must not ratchet
  bench = compareBenchmarks(bb, { parseInvoice: 1.14 }); // -5%, inside the band
  assert(bench.improvements.length === 0, "-5% is noise, not an improvement");
  assert(bench.next.parseInvoice === 1.2, "in-band speedup must not lower the baseline (would fail every later run)");

  // a brand-new benchmark is tracked but never judged
  bench = compareBenchmarks(bb, { ...bb, newBench: 9 });
  assert(bench.regressions.length === 0 && bench.next.newBench === 9, "new benchmark is adopted, not failed");

  // higher-is-better (ops/sec): more is better, so a drop regresses
  bench = compareBenchmarks({ ops: 1000 }, { ops: 700 }, { higherIsBetter: true });
  assert(bench.regressions.some((x) => x.key === "benchmark.ops"), "throughput drop must regress when higherIsBetter");

  // (l2) percentage-metric tolerance band (duplication/coverage): same idea as the benchmark
  // band above, but an absolute-point width instead of a percent-of-value one — a field added
  // to one entity nudges these by hundredths of a point just by resembling its siblings more.
  const tolOpts = { tolerances: { duplication: 0.3, coverage: 0.15 } };
  r = compare(base, { metrics: { ...base.metrics, duplication: 2.4 } }, tolOpts);
  assert(!r.regressions.some((x) => x.key === "duplication"), "+0.2pp duplication is inside the 0.3pp band — noise, not a regression");
  r = compare(base, { metrics: { ...base.metrics, duplication: 2.6 } }, tolOpts);
  assert(r.regressions.some((x) => x.key === "duplication"), "+0.4pp duplication exceeds the band — must regress");
  r = compare(base, { metrics: { ...base.metrics, coverage: 6.9 } }, tolOpts);
  assert(!r.regressions.some((x) => x.key === "coverage"), "-0.1pp coverage is inside the 0.15pp band — noise, not a regression");
  r = compare(base, { metrics: { ...base.metrics, coverage: 6.8 } }, tolOpts);
  assert(r.regressions.some((x) => x.key === "coverage"), "-0.2pp coverage exceeds the band — must regress");
  r = compare(base, { metrics: { ...base.metrics, duplication: 2.35 } }, tolOpts);
  assert(r.nextBaseline.duplication === 2.2, "an in-band (non-improving) value must NOT advance the baseline");
  r = compare(base, { metrics: { ...base.metrics, duplication: 2.0 } }, tolOpts);
  assert(r.nextBaseline.duplication === 2.0, "a real improvement still advances the baseline with tolerances configured");
  r = compare(base, { metrics: { ...base.metrics, duplication: 2.6 } }); // no tolOpts passed
  assert(r.regressions.some((x) => x.key === "duplication"), "no tolerances configured (opts.tolerances undefined) falls back to exact comparison");

  // (m) benchmark report parsing across tools
  assert(parseBenchmarks([{ benchmark: "com.x.parse", primaryMetric: { score: 1.5 } }])["com.x.parse"] === 1.5, "parse JMH");
  assert(parseBenchmarks({ files: [{ groups: [{ benchmarks: [{ name: "v", mean: 2.5 }] }] }] }).v === 2.5, "parse vitest bench");
  assert(parseBenchmarks([{ name: "t", result: { latency: { mean: 0.0012 } } }]).t === 0.0012, "parse tinybench, sub-ms precision kept");
  assert(parseBenchmarks({ plain: 7 }).plain === 7, "parse generic {name: number}");

  // benchmark rows render a percent delta with a unit
  const bmd = markdownSummary({ regressions: [], improvements: [], warnings: [], rows: compareBenchmarks(bb, { renderTable: 58.5 }).rows });
  assert(bmd.includes("| benchmark: renderTable | 45 ms | 58.5 ms | +30%"), "benchmark row shows unit and percent delta");

  // (l3) a metric newly turned on enters the baseline without being judged
  r = compare({ metrics: { coverage: 7 } }, { metrics: { coverage: 7, dependencies: 4 } });
  assert(r.regressions.length === 0, "a metric absent from the baseline must not regress");
  assert(r.nextBaseline.dependencies === 4, "a metric absent from the baseline must be recorded by update");
  r = compare({ metrics: { coverage: 7, dependencies: 4 } }, { metrics: { coverage: 7 } });
  assert(r.nextBaseline.dependencies === 4, "a metric missing from the current run keeps its baseline");

  // (l4) lint does not double-count complexity violations when the complexity metric is on
  const eslintRaw = JSON.stringify([{ messages: [{ ruleId: "complexity" }, { ruleId: "no-unused-vars" }] }]);
  assert(countLint(eslintRaw, ".json") === 2, "without complexity active, lint counts every message");
  assert(countLint(eslintRaw, ".json", "complexity") === 1, "with complexity active, lint skips the complexity rule");
  const csRaw = '<file><error source="com.puppycrawl.tools.checkstyle.checks.metrics.CyclomaticComplexityCheck"/>'
    + '<error source="com.puppycrawl.tools.checkstyle.checks.imports.UnusedImportsCheck"/></file>';
  assert(countLint(csRaw, ".xml") === 2, "checkstyle: without complexity active, lint counts every error");
  assert(countLint(csRaw, ".xml", "complexity") === 1, "checkstyle: with complexity active, lint skips Cyclomatic errors");
  assert(countComplexity(csRaw, ".xml") === 1, "checkstyle: complexity counts only Cyclomatic errors");

  // (l5) securityBlockLevel "high": high blocks; unset keeps upstream (high only warns)
  r = compare(base, { metrics: { ...base.metrics, security: { critical: 0, high: 2 } } });
  assert(!r.regressions.some((x) => x.key === "security.high") && r.warnings.some((x) => x.key === "security.high"), "default: high only warns");
  r = compare(base, { metrics: { ...base.metrics, security: { critical: 0, high: 2 } } }, { securityBlockLevel: "high" });
  assert(r.regressions.some((x) => x.key === "security.high"), "securityBlockLevel high: high blocks");
  r = compare(base, { metrics: { ...base.metrics, security: { critical: 0, high: 0 } } }, { securityBlockLevel: "high" });
  assert(r.regressions.length === 0, "securityBlockLevel high: no high, no regression");

  // (l6) securityIgnore: only packages fully explained by ignored advisories drop out
  const advisory = (id) => ({ url: `https://github.com/advisories/${id}` });
  const audit = {
    metadata: { vulnerabilities: { critical: 0, high: 3 } },
    vulnerabilities: {
      "lib-a": { severity: "high", via: [advisory("GHSA-aaaa")] },
      "lib-b": { severity: "high", via: ["lib-a", "lib-b"] },
      "lib-c": { severity: "high", via: ["lib-a", advisory("GHSA-cccc")] },
    },
  };
  assert(countAuditVulns(audit).high === 3, "securityIgnore: no ignore list uses the audit totals");
  assert(countAuditVulns(audit, ["GHSA-aaaa"]).high === 1, "securityIgnore: a package with another cause still counts");
  assert(countAuditVulns(audit, ["GHSA-zzzz"]).high === 3, "securityIgnore: an unrelated id ignores nothing");
  assert(countAuditVulns(audit, ["aaaa"]).high === 3, "securityIgnore: a partial id ignores nothing");
  assert(countAuditVulns({ metadata: audit.metadata }, ["GHSA-aaaa"]).high === 3, "securityIgnore: no package detail keeps the totals");
  const untraced = { metadata: { vulnerabilities: { high: 1 } }, vulnerabilities: { x: { severity: "high", via: ["gone", advisory("GHSA-aaaa")] } } };
  assert(countAuditVulns(untraced, ["GHSA-aaaa"]).high === 1, "securityIgnore: an untraceable cause still counts");
  const entry = { advisory: "GHSA-aaaa", until: "2026-06-30", reason: "no fix published" };
  const active = (e, today = "2026-06-30") => ignoredAdvisories([e], today).length === 1;
  assert(active(entry), "securityIgnore: valid through the until date");
  assert(!active(entry, "2026-07-01"), "securityIgnore: an expired entry counts again");
  assert(!active({ ...entry, until: undefined }), "securityIgnore: until is required");
  assert(!active({ ...entry, until: "30/06/2026" }), "securityIgnore: until must be YYYY-MM-DD");
  assert(!active({ ...entry, reason: "" }), "securityIgnore: reason is required");
  assert(!active({ ...entry, advisory: "" }), "securityIgnore: advisory is required");

  // (l8) signals of working around the gate
  assert(countSuppressions("// eslint-disable-next-line x\n// @ts-ignore\n@SuppressWarnings(\"all\")\nx = 1  # noqa: E501") === 4, "suppressions are counted");
  assert(countSuppressions('/* eslint no-var: "off" */\n/* jscpd:ignore-start */') === 2, "inline rule config and ignored blocks are counted");
  assert(countSuppressions("const disabled = eslint;") === 0, "ordinary code is not a suppression");
  assert(countSkippedTests("it.skip('a'); test.concurrent.only('b'); xit('c'); @Disabled\nvoid d() {}") === 4, "skipped tests are counted");
  assert(countSkippedTests("list.stream().skip(1); exit(0); it('runs')") === 0, "ordinary code is not a skipped test");
  assert(["src/a.test.ts", "src/test/java/FooTest.java", "tests/test_a.py", "a_test.go"].every(isTestFile), "test files are recognized");
  assert(!["src/latest.ts", "src/contest/a.ts", "Attest.java"].some(isTestFile), "ordinary files are not tests");

  // (l9) guard: the ruler only changes with approval from someone else, on the latest commit
  const gcfg = { rulerApprovers: ["ana", "rui"], baselineBot: "gate[bot]", protectedPaths: ["web/eslint.config.js"] };
  const review = (login, state, commit_id = "s2") => ({ user: { login }, state, commit_id });
  const guard = (files, reviews = [], author = "rui", sender = author, extra = {}) => judgeGuard({
    pr: { user: { login: author }, head: { sha: "s2" }, changed_files: files.length, ...extra }, sender, reviews, cfg: gcfg,
    files: files.map((f) => (typeof f === "string" ? { filename: f } : f)),
  }).ok;
  assert(guard(["src/a.ts"]), "guard: code only passes");
  for (const f of ["baseline.json", "web/baseline.json", "tools/quality-gate.mjs", ".github/workflows/new.yml", "web/eslint.config.js", "web/.madgerc", "eslint-suppressions.json"])
    assert(!guard(["src/a.ts", f]), `guard: ${f} needs approval`);
  assert(!guard([{ filename: "old.json", previous_filename: "baseline.json" }]), "guard: renaming a ruler file away needs approval");
  assert(!guard(["src/a.ts"], [], "rui", "rui", { changed_files: 5000 }), "guard: a truncated file list blocks");
  const change = ["baseline.json"];
  assert(guard(change, [review("ana", "APPROVED")]), "guard: approved by someone else passes");
  assert(guard(change, [review("ana", "APPROVED"), review("ana", "COMMENTED")]), "guard: a later comment keeps the approval");
  assert(!guard(change, [review("ana", "APPROVED", "s1")]), "guard: approval of an older commit doesn't count");
  assert(!guard(change, [review("ana", "APPROVED"), review("ana", "CHANGES_REQUESTED")]), "guard: the latest verdict wins");
  assert(!guard(change, [review("rui", "APPROVED")]), "guard: the author can't approve");
  assert(!guard(change, [review("bob", "APPROVED")]), "guard: only listed people can approve");
  assert(guard(change, [], "gate[bot]"), "guard: the App's baseline PR passes");
  assert(!guard(change, [], "gate[bot]", "rui"), "guard: someone else's push to the App's PR blocks");
  assert(!guard(["baseline.json", "src/a.ts"], [], "gate[bot]"), "guard: the App may only change the baseline");

  // (l10) code: only new, relevant findings block; an analysis that didn't run blocks too
  const hit = (rule, line, extra = {}) => ({
    check_id: `tmp.rules.java.${rule}`, path: "src/A.java", start: { line, col: 1 },
    extra: { severity: extra.severity ?? "WARNING", metadata: { category: extra.category ?? "security", confidence: extra.confidence ?? "MEDIUM" } },
  });
  const rep = (...results) => ({ results, errors: [], paths: { scanned: ["src/A.java"] } });
  const judge = (all, fresh, opts) => { const j = judgeCode(all, fresh, opts); return `${j.blocking.length}/${j.known.length}/${j.problems.length}`; };
  const [sqli, xss] = [hit("sqli", 3), hit("xss", 9)];
  assert(judge(rep(), rep()) === "0/0/0", "code: clean passes");
  assert(judge(rep(sqli, xss), rep(xss)) === "1/1/0", "code: new blocks, old is only listed");
  for (const weak of [{ severity: "INFO" }, { confidence: "LOW" }, { category: "correctness" }])
    assert(judge(rep(hit("x", 1, weak)), rep(hit("x", 1, weak))) === "0/0/0", `code: ${JSON.stringify(weak)} doesn't block`);
  const low = rep(hit("x", 1, { confidence: "LOW" }));
  assert(judgeCode(low, low).weak.length === 1 && judgeCode(low, rep()).weak.length === 0, "code: a new low-confidence finding warns, an old one doesn't");
  assert(judge(low, low, { minConfidence: "LOW" }) === "1/0/0", "code: codeMinConfidence LOW blocks it");
  assert(judge(rep(), rep(), { minConfidence: "low" }) === "0/0/1", "code: an invalid codeMinConfidence blocks");
  const ex = { rule: "sqli", path: "src/A.java", until: "2026-06-30", reason: "constants only" };
  const withEx = (e, today = "2026-06-30") => judge(rep(sqli), rep(sqli), { ignore: [e], today });
  assert(withEx(ex) === "0/0/0", "code: a valid exception passes");
  assert(withEx(ex, "2026-07-01") === "1/0/0", "code: an expired exception blocks");
  assert(judge(rep(sqli), rep(), { ignore: [ex], today: "2026-07-01" }) === "1/0/0", "code: an expired exception blocks an old finding too");
  assert(withEx({ ...ex, reason: "" }) === "1/0/0", "code: reason is required");
  assert(withEx({ ...ex, path: "src/B.java" }) === "1/0/0", "code: an exception covers only its file");
  assert(judge(null, rep()) === "0/0/1", "code: an unreadable report blocks");
  assert(judge({ ...rep(), errors: [{ level: "warn", type: "Timeout", path: "src/A.java" }] }, rep()) === "0/0/1", "code: a timeout blocks");
  assert(judge({ ...rep(), errors: [{ level: "warn", type: ["PartialParsing", []] }] }, rep()) === "0/0/0", "code: a partial parse doesn't block");
  assert(judge({ ...rep(), paths: { scanned: [] } }, rep()) === "0/0/1", "code: nothing analyzed blocks");
  assert(judge(rep(), rep(), { changed: ["src/B.java"] }) === "0/0/1", "code: a changed file left out blocks");

  // (l7) an update with nothing new leaves the baseline file untouched
  const dir = mkdtempSync(join(tmpdir(), "quality-gate-"));
  const [bp, mp] = [join(dir, "baseline.json"), join(dir, "metrics.json")];
  writeJSON(bp, { updatedAt: "old", metrics: { coverage: 80 } });
  writeJSON(mp, { metrics: { coverage: 80 } });
  cmdUpdate({}, undefined, bp, mp);
  assert(readJSON(bp).updatedAt === "old", "update: no change must not rewrite the baseline");
  writeJSON(mp, { metrics: { coverage: 81 } });
  cmdUpdate({}, undefined, bp, mp);
  assert(readJSON(bp).metrics.coverage === 81, "update: an improvement is written");
  const mixed = { coverage: 81, mutation: null, dependencies: null, security: { critical: 0, high: 2 }, benchmark: { a: 1.2 } };
  writeJSON(mp, { metrics: mixed });
  cmdUpdate({}, undefined, bp, mp);
  writeJSON(bp, { ...readJSON(bp), updatedAt: "old" });
  cmdUpdate({}, undefined, bp, mp);
  assert(readJSON(bp).updatedAt === "old", "update: null, security and benchmark metrics also settle");
  rmSync(dir, { recursive: true });

  console.log("selftest OK");
}

// --- main --------------------------------------------------------------------
const [cmd, ...rest] = process.argv.slice(2);
if (process.argv.includes("--selftest")) { selftest(); process.exit(0); }
const cfgPath = rest.find((a) => a.startsWith("--config="))?.split("=")[1] || "qualitygate.config.json";
const preset = rest.find((a) => a.startsWith("--preset="))?.split("=")[1];
const baseArg = rest.find((a) => a.startsWith("--base="));
const base = baseArg?.slice("--base=".length);
if (baseArg && !base) { console.error("--base needs a git ref"); process.exit(2); } // an empty variable in CI must not turn it off
const opt = (name) => rest.find((a) => a.startsWith(`--${name}=`))?.slice(name.length + 3);
const approved = rest.includes("--ruler-approved");
const config = () => loadConfig(cfgPath, approved ? undefined : base);

switch (cmd) {
  case "collect": cmdCollect(config(), preset); break;
  case "check": cmdCheck(config(), preset, { base, approved }); break;
  case "update": cmdUpdate(loadConfig(cfgPath), preset); break;
  case "code": cmdCode(config(), base, { all: opt("all"), fresh: opt("new") }); break;
  case "guard": cmdGuard(config()); break;
  default:
    console.error("usage: quality-gate.mjs <collect|check|update|code|guard> [--config=path] [--preset=lite|full] [--base=ref [--ruler-approved]] | --selftest");
    process.exit(2);
}
