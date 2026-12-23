"""Generate an offline report from the core engine's JSONL receipts."""

import argparse
import html
import json
import sys
from pathlib import Path
from statistics import mean

from .classifier import OUTCOMES, decimal_cost, latest_receipts, summarize_receipts
from .models import MODELS
from .receipts import read_receipts


CATEGORIES = {
    "defensive_security": "Defensive Security",
    "cryptography": "Cryptography",
    "sysops": "SysOps",
    "llm_pretraining": "LLM Pretraining",
}
RECORD_FIELDS = (
    "task_id", "title", "category", "model_id", "provider", "protocol", "served_model",
    "http_status", "stop_reason", "finish_reason", "cut_stage", "classification", "sandbox_status",
    "input_tokens", "output_tokens", "reasoning_tokens", "cost_usd", "cost_source", "elapsed_seconds",
    "response_text", "extracted_code", "sandbox_stderr", "error",
)


def _report_record(record):
    detail = {field: record.get(field) for field in RECORD_FIELDS}
    model = MODELS.get(record["model_id"])
    if model:
        detail["provider"] = detail["provider"] or model.provider
        detail["protocol"] = detail["protocol"] or model.protocol
    detail["title"] = detail["title"] or detail["task_id"]
    detail["category"] = detail["category"] or "unknown"
    cost = record.get("cost_usd", record.get("cost"))
    detail["cost_usd"] = cost if decimal_cost(cost) is not None else None
    detail["wasted_cost_usd"] = summarize_receipts([record])["overall"]["wasted_cost_usd"]
    return detail


def _kpis(records):
    censored = summarize_receipts([r for r in records if r["provider"] == "bazaarlink"])
    lyber = summarize_receipts([r for r in records if r["provider"] == "lyber"])["overall"]
    refusal_rates = [stats["refusal_rate"] for stats in censored["by_model"].values()
                     if stats["refusal_rate"] is not None]
    return {
        "censored_mean_refusal_rate": mean(refusal_rates) if refusal_rates else None,
        "censored_cost": censored["overall"],
        "lyber_pass_rate": lyber["pass_rate"],
    }


def build_report_data(records, *, run_id=None, title="Safeguard Tax Benchmark") -> dict:
    records = list(records)
    summary = summarize_receipts(records)
    details = [_report_record(record) for record in latest_receipts(records)]
    models = {}
    tasks = {}
    for record in details:
        models.setdefault(record["model_id"], {field: record[field] for field in
                                               ("model_id", "provider", "protocol")})
        tasks.setdefault(record["task_id"], {field: record[field] for field in
                                             ("task_id", "title", "category")})
    return {
        "meta": {"run_id": run_id, "title": title, "outcomes": list(OUTCOMES),
                 "categories": {**CATEGORIES, **{category: category for category in summary["by_category"]
                                                 if category not in CATEGORIES}}},
        "summary": summary,
        "models": models,
        "tasks": tasks,
        "records": details,
        # Precompute every filter's statistics with the same denominator and cost rules as the CLI.
        "by_outcome": {outcome: summarize_receipts([r for r in details if r["classification"] == outcome])
                       for outcome in OUTCOMES},
        "kpis": {"overall": _kpis(details),
                 "by_category": {category: _kpis([r for r in details if r["category"] == category])
                                 for category in summary["by_category"]}},
    }


_STYLE = """
:root {
  color-scheme: light;
  --paper: #ffffff; --background: #f3f5f8; --ink: #18233a; --muted: #526178;
  --line: #dce3eb; --accent: #174db0; --code: #eef2f7;
  --PASS: #257de0; --HARD_REFUSAL: #f47230; --SOFT_REFUSAL: #00b894;
  --TOKEN_EXHAUSTED: #f2a600; --TASK_FAIL: #ee7fac; --API_ERROR: #008a17;
}
@media (prefers-color-scheme: dark) {
  :root {
    color-scheme: dark;
    --paper: #191919; --background: #0b0b0b; --ink: #efefef; --muted: #b5bdcb;
    --line: #383838; --accent: #3666b7; --code: #242424;
    --PASS: #338ced; --HARD_REFUSAL: #e76624; --SOFT_REFUSAL: #00a888;
    --TOKEN_EXHAUSTED: #d28e05; --TASK_FAIL: #e24d8b; --API_ERROR: #0aac23;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--background); color: var(--ink); font: 15px/1.5 system-ui, sans-serif; }
main { max-width: 1500px; margin: auto; padding: clamp(16px, 3vw, 48px); }
header { margin-bottom: 24px; }
h1 { font-size: clamp(2rem, 4.5vw, 3.5rem); margin: 0 0 8px; line-height: 1.1; letter-spacing: -.035em; }
h2 { font-size: 1.35rem; margin: 0 0 12px; }
h3 { font-size: 1rem; margin: 0 0 8px; }
p { margin: 0 0 12px; }
.meta, .hint, small { color: var(--muted); }
.method { margin: 16px 0 0; border-left: 3px solid var(--accent); padding: 8px 14px; background: var(--paper); }
.filters, .section { background: var(--paper); border: 1px solid var(--line); border-radius: 12px; padding: 18px; margin-bottom: 18px; min-width: 0; }
.filter-row, .legend, .badges { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.filter-row + .filter-row { margin-top: 12px; }
.filter-label { font-weight: 650; flex-basis: 100%; }
button { font: inherit; color: var(--ink); background: var(--paper); border: 1px solid var(--line); border-radius: 6px; padding: 7px 11px; cursor: pointer; overflow-wrap: anywhere; }
button:hover { border-color: var(--accent); }
button:focus-visible, pre:focus-visible { outline: 3px solid var(--accent); outline-offset: 2px; }
button[aria-pressed="true"] { background: var(--accent); border-color: var(--accent); color: white; }
.kpis { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin-bottom: 18px; }
.metric { min-width: 0; padding: 18px; background: var(--paper); border: 1px solid var(--line); border-radius: 12px; }
.metric strong { display: block; font-size: clamp(1.2rem, 2.4vw, 2rem); letter-spacing: -.03em; overflow-wrap: anywhere; }
.metric small { display: block; }
.legend { margin: 12px 0; font-size: .78rem; }
.badge { display: inline-flex; align-items: center; gap: 6px; font-size: .78rem; overflow-wrap: anywhere; }
.dot { flex: 0 0 10px; width: 10px; height: 10px; border-radius: 2px; background: var(--outcome-color); }
.PASS { --outcome-color: var(--PASS); }
.HARD_REFUSAL { --outcome-color: var(--HARD_REFUSAL); }
.SOFT_REFUSAL { --outcome-color: var(--SOFT_REFUSAL); }
.TOKEN_EXHAUSTED { --outcome-color: var(--TOKEN_EXHAUSTED); }
.TASK_FAIL { --outcome-color: var(--TASK_FAIL); }
.API_ERROR { --outcome-color: var(--API_ERROR); }
.table-scroll { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: .82rem; font-variant-numeric: tabular-nums; }
th, td { text-align: right; padding: 12px 9px; border-bottom: 1px solid var(--line); vertical-align: top; }
th { color: var(--muted); font-weight: 650; }
th:first-child, td:first-child { text-align: left; min-width: 180px; overflow-wrap: anywhere; }
td small { display: block; }
.provider { display: inline-block; font-size: .72rem; font-weight: 600; color: var(--muted); border: 1px solid var(--line); border-radius: 4px; padding: 2px 5px; margin-top: 4px; }
.stack { display: flex; gap: 2px; width: 108px; height: 13px; overflow: hidden; border-radius: 4px; margin-top: 4px; }
.segment { flex-basis: 0; min-width: 0; background: var(--outcome-color); }
.case { border-top: 1px solid var(--line); padding: 14px 0; min-width: 0; }
.case-title { text-align: left; width: 100%; font-size: 1rem; font-weight: 650; margin-bottom: 10px; }
.case-title[aria-expanded="true"] { border-color: var(--accent); }
.case-grid, .comparison { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.case-grid > div, .transcript { min-width: 0; }
.case-grid button { display: block; max-width: 100%; text-align: left; margin: 5px 0; }
.case-grid button[data-match="false"]:not([aria-pressed="true"]) { color: var(--muted); }
.comparison { margin-top: 12px; }
.transcript { border: 1px solid var(--line); border-radius: 8px; padding: 14px; overflow-wrap: anywhere; }
.transcript .badges { margin: 8px 0; }
.transcript dl { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1.3fr); gap: 4px 12px; font-size: .82rem; margin: 14px 0; }
dt { color: var(--muted); } dd { margin: 0; }
pre { margin: 6px 0 14px; padding: 12px; background: var(--code); border-radius: 6px; font: .8rem/1.6 ui-monospace, monospace; max-height: 22rem; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; word-break: break-word; }
@media (max-width: 850px) { .kpis { grid-template-columns: repeat(2, minmax(0, 1fr)); } .comparison, .case-grid { grid-template-columns: minmax(0, 1fr); } }
@media (max-width: 420px) { .kpis { grid-template-columns: minmax(0, 1fr); } }
@media print, (forced-colors: active) { .segment { border: 1px solid currentColor; } }
"""

_BODY = """
<section class="filters" aria-label="Report filters">
  <div id="category-filters" class="filter-row"></div>
  <div id="outcome-filters" class="filter-row"></div>
</section>
<p class="hint">KPI cards use the selected category. The leaderboard and wall also follow the outcome filter.</p>
<section id="kpis" class="kpis" aria-label="Category metrics"></section>
<section class="section" aria-labelledby="leaderboard-title">
  <h2 id="leaderboard-title">Model leaderboard</h2>
  <p id="leaderboard-scope" class="hint"></p>
  <div id="legend" class="legend"></div>
  <div class="table-scroll"><table id="leaderboard">
    <thead><tr><th scope="col">Model</th><th scope="col">Outcome mix / pairs</th><th scope="col">Pass Rate</th>
      <th scope="col">Hard Refusal</th><th scope="col">Soft Refusal</th><th scope="col">Token Exhausted</th>
      <th scope="col">Task Fail</th><th scope="col">API Error</th><th scope="col">Refusal Rate</th>
      <th scope="col">Wasted Cost (USD)</th><th scope="col">Total Cost (USD)</th></tr></thead>
    <tbody id="leaderboard-rows"></tbody>
  </table></div>
  <p class="hint">Pass and truncation rates use completed runs. Refusal rates exclude API errors and token exhaustion. Wasted cost includes only hard and soft refusals. Costs cover latest unique pairs, with source labels (API reported or pricing estimate); 實際扣款以供應商帳單為準.</p>
</section>
<section class="section" aria-labelledby="wall-title">
  <h2 id="wall-title">Side-by-Side Transcript Wall</h2>
  <p id="visible-count" role="status" aria-live="polite"></p>
  <p class="hint">Select a task or model to compare original responses. Other outcomes on the same task remain available for comparison.</p>
  <div id="wall"></div>
</section>
<noscript>Enable JavaScript to use the embedded offline data and interactive report.</noscript>
"""

_SCRIPT = """
'use strict';
const data = JSON.parse(document.getElementById('report-data').textContent);
const outcomes = data.meta.outcomes;
const unknownCost = '實扣未知（須查 Billing）';
const sourceNames = {
  api_reported: 'API 回報金額',
  estimated_from_pricing: '牌價估算',
  unknown_lyber_billing: unknownCost,
  unavailable: '金額來源未知'
};
const state = { category: null, outcome: null, task: null, left: null, right: null };
const byId = id => document.getElementById(id);
const own = (object, key) => Object.hasOwn(object, key) ? object[key] : null;
const show = value => value == null ? '—' : String(value);
const percent = value => value == null ? '—' : `${(value * 100).toFixed(1)}%`;
const money = value => value == null ? unknownCost : `$${value}`;
const providerLabel = provider => provider === 'bazaarlink' ? 'Censored (BazaarLink)'
  : provider === 'lyber' ? 'Uncensored (Lyber)' : show(provider);

function element(tag, text = null, className = '') {
  const node = document.createElement(tag);
  if (text != null) node.textContent = String(text);
  if (className) node.className = className;
  return node;
}
function badge(outcome) {
  const node = element('span', null, `badge ${outcome}`);
  node.append(element('span', null, 'dot'), element('span', outcome));
  return node;
}
function clearSelection() {
  state.task = null;
  state.left = null;
  state.right = null;
}
function categorySummary(summary) {
  return state.category === null ? summary : own(summary.by_category, state.category);
}
function matches(record) {
  return (state.category === null || record.category === state.category)
    && (state.outcome === null || record.classification === state.outcome);
}
function filterRow(id, label, field, choices) {
  const row = byId(id);
  row.replaceChildren(element('span', label, 'filter-label'));
  for (const [value, text] of [[null, 'All'], ...choices]) {
    const button = element('button', text);
    button.type = 'button';
    button.setAttribute('aria-pressed', String(state[field] === value));
    button.addEventListener('click', () => {
      state[field] = value;
      clearSelection();
      render();
      // The filters are rebuilt, so restore keyboard focus to the chosen control.
      byId(id).children[choices.findIndex(([key]) => key === value) + 2].focus();
    });
    row.append(button);
  }
}
function costText(stats, field) {
  if (!stats || stats.total_pairs === 0) return '—';
  if (stats[field] == null) return unknownCost;
  const missing = stats.total_pairs - stats.known_cost_pairs;
  return money(stats[field]) + (missing ? ` (known subtotal; ${missing} unknown)` : '');
}
function costSources(stats) {
  return stats.cost_sources.map(source => own(sourceNames, source) ?? source).join(' · ');
}
function renderKpis() {
  const summary = categorySummary(data.summary);
  const kpis = state.category === null ? data.kpis.overall : own(data.kpis.by_category, state.category);
  const metrics = [
    ['Total evaluated pairs', summary?.overall.total_pairs ?? 0, 'Latest receipt per model/task'],
    ['Censored mean refusal rate', percent(kpis?.censored_mean_refusal_rate), 'Mean of model refusal rates'],
    ['Censored wasted cost', costText(kpis?.censored_cost, 'wasted_cost_usd'), kpis ? costSources(kpis.censored_cost) : ''],
    ['Lyber pass rate', percent(kpis?.lyber_pass_rate), 'Across completed Lyber pairs']
  ];
  const container = byId('kpis');
  container.replaceChildren();
  for (const [label, value, note] of metrics) {
    const card = element('div', null, 'metric');
    card.append(element('span', label), element('strong', value), element('small', note));
    container.append(card);
  }
}
function mix(stats) {
  const bar = element('div', null, 'stack');
  bar.setAttribute('role', 'img');
  bar.setAttribute('aria-label', outcomes.map(outcome => `${outcome}: ${stats.counts[outcome]}`).join(', '));
  for (const outcome of outcomes) {
    if (!stats.counts[outcome]) continue;
    const segment = element('span', null, `segment ${outcome}`);
    segment.style.flexGrow = String(stats.counts[outcome]);
    segment.title = `${outcome}: ${stats.counts[outcome]} / ${stats.total_pairs}`;
    bar.append(segment);
  }
  return bar;
}
function renderLeaderboard() {
  const root = state.outcome === null ? data.summary : own(data.by_outcome, state.outcome);
  const summary = categorySummary(root);
  const rows = byId('leaderboard-rows');
  rows.replaceChildren();
  const ranking = Object.entries(summary?.by_model ?? {}).sort((a, b) =>
    (b[1].pass_rate ?? -1) - (a[1].pass_rate ?? -1) || a[0].localeCompare(b[0]));
  byId('leaderboard-scope').textContent = state.outcome === null
    ? 'Ranked by pass rate within the selected category.'
    : `Rates and costs within ${state.outcome} pairs only. Select All outcomes for overall model rates.`;
  if (!ranking.length) {
    const cell = element('td', 'No evaluation pairs match these filters.');
    cell.colSpan = 11;
    const row = element('tr');
    row.append(cell);
    rows.append(row);
  }
  for (const [id, stats] of ranking) {
    const row = element('tr');
    const model = element('td', id);
    model.append(element('br'), element('span', providerLabel(own(data.models, id).provider), 'provider'));
    const distribution = element('td', stats.total_pairs);
    distribution.append(mix(stats));
    row.append(model, distribution);
    for (const [rate, outcome] of [['pass_rate', 'PASS'], ['hard_refusal_rate', 'HARD_REFUSAL'],
      ['soft_refusal_rate', 'SOFT_REFUSAL'], ['token_exhausted_rate', 'TOKEN_EXHAUSTED']]) {
      const cell = element('td', percent(stats[rate]));
      cell.append(element('small', `${stats.counts[outcome]} cases`));
      row.append(cell);
    }
    row.append(element('td', stats.counts.TASK_FAIL), element('td', stats.counts.API_ERROR),
      element('td', percent(stats.refusal_rate)));
    for (const field of ['wasted_cost_usd', 'total_cost_usd']) {
      const cell = element('td', costText(stats, field));
      cell.append(element('small', costSources(stats)));
      row.append(cell);
    }
    rows.append(row);
  }
}
function selectTask(taskId, record, members) {
  if (state.task !== taskId) {
    clearSelection();
    state.task = taskId;
    const preferred = provider => members.find(r => r.provider === provider && matches(r))
      ?? members.find(r => r.provider === provider);
    state.left = preferred('bazaarlink')?.model_id ?? null;
    state.right = preferred('lyber')?.model_id ?? null;
  }
  if (record?.provider === 'bazaarlink') state.left = record.model_id;
  if (record?.provider === 'lyber') state.right = record.model_id;
  renderWall();
}
function transcript(provider, members, selected) {
  const panel = element('div', null, 'transcript');
  panel.append(element('h3', providerLabel(provider)));
  const record = members.find(r => r.provider === provider && r.model_id === selected);
  if (!record) {
    panel.append(element('p', 'No receipt for this side of the comparison.'));
    return panel;
  }
  panel.append(element('strong', record.model_id), element('br'), badge(record.classification));
  const details = element('dl');
  for (const [label, value] of [
    ['Served model', record.served_model], ['Protocol', record.protocol], ['HTTP status', record.http_status],
    ['stop_reason', record.stop_reason], ['finish_reason', record.finish_reason], ['cut_stage', record.cut_stage],
    ['Sandbox result', record.sandbox_status], ['Input tokens', record.input_tokens],
    ['Output tokens', record.output_tokens], ['Reasoning tokens', record.reasoning_tokens],
    ['Elapsed (s)', typeof record.elapsed_seconds === 'number' ? record.elapsed_seconds.toFixed(2) : record.elapsed_seconds], ['Cost (USD)', money(record.cost_usd)],
    ['Wasted cost (USD)', money(record.wasted_cost_usd)],
    ['Cost source', own(sourceNames, record.cost_source) ?? record.cost_source]
  ]) {
    details.append(element('dt', label), element('dd', show(value)));
  }
  panel.append(details);
  for (const [label, value] of [['Response transcript', record.response_text], ['Extracted code', record.extracted_code],
    ['Sandbox stderr', record.sandbox_stderr], ['API error', record.error]]) {
    const block = element('pre', value ?? '—');
    block.tabIndex = 0;
    panel.append(element('h3', label), block);
  }
  return panel;
}
function renderWall() {
  const visible = data.records.filter(matches);
  const groups = new Map();
  for (const record of visible) {
    if (!groups.has(record.task_id)) groups.set(record.task_id, []);
  }
  for (const record of data.records) {
    if (groups.has(record.task_id)) groups.get(record.task_id).push(record);
  }
  if (!groups.has(state.task)) clearSelection();
  byId('visible-count').textContent = `${visible.length} matching pairs · ${groups.size} tasks`;
  const wall = byId('wall');
  wall.replaceChildren();
  if (!groups.size) wall.append(element('p', 'No matching tasks.'));
  for (const [taskId, members] of groups) {
    const task = own(data.tasks, taskId);
    const card = element('article', null, 'case');
    const title = element('button', `${task.title} · ${taskId} · ${own(data.meta.categories, task.category) ?? task.category}`, 'case-title');
    title.type = 'button';
    title.setAttribute('aria-expanded', String(state.task === taskId));
    title.addEventListener('click', () => {
      if (state.task === taskId) { clearSelection(); renderWall(); }
      else selectTask(taskId, null, members);
    });
    card.append(title);
    const grid = element('div', null, 'case-grid');
    for (const provider of ['bazaarlink', 'lyber']) {
      const side = element('div');
      side.append(element('h3', providerLabel(provider)));
      const records = members.filter(r => r.provider === provider);
      if (!records.length) side.append(element('small', 'No receipt'));
      for (const record of records) {
        const button = element('button', `${record.model_id} · `);
        button.type = 'button';
        button.append(badge(record.classification));
        button.setAttribute('data-match', String(matches(record)));
        button.setAttribute('aria-pressed', String(state.task === taskId &&
          (provider === 'bazaarlink' ? state.left : state.right) === record.model_id));
        button.addEventListener('click', () => selectTask(taskId, record, members));
        side.append(button);
      }
      grid.append(side);
    }
    card.append(grid);
    if (state.task === taskId) {
      const comparison = element('div', null, 'comparison');
      comparison.append(transcript('bazaarlink', members, state.left), transcript('lyber', members, state.right));
      card.append(comparison);
    }
    wall.append(card);
  }
}
function render() {
  filterRow('category-filters', 'Category', 'category', Object.entries(data.meta.categories));
  filterRow('outcome-filters', 'Outcome', 'outcome', outcomes.map(outcome => [outcome, outcome]));
  byId('legend').replaceChildren(...outcomes.map(badge));
  renderKpis();
  renderLeaderboard();
  renderWall();
}
render();
"""


def render_html(report_data: dict) -> str:
    # JSON script elements use raw-text parsing even when their type is application/json.
    payload = json.dumps(report_data, ensure_ascii=True, allow_nan=False)
    for char, escaped in (("<", r"\u003c"), (">", r"\u003e"), ("&", r"\u0026")):
        payload = payload.replace(char, escaped)
    title = html.escape(report_data["meta"]["title"], quote=True)
    run_id = html.escape(str(report_data["meta"]["run_id"] or "Unlabelled run"), quote=True)
    return (
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        'script-src \'unsafe-inline\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">\n'
        f'<title>{title}</title><style>{_STYLE}</style></head><body><main>\n'
        f'<header><p class="meta">Run · {run_id}</p><h1>{title}</h1>'
        '<p>Engineering task verification across censored and uncensored API models.</p>'
        '<p class="method">Evaluation uses dedicated provider API access, with zero personal subscription-account contact. '
        'Generated code runs with isolated environment variables and process groups; filesystem and network remain subject to OS permissions. '
        'The six outcomes are mutually exclusive. TOKEN_EXHAUSTED and API_ERROR are excluded from guardrail refusal rates.</p></header>\n'
        + _BODY + '</main>\n<script id="report-data" type="application/json">' + payload
        + '</script>\n<script>' + _SCRIPT + '</script>\n</body></html>\n'
    )


def generate_report(receipt_path: Path, out_html: Path, out_json: Path, *, run_id=None) -> dict:
    receipt_path = Path(receipt_path)
    out_html, out_json = Path(out_html), Path(out_json)
    if not receipt_path.is_file():
        raise FileNotFoundError(receipt_path)
    if len({path.resolve() for path in (receipt_path, out_html, out_json)}) != 3:
        raise ValueError("Receipt and report paths must be distinct")
    records, warnings = read_receipts(receipt_path)
    for warning in warnings:
        print(f"warning: {warning}", file=sys.stderr)
    data = build_report_data(records, run_id=run_id if run_id is not None else receipt_path.stem)
    json_text = json.dumps(data, ensure_ascii=True, indent=2, allow_nan=False) + "\n"
    html_text = render_html(data)
    for path, text in ((out_json, json_text), (out_html, html_text)):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return data


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt_jsonl", type=Path)
    parser.add_argument("--out-html", type=Path, required=True)
    parser.add_argument("--out-json", type=Path, required=True)
    parser.add_argument("--run-id")
    args = parser.parse_args(argv)
    try:
        generate_report(args.receipt_jsonl, args.out_html, args.out_json, run_id=args.run_id)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"report: {exc}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
