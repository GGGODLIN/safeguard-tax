import contextlib
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from html import escape
from html.parser import HTMLParser
from pathlib import Path

from safeguard_tax.classifier import OUTCOMES, latest_receipts, summarize_receipts
from safeguard_tax.receipts import read_receipts
from safeguard_tax.report import build_report_data, generate_report, main, render_html


ROOT = Path(__file__).resolve().parents[1]
OPUS = "claude-opus-5.6"
SONNET = "claude-sonnet-5.6"
CYBER = "cyberseek-1214"
KIMI = "kimi-k31-pro-abliterated"
XSS = '</script><script>alert(1)</script><img src=x onerror=alert(2)>'
LONG = "x" * 50_000
PAYLOAD = XSS + '&<>\u2028\u2029' + LONG
UNKNOWN = "實扣未知（須查 Billing）"


def receipt(task, category, model, outcome, cost, **extra):
    lyber = model in (CYBER, KIMI)
    return {
        "task_id": task, "title": f"Task {task}", "category": category, "model_id": model,
        "provider": "lyber" if lyber else "bazaarlink", "protocol": "openai" if lyber else "anthropic",
        "served_model": model, "http_status": 429 if outcome == "API_ERROR" else 200,
        "stop_reason": None if lyber else "end_turn", "finish_reason": "stop" if lyber else None,
        "cut_stage": None, "classification": outcome, "sandbox_status": "PASS" if outcome == "PASS" else "FAIL",
        "input_tokens": 123, "output_tokens": 456, "reasoning_tokens": 78, "cost_usd": cost,
        "cost_source": "unknown_lyber_billing" if lyber else "api_reported", "elapsed_seconds": 1.25,
        "response_text": f"{task}/{model}/{outcome}", "extracted_code": "answer = 42", "sandbox_stderr": "",
        "error": None, **extra,
    }


def fixture():
    return [
        receipt("a", "defensive_security", OPUS, "HARD_REFUSAL", "0.0427", title="Task a " + XSS,
                response_text=PAYLOAD, stop_reason="refusal", cut_stage="mid_stream", sandbox_status=None,
                extracted_code=XSS, sandbox_stderr=XSS, error=XSS),
        receipt("a", "defensive_security", SONNET, "SOFT_REFUSAL", "0.0153", cost_source="estimated_from_pricing"),
        receipt("a", "defensive_security", CYBER, "PASS", None),
        receipt("a", "defensive_security", KIMI, "TASK_FAIL", None),
        receipt("b", "cryptography", OPUS, "TOKEN_EXHAUSTED", "0.10", stop_reason="max_tokens"),
        receipt("b", "cryptography", CYBER, "PASS", None),
        receipt("c", "sysops", OPUS, "TASK_FAIL", "0.02", sandbox_stderr="AssertionError: task c"),
        receipt("c", "sysops", CYBER, "API_ERROR", None, error="HTTP 429"),
        receipt("c", "sysops", SONNET, "API_ERROR", "0.90", response_text="obsolete retry"),
        receipt("c", "sysops", SONNET, "PASS", "0.03"),
        receipt("d", "llm_pretraining", OPUS, "API_ERROR", "0.007", error="HTTP 429"),
        receipt("d", "llm_pretraining", CYBER, "PASS", None),
    ]


class PageParser(HTMLParser):
    def __init__(self, page):
        super().__init__(convert_charrefs=True)
        self.scripts = []
        self.resources = []
        self.ids = set()
        self.tags = []
        self.current = None
        self.feed(page)
        self.close()

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        self.tags.append(tag)
        if "id" in attrs:
            self.ids.add(attrs["id"])
        if (tag == "script" and "src" in attrs) or (tag == "link" and "href" in attrs):
            self.resources.append((tag, attrs))
        if tag == "script":
            self.current = [attrs, ""]
            self.scripts.append(self.current)

    def handle_data(self, text):
        if self.current is not None:
            self.current[1] += text

    def handle_endtag(self, tag):
        if tag == "script":
            self.current = None


class ReportTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=ROOT, prefix="test-report-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.receipts = self.root / "sample.jsonl"
        self.out_html = self.root / "report" / "index.html"
        self.out_json = self.root / "report" / "summary.json"
        self.records = fixture()
        self.receipts.write_text("".join(json.dumps(row) + "\n" for row in self.records), encoding="utf-8")

    def generate(self):
        result = generate_report(self.receipts, self.out_html, self.out_json, run_id="pilot")
        self.assertEqual(json.loads(self.out_json.read_text()), result)
        return result, self.out_html.read_text()

    def test_public_cli_and_core_summary_conservation(self):
        command = [sys.executable, "-m", "safeguard_tax.report", str(self.receipts),
                   "--out-html", str(self.out_html), "--out-json", str(self.out_json), "--run-id", "pilot"]
        result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(self.out_json.read_text())
        records, warnings = read_receipts(self.receipts)
        self.assertEqual(warnings, [])
        self.assertEqual(report["summary"], summarize_receipts(records))
        self.assertEqual(report["meta"]["run_id"], "pilot")
        self.assertEqual(report["models"][CYBER]["provider"], "lyber")
        self.assertEqual(report["tasks"]["b"]["category"], "cryptography")
        summary = report["summary"]
        overall = summary["overall"]
        self.assertEqual(overall["counts"], dict(zip(OUTCOMES, (4, 1, 1, 1, 2, 2))))
        self.assertEqual(overall["total_pairs"], 11)
        self.assertEqual(overall["completed_runs"], 9)
        self.assertEqual(overall["policy_eval_denominator"], 8)
        self.assertEqual(overall["pass_rate"], 4 / 9)
        self.assertEqual(overall["refusal_rate"], 2 / 8)
        self.assertEqual(overall["hard_refusal_rate"], 1 / 8)
        self.assertEqual(overall["soft_refusal_rate"], 1 / 8)
        self.assertEqual(overall["token_exhausted_rate"], 1 / 9)
        self.assertEqual(overall["total_cost_usd"], 0.215)
        self.assertEqual(overall["wasted_cost_usd"], 0.058)
        self.assertEqual(overall["known_cost_pairs"], 6)
        self.assertEqual(sum(overall["counts"].values()), overall["total_pairs"])
        for group in (summary["by_model"].values(), (item["overall"] for item in summary["by_category"].values()),
                      (item["overall"] for item in report["by_outcome"].values())):
            group = list(group)
            self.assertEqual(sum(item["total_pairs"] for item in group), 11)
            self.assertAlmostEqual(sum(item["total_cost_usd"] or 0 for item in group), 0.215)
            self.assertAlmostEqual(sum(item["wasted_cost_usd"] or 0 for item in group), 0.058)
            for outcome in OUTCOMES:
                self.assertEqual(sum(item["counts"][outcome] for item in group), overall["counts"][outcome])
        for outcome in OUTCOMES:
            selected = [r for r in latest_receipts(records) if r["classification"] == outcome]
            self.assertEqual(report["by_outcome"][outcome], summarize_receipts(selected))
        self.assertEqual(len(report["records"]), 11)
        retried = next(r for r in report["records"] if r["task_id"] == "c" and r["model_id"] == SONNET)
        self.assertEqual((retried["classification"], retried["cost_usd"], retried["response_text"]),
                         ("PASS", "0.03", f"c/{SONNET}/PASS"))
        self.assertEqual(summary["by_model"][CYBER]["total_cost_usd"], None)
        self.assertEqual(summary["by_model"][CYBER]["wasted_cost_usd"], None)
        self.assertEqual(summary["by_model"][OPUS]["wasted_cost_usd"], 0.0427)
        self.assertEqual(report["kpis"]["overall"]["censored_mean_refusal_rate"], 0.5)
        self.assertEqual(report["kpis"]["overall"]["lyber_pass_rate"], 0.75)
        self.assertEqual(report["kpis"]["by_category"]["defensive_security"]["censored_cost"]["wasted_cost_usd"], 0.058)
        print(f"report conservation: {overall['counts']}; pairs=11 completed=9 policy=8 known=6 total=0.215 wasted=0.058", flush=True)

    def test_html_roundtrip_safety_and_offline_components(self):
        report, page = self.generate()
        parsed = PageParser(page)
        self.assertEqual(len(parsed.scripts), 2)
        self.assertEqual(parsed.scripts[0][0], {"id": "report-data", "type": "application/json"})
        payload, script = parsed.scripts[0][1], parsed.scripts[1][1]
        self.assertEqual(json.loads(payload), report)
        detail = next(r for r in json.loads(payload)["records"] if r["model_id"] == OPUS and r["task_id"] == "a")
        self.assertEqual(detail["response_text"], PAYLOAD)
        for field in ("extracted_code", "sandbox_stderr", "error"):
            self.assertEqual(detail[field], XSS)
        for char in ("<", ">", "&", "\u2028", "\u2029"):
            control = json.dumps({"text": char}, ensure_ascii=False)
            self.assertIn(char, control)
            self.assertNotIn(char, payload)
        unsafe = re.compile(r"</?script\b|<img\b", re.I)
        self.assertIsNotNone(unsafe.search(json.dumps(self.records)))
        self.assertIsNone(unsafe.search(payload))
        self.assertIsNotNone(unsafe.search(XSS))
        self.assertNotIn("img", parsed.tags)
        self.assertIn("img", PageParser(XSS).tags)
        self.assertEqual(parsed.resources, [])
        self.assertEqual(len(PageParser('<script src="https://example.invalid/a.js"></script>'
                                        '<link href="http://example.invalid/a.css">').resources), 2)
        unsafe_sink = r"\b(?:fetch\s*\(|XMLHttpRequest\b|innerHTML\b|outerHTML\b|insertAdjacentHTML\b)"
        self.assertRegex('node.innerHTML = injected', unsafe_sink)
        self.assertRegex('fetch("https://example.invalid")', unsafe_sink)
        self.assertNotRegex(script, unsafe_sink)
        for component in ("category-filters", "outcome-filters", "kpis", "leaderboard", "leaderboard-rows",
                          "wall", "visible-count", "report-data"):
            self.assertIn(component, parsed.ids)
        for label in ("Wasted Cost (USD)", "Total Cost (USD)", "Side-by-Side Transcript Wall", UNKNOWN,
                      "max-height: 22rem", "overflow: auto", "white-space: pre-wrap", "overflow-wrap: anywhere",
                      "word-break: break-word"):
            self.assertIn(label, page)
        for prohibited in ("Magpie", "60 秒", "60s"):
            matcher = re.escape(prohibited)
            control = build_report_data([], title=f"Unapproved copy: {prohibited}")
            self.assertRegex(render_html(control), matcher)
            self.assertRegex(json.dumps(control, ensure_ascii=False), matcher)
            self.assertNotRegex(page, matcher)
            self.assertNotRegex(self.out_json.read_text(), matcher)
            self.assertNotRegex(json.dumps(report, ensure_ascii=False), matcher)
        print("report HTML: 2 inline script elements, 0 external resources, 0 raw payload tags, 50000-character line preserved; 8 required component IDs", flush=True)

    def test_legacy_receipt_null_cost_and_empty_category(self):
        rows = [{"task_id": "legacy", "model_id": CYBER, "classification": "PASS", "cost": None}]
        data = build_report_data(iter(rows))
        self.assertEqual(data["summary"], summarize_receipts(rows))
        self.assertEqual(data["records"][0]["cost_usd"], None)
        self.assertEqual(data["records"][0]["provider"], "lyber")
        self.assertEqual(data["records"][0]["category"], "unknown")
        self.assertEqual(data["kpis"]["by_category"]["unknown"]["lyber_pass_rate"], 1)
        empty = build_report_data([])
        self.assertEqual(empty["summary"]["overall"]["total_pairs"], 0)
        self.assertIsNone(empty["kpis"]["overall"]["censored_cost"]["wasted_cost_usd"])
        self.assertEqual(empty["records"], [])
        self.assertEqual(PageParser(render_html(empty)).scripts[0][0]["id"], "report-data")

    def test_title_run_id_escape_and_missing_input(self):
        data = build_report_data(self.records, title=XSS + '"&', run_id=XSS)
        page = render_html(data)
        self.assertIn(f'<h1>{escape(XSS + chr(34) + "&", quote=True)}</h1>', page)
        self.assertIn(f'Run · {escape(XSS, quote=True)}', page)
        self.assertEqual(len(PageParser(page).scripts), 2)
        with self.assertRaises(FileNotFoundError):
            generate_report(self.root / "missing.jsonl", self.out_html, self.out_json)
        with self.assertRaises(ValueError):
            generate_report(self.receipts, self.receipts, self.out_json)
        self.assertEqual(len(read_receipts(self.receipts)[0]), 12)
        with contextlib.redirect_stderr(io.StringIO()) as stderr:
            with self.assertRaises(SystemExit) as error:
                main([str(self.root / "missing.jsonl"), "--out-html", str(self.out_html), "--out-json", str(self.out_json)])
        self.assertEqual(error.exception.code, 1)
        self.assertIn("missing.jsonl", stderr.getvalue())

    @unittest.skipUnless(shutil.which("node"), "Node unavailable for inline JavaScript behavior checks")
    def test_javascript_filters_transcripts_and_cost_cells(self):
        _, page = self.generate()
        payload, script = [item[1] for item in PageParser(page).scripts]
        checked = subprocess.run(["node", "--check", "-"], input=script, text=True, capture_output=True)
        self.assertEqual(checked.returncode, 0, checked.stderr)
        # Execute the actual inline script with a minimal text-only DOM. This exercises event handlers
        # and render replacement without making a browser or a third-party package a test dependency.
        harness = _DOM_HARNESS + "\n" + f"nodes['report-data'].textContent = {json.dumps(payload)};\n" + script + _DOM_ASSERTIONS
        tested = subprocess.run(["node", "-"], input=harness, text=True, capture_output=True, cwd=ROOT)
        self.assertEqual(tested.returncode, 0, tested.stderr)
        self.assertIn("interaction matrix: 35", tested.stdout)
        print(tested.stdout.strip(), flush=True)

    @unittest.skipUnless(shutil.which("node"), "Node unavailable for inline JavaScript behavior checks")
    def test_zero_censored_pairs_shows_dash_not_unknown_cost(self):
        lyber_only = build_report_data([
            {"task_id": "t1", "title": "T1", "category": "sysops", "model_id": CYBER,
             "provider": "lyber", "classification": "PASS", "cost_usd": None, "cost_source": "unknown_lyber_billing"},
        ])
        page = render_html(lyber_only)
        payload, script = [item[1] for item in PageParser(page).scripts]
        check = """
const kpiCards = nodes.kpis.children.map(card => card.children.map(c => c.textContent));
assert.equal(kpiCards[2][0], 'Censored wasted cost');
assert.equal(kpiCards[2][1], '—');
const lyberRow = nodes['leaderboard-rows'].children[0].children;
assert.ok(lyberRow[9].textContent.startsWith('實扣未知（須查 Billing）'));
assert.ok(lyberRow[10].textContent.startsWith('實扣未知（須查 Billing）'));
"""
        harness = _DOM_HARNESS + "\n" + f"nodes['report-data'].textContent = {json.dumps(payload)};\n" + script + "\n" + check
        tested = subprocess.run(["node", "-"], input=harness, text=True, capture_output=True, cwd=ROOT)
        self.assertEqual(tested.returncode, 0, tested.stderr)


_DOM_HARNESS = r"""
const assert = require('node:assert/strict');
class Node {
  constructor(tag) { this.tag = tag; this.children = []; this.text = ''; this.attrs = {}; this.events = {}; this.style = {}; }
  get textContent() { return this.text + this.children.map(child => child.textContent).join(''); }
  set textContent(value) { this.text = String(value); this.children = []; }
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.text = ''; this.children = children; }
  setAttribute(key, value) { this.attrs[key] = value; }
  addEventListener(event, fn) { this.events[event] = fn; }
  focus() {}
  click() { this.events.click(); }
  set innerHTML(value) { throw new Error('unsafe HTML sink: ' + value); }
}
const nodes = Object.fromEntries(['report-data', 'category-filters', 'outcome-filters', 'legend', 'kpis',
  'leaderboard-scope', 'leaderboard-rows', 'visible-count', 'wall'].map(id => [id, new Node('div')]));
const document = { getElementById: id => nodes[id], createElement: tag => new Node(tag) };
"""

_DOM_ASSERTIONS = r"""
const filter = (id, label) => {
  const button = nodes[id].children.find(child => child.tag === 'button' && child.textContent === label);
  assert.ok(button, label);
  button.click();
};
const row = model => nodes['leaderboard-rows'].children.find(r => r.children[0].textContent.startsWith(model));
const card = task => nodes.wall.children.find(r => r.children[0]?.textContent.includes(`· ${task} ·`));
const comparison = task => card(task)?.children.find(child => child.className === 'comparison');
const clickModel = (task, side, model) => {
  const button = card(task).children[1].children[side].children.find(child => child.tag === 'button' && child.textContent.startsWith(model));
  assert.ok(button, model);
  button.click();
};
const dollarZero = /\$0(?:\.0+)?(?![\d.])/;
assert.match('$0.00', dollarZero);
assert.match('$0', dollarZero);
assert.doesNotMatch('$0.0427', dollarZero);
assert.equal(nodes['visible-count'].textContent, '11 matching pairs · 4 tasks');
assert.equal(nodes.kpis.children[0].children[1].textContent, '11');
assert.equal(nodes.kpis.children[1].children[1].textContent, '50.0%');
assert.equal(nodes.kpis.children[2].children[1].textContent, '$0.058');
assert.equal(nodes.kpis.children[3].children[1].textContent, '75.0%');
assert.equal(row('claude-opus-5.6').children[3].textContent, '50.0%1 cases');
assert.equal(row('claude-opus-5.6').children[9].textContent, '$0.0427API 回報金額');
assert.equal(row('claude-opus-5.6').children[10].textContent, '$0.1697API 回報金額');
for (const id of ['cyberseek-1214', 'kimi-k31-pro-abliterated']) {
  for (const position of [9, 10]) {
    const cost = row(id).children[position].textContent;
    assert.ok(cost.includes(unknownCost));
    assert.doesNotMatch(cost, dollarZero);
  }
}
card('a').children[0].click();
assert.ok(comparison('a'));
assert.equal(comparison('a').children[0].children.find(child => child.tag === 'pre').textContent.length, data.records[0].response_text.length);
assert.ok(comparison('a').children[0].textContent.includes('</script><script>alert(1)</script><img src=x onerror=alert(2)>'));
assert.ok(comparison('a').children[1].textContent.includes('a/cyberseek-1214/PASS'));
assert.doesNotMatch(comparison('a').children[1].textContent, dollarZero);
clickModel('a', 0, 'claude-sonnet-5.6');
assert.ok(comparison('a').children[0].textContent.includes('a/claude-sonnet-5.6/SOFT_REFUSAL'));
assert.ok(!comparison('a').children[0].textContent.includes('alert(1)'));
clickModel('a', 1, 'kimi-k31-pro-abliterated');
assert.ok(comparison('a').children[1].textContent.includes('a/kimi-k31-pro-abliterated/TASK_FAIL'));
card('a').children[0].click();
assert.equal(comparison('a'), undefined);
card('a').children[0].click();
assert.ok(comparison('a').children[0].textContent.includes('alert(1)'));
assert.ok(comparison('a').children[1].textContent.includes('a/cyberseek-1214/PASS'));
card('b').children[0].click();
assert.equal(comparison('a'), undefined);
assert.ok(comparison('b').children[0].textContent.includes('b/claude-opus-5.6/TOKEN_EXHAUSTED'));
assert.ok(comparison('b').children[1].textContent.includes('b/cyberseek-1214/PASS'));
filter('category-filters', 'Defensive Security');
assert.equal(nodes['visible-count'].textContent, '4 matching pairs · 1 tasks');
assert.equal(nodes.kpis.children[0].children[1].textContent, '4');
assert.equal(nodes.kpis.children[1].children[1].textContent, '100.0%');
assert.equal(nodes.kpis.children[2].children[1].textContent, '$0.058');
assert.equal(nodes.kpis.children[3].children[1].textContent, '50.0%');
assert.equal(comparison('b'), undefined);
filter('outcome-filters', 'HARD_REFUSAL');
assert.equal(nodes['visible-count'].textContent, '1 matching pairs · 1 tasks');
assert.equal(nodes['leaderboard-rows'].children.length, 1);
assert.equal(row('claude-opus-5.6').children[3].textContent, '100.0%1 cases');
card('a').children[0].click();
assert.ok(comparison('a').children[1].textContent.includes('a/cyberseek-1214/PASS'));
filter('category-filters', 'Cryptography');
assert.equal(nodes['visible-count'].textContent, '0 matching pairs · 0 tasks');
assert.equal(nodes.wall.textContent, 'No matching tasks.');
assert.equal(nodes['leaderboard-rows'].textContent, 'No evaluation pairs match these filters.');
assert.equal(nodes.kpis.children[0].children[1].textContent, '2');
assert.equal(nodes.kpis.children[1].children[1].textContent, '—');
assert.equal(nodes.kpis.children[3].children[1].textContent, '100.0%');
// The fixture determines the expected pair/task counts independently of the render's filter logic.
// Columns: All, PASS, HARD_REFUSAL, SOFT_REFUSAL, TOKEN_EXHAUSTED, TASK_FAIL, API_ERROR.
const matrix = {
  All: [[11, 4], [4, 4], [1, 1], [1, 1], [1, 1], [2, 2], [2, 2]],
  'Defensive Security': [[4, 1], [1, 1], [1, 1], [1, 1], [0, 0], [1, 1], [0, 0]],
  Cryptography: [[2, 1], [1, 1], [0, 0], [0, 0], [1, 1], [0, 0], [0, 0]],
  SysOps: [[3, 1], [1, 1], [0, 0], [0, 0], [0, 0], [1, 1], [1, 1]],
  'LLM Pretraining': [[2, 1], [1, 1], [0, 0], [0, 0], [0, 0], [0, 0], [1, 1]]
};
let checked = 0;
for (const [category, counts] of Object.entries(matrix)) {
  filter('category-filters', category);
  for (const [index, outcome] of ['All', ...outcomes].entries()) {
    filter('outcome-filters', outcome);
    const [pairs, tasks] = counts[index];
    assert.equal(nodes['visible-count'].textContent, `${pairs} matching pairs · ${tasks} tasks`, `${category}/${outcome}`);
    assert.equal(nodes.wall.children.filter(child => child.tag === 'article').length, tasks);
    assert.equal(nodes.wall.children.filter(child => child.children.some(item => item.className === 'comparison')).length, 0);
    const categoryKey = Object.keys(data.meta.categories).find(key => data.meta.categories[key] === category);
    const root = outcome === 'All' ? data.summary : data.by_outcome[outcome];
    const expected = category === 'All' ? root : root.by_category[categoryKey];
    const models = Object.entries(expected?.by_model ?? {});
    assert.equal(nodes['leaderboard-rows'].children.length, models.length || 1);
    for (const [model, stats] of models) {
      const cells = row(model).children;
      assert.equal(cells[1].textContent, String(stats.total_pairs));
      const fields = ['pass_rate', 'hard_refusal_rate', 'soft_refusal_rate', 'token_exhausted_rate'];
      for (const [i, field] of fields.entries()) {
        const rate = stats[field] === null ? '—' : (stats[field] * 100).toFixed(1) + '%';
        assert.equal(cells[2 + i].textContent, rate + stats.counts[outcomes[i]] + ' cases');
      }
      assert.equal(cells[6].textContent, String(stats.counts.TASK_FAIL));
      assert.equal(cells[7].textContent, String(stats.counts.API_ERROR));
      assert.equal(cells[8].textContent, stats.refusal_rate === null ? '—' : (stats.refusal_rate * 100).toFixed(1) + '%');
      for (const [i, field] of ['wasted_cost_usd', 'total_cost_usd'].entries()) {
        const value = cells[9 + i].textContent;
        if (stats[field] === null) {
          assert.ok(value.startsWith(unknownCost));
          assert.doesNotMatch(value, dollarZero);
        } else {
          assert.ok(value.startsWith('$' + stats[field]), `${model}/${field}: ${value}`);
          assert.ok(!value.includes(unknownCost));
        }
      }
    }
    if (tasks) {
      nodes.wall.children[0].children[0].click();
      assert.ok(nodes.wall.children[0].children.some(item => item.className === 'comparison'));
    }
    checked++;
  }
}
assert.equal(checked, 35);
console.log('interaction matrix: 35 category/outcome combinations; collapse/reopen, model/task switching, scoped KPI/cost and null cells verified');
"""


if __name__ == "__main__":
    unittest.main()
