"""Web UI for SIMSwap Shield (standard library only).

Run:
    python app.py            # serves on http://127.0.0.1:8015
    python app.py --port 8080

Everything runs locally; nothing you enter is sent anywhere. All
profile, account and scenario data is fictional DEMO data — this
tool cannot detect a real SIM swap: it has no access to any mobile
network's records and no connection to any bank. If you think a
real SIM swap is happening, call your network and your bank at
once — do not wait for a tool to confirm it.
"""

from __future__ import annotations

import argparse
import html
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from checker import (
    DEMO_PROFILE_NAME,
    DEMO_SCENARIOS,
    PROTECTIONS,
    SIGNALS,
    TWO_FA_LABELS,
    assess_all,
    get_scenario,
    run_scenario,
)

FORM_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>SIMSwap Shield — SIM-swap risk check (DEMO)</title>
<style>
body {{ font-family: sans-serif; max-width: 720px; margin: 2em auto; padding: 0 1em; }}
label {{ display: block; margin-top: 0.6em; }}
button {{ margin-top: 1em; padding: 0.6em 1.2em; font-size: 1em; }}
li {{ margin-bottom: 0.5em; }}
.demo {{ background: #fff3cd; border: 1px solid #e6c200; padding: 0.75em; }}
.band {{ font-weight: bold; font-size: 1.2em; }}
.low {{ color: #1a7f37; }}
.medium {{ color: #9a6700; }}
.high {{ color: #b3261e; }}
.veryhigh {{ color: #7a0d0d; }}
.exposed {{ color: #b3261e; font-weight: bold; }}
.protected {{ color: #1a7f37; font-weight: bold; }}
table {{ border-collapse: collapse; width: 100%; margin-top: 1em; }}
th, td {{ border: 1px solid #ccc; padding: 0.4em 0.6em; text-align: left; }}
</style></head>
<body>
<h1>SIMSwap Shield</h1>
<p>A criminal swaps your SIM, resets your bank password, and empties
your account. This tool adds up the warning signs you report, checks
which of a fictional DEMO profile's accounts rely on SMS codes, and
scores your protections — then tells you, in plain language, what to
do now. Everything runs on this computer — nothing you enter leaves
it.</p>
<p class="demo"><b>DEMO DATA WARNING:</b> the profile, accounts and
scenarios here are fictional and every figure is made up, for
demonstration only. This tool has no access to any mobile network's
records and no connection to any bank, so it <b>cannot</b> detect a
real SIM swap. If you think one is happening, call your network and
your bank at once — do not wait for a tool to confirm it.</p>
<form method="post" action="/">
  <h2>Warning signs — tick any that have happened to you</h2>
  {signal_boxes}
  <h2>Protection checklist — tick what you have in place</h2>
  {protection_boxes}
  <button type="submit">Check my SIM-swap risk</button>
</form>
<p>Or run a built-in fictional scenario:
{scenario_links}</p>
{result}
</body></html>
"""

RESULT_HTML = """<hr>
<h2>Result — {band} risk</h2>
<p class="band {css}">Risk score: {score}/{max_score} — {band}</p>
{findings}
<h2>Protection checklist</h2>
<p>{done}/{total} protections in place ({percent}%) — {rating}</p>
<ul>{protection_list}</ul>
<h2>DEMO account exposure — {profile}</h2>
<table>
<tr><th>Account (DEMO)</th><th>Type</th><th>2FA method</th>
<th>Verdict</th></tr>
{rows}
</table>
<p>{exposed} of {total_accounts} DEMO account(s) rely on SMS 2FA and
would be exposed by a SIM swap; {protected} use an app
authenticator.</p>
<h2>What to do now ({band} risk)</h2>
<ul>{steps}</ul>
<p><b>DEMO data:</b> the profile, accounts and scenarios are
fictional. This tool cannot detect a real SIM swap.</p>
"""

ROW_HTML = """<tr><td>{name}</td><td>{kind}</td><td>{two_fa}</td>
<td class="{css}">{verdict}</td></tr>
"""

BAND_CSS = {
    "LOW": "low",
    "MEDIUM": "medium",
    "HIGH": "high",
    "VERY HIGH": "veryhigh",
}


def _checkboxes(items: dict, prefix: str, checked: set[str]) -> str:
    rows = []
    for key, value in items.items():
        label = value[0]  # first element is the label, in both dicts
        mark = "checked" if key in checked else ""
        rows.append(
            f'<label><input type="checkbox" name="{prefix}_{key}" '
            f'value="yes" {mark}> {html.escape(label)}</label>'
        )
    return "\n".join(rows)


def _render_result(result) -> str:
    risk = result.risk
    protection = result.protection
    exposure = result.exposure
    if risk.findings:
        findings = "<ul>" + "".join(
            f"<li><b>{html.escape(f.label)}</b> (+{f.weight}) — "
            f"{html.escape(f.reason)}</li>"
            for f in risk.findings
        ) + "</ul>"
    else:
        findings = "<p>No warning sign was reported.</p>"
    protection_list = "".join(
        f"<li>{'Yes' if protection.protections[key] else 'NO'} — "
        f"{html.escape(label)}</li>"
        for key, (label, _why) in PROTECTIONS.items()
    )
    rows = "".join(
        ROW_HTML.format(
            name=html.escape(item.account.name),
            kind=html.escape(item.account.kind),
            two_fa=html.escape(TWO_FA_LABELS[item.account.two_fa]),
            verdict=html.escape(item.verdict),
            css="exposed" if item.exposed else "protected",
        )
        for item in exposure.accounts
    )
    steps = "".join(
        f"<li>{html.escape(step)}</li>" for step in risk.steps
    )
    return RESULT_HTML.format(
        band=html.escape(risk.band),
        css=BAND_CSS[risk.band],
        score=risk.score,
        max_score=risk.max_score,
        findings=findings,
        done=protection.done,
        total=protection.total,
        percent=protection.percent,
        rating=html.escape(protection.rating),
        protection_list=protection_list,
        profile=html.escape(DEMO_PROFILE_NAME),
        rows=rows,
        exposed=exposure.exposed_count,
        total_accounts=exposure.total,
        protected=exposure.protected_count,
        steps=steps,
    )


def _scenario_links() -> str:
    return " | ".join(
        f'<a href="/?scenario={html.escape(s.key)}">'
        f"{html.escape(s.name)}</a>"
        for s in DEMO_SCENARIOS
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep the console quiet
        pass

    def _send(self, body: str) -> None:
        data = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _page(self, signals: set[str] | None = None,
              protections: set[str] | None = None,
              result: str = "") -> str:
        return FORM_HTML.format(
            signal_boxes=_checkboxes(SIGNALS, "signal",
                                     signals or set()),
            protection_boxes=_checkboxes(PROTECTIONS, "protection",
                                         protections or set()),
            scenario_links=_scenario_links(),
            result=result,
        )

    def do_GET(self) -> None:  # noqa: N802 - http.server naming
        query = urllib.parse.urlparse(self.path).query
        params = urllib.parse.parse_qs(query)
        scenario_key = params.get("scenario", [""])[0]
        if not scenario_key:
            self._send(self._page())
            return
        try:
            scenario = get_scenario(scenario_key)
            result = run_scenario(scenario_key)
            rendered = (
                f"<hr><p>DEMO scenario: "
                f"{html.escape(scenario.name)} — "
                f"{html.escape(scenario.description)}</p>"
                + _render_result(result)
            )
            self._send(self._page(
                signals={k for k, v in scenario.signals.items() if v},
                protections={k for k, v in scenario.protections.items()
                             if v},
                result=rendered,
            ))
        except ValueError as exc:
            self._send(self._page(
                result="<hr><p><b>Error:</b> "
                       f"{html.escape(str(exc))}</p>",
            ))

    def do_POST(self) -> None:  # noqa: N802 - http.server naming
        length = int(self.headers.get("Content-Length", 0))
        fields = urllib.parse.parse_qs(
            self.rfile.read(length).decode("utf-8", "replace"))

        def present(prefix: str, key: str) -> bool:
            return f"{prefix}_{key}" in fields

        signals = {key: present("signal", key) for key in SIGNALS}
        protections = {key: present("protection", key)
                       for key in PROTECTIONS}
        try:
            result = assess_all(signals, protections)
            rendered = _render_result(result)
        except ValueError as exc:
            rendered = (
                "<hr><p><b>Error:</b> "
                f"{html.escape(str(exc))}</p>"
                "<p>Check the form and try again.</p>"
            )
        self._send(self._page(
            signals={k for k, v in signals.items() if v},
            protections={k for k, v in protections.items() if v},
            result=rendered,
        ))


def main() -> None:
    parser = argparse.ArgumentParser(description="SIMSwap Shield web UI")
    parser.add_argument("--port", type=int, default=8015)
    parser.add_argument("--host", default="127.0.0.1")
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"Serving on http://{args.host}:{args.port} — press Ctrl+C to stop")
    server.serve_forever()


if __name__ == "__main__":
    main()
