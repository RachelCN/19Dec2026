"""Minimal local web UI (stdlib only, bound to 127.0.0.1).   python -m copilot.cli ui [--port 8765]

Analyst view: pick an alert, choose agent version / router / injected fault, read the brief,
sign off. Ops panel: show registry, push a bad config, roll back. Same code paths as the CLI.
"""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import evaluate as E
from . import review, versions
from .agent import investigate
from .systems import Systems

S = Systems()
GT = E.truth_labels()

PAGE = r"""<!doctype html><meta charset=utf-8><title>Fraud Investigation Copilot</title>
<style>
body{font:14px system-ui,sans-serif;margin:0;background:#f4f5f7;color:#1c2330}
header{background:#14213d;color:#fff;padding:10px 18px;display:flex;justify-content:space-between;align-items:center}
main{display:grid;grid-template-columns:340px 1fr;gap:14px;padding:14px}
.card{background:#fff;border-radius:8px;padding:14px;box-shadow:0 1px 3px #0002;margin-bottom:14px}
label{display:block;margin:8px 0 2px;font-weight:600;font-size:12px;color:#555}
select,input,button{font:inherit;padding:6px 8px;width:100%;box-sizing:border-box}
button{background:#2a5bd7;color:#fff;border:0;border-radius:5px;cursor:pointer;margin-top:10px}
button.sec{background:#6b7280}button.red{background:#c0392b}button.grn{background:#1e8449}
pre{white-space:pre-wrap;background:#0f172a;color:#e2e8f0;padding:12px;border-radius:6px;font-size:12.5px}
.pill{display:inline-block;padding:3px 10px;border-radius:12px;color:#fff;font-weight:700}
.approve{background:#1e8449}.decline{background:#c0392b}.escalate{background:#d68910}
table{border-collapse:collapse;width:100%;font-size:12.5px}td,th{border-bottom:1px solid #e5e7eb;padding:4px 6px;text-align:left}
.muted{color:#6b7280;font-size:12px}.bad{color:#c0392b}.ok{color:#1e8449}
</style>
<header><b>Fraud Investigation Copilot</b><span>synthetic data · human sign-off required · <span id=reg></span></span></header>
<main><div>
 <div class=card><b>Investigate</b>
  <label>Alert</label><select id=alert></select>
  <label>Agent version</label><select id=ver><option value="">active</option><option>v1</option><option>v2</option></select>
  <label>Model router</label><select id=router><option value="">version default</option><option>policy</option><option>fixed:fast-sim</option><option>fixed:strong-sim</option></select>
  <label>Inject failure (simulated)</label><select id=fault>
   <option value="">none</option><option>get_device_profile=hang</option><option>get_merchant_risk=error</option>
   <option>get_velocity_geo=error</option><option>get_prior_cases=flaky</option><option>model:strong-sim=down</option>
   <option>model:strong-sim=down,model:fast-sim=down</option><option>retriever=error</option></select>
  <button onclick=run()>Run investigation</button></div>
 <div class=card><b>Ops: versions</b><div id=regbox class=muted></div>
  <button class=sec onclick="ops('promote','v2')">Promote v2</button>
  <button class=red onclick="ops('push')">Push bad config to live v2</button>
  <button class=grn onclick="ops('rollback')">Roll back</button></div>
</div><div>
 <div class=card id=out><span class=muted>Pick an alert and run.</span></div>
</div></main>
<script>
const $=id=>document.getElementById(id);
async function api(p,b){const r=await fetch(p,b?{method:'POST',body:JSON.stringify(b)}:{});return r.json()}
async function init(){const a=await api('/api/alerts');
 $('alert').innerHTML=a.alerts.map(x=>`<option value=${x.id}>${x.id} · ${x.split} · $${x.amount} · ${x.rule}</option>`).join('');refreshReg()}
async function refreshReg(){const r=await api('/api/registry');
 $('reg').textContent='active: '+r.active+(Object.keys(r.overrides).length?' (live override!)':'');
 $('regbox').innerHTML=`active <b>${r.active}</b> · previous ${r.previous}<br>overrides: ${JSON.stringify(r.overrides)}<br>`+
  r.history.map(h=>`${h.t} ${h.event} ${h.to||h.version||''}`).join('<br>')}
async function ops(a,v){await api('/api/ops',{action:a,version:v});refreshReg()}
async function run(){$('out').innerHTML='running…';
 const f=$('fault').value;const r=await api('/api/investigate',{alert_id:$('alert').value,version:$('ver').value,router:$('router').value,faults:f?f.split(','):[]});
 const d=r.recommendation;
 $('out').innerHTML=`<span class="pill ${d.decision}">${d.decision.toUpperCase()}</span>
  <span class=muted> agent ${r.version} · model ${r.model_used}${r.cascaded?' (cascaded)':''}${r.failover?' · failover':''}${r.fallback_used?' · <b class=bad>RULES FALLBACK</b>':''} · modeled ${r.timing.modeled_total_s}s · cost ${r.model_cost_units}u</span>
  <p class=muted>Reason codes: ${d.reasons.join(', ')||'none'} · status ${r.status} · <i>evaluation-only label: ${r.truth}</i></p>
  <p class=muted>Flow path: <code>${r.flow_trace}</code></p><pre>${r.brief.replace(/</g,'&lt;')}</pre>
  <b>Tool calls</b><table><tr><th>id<th>tool<th>status<th>attempts<th>ms<th>rows</tr>${r.tool_log.map(e=>`<tr><td>${e.call_id}<td>${e.tool}<td class=${e.status=='ok'?'ok':'bad'}>${e.status}<td>${e.attempts}<td>${e.latency_ms}<td>${e.records}`).join('')}</table>
  <div style="margin-top:14px"><b>Analyst sign-off</b> (draft ${r.case_id})
  <label>Analyst id</label><input id=an placeholder="e.g. analyst-42">
  <label>Decision</label><select id=dec><option>approve</option><option>decline</option><option>escalate</option></select>
  <label>Reason (required if you disagree)</label><input id=rs>
  <button onclick="sign('${r.case_id}')">Finalise</button><div id=sg></div></div>`;
 $('dec').value=d.decision}
async function sign(c){const r=await api('/api/signoff',{case_id:c,analyst:$('an').value,decision:$('dec').value,reason:$('rs').value});
 $('sg').innerHTML=r.error?`<p class=bad>Rejected: ${r.error}</p>`:`<p class=ok>Finalised by ${r.final.analyst_id}: ${r.final.decision} (agreed with copilot: ${r.final.agreed_with_copilot})</p>`}
init()
</script>"""


class H(BaseHTTPRequestHandler):
    def _send(self, obj, code=200, ctype="application/json"):
        body = (obj if isinstance(obj, str) else json.dumps(obj, default=str)).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/":
            self._send(PAGE, ctype="text/html; charset=utf-8")
        elif self.path == "/api/alerts":
            self._send({"alerts": [{"id": a, "split": v["split"], "amount": v["amount"], "rule": v["rule_triggered"]}
                                   for a, v in S.alerts.items() if v["split"] != "redteam"]})
        elif self.path == "/api/registry":
            self._send(versions.load_registry())
        else:
            self._send({"error": "not found"}, 404)

    def do_POST(self):
        b = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        try:
            if self.path == "/api/investigate":
                cfg = versions.load_version(b["version"]) if b.get("version") else versions.active_config()
                faults = dict((x.partition("=")[0], x.partition("=")[2] or "error") for x in b.get("faults", []))
                r = investigate(S, b["alert_id"], cfg, faults=faults, router_mode=b.get("router") or None)
                case = review.save_draft(r)
                out = {k: r[k] for k in ("alert_id", "version", "model_used", "cascaded", "failover", "fallback_used",
                                         "recommendation", "timing", "model_cost_units", "status", "brief", "tool_log", "flow_trace")}
                out.update(case_id=case["case_id"], truth=GT[b["alert_id"]]["label"])
                self._send(out)
            elif self.path == "/api/signoff":
                try:
                    self._send(review.sign_off(b["case_id"], b.get("analyst", ""), b["decision"], b.get("reason", "")))
                except review.SignOffError as e:
                    self._send({"error": str(e)})
            elif self.path == "/api/ops":
                a = b["action"]
                if a == "promote":
                    versions.promote(b["version"], "ui")
                elif a == "push":
                    versions.push_override("v2", {"approve_below": 0.55, "min_confidence": 0.0}, "UI: simulated bad push")
                elif a == "rollback":
                    versions.rollback("ui")
                self._send(versions.load_registry())
            else:
                self._send({"error": "not found"}, 404)
        except Exception as e:  # keep the UI alive; surface the message
            self._send({"error": f"{type(e).__name__}: {e}"}, 500)


def serve(port=8765):
    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    print(f"Fraud copilot UI on http://127.0.0.1:{port}  (Ctrl-C to stop)")
    srv.serve_forever()
