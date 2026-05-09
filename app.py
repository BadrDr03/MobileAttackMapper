from __future__ import annotations

import os
import tempfile
import json
import html
import base64
from datetime import datetime
from typing import Any, Dict, List

import plotly.graph_objects as go
import streamlit as st
import streamlit.components.v1 as components

from extractor import get_attack_surface

st.set_page_config(
    page_title="Mobile Attack Mapper",
    page_icon="🛰️",
    layout="wide",
    initial_sidebar_state="expanded",
)


def _inject_theme() -> None:
    st.markdown(
        """
<style>
:root {
  --bg: #06080f;
  --panel: #0b1220;
  --panel2: #0a0f1a;
  --border: rgba(0, 255, 156, 0.20);
  --text: rgba(232, 255, 245, 0.92);
  --muted: rgba(232, 255, 245, 0.68);
  --neon: #00ff9c;
  --warn: #ff4b4b;
  --amber: #ffcf5c;
  --code: rgba(0, 255, 156, 0.10);
}

html, body, [data-testid="stAppViewContainer"] { background: radial-gradient(1200px 600px at 20% 0%, rgba(0,255,156,0.08), transparent 60%),
                                                  radial-gradient(900px 500px at 90% 10%, rgba(122,92,255,0.10), transparent 55%),
                                                  var(--bg) !important; }

[data-testid="stHeader"] { background: transparent; }
[data-testid="stSidebar"] { background: linear-gradient(180deg, rgba(10,15,26,0.95), rgba(6,8,15,0.95)) !important; border-right: 1px solid var(--border); }

h1, h2, h3, h4, h5, h6, p, div, span, label, li { color: var(--text); }
.stMarkdown small, .stCaption, .stCaption span, .stHelp { color: var(--muted) !important; }

.cy-card {
  background: linear-gradient(180deg, rgba(11,18,32,0.90), rgba(10,15,26,0.90));
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: 14px 16px;
  box-shadow: 0 0 0 1px rgba(0,255,156,0.05), 0 18px 60px rgba(0,0,0,0.60);
}

.cy-badge {
  display: inline-block;
  border: 1px solid var(--border);
  background: rgba(0,255,156,0.06);
  color: var(--text);
  padding: 2px 10px;
  border-radius: 999px;
  font-size: 12px;
  letter-spacing: 0.6px;
  text-transform: uppercase;
}

.cy-hr { border-top: 1px solid rgba(0,255,156,0.14); margin: 10px 0 16px; }

div[data-testid="stMetric"] {
  background: linear-gradient(180deg, rgba(11,18,32,0.92), rgba(10,15,26,0.92));
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: 12px 14px;
}
div[data-testid="stMetricValue"] { color: var(--neon) !important; }
div[data-testid="stMetricLabel"] { color: var(--muted) !important; letter-spacing: 0.4px; }

.stButton>button {
  width: 100%;
  border: 1px solid rgba(0,255,156,0.35) !important;
  background: linear-gradient(180deg, rgba(0,255,156,0.22), rgba(0,255,156,0.08)) !important;
  color: var(--text) !important;
  border-radius: 12px !important;
  font-weight: 700 !important;
  letter-spacing: 0.6px;
  box-shadow: 0 0 0 1px rgba(0,255,156,0.08), 0 18px 60px rgba(0,0,0,0.60);
}
.stButton>button:hover { border-color: rgba(0,255,156,0.55) !important; transform: translateY(-1px); }

code, pre { background: var(--code) !important; border: 1px solid rgba(0,255,156,0.18) !important; color: var(--text) !important; }

[data-testid="stDataFrame"] { border: 1px solid rgba(0,255,156,0.18); border-radius: 14px; overflow: hidden; }

div[data-testid="stCodeBlock"] pre { font-size: 0.95rem !important; line-height: 1.45 !important; }
.adb-command-box { border: 2px solid rgba(0,255,156,0.45) !important; border-radius: 12px !important; padding: 4px !important; margin: 8px 0 12px 0 !important; background: rgba(0,255,156,0.06) !important; }
</style>
""",
        unsafe_allow_html=True,
    )


def _donut(exported: int, private: int) -> go.Figure:
    fig = go.Figure(
        data=[
            go.Pie(
                labels=["Exported Entry Points", "Non-exported Components"],
                values=[exported, private],
                hole=0.68,
                sort=False,
                marker=dict(colors=["#ff4b4b", "#00ff9c"], line=dict(color="rgba(0,0,0,0)", width=2)),
                textinfo="label+percent",
                textfont=dict(color="rgba(232,255,245,0.92)"),
                hovertemplate="<b>%{label}</b><br>Count: %{value}<br>%{percent}<extra></extra>",
            )
        ]
    )
    fig.update_layout(
        margin=dict(l=10, r=10, t=10, b=10),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="rgba(232,255,245,0.92)"),
        legend=dict(orientation="h", yanchor="bottom", y=-0.08, xanchor="center", x=0.5),
        height=360,
    )
    return fig


def _risk_severity(score: int) -> Dict[str, str]:
    if score >= 85:
        return {"label": "CRITICAL", "color": "#ff4b4b"}
    if score >= 65:
        return {"label": "HIGH", "color": "#ff7a59"}
    if score >= 40:
        return {"label": "MEDIUM", "color": "#ffcf5c"}
    if score >= 20:
        return {"label": "LOW", "color": "#8ce99a"}
    return {"label": "MINIMAL", "color": "#00ff9c"}


def _adb_copy_button(cmd: str, uid: str) -> None:
    if not cmd:
        return
    cmd_js = json.dumps(cmd)
    components.html(
        f"""
<div style="font-family:system-ui,sans-serif;margin:6px 0 10px 0;">
  <button id="adbcp_{uid}" type="button"
    style="cursor:pointer;padding:8px 14px;border-radius:10px;border:1px solid rgba(0,255,156,0.45);
    background:linear-gradient(180deg,rgba(0,255,156,0.25),rgba(0,255,156,0.08));color:#e8fff5;font-weight:700;font-size:13px;">
    Copy ADB to Clipboard
  </button>
  <span id="adbok_{uid}" style="margin-left:10px;color:#00ff9c;font-size:12px;display:none;">Copied</span>
</div>
<script>
  const cmd = {cmd_js};
  const b = document.getElementById("adbcp_{uid}");
  const ok = document.getElementById("adbok_{uid}");
  b.addEventListener("click", () => {{
    navigator.clipboard.writeText(cmd).then(() => {{
      ok.style.display = "inline";
      setTimeout(() => {{ ok.style.display = "none"; }}, 2000);
    }});
  }});
</script>
""",
        height=58,
        scrolling=False,
    )


def _render_entry_point(ep: Dict[str, Any], adb_uid_suffix: str, package_name: str) -> None:
    name = ep.get("name", "")
    ctype = (ep.get("type", "") or "").upper()
    reason = ep.get("exported_reason", "")
    perm = ep.get("permission")
    intent_filters: List[Dict[str, Any]] = ep.get("intent_filters") or []
    adb_cmd = (ep.get("adb_exploit_command") or "").strip()
    pkg = (package_name or "").strip()

    sev = str(ep.get("risk_level") or ("HIGH" if not perm else "MEDIUM")).upper()
    badge_color = "#ff4b4b" if sev == "HIGH" else "#ffcf5c"

    st.markdown(
        f"""
<div class="cy-card">
  <div style="display:flex; gap:10px; align-items:center; justify-content:space-between;">
    <div style="display:flex; gap:10px; align-items:center;">
      <span class="cy-badge">{ctype}</span>
      <span style="font-weight:800; letter-spacing:0.3px;">{name}</span>
    </div>
    <span class="cy-badge" style="border-color:{badge_color}; background: rgba(255,75,75,0.08);">{sev} RISK</span>
  </div>
  <div class="cy-hr"></div>
  <div style="color: rgba(232,255,245,0.75); font-size: 13px;">
    <div><b>Exported logic</b>: {reason}</div>
    <div><b>Protection</b>: {"None (no component permission)" if not perm else perm}</div>
  </div>
""",
        unsafe_allow_html=True,
    )

    if ctype == "ACTIVITY" and adb_cmd:
        st.markdown("#### ADB test command (copy & run on emulator)")
        st.caption(
            f"Format: `adb shell am start -n package_name/activity_name` — this APK: `{pkg}/…` (full command below)."
            if pkg
            else "Full component in command below (`-n package/component`)."
        )
        st.markdown('<div class="adb-command-box">', unsafe_allow_html=True)
        st.code(adb_cmd, language="bash")
        st.markdown("</div>", unsafe_allow_html=True)
        _adb_copy_button(adb_cmd, adb_uid_suffix)

    if intent_filters:
        with st.expander("Intent Filters (evidence)", expanded=False):
            for i, f in enumerate(intent_filters, start=1):
                st.markdown(f"**Filter #{i}**")
                st.code(
                    "\n".join(
                        [
                            "Actions: " + ", ".join(f.get("actions") or []) if (f.get("actions") or []) else "Actions: -",
                            "Categories: " + ", ".join(f.get("categories") or []) if (f.get("categories") or []) else "Categories: -",
                            "Data: " + (", ".join([str(x) for x in (f.get("data") or [])]) if (f.get("data") or []) else "-"),
                        ]
                    ),
                    language="text",
                )

    st.markdown("</div>", unsafe_allow_html=True)


def _build_mermaid(entry_points: List[Dict[str, Any]]) -> str:
    """
    Mermaid graph: exported component -> intent-filter actions/categories.
    Keep the syntax conservative to avoid Mermaid parsing issues.
    """
    lines = ["graph LR"]
    for ep in entry_points:
        comp = ep.get("name") or "UnknownComponent"
        ctype = (ep.get("type") or "component").upper()
        comp_id = "C_" + str(abs(hash(f"{ctype}:{comp}")) % (10**10))
        lines.append(f'{comp_id}["{ctype}: {comp.split(".")[-1]}"]')

        intent_filters: List[Dict[str, Any]] = ep.get("intent_filters") or []
        for idx, f in enumerate(intent_filters, start=1):
            actions = f.get("actions") or []
            categories = f.get("categories") or []
            if not actions and not categories:
                continue

            if_id = f"{comp_id}_IF{idx}"
            lines.append(f'{if_id}(["intent-filter #{idx}"])')
            lines.append(f"{comp_id} --> {if_id}")

            for a in actions[:10]:
                a_id = "A_" + str(abs(hash(f"{if_id}:A:{a}")) % (10**10))
                safe = a.replace('"', "'")
                lines.append(f'{a_id}["action: {safe.split(".")[-1]}"]')
                lines.append(f"{if_id} --> {a_id}")

            for c in categories[:10]:
                c_id = "K_" + str(abs(hash(f"{if_id}:C:{c}")) % (10**10))
                safe = c.replace('"', "'")
                lines.append(f'{c_id}["category: {safe.split(".")[-1]}"]')
                lines.append(f"{if_id} --> {c_id}")

    if len(lines) == 1:
        lines.append('EMPTY["No exported components / intent-filters detected"]')
    return "\n".join(lines)


def _render_mermaid(mermaid_code: str) -> None:
    # Required: show a Mermaid.js graph "using a markdown block"
    st.markdown("```mermaid\n" + mermaid_code + "\n```")

    # Bonus: render it live for the demo (Mermaid.js CDN)
    html = f"""
<div class="cy-card">
  <div class="cy-badge">MERMAID GRAPH</div>
  <div style="margin-top:10px;">
    <pre class="mermaid">
{mermaid_code}
    </pre>
  </div>
</div>
<script src="https://cdn.jsdelivr.net/npm/mermaid@10/dist/mermaid.min.js"></script>
<script>
  mermaid.initialize({{ startOnLoad: true, theme: "dark" }});
</script>
"""
    components.html(html, height=520, scrolling=True)


def _render_smart_permissions(smart: Dict[str, Any]) -> None:
    st.markdown("### Smart Permissions")
    cats: List[Dict[str, Any]] = smart.get("categories") or []
    any_perm = False
    for cat in cats:
        perms = cat.get("permissions") or []
        if not perms:
            continue
        any_perm = True
        with st.expander(f"{cat.get('title', 'Category')} ({len(perms)} declared)", expanded=True):
            st.caption(cat.get("overview") or "")
            for row in perms:
                p = html.escape(str(row.get("permission", "") or ""))
                e = html.escape(str(row.get("explanation", "") or ""))
                st.markdown(f"<p style=\"margin:0.35rem 0;\"><code>{p}</code> — {e}</p>", unsafe_allow_html=True)
    unc = smart.get("uncategorized") or []
    if unc:
        any_perm = True
        with st.expander(f"Other declared permissions ({len(unc)})", expanded=False):
            st.caption("Declared in the manifest but not mapped to the categories above—review manually.")
            st.code("\n".join(unc), language="text")
    if not any_perm:
        st.info("No runtime permissions declared, or manifest uses only non-mapped permission names.")


def _render_exploitation_roadmap(roadmap: List[Dict[str, Any]]) -> None:
    if not roadmap:
        return
    try:
        import pandas as pd

        df = pd.DataFrame(roadmap).rename(
            columns={
                "component_name": "Component Name",
                "risk_level": "Risk Level",
                "adb_test_command": "ADB Test Command",
            }
        )
        column_order = ["Component Name", "Risk Level", "ADB Test Command"]
        df = df[[c for c in column_order if c in df.columns]]
        st.dataframe(df, use_container_width=True, hide_index=True)
    except Exception:

        def esc_md(x: Any) -> str:
            return str(x).replace("|", "\\|").replace("\n", " ").strip()

        rows_md = ["| Component Name | Risk Level | ADB Test Command |", "| --- | --- | --- |"]
        for r in roadmap:
            rows_md.append(
                "| "
                + " | ".join(
                    esc_md(r.get(k, "")) for k in ("component_name", "risk_level", "adb_test_command")
                )
                + " |"
            )
        st.markdown("\n".join(rows_md))


def _build_html_report(data: Dict[str, Any]) -> str:
    pkg = html.escape(str(data.get("package") or ""))
    apk = html.escape(str(data.get("apk_path") or ""))
    ts = html.escape(datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"))
    risk = html.escape(str(data.get("risk_score", "")))
    details = data.get("risk_score_details") or {}
    totals = data.get("totals") or {}
    exported = data.get("exported") or {}

    mermaid_src = data.get("mermaid_graph") or ""
    mermaid_b64 = base64.b64encode(mermaid_src.encode("utf-8")).decode("ascii")
    mermaid_b64_js = json.dumps(mermaid_b64)

    def rows_manifest_risks() -> str:
        out = []
        for r in data.get("critical_manifest_risks") or []:
            out.append(
                "<tr>"
                f"<td>{html.escape(str(r.get('severity','')))}</td>"
                f"<td>{html.escape(str(r.get('title','') or r.get('id','')))}</td>"
                f"<td>{html.escape(str(r.get('evidence','')))}</td>"
                f"<td>{html.escape(str(r.get('why_it_matters','')))}</td>"
                "</tr>"
            )
        return "\n".join(out) if out else "<tr><td colspan=\"4\">None detected</td></tr>"

    def rows_smart_perm() -> str:
        parts = []
        for cat in data.get("smart_permissions", {}).get("categories") or []:
            plist = cat.get("permissions") or []
            if not plist:
                continue
            parts.append(f"<h3>{html.escape(str(cat.get('title','')))}</h3>")
            parts.append(f"<p class=\"muted\">{html.escape(str(cat.get('overview','')))}</p><ul>")
            for row in plist:
                parts.append(
                    f"<li><code>{html.escape(row.get('permission',''))}</code> — "
                    f"{html.escape(row.get('explanation',''))}</li>"
                )
            parts.append("</ul>")
        unc = data.get("smart_permissions", {}).get("uncategorized") or []
        if unc:
            parts.append("<h3>Other declared permissions</h3><ul>")
            for p in unc:
                parts.append(f"<li><code>{html.escape(str(p))}</code></li>")
            parts.append("</ul>")
        return "\n".join(parts) if parts else "<p class=\"muted\">No categorized permissions.</p>"

    def rows_entry_points() -> str:
        out = []
        for ep in data.get("entry_points") or []:
            adb = ep.get("adb_exploit_command")
            adb_cell = f"<code>{html.escape(str(adb))}</code>" if adb else "—"
            out.append(
                "<tr>"
                f"<td>{html.escape(str(ep.get('type','')))}</td>"
                f"<td><code>{html.escape(str(ep.get('name','')))}</code></td>"
                f"<td>{html.escape(str(ep.get('risk_level','')))}</td>"
                f"<td>{html.escape(str(ep.get('exported_reason','')))}</td>"
                f"<td>{adb_cell}</td>"
                "</tr>"
            )
        return "\n".join(out) if out else "<tr><td colspan=\"5\">None</td></tr>"

    def rows_roadmap() -> str:
        out = []
        for r in data.get("exploitation_roadmap") or []:
            adb = html.escape(str(r.get("adb_test_command", "")))
            out.append(
                "<tr>"
                f"<td><code>{html.escape(str(r.get('component_name','')))}</code></td>"
                f"<td>{html.escape(str(r.get('risk_level','')))}</td>"
                f"<td><code style=\"white-space:pre-wrap;word-break:break-all;\">{adb}</code></td>"
                "</tr>"
            )
        return (
            "\n".join(out)
            if out
            else "<tr><td colspan=\"3\">None</td></tr>"
        )

    css = """
    body{font-family:system-ui,Segoe UI,sans-serif;background:#06080f;color:#e8fff5;line-height:1.45;margin:0;padding:32px;}
    h1{font-size:1.6rem;border-bottom:1px solid rgba(0,255,156,0.25);padding-bottom:8px;}
    h2{font-size:1.15rem;margin-top:28px;color:#00ff9c;}
    .card{background:rgba(11,18,32,0.92);border:1px solid rgba(0,255,156,0.2);border-radius:12px;padding:16px 20px;margin:16px 0;}
    table{border-collapse:collapse;width:100%;margin:12px 0;}
    th,td{border:1px solid rgba(0,255,156,0.18);padding:8px 10px;text-align:left;vertical-align:top;}
    th{background:rgba(0,255,156,0.08);}
    code{background:rgba(0,255,156,0.1);padding:2px 6px;border-radius:4px;}
    .muted{color:rgba(232,255,245,0.65);font-size:0.9rem;}
    .grid{display:flex;gap:24px;flex-wrap:wrap;}
    .kv{min-width:160px;}
    .mermaid-wrap{{min-height:420px;background:rgba(6,8,15,0.5);border:1px solid rgba(0,255,156,0.18);border-radius:12px;padding:16px;overflow:auto;}}
    pre.raw-json{{max-height:480px;overflow:auto;font-size:12px;padding:14px;background:rgba(0,0,0,0.35);border-radius:10px;border:1px solid rgba(0,255,156,0.15);}}
    """

    payload_json = html.escape(json.dumps(data, indent=2, sort_keys=True))

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"/><title>Mobile Attack Mapper Report</title><style>{css}</style></head>
<body>
  <h1>Mobile Attack Mapper — Static Analysis Report</h1>
  <p class="muted">Generated {ts} · Package <strong>{pkg}</strong></p>
  <p class="muted">Source: <code>{apk}</code></p>

  <div class="card">
    <h2>Risk score</h2>
    <p style="font-size:2rem;font-weight:800;color:#00ff9c;margin:8px 0;">{risk}%</p>
    <div class="grid">
      <div class="kv">Exported-score: <strong>{html.escape(str(details.get('exported_score')))}</strong> / 55</div>
      <div class="kv">Permission-score: <strong>{html.escape(str(details.get('perm_score')))}</strong> / 30</div>
      <div class="kv">Manifest-score: <strong>{html.escape(str(details.get('manifest_score')))}</strong> / 15</div>
    </div>
  </div>

  <div class="card">
    <h2>Component totals</h2>
    <p>Activities: <strong>{html.escape(str(totals.get('activities')))}</strong> ·
       Services: <strong>{html.escape(str(totals.get('services')))}</strong> ·
       Receivers: <strong>{html.escape(str(totals.get('receivers')))}</strong> ·
       Exported: <strong>{html.escape(str(exported.get('components')))}</strong></p>
  </div>

  <div class="card">
    <h2>Critical manifest risks</h2>
    <table><thead><tr><th>Severity</th><th>Title</th><th>Evidence</th><th>Why it matters</th></tr></thead>
    <tbody>{rows_manifest_risks()}</tbody></table>
  </div>

  <div class="card">
    <h2>Smart permission categories</h2>
    {rows_smart_perm()}
  </div>

  <div class="card">
    <h2>Exported entry points</h2>
    <table><thead><tr><th>Type</th><th>Component</th><th>Risk</th><th>Exported logic</th><th>ADB (activities)</th></tr></thead>
    <tbody>{rows_entry_points()}</tbody></table>
  </div>

  <div class="card">
    <h2>Exploitation roadmap</h2>
    <table><thead><tr><th>Component Name</th><th>Risk Level</th><th>ADB Test Command</th></tr></thead>
    <tbody>{rows_roadmap()}</tbody></table>
  </div>

  <div class="card">
    <h2>Attack surface graph (Mermaid)</h2>
    <p class="muted">Exported components → intent-filters → actions/categories.</p>
    <div id="mermaid-root" class="mermaid-wrap"></div>
  </div>

  <div class="card">
    <h2>Complete machine-readable result (JSON)</h2>
    <pre class="raw-json">{payload_json}</pre>
  </div>

  <p class="muted">Disclaimer: Manifest-only static analysis. Validate with code review and dynamic testing.</p>
  <script src="https://cdn.jsdelivr.net/npm/mermaid@10/dist/mermaid.min.js"></script>
  <script>
    (async function() {{
      const b64 = {mermaid_b64_js};
      const graph = atob(b64);
      const root = document.getElementById("mermaid-root");
      if (root) {{
        const pre = document.createElement("pre");
        pre.className = "mermaid";
        pre.textContent = graph;
        root.appendChild(pre);
        try {{
          mermaid.initialize({{ startOnLoad: false, theme: "dark", securityLevel: "strict" }});
          await mermaid.run({{ nodes: [pre] }});
        }} catch (e) {{
          root.innerHTML = '<pre class="muted">Mermaid render failed; see JSON section for raw graph source.</pre>';
        }}
      }}
    }})();
  </script>
</body></html>"""


_inject_theme()

st.markdown(
    """
<div class="cy-card">
  <div style="display:flex; align-items:baseline; justify-content:space-between; gap:14px; flex-wrap:wrap;">
    <div>
      <div class="cy-badge">STATIC ATTACK SURFACE</div>
      <h1 style="margin:8px 0 0 0;">Mobile Attack Mapper</h1>
      <div style="color: rgba(232,255,245,0.68); margin-top:6px;">
        Manifest-driven extraction of <b>activities</b>, <b>services</b>, and <b>receivers</b> with exported-entry-point risk scoring.
      </div>
    </div>
    <div style="text-align:right; color: rgba(232,255,245,0.55); font-size: 12px;">
      Build: {build}<br/>
      Mode: Offline / Static
    </div>
  </div>
</div>
""".format(
        build=datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")
    ),
    unsafe_allow_html=True,
)

st.sidebar.markdown("### Target")
uploaded = st.sidebar.file_uploader("Upload an APK", type=["apk"])

apk_files = sorted([f for f in os.listdir(".") if f.lower().endswith(".apk")])
selected = st.sidebar.selectbox("Or select from project folder", ["(none)"] + apk_files)

st.sidebar.markdown("### Scan")
run = st.sidebar.button("RUN STATIC ANALYSIS", type="primary")

apk_path: str | None = None
tmp_dir: str | None = None

if uploaded is not None:
    tmp_dir = tempfile.mkdtemp(prefix="mam-apk-")
    apk_path = os.path.join(tmp_dir, uploaded.name)
    with open(apk_path, "wb") as f:
        f.write(uploaded.getbuffer())
elif selected != "(none)":
    apk_path = selected

if run:
    if not apk_path:
        st.error("No APK selected. Upload one or place it in the project folder.")
        st.stop()

    with st.spinner("Parsing AndroidManifest.xml with Androguard…"):
        data = get_attack_surface(apk_path)

    if data.get("status") != "success":
        st.error(f"Scan failed: {data.get('message')}")
        st.stop()

    totals = data["totals"]
    exported = data["exported"]
    risk_score = int(data["risk_score"])
    sev = _risk_severity(risk_score)

    st.markdown("### Critical Manifest Risks")
    cmr = data.get("critical_manifest_risks") or []
    if not cmr:
        st.success("No critical manifest risks detected (by this rule set).")
    else:
        st.error(f"Detected {len(cmr)} critical manifest risk(s). These can drastically increase compromise impact.")
        for r in cmr:
            sev_txt = (r.get("severity") or "UNKNOWN").upper()
            title = r.get("title") or r.get("id") or "Manifest Risk"
            evidence = r.get("evidence") or "-"
            why = r.get("why_it_matters") or "-"
            st.warning(f"[{sev_txt}] {title}")
            st.caption(f"Evidence: `{evidence}`")
            st.caption(why)

    st.markdown("### Report Export")
    report_name = (data.get("package") or "android_app").replace("/", "_").replace("\\", "_")
    report_ts = datetime.utcnow().strftime("%Y%m%d-%H%M%S")
    rcol1, rcol2 = st.columns(2)
    with rcol1:
        st.download_button(
            label="Save JSON Report",
            data=json.dumps(data, indent=2, sort_keys=True).encode("utf-8"),
            file_name=f"{report_name}-attack-surface-{report_ts}.json",
            mime="application/json",
            use_container_width=True,
        )
    with rcol2:
        html_bytes = _build_html_report(data).encode("utf-8")
        st.download_button(
            label="Download Report",
            data=html_bytes,
            file_name=f"{report_name}-audit-report-{report_ts}.html",
            mime="text/html",
            use_container_width=True,
        )

    m1, m2, m3, m4 = st.columns([1.1, 1.1, 1.1, 1.7])
    m1.metric("Risk Score", f"{risk_score}%")
    m2.metric("Total Activities", totals["activities"])
    m3.metric("Exported Components", exported["components"])
    m4.markdown(
        f"""
<div class="cy-card">
  <div class="cy-badge">SEVERITY</div>
  <div style="margin-top:10px; font-weight:900; font-size: 22px; color: {sev['color']};">
    {sev['label']}
  </div>
  <div style="margin-top:6px; color: rgba(232,255,245,0.68); font-size: 13px;">
    Exported: {data['risk_score_details']['exported_score']}/55 · Permissions: {data['risk_score_details']['perm_score']}/30 · Manifest: {data['risk_score_details']['manifest_score']}/15
  </div>
</div>
""",
        unsafe_allow_html=True,
    )

    st.markdown("<div class='cy-hr'></div>", unsafe_allow_html=True)

    left, right = st.columns([1.2, 1.0])

    with left:
        st.markdown("### Attack Surface (Exported vs Private)")
        private = max(0, totals["components"] - exported["components"])
        st.plotly_chart(_donut(exported["components"], private), use_container_width=True)

        st.markdown("### Component Breakdown")
        b1, b2, b3 = st.columns(3)
        b1.markdown(
            f"""
<div class="cy-card">
  <div class="cy-badge">ACTIVITIES</div>
  <div style="margin-top:8px; font-size: 28px; font-weight: 900; color: #00ff9c;">{totals['activities']}</div>
  <div style="color: rgba(232,255,245,0.68); margin-top:6px;">Exported: <b style="color:#ff4b4b;">{exported['activities']}</b></div>
</div>
""",
            unsafe_allow_html=True,
        )
        b2.markdown(
            f"""
<div class="cy-card">
  <div class="cy-badge">SERVICES</div>
  <div style="margin-top:8px; font-size: 28px; font-weight: 900; color: #00ff9c;">{totals['services']}</div>
  <div style="color: rgba(232,255,245,0.68); margin-top:6px;">Exported: <b style="color:#ff4b4b;">{exported['services']}</b></div>
</div>
""",
            unsafe_allow_html=True,
        )
        b3.markdown(
            f"""
<div class="cy-card">
  <div class="cy-badge">RECEIVERS</div>
  <div style="margin-top:8px; font-size: 28px; font-weight: 900; color: #00ff9c;">{totals['receivers']}</div>
  <div style="color: rgba(232,255,245,0.68); margin-top:6px;">Exported: <b style="color:#ff4b4b;">{exported['receivers']}</b></div>
</div>
""",
            unsafe_allow_html=True,
        )

    with right:
        smart = data.get("smart_permissions") or {}
        _render_smart_permissions(smart)

        with st.expander("Sensitive (scoring subset)", expanded=False):
            sens = data.get("sensitive_permissions") or []
            if sens:
                st.code("\n".join(sens), language="text")
            else:
                st.caption("None matched the risk-scoring subset.")

        with st.expander("All declared permissions", expanded=False):
            st.code("\n".join(data.get("permissions") or []), language="text")

    st.markdown("<div class='cy-hr'></div>", unsafe_allow_html=True)

    entry_points: List[Dict[str, Any]] = data.get("entry_points") or []

    st.markdown("### Visual Map (Exported Components → Intent Filters)")
    mermaid_code = data.get("mermaid_graph") or _build_mermaid(entry_points)
    _render_mermaid(mermaid_code)

    st.markdown("<div class='cy-hr'></div>", unsafe_allow_html=True)

    st.markdown("### Vulnerable Entry Points (Exported Components)")
    if not entry_points:
        st.success("No exported components detected.")
    else:
        st.error(
            f"Found {len(entry_points)} exported entry point(s). Treat these as externally reachable until proven otherwise."
        )
        pkg_name = data.get("package") or ""
        for i, ep in enumerate(entry_points):
            _render_entry_point(ep, f"{i}_{abs(hash(ep.get('name', '')))%10**9}", pkg_name)

    roadmap = data.get("exploitation_roadmap") or []
    st.markdown("<div class='cy-hr'></div>", unsafe_allow_html=True)
    st.markdown("### Exploitation Roadmap")
    st.caption("Summary for dynamic validation: launch exported Activities via ADB; Services/Receivers need intent/broadcast workflows.")
    if roadmap:
        _render_exploitation_roadmap(roadmap)
    elif entry_points:
        _render_exploitation_roadmap(
            [
                {
                    "component_name": ep.get("name", ""),
                    "risk_level": ep.get("risk_level", ""),
                    "adb_test_command": ep.get("adb_exploit_command")
                    or "N/A (not an Activity — use intents/broadcast/dumpsys for manual testing)",
                }
                for ep in entry_points
            ]
        )
    else:
        st.info("No exported components.")

    st.markdown("<div class='cy-hr'></div>", unsafe_allow_html=True)
    with st.expander("Raw JSON result", expanded=False):
        st.json(data)