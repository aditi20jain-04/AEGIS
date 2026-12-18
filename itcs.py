
import sqlite3
import threading
import webbrowser
import secrets
import math
from pathlib import Path
from datetime import datetime
from contextlib import contextmanager
from flask import Flask, request, jsonify, Response
from werkzeug.serving import make_server

# AEGIS SOVEREIGN / 09
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 65536
DB = Path(__file__).with_name("riskguard_v3.db")
TOKEN = secrets.token_urlsafe(32)

@contextmanager
def db():
    c = sqlite3.connect(DB, timeout=10)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    try:
        yield c
        c.commit()
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()

with db() as c:
    c.executescript("""
    CREATE TABLE IF NOT EXISTS risks(
        id INTEGER PRIMARY KEY,
        asset TEXT, threat TEXT, vulnerability TEXT,
        av REAL, likelihood INTEGER, impact INTEGER,
        ef REAL, aro REAL, status TEXT,
        demo INTEGER DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS treatments(
        risk_id INTEGER PRIMARY KEY
        REFERENCES risks(id) ON DELETE CASCADE,
        strategy TEXT, controls TEXT,
        owner TEXT, deadline TEXT
    );
    CREATE TABLE IF NOT EXISTS scenarios(
        risk_id INTEGER PRIMARY KEY
        REFERENCES risks(id) ON DELETE CASCADE,
        ef REAL, aro REAL, cost REAL,
        likelihood INTEGER, impact INTEGER,
        updated TEXT
    );
    CREATE TABLE IF NOT EXISTS activity(
        id INTEGER PRIMARY KEY,
        action TEXT, created TEXT,
        demo INTEGER DEFAULT 0
    );
    """)

def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def log(c, action, demo=0):
    c.execute(
        "INSERT INTO activity(action,created,demo) VALUES(?,?,?)",
        (action, now(), demo)
    )

@app.before_request
def protect():
    if request.host.split(":")[0] not in ("localhost", "127.0.0.1"):
        return jsonify(error="Local access only."), 403
    if request.method == "POST":
        if request.headers.get("X-Aegis-Token") != TOKEN:
            return jsonify(error="Refresh the workspace."), 403

@app.after_request
def headers(r):
    r.headers["Cache-Control"] = "no-store"
    r.headers["X-Frame-Options"] = "DENY"
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["Referrer-Policy"] = "no-referrer"
    return r

def number(d, key, low, high, integer=False):
    n = float(d[key])
    if not math.isfinite(n) or not low <= n <= high:
        raise ValueError(key)
    if integer and n != int(n):
        raise ValueError(key)
    return int(n) if integer else n

def validate(d):
    text = []
    for k in ("asset", "threat", "vulnerability"):
        s = d[k]
        if not isinstance(s, str) or not s.strip() or len(s) > 300:
            raise ValueError(k)
        text.append(s.strip())
    return (
        *text,
        number(d, "av", 0, 1e15),
        number(d, "likelihood", 1, 5, True),
        number(d, "impact", 1, 5, True),
        number(d, "ef", 0, 100),
        number(d, "aro", 0, 10000)
    )

@app.get("/api/workspace")
def workspace():
    with db() as c:
        result = {}
        for table in ("risks", "treatments", "scenarios", "activity"):
            suffix = " ORDER BY id DESC" if table in ("risks", "activity") else ""
            if table == "activity":
                suffix += " LIMIT 100"
            result[table] = [
                dict(r) for r in c.execute("SELECT * FROM " + table + suffix)
            ]
    return jsonify(result)

@app.post("/api/<action>")
@app.post("/api/<action>/<int:rid>")
def mutate(action, rid=None):
    d = request.get_json(silent=True) or {}
    if not isinstance(d, dict):
        return jsonify(error="Invalid request."), 400

    try:
        with db() as c:
            c.execute("BEGIN IMMEDIATE")
            r = c.execute(
                "SELECT * FROM risks WHERE id=?", (rid,)
            ).fetchone() if rid is not None else None

            if action in ("edit", "delete", "status", "treatment", "scenario") and not r:
                return jsonify(error="Risk not found."), 404

            if action == "risks":
                v = validate(d)
                c.execute("""
                INSERT INTO risks(
                    asset,threat,vulnerability,av,
                    likelihood,impact,ef,aro,status,demo
                ) VALUES(?,?,?,?,?,?,?,?,'Open',0)
                """, v)
                log(c, "Assessment registered: " + v[0])

            elif action == "edit":
                v = validate(d)
                c.execute("""
                UPDATE risks SET asset=?,threat=?,
                vulnerability=?,av=?,likelihood=?,
                impact=?,ef=?,aro=? WHERE id=?
                """, (*v, rid))
                log(c, "Assessment updated: " + v[0], r["demo"])

            elif action == "status":
                s = "Closed" if r["status"] == "Open" else "Open"
                c.execute("UPDATE risks SET status=? WHERE id=?", (s, rid))
                log(c, r["asset"] + " marked " + s, r["demo"])

            elif action == "delete":
                c.execute("DELETE FROM risks WHERE id=?", (rid,))
                log(c, "Removed: " + r["asset"], r["demo"])

            elif action == "treatment":
                strategy = d["strategy"]
                if strategy not in ("Mitigate", "Accept", "Avoid", "Transfer"):
                    raise ValueError()
                fields = [d.get(k, "") for k in ("controls", "owner", "deadline")]
                if not all(isinstance(x, str) and len(x) <= 2000 for x in fields):
                    raise ValueError()
                if fields[2]:
                    datetime.strptime(fields[2], "%Y-%m-%d")
                c.execute("""
                INSERT OR REPLACE INTO treatments
                VALUES(?,?,?,?,?)
                """, (rid, strategy, *fields))
                log(c, "Treatment planned: " + r["asset"], r["demo"])

            elif action == "scenario":
                v = (
                    number(d, "ef", 0, 100),
                    number(d, "aro", 0, 10000),
                    number(d, "cost", 0, 1e15),
                    number(d, "likelihood", 1, 5, True),
                    number(d, "impact", 1, 5, True)
                )
                c.execute("""
                INSERT OR REPLACE INTO scenarios
                VALUES(?,?,?,?,?,?,?)
                """, (rid, *v, now()))
                log(c, "Scenario saved: " + r["asset"], r["demo"])

            elif action == "demo":
                if not c.execute("SELECT 1 FROM risks WHERE demo=1").fetchone():
                    samples = [
                        ("Student Database","Unauthorized Access","Weak authentication",500000,5,5,40,2),
                        ("Finance ERP","Ransomware","Missing patches",750000,5,4,65,1),
                        ("Campus Wi-Fi","Network Interception","Weak encryption",180000,3,3,25,2),
                        ("University Website","DDoS","No rate limiting",350000,4,4,30,2),
                        ("Library System","Physical Theft","Unrestricted access",150000,1,2,15,.5),
                        ("Email Infrastructure","Phishing","Limited awareness",300000,4,3,20,4),
                        ("Research Repository","Data Leakage","Excessive permissions",900000,4,5,50,1),
                        ("Data Centre","Hardware Failure","Single point of failure",1500000,2,5,30,.5),
                        ("Examination Portal","SQL Injection","Unsafe queries",600000,4,5,50,1),
                        ("Faculty Workstations","Malware","Outdated protection",240000,3,4,25,2)
                    ]
                    c.executemany("""
                    INSERT INTO risks(
                        asset,threat,vulnerability,av,
                        likelihood,impact,ef,aro,status,demo
                    ) VALUES(?,?,?,?,?,?,?,?,'Open',1)
                    """, samples)
                    log(c, "University sandbox initialized", 1)

            elif action == "clear-demo":
                c.execute("DELETE FROM risks WHERE demo=1")
                c.execute("DELETE FROM activity WHERE demo=1")

            else:
                return jsonify(error="Unknown operation."), 404

        return jsonify(ok=True)

    except (ValueError, KeyError, TypeError, OverflowError):
        return jsonify(error="Please check the entered values."), 400

@app.get("/")
def home():
    return Response(
        PAGE.replace("__TOKEN__", TOKEN),
        mimetype="text/html"
    )

PAGE = r'''
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AEGIS | Sovereign Intelligence</title>
<style>
:root{
    color-scheme:dark;
    --bg:#080a12;--side:#0d101c;
    --panel:#111624;--panel2:#1b2135;
    --input:#090e19;--line:#2b344d;
    --text:#f5f5fc;--muted:#a1adc5;
    --accent:#c4b5fd;--cyan:#67e8f9;
    --primary:#7252d4;--glow:#a78bfa28;
    --green:#6ee7b7;--red:#ff759b;
}
body[data-theme="aurora"]{
    --bg:#06110e;--side:#0b1916;--panel:#10231d;
    --panel2:#19372c;--input:#081812;--line:#315044;
    --accent:#6ee7b7;--cyan:#bef264;
    --primary:#087f75;--glow:#34d39928;
}
body[data-theme="ember"]{
    --bg:#140a12;--side:#1c101b;--panel:#261625;
    --panel2:#39233b;--input:#1b101a;--line:#50364e;
    --accent:#f0abfc;--cyan:#fdba74;
    --primary:#a83b82;--glow:#ec489928;
}
body[data-theme="ocean"]{
    --bg:#050e19;--side:#091725;--panel:#0c1b2b;
    --panel2:#17324a;--input:#091522;--line:#294761;
    --accent:#93c5fd;--cyan:#67e8f9;
    --primary:#1d4ed8;--glow:#38bdf828;
}
body[data-theme="champagne"]{
    --bg:#100e0b;--side:#17140f;--panel:#211c15;
    --panel2:#32291c;--input:#15120d;--line:#4a4030;
    --accent:#ead6aa;--cyan:#f6b97c;
    --primary:#8c6c38;--glow:#d6b87a28;
}
body[data-theme="mono"]{
    --bg:#080808;--side:#101010;--panel:#171717;
    --panel2:#222;--input:#0c0c0c;--line:#383838;
    --accent:#eeeeee;--cyan:#bdbdbd;
    --primary:#4a4a4a;--glow:#ffffff18;
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{
    margin:0;background:var(--bg);color:var(--text);
    font:14px "Segoe UI Variable","Segoe UI",system-ui,sans-serif;
    overflow-x:hidden;transition:background .4s;
}
button,input,select,textarea{font:inherit}
button{cursor:pointer}
button:disabled{opacity:.35;cursor:default}
button:focus-visible,input:focus-visible,select:focus-visible{
    outline:2px solid var(--cyan);outline-offset:3px
}
h1,h2,h3,p{margin-top:0}
h2{font-size:19px;letter-spacing:-.5px;margin-bottom:8px}
p{color:var(--muted);line-height:1.7}
small,.muted{color:var(--muted)}
.hide{display:none!important}
.icon{width:20px;height:20px;vertical-align:middle;flex-shrink:0}
::-webkit-scrollbar{width:7px;height:7px}
::-webkit-scrollbar-thumb{background:var(--line);border-radius:20px}
::selection{background:var(--primary);color:white}

#ambient{
    position:fixed;inset:0;pointer-events:none;z-index:-1;
    background:radial-gradient(ellipse at 80% 0%,var(--glow),transparent 45%);
}
#ambient:after{
    content:"";position:absolute;inset:0;
    background-image:linear-gradient(#ffffff04 1px,transparent 1px),
    linear-gradient(90deg,#ffffff04 1px,transparent 1px);
    background-size:48px 48px;
}
#progress{
    position:fixed;top:0;left:0;height:2px;width:0;
    background:linear-gradient(90deg,var(--accent),var(--cyan));z-index:500;
}
#boot{
    position:fixed;inset:0;z-index:1000;
    background:#080a12;display:grid;place-items:center;
    transition:opacity .7s,visibility .7s;
}
#boot.done{opacity:0;visibility:hidden}
.boot-inner{text-align:center;animation:enter 1s both}
.boot-inner svg{width:110px;filter:drop-shadow(0 0 30px #a78bfa80)}
.boot-title{font-size:44px;letter-spacing:15px;margin:24px 0 8px}
.boot-track{width:230px;height:2px;background:#292c42;margin:30px auto}
.boot-track i{display:block;height:100%;background:linear-gradient(90deg,#a78bfa,#67e8f9);animation:grow 1.4s both}
@keyframes grow{from{width:0}to{width:var(--width,100%)}}
@keyframes enter{from{opacity:0;transform:translateY(14px);filter:blur(4px)}to{opacity:1;transform:none;filter:none}}
@keyframes pulse{50%{opacity:.4}}
@keyframes flow{to{stroke-dashoffset:-60}}
@keyframes shimmer{to{background-position:200% center}}

aside{
    position:fixed;inset:0 auto 0 0;width:245px;
    padding:26px 18px;background:var(--side);
    border-right:1px solid var(--line);
    display:flex;flex-direction:column;overflow-y:auto;
    z-index:30;transition:transform .3s;
}
.brand{display:flex;align-items:center;gap:12px;margin-bottom:35px}
.brand svg{width:48px;filter:drop-shadow(0 0 12px var(--glow))}
.brand-name{font-size:26px;font-weight:800;letter-spacing:5px}
.edition{font:10px Consolas,monospace;letter-spacing:2px;color:var(--accent)}
.nav-caption{font:10px Consolas,monospace;letter-spacing:2px;color:var(--muted);margin:12px 10px}
.nav-btn{
    display:flex;align-items:center;gap:12px;width:100%;
    padding:14px 12px;margin:4px 0;
    background:transparent;color:var(--muted);
    border:1px solid transparent;border-radius:11px;
    text-align:left;transition:.25s;
}
.nav-btn:hover{background:var(--panel2);color:var(--text);transform:translateX(3px)}
.nav-btn.active{
    color:var(--accent);border-color:var(--line);
    background:linear-gradient(90deg,var(--glow),transparent);
    box-shadow:inset 3px 0 var(--accent)
}
.nav-btn small{margin-left:auto}
.sandbox{
    margin-top:22px;padding:16px;border:1px solid var(--line);
    border-radius:16px;background:linear-gradient(145deg,var(--panel2),var(--panel));
}
.sandbox p{font-size:11px}
.side-bottom{margin-top:auto;padding-top:24px}
.dot{display:inline-block;width:7px;height:7px;border-radius:50%;background:var(--green);box-shadow:0 0 12px var(--green);animation:pulse 2s infinite}
.online{color:var(--green);font-size:11px;display:flex;align-items:center;gap:8px}

main{margin-left:245px;padding:24px 30px;max-width:1900px;transition:margin .3s}
.topbar{
    display:flex;align-items:center;justify-content:space-between;
    gap:12px;margin-bottom:22px;flex-wrap:wrap;
}
.tools{display:flex;align-items:center;gap:8px}
.clock{font:12px Consolas,monospace;color:var(--cyan)}
.breadcrumb{font-size:12px;color:var(--muted)}
.btn{
    display:inline-flex;align-items:center;justify-content:center;gap:8px;
    border:1px solid var(--line);border-radius:11px;
    background:var(--panel2);color:var(--text);
    padding:12px 16px;font-size:12px;font-weight:600;transition:.22s;
}
.btn:hover:not(:disabled){transform:translateY(-2px);border-color:var(--accent);box-shadow:0 6px 25px var(--glow)}
.btn:active:not(:disabled){transform:scale(.97)}
.btn.primary{background:linear-gradient(115deg,var(--primary),var(--panel2));border-color:var(--accent);color:white}
.btn.danger{background:#ff759b12;color:var(--red);border-color:#ff759b40}
.btn.small{padding:8px 10px;font-size:11px}
.btn.small .icon{width:16px;height:16px}
.icon-btn{width:39px;height:39px;padding:0}
.full{width:100%;margin-top:8px}

.hero{
    position:relative;overflow:hidden;min-height:300px;
    display:flex;align-items:center;padding:35px;
    border:1px solid var(--line);border-radius:25px;
    background:radial-gradient(ellipse at 80% 50%,var(--glow),transparent 60%),
    linear-gradient(120deg,var(--panel2),var(--panel));
}
.hero:before{
    content:"";position:absolute;inset:0;pointer-events:none;
    background-image:linear-gradient(#ffffff06 1px,transparent 1px),
    linear-gradient(90deg,#ffffff06 1px,transparent 1px);
    background-size:30px 30px;mask-image:linear-gradient(90deg,transparent,black);
}
.hero-copy{position:relative;z-index:2;max-width:60%}
.eyebrow{font:10px Consolas,monospace;letter-spacing:3px;color:var(--accent)}
h1{font-size:clamp(32px,4vw,59px);line-height:1.07;letter-spacing:-2.5px;margin:18px 0;font-weight:700}
.gradient{
    background:linear-gradient(100deg,var(--accent),var(--cyan),var(--accent));
    background-size:200% auto;background-clip:text;
    -webkit-background-clip:text;color:transparent;
    animation:shimmer 7s linear infinite;
}
.hero p{max-width:460px}
.tag{
    display:inline-flex;align-items:center;gap:8px;
    padding:8px 12px;border:1px solid var(--line);
    border-radius:30px;color:var(--muted);font:10px Consolas,monospace;
}
.artwork{position:absolute;right:0;top:0;width:43%;height:100%}
#globe{width:100%;height:100%;display:block}
.art-label{position:absolute;bottom:14px;right:15px;font:9px Consolas,monospace;color:var(--muted)}

.grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:15px;margin:20px 0}
.two{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:17px;margin:18px 0}
.bento{display:grid;grid-template-columns:1.3fr 1fr;gap:17px;margin:18px 0}
.panel,.metric{
    position:relative;overflow:hidden;padding:22px;
    background:linear-gradient(145deg,var(--panel2),var(--panel));
    border:1px solid var(--line);border-radius:19px;
}
.metric{min-height:145px;transition:.3s}
.metric:before{
    content:"";position:absolute;inset:0;pointer-events:none;
    background:radial-gradient(circle at var(--mx,80%) var(--my,20%),var(--color),transparent 65%);
    opacity:.07;
}
.metric:after{
    content:"";position:absolute;top:0;left:15%;right:15%;height:1px;
    background:linear-gradient(90deg,transparent,var(--color),transparent);
}
.metric:hover{transform:translateY(-5px);border-color:var(--color);box-shadow:0 12px 30px #0005}
.metric-top{display:flex;align-items:center;justify-content:space-between;gap:8px}
.metric-icon{display:grid;place-items:center;width:37px;height:37px;border-radius:11px;color:var(--color);background:color-mix(in srgb,var(--color) 13%,transparent)}
.metric-label{color:var(--muted);font-size:12px}
.metric-value{font-size:clamp(23px,2.3vw,35px);font-weight:750;color:var(--color);letter-spacing:-1px;margin:14px 0 7px;overflow-wrap:anywhere}
.metric-detail{font-size:11px;color:var(--muted)}
.page{animation:enter .4s both}
.panel-head{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:18px}
.panel-head p{font-size:12px;margin:5px 0}
.notice{padding:14px 17px;margin:18px 0;border:1px solid var(--line);border-radius:12px;background:var(--glow);font-size:12px}
.help{font-size:11px;color:var(--muted);line-height:1.6}
.insight{padding:14px;margin:9px 0;background:var(--input);border:1px solid var(--line);border-radius:12px;color:var(--muted);font-size:12px;line-height:1.7}
.insight strong{color:var(--text)}
.legend-row{display:flex;align-items:center;gap:10px;padding:12px 0;border-bottom:1px solid var(--line)}
.legend-row:last-child{border-bottom:0}
.legend-dot{width:9px;height:9px;border-radius:3px}
.push{margin-left:auto}
.empty{text-align:center;padding:35px 12px;color:var(--muted)}
.empty .icon{width:38px;height:38px;color:var(--accent);margin-bottom:12px}

#constellation{height:285px;background:radial-gradient(ellipse,var(--glow),transparent 70%)}
#constellation > svg{width:100%;height:100%}
.node{cursor:pointer}
.node:hover{opacity:.7}
.node-line{stroke-dasharray:5 7;animation:flow 5s linear infinite}
.donut-wrap{display:flex;align-items:center;justify-content:center;gap:24px;min-height:220px}
.donut{width:175px;height:175px;border-radius:50%;display:grid;place-items:center;flex-shrink:0}
.donut-hole{width:130px;height:130px;border-radius:50%;background:var(--panel);display:flex;align-items:center;justify-content:center;flex-direction:column}
.donut-hole strong{font-size:38px}
.legend{flex:1}
.matrix{display:grid;grid-template-columns:repeat(6,1fr);gap:7px}
.cell{min-height:43px;border:0;border-radius:8px;color:#111827;font-weight:750;transition:.2s}
.cell:hover{transform:scale(1.08);filter:brightness(1.15)}
.cell small{display:block;color:#253047;font-size:9px}
.axis{display:grid;place-items:center;color:var(--muted);font-size:11px}
.gauge-wrap{display:flex;align-items:center;gap:20px}
.gauge{width:175px;flex-shrink:0}
.gauge text{fill:var(--text)}
.bar-row{margin:18px 0}
.bar-label{display:flex;justify-content:space-between;gap:12px;font-size:12px;margin-bottom:8px}
.track{height:10px;background:var(--line);border-radius:10px;overflow:hidden}
.fill{height:100%;width:var(--width);border-radius:10px;background:linear-gradient(90deg,var(--accent),var(--cyan));animation:grow .9s both}

label{display:block;font-size:13px;font-weight:600;margin:17px 0 8px}
input,select,textarea{
    width:100%;background:var(--input);color:var(--text);
    border:1px solid var(--line);border-radius:11px;
    padding:13px 14px;outline:none;transition:.2s;
}
input:focus,select:focus,textarea:focus{border-color:var(--accent);box-shadow:0 0 0 3px var(--glow)}
input::placeholder,textarea::placeholder{color:var(--muted);opacity:.7}
select option{background:var(--panel);color:var(--text)}
textarea{min-height:90px;resize:vertical}
.wizard-progress{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:20px 0}
.wizard-step{padding:16px;border:1px solid var(--line);border-radius:13px;color:var(--muted);background:var(--panel)}
.wizard-step.active{color:var(--text);border-color:var(--accent);background:var(--glow)}
.wizard-step.complete{color:var(--green)}
.choice-grid{display:grid;grid-template-columns:repeat(5,1fr);gap:7px}
.choice{padding:14px 4px;background:var(--input);border:1px solid var(--line);border-radius:10px;color:var(--muted)}
.choice:hover{border-color:var(--accent)}
.choice.selected{background:var(--primary);border-color:var(--accent);color:white}
.choice span{display:block;font-size:10px;margin-top:5px}
.actions{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin:20px 0 0}
.spacer{flex:1}
.toolbar{display:flex;gap:12px;margin:20px 0;flex-wrap:wrap}
.toolbar input{flex:1;min-width:180px}
.toolbar select{width:155px}
.table-wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;white-space:nowrap}
th,td{padding:14px 12px;text-align:left;border-bottom:1px solid var(--line)}
th{font-size:10px;color:var(--muted);letter-spacing:1px;text-transform:uppercase}
td{font-size:13px}
tr:hover td{background:var(--panel2)}
.pill{display:inline-flex;padding:6px 10px;border-radius:20px;font-size:11px;font-weight:650}
.text-button{border:0;background:none;color:var(--text);font-weight:650;text-align:left;padding:0}
.text-button:hover{color:var(--accent)}
.demo-label{font-size:9px;color:var(--accent);border:1px solid var(--line);border-radius:5px;padding:3px 5px}
.library-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:15px;margin-top:20px}
.control-card{padding:20px;border:1px solid var(--line);border-radius:16px;background:var(--panel);transition:.2s}
.control-card:hover{transform:translateY(-4px);border-color:var(--accent)}
.control-card h3{margin:14px 0;font-size:15px}
.control-card p{font-size:12px}

dialog{background:var(--panel);color:var(--text);border:1px solid var(--line);border-radius:22px;padding:25px;width:min(540px,92vw);max-height:88vh;box-shadow:0 25px 90px #0009}
dialog::backdrop{background:#0009;backdrop-filter:blur(8px)}
dialog[open]{animation:enter .25s both}
#drawer,#settings{position:fixed;inset:0 0 0 auto;margin:0 0 0 auto;width:min(490px,100vw);height:100%;max-height:100%;border-radius:22px 0 0 22px;overflow-y:auto}
#drawer[open],#settings[open]{animation:slide .3s both}
@keyframes slide{from{transform:translateX(100%)}to{transform:none}}
.detail-row{padding:13px 0;border-bottom:1px solid var(--line);overflow-wrap:anywhere}
.detail-row small{display:block;margin-bottom:6px}
.theme-grid{display:grid;grid-template-columns:repeat(2,1fr);gap:12px}
.theme-option{padding:12px;background:var(--input);color:var(--text);border:1px solid var(--line);border-radius:12px;text-align:left}
.theme-option.selected{border-color:var(--accent);box-shadow:0 0 15px var(--glow)}
.swatch{height:40px;border-radius:8px;margin-bottom:8px}
.command-result{display:flex;align-items:center;gap:12px;width:100%;padding:13px;border:1px solid transparent;border-radius:10px;background:none;color:var(--text);text-align:left}
.command-result:hover{background:var(--glow);border-color:var(--line)}
#commandResults{max-height:350px;overflow-y:auto;margin-top:15px}
.toast{position:fixed;bottom:25px;right:25px;max-width:90vw;display:flex;align-items:center;gap:12px;padding:16px 20px;background:var(--panel2);color:var(--text);border:1px solid var(--line);border-left:4px solid var(--cyan);border-radius:13px;box-shadow:0 12px 40px #0008;z-index:500;animation:enter .3s both}
.toast.error{border-left-color:var(--red)}
footer{display:flex;justify-content:space-between;gap:12px;padding:35px 0 15px;color:var(--muted);font:10px Consolas,monospace;letter-spacing:1px}
body.focus aside{transform:translateX(-100%)}
body.focus main{margin-left:0}
body.presentation .hero{min-height:340px}
body.presentation .metric-value{font-size:40px}
body[data-motion="off"] *,body[data-motion="off"] *:before,body[data-motion="off"] *:after{animation:none!important;transition:none!important;scroll-behavior:auto!important}
body[data-motion="subtle"] .gradient,body[data-motion="subtle"] .node-line{animation:none}
@media(max-width:1250px){
    .grid{grid-template-columns:repeat(2,1fr)}
    .donut-wrap,.gauge-wrap{flex-direction:column}
    .legend{width:100%}
    .library-grid{grid-template-columns:repeat(2,1fr)}
}
@media(max-width:1000px){.bento,.two{grid-template-columns:1fr}}
@media(max-width:800px){
    aside{position:static;width:100%}
    main{margin:0;padding:16px}
    body.focus aside{display:none}
    .hero-copy{max-width:100%}
    .artwork{width:65%;opacity:.22}
    .hero{padding:25px}
}
@media(max-width:450px){
    .grid,.library-grid{grid-template-columns:1fr}
    .choice span{font-size:8px}
    .wizard-step{padding:10px;font-size:11px}
}
@media(prefers-reduced-motion:reduce){
    *,*:before,*:after{animation:none!important;transition:none!important;scroll-behavior:auto!important}
}

/* Sovereign visual system */
body{font-family: "Bahnschrift", "Segoe UI Variable", system-ui,sans-serif;isolation:isolate}
:root{--bg:#080b14;--side:#0b101c;--panel:#101827;--panel2:#17233a;--line:#34445e;--accent:#b9a8ff;--cyan:#62e6ef}
#ambient{background:radial-gradient(ellipse at 85% 10%,var(--glow),transparent 55%),radial-gradient(ellipse at 15% 90%,#1c49602c,transparent 55%);animation:ambientShift 15s ease-in-out infinite alternate}
@keyframes ambientShift{to{transform:scale(1.12) translate(-2%,2%)}}
aside{background:linear-gradient(165deg,var(--side),var(--bg));width:258px;padding:26px 16px;transition:width .3s,transform .3s;box-shadow:10px 0 40px #0003}
main{margin-left:258px;padding:22px 32px}.brand-name{letter-spacing:7px}.brand{margin-bottom:30px}.nav-btn{min-height:52px;font-size:13px}.nav-btn.active{background:linear-gradient(100deg,var(--glow),var(--panel));border-color:var(--accent)}
.nav-btn .icon{color:var(--accent)}.nav-btn:hover .icon{transform:scale(1.15)}.nav-btn .icon{transition:transform .25s}
.hero{min-height:310px;border-radius:22px;background:radial-gradient(ellipse at 78% 50%,var(--glow),transparent 55%),linear-gradient(115deg,var(--panel),var(--panel2));box-shadow:0 18px 60px #0004;isolation:isolate}
.hero:after{content:"";position:absolute;inset:0;pointer-events:none;background:linear-gradient(115deg,transparent 35%,#ffffff09 48%,transparent 60%);transform:translateX(-100%);animation:reflection 12s infinite}
@keyframes reflection{45%,100%{transform:translateX(100%)}}
h1{font-family:"Segoe UI Variable Display","Segoe UI",sans-serif;font-weight:750;letter-spacing:-2.8px}h2{font-size:20px;font-weight:650;letter-spacing:-.6px}.eyebrow{letter-spacing:3.5px}.hero-copy{max-width:58%}.hero p{font-size:14px}.artwork{width:45%}
.panel,.metric{background:linear-gradient(150deg,var(--panel2),var(--panel) 65%);box-shadow:inset 0 1px #ffffff0b,0 10px 28px #0003;border-radius:18px;min-width:0}.panel{transition:border-color .25s}.panel:hover{border-color:color-mix(in srgb,var(--accent) 45%,var(--line))}.metric-value{font-family:"Bahnschrift",system-ui,sans-serif;font-variant-numeric:tabular-nums}.metric-icon{border:1px solid color-mix(in srgb,var(--color) 30%,transparent)}
.btn.primary{background:linear-gradient(115deg,var(--primary),color-mix(in srgb,var(--primary) 65%,var(--panel)));box-shadow:0 4px 18px var(--glow)}
#constellation{position:relative;overflow:hidden;height:285px;border-radius:12px;background:radial-gradient(ellipse,var(--glow),transparent 70%)}
#constellation .empty{height:100%;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:12px;gap:8px}
#constellation .empty .icon{width:38px;height:38px;margin:0}.radar-empty{width:100px;height:100px;position:relative;display:grid;place-items:center;border:1px solid var(--line);border-radius:50%;background:repeating-radial-gradient(circle,transparent 0 15px,var(--line) 16px 17px)}.radar-empty:before{content:"";position:absolute;inset:0;border-radius:50%;background:conic-gradient(from 0deg,transparent 75%,var(--glow));animation:radarSpin 5s linear infinite}.radar-empty .icon{z-index:1}@keyframes radarSpin{to{transform:rotate(360deg)}}
.empty strong{color:var(--text);font-size:15px}.empty .btn{margin-top:6px}.donut{box-shadow:0 0 30px var(--glow);border:1px solid var(--line)}.cell{box-shadow:inset 0 1px #ffffff55}.track{height:8px}.page>.panel,.page>.two,.page>.bento,.page>.grid{animation:enter .45s both}.page>:nth-child(2){animation-delay:.06s}.page>:nth-child(3){animation-delay:.12s}
body.compact aside{width:78px;padding:24px 10px}body.compact main{margin-left:78px}body.compact .brand>div:last-child,body.compact .nav-caption,body.compact .nav-btn span,body.compact .nav-btn small,body.compact .sandbox,body.compact .side-bottom{display:none}body.compact .nav-btn{justify-content:center;padding:12px}body.compact .brand{justify-content:center}body.focus main{margin-left:0}
.welcome{display:flex;justify-content:space-between;align-items:center;gap:18px;margin-top:18px;padding:18px 22px;border:1px solid var(--line);border-radius:15px;background:var(--panel)}.welcome p{margin:4px 0 0;font-size:12px}.welcome .actions{margin:0}.theme-strip{display:flex;gap:8px;margin:12px 0}.theme-strip button{width:25px;height:25px;border-radius:50%;border:2px solid var(--line)}.theme-strip button.selected{border-color:white}
@media(max-width:800px){aside,body.compact aside{position:static;width:100%}main,body.compact main{margin:0;padding:16px}body.compact aside{display:none}.hero-copy{max-width:100%}.artwork{width:65%;opacity:.2}.welcome{flex-wrap:wrap}.tools{flex-wrap:wrap}}
 .dateclock{display:flex;flex-direction:column;align-items:flex-end;gap:4px;white-space:nowrap}.dateclock #liveDate{font:10px Consolas,monospace;color:var(--muted)} .brand .edition{font:10px/1.45 "Segoe UI",sans-serif;letter-spacing:.15px;color:var(--accent)} .brand svg{width:52px;flex-shrink:0} .brand{gap:10px} .brand-name{letter-spacing:4px} body.compact .brand .edition{display:none}
.sentinel{padding:13px;border:1px solid var(--line);border-radius:14px;background:linear-gradient(145deg,var(--panel2),var(--panel));margin-bottom:15px}.sentinel-head{font:10px Consolas,monospace;letter-spacing:1px;color:var(--accent);display:flex;justify-content:space-between;gap:4px}.sentinel-head span{color:var(--green);font-size:9px}.sentinel-wave svg{width:100%;height:45px}.sentinel-pulse{stroke-dasharray:220;animation:sentinelSweep 3s linear infinite;filter:drop-shadow(0 0 4px var(--cyan))}@keyframes sentinelSweep{0%{stroke-dashoffset:220;opacity:.4}70%,100%{stroke-dashoffset:0;opacity:1}}.sentinel-row{display:flex;justify-content:space-between;gap:6px;font-size:11px;color:var(--muted);padding:7px 0;border-bottom:1px solid var(--line)}.sentinel-row strong{color:var(--cyan)}#sentinelCritical{color:var(--red)}#sentinelCoverage{color:var(--green)}
</style>
</head>
<body data-theme="signature" data-motion="full">

<div id="ambient"></div>
<div id="progress"></div>
<div id="boot">
    <div class="boot-inner">
        <div id="bootLogo"></div>
        <div class="boot-title">AEGIS</div>
        <div class="eyebrow">SOVEREIGN INTELLIGENCE / 08</div>
        <div class="boot-track"><i></i></div>
        <small>Initializing your private workspace</small>
    </div>
</div>

<aside>
    <div class="brand">
        <div id="brandLogo"></div>
        <div>
            <div class="brand-name">AEGIS</div>
            <div class="edition">Advanced Exposure Governance<br>&amp; Intelligence System</div>
        </div>
    </div>
    <div class="nav-caption">INTELLIGENCE WORKSPACE</div>
    <nav id="navigation"></nav>
    <div class="sandbox">
        <div id="sandboxIcon" style="color:var(--accent)"></div>
        <h3 style="margin:12px 0 8px">Simulation Chamber</h3>
        <p>Fictional university risks. Real assessment methodology.</p>
        <button id="loadDemo" class="btn primary full" onclick="demo()">Launch sandbox</button>
        <button id="clearDemo" class="btn danger full hide" onclick="clearDemo()">Clear sandbox</button>
    </div>
    <div class="side-bottom"><div class="sentinel"><div class="sentinel-head">SENTINEL MONITOR <span>LOCAL</span></div><div class="sentinel-wave"><svg viewBox="0 0 200 45"><path d="M0 23H200" stroke="var(--line)" stroke-dasharray="3 4"/><path class="sentinel-pulse" d="M0 23H32L40 16L48 30L56 23H75L85 4L96 41L108 23H145L153 14L163 30L172 23H200" fill="none" stroke="var(--cyan)" stroke-width="1.6"/></svg></div><div class="sentinel-row">Active exposures <strong id="sentinelOpen">—</strong></div><div class="sentinel-row">Critical risks <strong id="sentinelCritical">—</strong></div><div class="sentinel-row">Treatment coverage <strong id="sentinelCoverage">—</strong></div><div class="help">Decorative pulse · Recorded risk data</div></div>
        <div class="online"><span class="dot"></span> Local workspace</div>
        <p class="help">Private intelligence environment<br>AEGIS Sovereign Edition</p>
    </div>
</aside>

<main>
    <div class="topbar">
        <div class="tools">
            <button class="btn icon-btn" title="Collapse sidebar" aria-label="Collapse sidebar" onclick="document.body.classList.toggle('compact')">☰</button><button id="back" class="btn icon-btn" title="Previous workspace" aria-label="Previous workspace" onclick="backPage()"></button>
            <button id="forward" class="btn icon-btn" title="Next workspace" aria-label="Next workspace" onclick="forwardPage()"></button>
            <span class="breadcrumb">AEGIS / <span id="crumb"></span></span>
        </div>
        <div class="tools">
            <div class="dateclock"><span id="liveDate"></span><span class="clock" id="clock"></span></div>
            <button id="searchButton" class="btn" onclick="openCommand()">Search · Ctrl K</button>
            <button id="focusButton" class="btn icon-btn" title="Toggle sidebar" aria-label="Toggle sidebar" onclick="toggleFocus()"></button>
            <button id="presentButton" class="btn icon-btn" title="Presentation mode" aria-label="Presentation mode" onclick="presentation()"></button>
            <button id="settingsButton" class="btn icon-btn" title="Settings" aria-label="Settings" onclick="openSettings()"></button>
        </div>
    </div>

    <div class="hero" id="hero">
        <div class="hero-copy">
            <div class="eyebrow" id="eyebrow"></div>
            <h1 id="heading"></h1>
            <p id="subtitle"></p>
            <span class="tag"><span class="dot"></span><span id="mode">PRIVATE WORKSPACE</span></span>
        </div>
        <div class="artwork">
            <canvas id="globe"></canvas>
            <div class="art-label">AEGIS / CONCEPTUAL SECURITY CORE</div>
        </div>
    </div>

    <div id="demoNotice" class="notice hide">SANDBOX ACTIVE — Fictional demonstration records are included.</div>

    <section id="overview" class="page">
        <div id="welcome" class="welcome hide"><div><h2>Your command deck is ready.</h2><p>Your workspace is empty. Create an assessment using Threat Architect, or explore the Simulation Chamber in the sidebar.</p></div></div><div class="grid" id="metrics"></div>
        <div class="bento">
            <div class="panel">
                <div class="panel-head">
                    <div><h2>Nexus / Exposure Network</h2><p>Explore recorded risks through connected nodes.</p></div>
                    <span class="tag">INTERACTIVE</span>
                </div>
                <div id="constellation"></div>
                <p class="help">Node size = risk score. Colour = severity. Up to 12 priority risks.</p>
            </div>
            <div class="panel">
                <h2>Prism / Threat Distribution</h2>
                <p>Distribution of active exposures</p>
                <div class="donut-wrap">
                    <div id="donut" class="donut">
                        <div class="donut-hole"><strong id="donutCount">0</strong><small>Active risks</small></div>
                    </div>
                    <div class="legend" id="legend"></div>
                </div>
            </div>
        </div>
        <div class="two">
            <div class="panel">
                <h2>The Risk Grid</h2>
                <p>Likelihood × business impact</p>
                <div class="matrix" id="matrix"></div>
                <p class="help">Select a cell to inspect risks. Vertical: likelihood. Horizontal: impact.</p>
            </div>
            <div class="panel">
                <h2>Sentinel Index</h2>
                <p>Illustrative risk-based posture index</p>
                <div class="gauge-wrap">
                    <svg class="gauge" viewBox="0 0 200 135">
                        <path d="M20 110A80 80 0 0 1 180 110" fill="none" stroke="var(--line)" stroke-width="13" stroke-linecap="round"/>
                        <path id="gaugeProgress" d="M20 110A80 80 0 0 1 180 110" fill="none" stroke="var(--accent)" stroke-width="13" stroke-linecap="round" stroke-dasharray="0 252"/>
                        <text id="gaugeValue" x="100" y="91" font-size="38" text-anchor="middle">—</text>
                        <text x="100" y="112" font-size="10" text-anchor="middle">READINESS INDEX</text>
                    </svg>
                    <div id="readinessInfo" style="flex:1"></div>
                </div>
                <p class="help">100 × (1 − average active risk score / 25). Not a verified security rating.</p>
            </div>
        </div>
        <div class="two">
            <div class="panel"><h2>Strategic Intelligence</h2><p>Observations derived from your records</p><div id="intelligence"></div></div>
            <div class="panel"><h2>Redline / Priority Threats</h2><p>High and critical active risks</p><div id="watchlist"></div></div>
        </div>
        <div class="panel">
            <h2>The Cost of Compromise</h2>
            <p>Estimated annual loss by asset</p>
            <div id="exposure"></div>
            <p class="help">Summed estimates may include overlapping losses.</p>
        </div>
    </section>

    <section id="assessment" class="page hide">
        <div id="editNotice" class="notice hide">Editing an existing assessment.</div>
        <div class="wizard-progress">
            <div id="indicator1" class="wizard-step">01 / Identify</div>
            <div id="indicator2" class="wizard-step">02 / Quantify</div>
            <div id="indicator3" class="wizard-step">03 / Interpret</div>
        </div>
        <form id="assessmentForm" novalidate>
            <div id="step1" class="panel">
                <h2>What are we protecting?</h2>
                <p>Identify the asset and the weakness that exposes it.</p>
                <div class="two">
                    <div>
                        <label for="asset">Asset name</label>
                        <input id="asset" name="asset" maxlength="300" placeholder="Enter asset name" required>
                        <label for="threat">Threat</label>
                        <input id="threat" name="threat" list="threatOptions" maxlength="300" placeholder="Choose or enter a threat" required>
                        <datalist id="threatOptions"></datalist>
                    </div>
                    <div>
                        <label for="vulnerability">Vulnerability</label>
                        <input id="vulnerability" name="vulnerability" maxlength="300" placeholder="Describe the weakness" required>
                        <label for="av">Asset valuation (INR)</label>
                        <input id="av" name="av" type="number" min="0" max="1000000000000000" step="any" placeholder="Enter asset value" required>
                    </div>
                </div>
                <div class="actions">
                    <button type="button" class="btn" onclick="resetForm()">Clear</button>
                    <div class="spacer"></div>
                    <button type="button" class="btn primary" onclick="nextStep()">Continue →</button>
                </div>
            </div>
            <div id="step2" class="panel hide">
                <h2>Make uncertainty measurable.</h2>
                <div class="two">
                    <div>
                        <label>Likelihood</label>
                        <div class="choice-grid" id="likelihoodChoices"></div>
                        <input type="hidden" id="likelihood" name="likelihood">
                        <label>Business impact</label>
                        <div class="choice-grid" id="impactChoices"></div>
                        <input type="hidden" id="impact" name="impact">
                    </div>
                    <div>
                        <label for="ef">Exposure factor (%)</label>
                        <input id="ef" name="ef" type="number" min="0" max="100" step="any" placeholder="0 to 100" required>
                        <p class="help">Percentage of asset value lost per incident.</p>
                        <label for="aro">Annual rate of occurrence</label>
                        <input id="aro" name="aro" type="number" min="0" max="10000" step="any" placeholder="Expected incidents per year" required>
                    </div>
                </div>
                <div class="grid" id="preview"></div>
                <div class="actions">
                    <button type="button" class="btn" onclick="showStep(1)">← Back</button>
                    <div class="spacer"></div>
                    <button type="button" class="btn primary" onclick="nextStep()">Reveal intelligence →</button>
                </div>
            </div>
            <div id="step3" class="hide">
                <div id="analysisReveal" class="panel hide" style="text-align:center">
                    <h2>Interpreting your exposure</h2>
                    <p>Calculating risk and financial estimates...</p>
                    <div class="track"><div class="fill" style="--width:100%"></div></div>
                </div>
                <div id="analysisResults">
                    <div class="grid" id="finalPreview"></div>
                    <div class="two">
                        <div class="panel"><h2>Recommended defence</h2><div id="recommendations"></div></div>
                        <div class="panel"><h2>Behind the numbers</h2><div id="formulaDetails"></div></div>
                    </div>
                    <div class="actions">
                        <button type="button" class="btn" onclick="showStep(2)">← Refine assessment</button>
                        <button type="button" class="btn" onclick="resetForm()">Clear</button>
                        <div class="spacer"></div>
                        <button id="saveButton" class="btn primary" type="submit">Register assessment</button>
                    </div>
                </div>
            </div>
        </form>
    </section>

    <section id="register" class="page hide">
        <div class="panel" style="margin-top:20px">
            <div class="panel-head">
                <div><h2>Organizational risk vault</h2><p>Every exposure. One source of clarity.</p></div>
                <div class="tools">
                    <button class="btn" onclick="exportCSV()">Export CSV</button>
                    <button class="btn primary" onclick="printReport()">Security report</button>
                </div>
            </div>
            <div class="toolbar">
                <input id="search" placeholder="Search assets, threats or vulnerabilities">
                <select id="filter"><option value="">All severities</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option></select>
                <select id="statusFilter"><option value="">All statuses</option><option>Open</option><option>Closed</option></select>
            </div>
            <div id="matrixNotice" class="notice hide">
                <span id="matrixText"></span>
                <button class="btn small" onclick="matrixFilter=null;renderRows()">Clear cell filter</button>
            </div>
            <div id="recordCount" class="help"></div>
            <div class="table-wrap">
                <table>
                    <thead><tr><th>Asset / Threat</th><th>Score</th><th>Severity</th><th>Annual loss</th><th>Treatment</th><th>Status</th><th>Actions</th></tr></thead>
                    <tbody id="rows"></tbody>
                </table>
            </div>
        </div>
    </section>

    <section id="mitigation" class="page hide">
        <div class="panel" style="margin-top:20px">
            <h2>Engineer a stronger defence.</h2>
            <p>Compare original and residual exposure.</p>
            <label for="pick">Recorded risk</label>
            <select id="pick"></select>
            <div class="insight" id="originalDetails"></div>
            <div class="two">
                <div>
                    <label for="rl">Residual likelihood</label>
                    <input id="rl" type="number" min="1" max="5" placeholder="1 to 5">
                    <label for="ri">Residual impact</label>
                    <input id="ri" type="number" min="1" max="5" placeholder="1 to 5">
                    <label for="ref">Residual exposure factor (%)</label>
                    <input id="ref" type="number" min="0" max="100" step="any" placeholder="Exposure after controls">
                </div>
                <div>
                    <label for="rar">Residual annual occurrence rate</label>
                    <input id="rar" type="number" min="0" max="10000" step="any" placeholder="Expected frequency">
                    <label for="cost">Annual control cost (INR)</label>
                    <input id="cost" type="number" min="0" max="1000000000000000" step="any" placeholder="Estimated annual cost">
                    <div class="actions">
                        <button class="btn" onclick="loadScenario()">Restore saved scenario</button>
                        <button class="btn primary" onclick="saveScenario()">Save scenario</button>
                    </div>
                </div>
            </div>
        </div>
        <div class="grid" id="mitigationResult"></div>
        <div class="panel">
            <h2>Before versus after</h2>
            <div id="comparison"></div>
            <div id="mitigationInsight"></div>
            <p class="help">Scenario estimates only. Actual control effectiveness is not verified.</p>
        </div>
    </section>

    <section id="library" class="page hide">
        <div class="panel" style="margin-top:20px">
            <h2>Security control intelligence</h2>
            <p>Explore defensive measures for common threats.</p>
            <input id="librarySearch" placeholder="Search threats or controls">
        </div>
        <div id="libraryGrid" class="library-grid"></div>
        <div class="panel" style="margin-top:20px">
            <h2>Control classification</h2>
            <div id="classification"></div>
        </div>
    </section>

    <section id="history" class="page hide">
        <div class="panel" style="margin-top:20px">
            <h2>Workspace chronology</h2>
            <p>Recent recorded assessment and management activity.</p>
            <div id="activityList"></div>
        </div>
    </section>

    <footer><span>AEGIS / SOVEREIGN INTELLIGENCE</span><span>BEYOND THE THREAT.</span></footer>
</main>

<dialog id="drawer">
    <div class="panel-head"><div><div class="eyebrow">EXPOSURE DOSSIER</div><h2 style="margin-top:10px">Risk intelligence</h2></div><button class="btn icon-btn" onclick="$('drawer').close()" aria-label="Close">×</button></div>
    <div id="drawerContent"></div>
</dialog>

<dialog id="treatmentDialog">
    <div class="panel-head"><h2>Risk treatment</h2><button class="btn icon-btn" onclick="$('treatmentDialog').close()" aria-label="Close">×</button></div>
    <form id="treatmentForm">
        <label for="strategy">Treatment strategy</label>
        <select id="strategy" required><option value="">Choose strategy</option><option>Mitigate</option><option>Accept</option><option>Avoid</option><option>Transfer</option></select>
        <div class="insight" id="strategyHelp"></div>
        <label for="plannedControls">Planned controls</label>
        <textarea id="plannedControls" maxlength="2000" placeholder="Describe security measures"></textarea>
        <label for="riskOwner">Responsible person</label>
        <input id="riskOwner" maxlength="2000" placeholder="Risk owner">
        <label for="reviewDate">Review deadline</label>
        <input id="reviewDate" type="date">
        <div class="actions"><button class="btn primary" type="submit">Save treatment</button></div>
    </form>
</dialog>

<dialog id="settings">
    <div class="panel-head"><div><div class="eyebrow">PERSONALIZATION</div><h2 style="margin-top:10px">Your environment</h2></div><button class="btn icon-btn" onclick="$('settings').close()" aria-label="Close">×</button></div>
    <h2>Visual identity</h2>
    <p>Six signature colour environments.</p>
    <div class="theme-grid" id="themeGrid"></div>
    <label for="motion">Animation intensity</label>
    <select id="motion" onchange="setMotion(this.value)"><option value="full">Immersive</option><option value="subtle">Subtle</option><option value="off">Off</option></select>
    <label for="sound">Interface sounds</label>
    <select id="sound" onchange="setSound(this.value)"><option value="off">Disabled</option><option value="on">Enabled</option></select>
    <div class="insight" style="margin-top:25px">
        <strong>Keyboard shortcuts</strong><br><br>
        Ctrl + K — Global search<br>
        Alt + Left / Right — Navigation history<br>
        1–6 — Switch workspace<br>
        F — Focus mode<br>
        P — Presentation mode<br>
        Esc — Close dialog
    </div>
</dialog>

<dialog id="commandDialog">
    <div class="panel-head"><h2>Command palette</h2><button class="btn small" onclick="$('commandDialog').close()">Esc</button></div>
    <input id="commandSearch" placeholder="Find a workspace or recorded risk">
    <div id="commandResults"></div>
    <p class="help">Press Enter to open the first matching result.</p>
</dialog>

<dialog id="confirmDialog">
    <h2 id="confirmTitle"></h2>
    <p id="confirmText"></p>
    <div class="actions">
        <button id="confirmButton" class="btn danger">Confirm</button>
        <button class="btn" onclick="$('confirmDialog').close()">Cancel</button>
    </div>
</dialog>

<script>
const $=id=>document.getElementById(id);
const TOKEN="__TOKEN__";
const reduced=matchMedia("(prefers-reduced-motion: reduce)").matches;
const colors=["#6ee7b7","#f4d17b","#ffa07a","#ff759b"];
const levels=["Low","Medium","High","Critical"];
let records=[],treatments=[],scenarios=[],activities=[];
let editingId=null,treatmentId=null,wizardStep=1,matrixFilter=null;
let currentPage="overview",navHistory=["overview"],navIndex=0;
let analysisTimer=null,confirmCallback=null;
let soundEnabled=false,audioContext=null;

const icons={
    back:'<path d="M19 12H5M12 19L5 12L12 5"/>',
    forward:'<path d="M5 12H19M12 5L19 12L12 19"/>',
    dashboard:'<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
    scan:'<path d="M4 8V4H8M16 4H20V8M20 16V20H16M8 20H4V16M3 12H21"/><circle cx="12" cy="12" r="4"/>',
    vault:'<rect x="3" y="3" width="18" height="18" rx="3"/><circle cx="12" cy="12" r="4"/><path d="M12 8V16M8 12H16"/>',
    shield:'<path d="M12 2L21 6V12Q21 18 12 22Q3 18 3 12V6Z"/><path d="M8 12L11 15L16 9"/>',
    database:'<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5V19C4 23 20 23 20 19V5M4 12C4 16 20 16 20 12"/>',
    activity:'<path d="M2 12H6L9 4L14 20L17 12H22"/>',
    alert:'<path d="M12 3L22 21H2ZM12 9V14M12 17V18"/>',
    wallet:'<rect x="3" y="5" width="18" height="15" rx="3"/><path d="M16 10H22V15H16Z"/>',
    chart:'<path d="M3 3V21H22M6 16L11 10L15 14L21 5"/>',
    sparkle:'<path d="M12 2L15 9L22 12L15 15L12 22L9 15L2 12L9 9Z"/>',
    trash:'<path d="M3 6H21M9 6V3H15V6M6 6L7 21H17L18 6M10 10V17M14 10V17"/>',
    edit:'<path d="M4 16L16 4L20 8L8 20H4ZM13 7L17 11"/>',
    check:'<path d="M4 12L9 17L20 6"/>',
    search:'<circle cx="10" cy="10" r="6"/><path d="M15 15L21 21"/>',
    focus:'<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M9 4V20"/>',
    monitor:'<rect x="2" y="3" width="20" height="14" rx="2"/><path d="M12 17V22M7 22H17"/>',
    settings:'<circle cx="12" cy="12" r="4"/><path d="M12 2V5M12 19V22M2 12H5M19 12H22M5 5L7 7M17 17L19 19M5 19L7 17M17 7L19 5"/>',
    book:'<path d="M12 5Q7 2 3 5V20Q7 17 12 20Q17 17 21 20V5Q17 2 12 5ZM12 5V20"/>',
    history:'<circle cx="12" cy="12" r="9"/><path d="M12 6V12L16 15"/>'
};
function icon(name){
    return `<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${icons[name]||icons.shield}</svg>`;
}
function logo(id){
    return `<svg viewBox="0 0 100 110" aria-hidden="true"><defs><linearGradient id="${id}" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#ffffff"/><stop offset=".3" stop-color="var(--accent)"/><stop offset=".55" stop-color="#59658b"/><stop offset="1" stop-color="var(--cyan)"/></linearGradient></defs><path d="M50 3L94 27V77L50 107L6 77V27Z" fill="#0a1020" stroke="url(#${id})" stroke-width="2"/><path d="M50 10L86 31V73L50 98L14 73V31Z" fill="none" stroke="var(--cyan)" stroke-opacity=".45"/><path d="M50 17L82 83L63 74L50 44L37 74L18 83Z" fill="url(#${id})"/><path d="M50 17V44L37 74L18 83Z" fill="#fff" opacity=".42"/><path d="M35 79L50 61L65 79L50 91Z" fill="var(--cyan)"/><path d="M50 61V91L35 79Z" fill="#fff" opacity=".55"/><path d="M6 39V27L19 20M81 20L94 27V39M6 65V77L19 86M81 86L94 77V65" stroke="var(--accent)" stroke-width="3" fill="none"/></svg>`;
}
$("brandLogo").innerHTML=logo("brandMetal");
$("bootLogo").innerHTML=logo("bootMetal");

const esc=v=>String(v).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const money=n=>new Intl.NumberFormat("en-IN",{style:"currency",currency:"INR",maximumFractionDigits:2}).format(n);
const score=r=>r.likelihood*r.impact;
const sle=r=>r.av*r.ef/100;
const ale=r=>sle(r)*r.aro;
const sev=n=>n>=20?3:n>=12?2:n>=6?1:0;
const getRisk=id=>records.find(r=>r.id===Number(id));
const getPlan=id=>treatments.find(t=>t.risk_id===Number(id));
const activeRisks=()=>records.filter(r=>r.status==="Open");
const moving=()=>!reduced&&document.body.dataset.motion!=="off";

function metric(label,value,color,symbol,detail=""){
    return `<div class="metric" style="--color:${color}"><div class="metric-top"><span class="metric-label">${esc(label)}</span><span class="metric-icon">${icon(symbol)}</span></div><div class="metric-value">${esc(value)}</div><div class="metric-detail">${esc(detail)}</div></div>`;
}
function pill(n){
    return `<span class="pill" style="color:${colors[n]};background:${colors[n]}18;border:1px solid ${colors[n]}40">${levels[n]}</span>`;
}
function empty(t){
    return `<div class="empty">${icon("shield")}<div>${esc(t)}</div></div>`;
}
function insight(title,text){
    return `<div class="insight"><strong>${esc(title)}</strong><br>${esc(text)}</div>`;
}
function bar(label,value,max,color=""){
    return `<div class="bar-row"><div class="bar-label"><span>${esc(label)}</span><strong>${money(value)}</strong></div><div class="track"><div class="fill" style="--width:${value/max*100}%;${color?"background:"+color:""}"></div></div></div>`;
}
function toast(message,error=false){
    document.querySelectorAll(".toast").forEach(e=>e.remove());
    let t=document.createElement("div");
    t.className="toast"+(error?" error":"");
    t.setAttribute("role","status");
    t.innerHTML=icon(error?"alert":"check");
    let s=document.createElement("span");
    s.textContent=message;t.append(s);
    let dialogs=document.querySelectorAll("dialog[open]");
    (dialogs.length?dialogs[dialogs.length-1]:document.body).append(t);
    setTimeout(()=>t.remove(),3500);
    if(!error)playSound();
}
function animateNumber(el,end){
    if(!moving()){el.textContent=end;return}
    let start=performance.now();
    function frame(t){
        if(!el.isConnected)return;
        let p=Math.min((t-start)/650,1);
        el.textContent=Math.round(end*(1-Math.pow(1-p,3)));
        if(p<1)requestAnimationFrame(frame);
    }
    requestAnimationFrame(frame);
}

const pages=[
    ["overview","The Citadel","dashboard","SOVEREIGN INTELLIGENCE",'See the unseen.<br><span class="gradient">Own the outcome.</span>',"See what matters. Understand your exposure. Make security decisions with precision."],
    ["assessment","Threat Architect","scan","MANUAL RISK ASSESSMENT",'Dissect the <span class="gradient">unknown.</span>',"Transform identified weaknesses into measurable risk through a guided manual assessment."],
    ["register","The Archive","vault","EXPOSURE GOVERNANCE",'Clarity is <span class="gradient">power.</span>',"Investigate recorded threats, manage treatment decisions and maintain complete visibility."],
    ["mitigation","Countermeasure Lab","shield","STRATEGIC SECURITY",'Engineer a <span class="gradient">safer future.</span>',"Model the financial impact of stronger security controls before investing."],
    ["library","The Arsenal","book","SECURITY KNOWLEDGE",'Knowledge is <span class="gradient">your armour.</span>',"Discover the defensive measures behind stronger systems."],
    ["history","The Chronicle","history","WORKSPACE CHRONOLOGY",'Every decision <span class="gradient">leaves a trace.</span>',"Review recorded changes and security management activity."]
];

$("navigation").innerHTML=pages.map(([id,name,symbol],i)=>`<button class="nav-btn" id="nav-${id}" title="${name}" aria-label="${name}" onclick="go('${id}')">${icon(symbol)}<span>${name}</span><small>${i+1}</small></button>`).join("");
for(const [id,symbol] of [["back","back"],["forward","forward"],["focusButton","focus"],["presentButton","monitor"],["settingsButton","settings"],["sandboxIcon","sparkle"]]){
    $(id).innerHTML=icon(symbol);
}
$("searchButton").innerHTML=icon("search")+" Search · Ctrl K";

function go(id,remember=true){
    let p=pages.find(x=>x[0]===id);
    if(!p)return;
    if(remember&&id!==currentPage){
        navHistory=navHistory.slice(0,navIndex+1);
        navHistory.push(id);navIndex=navHistory.length-1;
    }
    currentPage=id;
    pages.forEach(([key])=>{
        $(key).classList.toggle("hide",key!==id);
        $("nav-"+key).classList.toggle("active",key===id);
        $("nav-"+key).setAttribute("aria-current",key===id?"page":"false");
    });
    $("crumb").textContent=p[1];
    document.body.dataset.page=id;
    $("hero").querySelector(".art-label").textContent="CONCEPT ART / "+p[1].toUpperCase();
    $("eyebrow").textContent=p[3];
    $("heading").innerHTML=p[4];
    $("subtitle").textContent=p[5];
    $("back").disabled=navIndex===0;
    $("forward").disabled=navIndex===navHistory.length-1;
    window.scrollTo({top:0,behavior:moving()?"smooth":"auto"});
    if(remember)playSound();
}
function backPage(){if(navIndex>0)go(navHistory[--navIndex],false)}
function forwardPage(){if(navIndex<navHistory.length-1)go(navHistory[++navIndex],false)}
function toggleFocus(){
    let enabled=document.body.classList.toggle("focus");
    $("focusButton").setAttribute("aria-pressed",String(enabled));
}
async function presentation(){
    if(document.body.classList.contains("presentation")){
        document.body.classList.remove("presentation","focus");
        if(document.fullscreenElement)await document.exitFullscreen();
    }else{
        go("overview");
        document.body.classList.add("presentation","focus");
        try{await document.documentElement.requestFullscreen()}catch(e){}
    }
}
document.addEventListener("fullscreenchange",()=>{
    if(!document.fullscreenElement)document.body.classList.remove("presentation","focus");
});
function clock(){
    const now=new Date();
    $("clock").textContent=now.toLocaleTimeString("en-IN",{hour12:false});
    $("liveDate").textContent=now.toLocaleDateString("en-IN",{weekday:"short",day:"2-digit",month:"short",year:"numeric"});
}
clock();setInterval(clock,1000);
window.addEventListener("scroll",()=>{
    let max=document.documentElement.scrollHeight-innerHeight;
    $("progress").style.width=(max>0?scrollY/max*100:0)+"%";
});
document.addEventListener("pointermove",e=>{
    let card=e.target.closest(".metric");
    if(card){
        let r=card.getBoundingClientRect();
        card.style.setProperty("--mx",e.clientX-r.left+"px");
        card.style.setProperty("--my",e.clientY-r.top+"px");
    }
});

const themes=[
    ["signature","Sovereign","#c4b5fd","#67e8f9"],
    ["aurora","Aurora","#34d399","#bef264"],
    ["ember","Ember","#f0abfc","#fb923c"],
    ["ocean","Ocean","#2563eb","#67e8f9"],
    ["champagne","Champagne","#ead6aa","#8c6c38"],
    ["mono","Monochrome","#eeeeee","#444444"]
];
function store(k,v){try{localStorage.setItem(k,v)}catch(e){}}
function recall(k,v){try{return localStorage.getItem(k)||v}catch(e){return v}}
$("themeGrid").innerHTML=themes.map(([id,name,a,b])=>`<button class="theme-option" data-palette="${id}" onclick="setTheme('${id}')"><div class="swatch" style="background:linear-gradient(135deg,${a},${b})"></div>${name}</button>`).join("");
function setTheme(t){
    if(!themes.some(x=>x[0]===t))t="signature";
    document.body.dataset.theme=t;
    document.querySelectorAll("[data-palette]").forEach(b=>b.classList.toggle("selected",b.dataset.palette===t));
    store("aegisTheme",t);
}
function setMotion(v){
    if(!["full","subtle","off"].includes(v))v="full";
    document.body.dataset.motion=v;$("motion").value=v;store("aegisMotion",v);
}
function setSound(v){
    soundEnabled=v==="on";$("sound").value=soundEnabled?"on":"off";
    store("aegisSound",$("sound").value);
}
function playSound(){
    if(!soundEnabled)return;
    try{
        audioContext=audioContext||new(window.AudioContext||window.webkitAudioContext)();
        audioContext.resume();
        let o=audioContext.createOscillator(),g=audioContext.createGain(),t=audioContext.currentTime;
        o.frequency.setValueAtTime(520,t);
        o.frequency.exponentialRampToValueAtTime(760,t+.08);
        g.gain.setValueAtTime(.025,t);
        g.gain.exponentialRampToValueAtTime(.001,t+.13);
        o.connect(g);g.connect(audioContext.destination);o.start();o.stop(t+.14);
    }catch(e){}
}
setTheme(recall("aegisTheme","signature"));
setMotion(recall("aegisMotion","full"));
setSound(recall("aegisSound","off"));
function openSettings(){$("settings").showModal()}

async function post(action,data={}){
    let response=await fetch("/api/"+action,{
        method:"POST",
        headers:{"Content-Type":"application/json","X-Aegis-Token":TOKEN},
        body:JSON.stringify(data)
    });
    let result=await response.json();
    if(!response.ok)throw Error(result.error||"Request failed.");
    await load();
}
async function perform(action,data,message){
    try{await post(action,data);toast(message);return true}
    catch(e){toast(e.message,true);return false}
}
function confirmAction(title,text,callback){
    $("confirmTitle").textContent=title;
    $("confirmText").textContent=text;
    confirmCallback=callback;
    $("confirmDialog").showModal();
}
$("confirmButton").onclick=async()=>{
    let fn=confirmCallback;confirmCallback=null;
    $("confirmDialog").close();if(fn)await fn();
};
async function demo(){
    if(await perform("demo",{},"Sandbox initialized."))go("overview");
}
function clearDemo(){
    confirmAction("Clear sandbox?","Only fictional records and their linked plans will be removed.",async()=>{
        if(await perform("clear-demo",{},"Sandbox cleared. Personal records preserved.")){
            if(editingId&&!getRisk(editingId))resetForm();
        }
    });
}

const controls={
    "Unauthorized Access":["Multi-factor authentication","Role-based access control","Periodic access reviews"],
    "Ransomware":["Offline immutable backups","Endpoint protection","Network segmentation"],
    "Phishing":["Email filtering","Security awareness training","Multi-factor authentication"],
    "Malware":["Endpoint protection","Patch management","Application allowlisting"],
    "DDoS":["Traffic rate limiting","Network monitoring","DDoS protection"],
    "Data Leakage":["Data encryption","Data loss prevention","Least privilege"],
    "SQL Injection":["Parameterized queries","Input validation","Secure code review"],
    "Physical Theft":["Physical access controls","CCTV monitoring","Disk encryption"],
    "Network Interception":["TLS encryption","Secure wireless protocols","Virtual private networks"],
    "Hardware Failure":["Redundant systems","Regular maintenance","Tested backups"],
    "Insider Threat":["Separation of duties","Activity monitoring","Periodic access reviews"],
    "Social Engineering":["Identity verification","Awareness training","Incident reporting"],
    "Supply Chain Attack":["Vendor security assessments","Software integrity verification","Dependency monitoring"],
    "Natural Disaster":["Offsite backups","Disaster recovery planning","Business continuity planning"]
};
function recommend(t){
    let k=Object.keys(controls).find(k=>k.toLowerCase()===t.trim().toLowerCase());
    return k?controls[k]:["Perform a detailed assessment","Review existing security controls","Apply least privilege and monitor activity"];
}
$("threatOptions").innerHTML=Object.keys(controls).map(t=>`<option value="${esc(t)}">`).join("");
function renderLibrary(){
    let q=$("librarySearch").value.toLowerCase();
    $("libraryGrid").innerHTML=Object.entries(controls).filter(([n,a])=>(n+" "+a.join(" ")).toLowerCase().includes(q)).map(([n,a])=>`<div class="control-card"><span style="color:var(--accent)">${icon("shield")}</span><h3>${esc(n)}</h3>${a.map(c=>`<p>✓ ${esc(c)}</p>`).join("")}</div>`).join("")||empty("No matching controls.");
}
$("librarySearch").oninput=renderLibrary;
renderLibrary();
$("classification").innerHTML=[
    ["Administrative","Policies, procedures and training"],
    ["Technical","Encryption, authentication and firewalls"],
    ["Physical","Locks, guards and surveillance"],
    ["Preventive","Reduce the chance of incidents"],
    ["Detective","Identify suspicious activity"],
    ["Corrective","Address discovered problems"],
    ["Recovery","Restore systems and data"],
    ["Deterrent","Discourage unwanted behaviour"],
    ["Compensating","Alternative safeguards"]
].map(([a,b])=>insight(a,b)).join("");

async function load(){
    let response=await fetch("/api/workspace");
    if(!response.ok)throw Error("Unable to load workspace.");
    let data=await response.json();
    records=data.risks;treatments=data.treatments;
    scenarios=data.scenarios;activities=data.activity;
    let active=activeRisks(),hasDemo=records.some(r=>r.demo);
    $("sentinelOpen").textContent=active.length;
    $("sentinelCritical").textContent=active.filter(r=>score(r)>=20).length;
    $("sentinelCoverage").textContent=active.length?Math.round(100*active.filter(r=>getPlan(r.id)).length/active.length)+"%":"—";
    $("welcome").classList.toggle("hide",records.length>0);
    $("demoNotice").classList.toggle("hide",!hasDemo);
    $("loadDemo").classList.toggle("hide",hasDemo);
    $("clearDemo").classList.toggle("hide",!hasDemo);
    $("mode").textContent=hasDemo?"SANDBOX ACTIVE":"PRIVATE WORKSPACE";
    let counts=levels.map((_,i)=>active.filter(r=>sev(score(r))===i).length);
    let assets=new Set(records.map(r=>r.asset)).size;
    let total=active.reduce((s,r)=>s+ale(r),0);
    $("metrics").innerHTML=
        metric("Digital assets",assets,"var(--accent)","database","Unique assessed assets")+
        metric("Active exposures",active.length,"var(--cyan)","activity","Open risk assessments")+
        metric("Critical risks",counts[3],"#ff759b","alert","Highest-priority exposures")+
        metric("Annual exposure",money(total),"#6ee7b7","wallet","Estimated financial loss");
    let counters=$("metrics").querySelectorAll(".metric-value");
    [assets,active.length,counts[3]].forEach((v,i)=>animateNumber(counters[i],v));
    let angle=0;
    let segments=counts.map((n,i)=>{
        let start=angle;angle+=active.length?n/active.length*360:0;
        return `${colors[i]} ${start}deg ${angle}deg`;
    });
    $("donut").style.background=active.length?`conic-gradient(${segments.join(",")})`:"var(--line)";
    $("donutCount").textContent=active.length;
    $("legend").innerHTML=levels.map((n,i)=>`<div class="legend-row"><span class="legend-dot" style="background:${colors[i]}"></span>${n}<strong class="push">${counts[i]}</strong></div>`).join("");
    let matrix="";
    for(let l=5;l>=1;l--){
        matrix+=`<div class="axis">${l}</div>`;
        for(let i=1;i<=5;i++){
            let n=active.filter(r=>r.likelihood===l&&r.impact===i).length;
            matrix+=`<button class="cell" style="background:${colors[sev(l*i)]}" title="Likelihood ${l}, impact ${i}" onclick="filterMatrix(${l},${i})">${l*i}<small>${n?n+" risk(s)":""}</small></button>`;
        }
    }
    matrix+="<div></div>";
    for(let i=1;i<=5;i++)matrix+=`<div class="axis">${i}</div>`;
    $("matrix").innerHTML=matrix;
    let readiness=active.length?Math.round(100*(1-active.reduce((s,r)=>s+score(r),0)/active.length/25)):null;
    $("gaugeProgress").setAttribute("stroke-dasharray",`${(readiness||0)/100*251.33} 252`);
    $("gaugeValue").textContent=readiness===null?"—":readiness;
    $("readinessInfo").innerHTML=insight("Assessments",records.length+" recorded")+insight("Treatment plans",treatments.length+" saved")+insight("Defence scenarios",scenarios.length+" saved");
    let priority=active.filter(r=>score(r)>=12).sort((a,b)=>score(b)-score(a)||ale(b)-ale(a)).slice(0,5);
    $("watchlist").innerHTML=priority.map(r=>`<div class="legend-row"><button class="text-button" onclick="openDrawer(${r.id})">${esc(r.asset)}<br><small>${esc(r.threat)}</small></button><span class="push">${pill(sev(score(r)))}</span></div>`).join("")||empty("No high or critical active risks.");
    let totals=new Map();
    active.forEach(r=>totals.set(r.asset,(totals.get(r.asset)||0)+ale(r)));
    let grouped=[...totals.entries()].sort((a,b)=>b[1]-a[1]).slice(0,8);
    let max=Math.max(1,...grouped.map(r=>r[1]));
    $("exposure").innerHTML=grouped.map(([n,v])=>bar(n,v,max)).join("")||empty("No active financial exposures.");
    if(active.length){
        let top=[...active].sort((a,b)=>ale(b)-ale(a))[0];
        $("intelligence").innerHTML=
            insight("Financial concentration",top.asset+" has the largest individual estimated annual loss: "+money(ale(top)))+
            insight("Priority exposure",Math.round(counts[3]/active.length*100)+"% of active risks are critical.")+
            insight("Treatment coverage",active.filter(r=>!getPlan(r.id)).length+" active risks have no recorded treatment plan.");
    }else $("intelligence").innerHTML=empty("Register an assessment to generate insights.");
    renderConstellation(active);
    let previous=$("pick").value;
    $("pick").innerHTML='<option value="">Choose an assessment</option>'+records.map(r=>`<option value="${r.id}">${esc(r.asset)} — ${esc(r.threat)}</option>`).join("");
    if(getRisk(previous))$("pick").value=previous;
    else clearScenarioFields();
    $("activityList").innerHTML=activities.map(a=>`<div class="legend-row"><span style="color:var(--accent)">${icon("history")}</span><div><strong>${esc(a.action)}</strong> ${a.demo?'<span class="demo-label">DEMO</span>':""}<br><small>${esc(a.created)}</small></div></div>`).join("")||empty("No activity recorded yet.");
    renderRows();calculateMitigation();
}

function renderConstellation(active){
    if(!active.length){
        $("constellation").innerHTML=`<div class="empty"><div class="radar-empty">${icon("scan")}</div><strong>No active signals</strong><span>Recorded open risks will appear here.</span></div>`;
        return;
    }
    let nodes=[...active].sort((a,b)=>score(b)-score(a)).slice(0,12);
    let lines="",shapes="";
    nodes.forEach((r,i)=>{
        let a=i/nodes.length*Math.PI*2;
        let radius=i%2?100:122;
        let x=260+Math.cos(a)*radius*1.45,y=150+Math.sin(a)*radius;
        let c=colors[sev(score(r))],s=8+score(r)*.3;
        lines+=`<line class="node-line" x1="260" y1="150" x2="${x}" y2="${y}" stroke="${c}" opacity=".5"/>`;
        shapes+=`<g class="node" role="button" tabindex="0" aria-label="${esc(r.asset)}" onclick="openDrawer(${r.id})" onkeydown="if(event.key==='Enter'||event.key===' '){event.preventDefault();openDrawer(${r.id})}"><title>${esc(r.asset)} — ${levels[sev(score(r))]}</title><circle cx="${x}" cy="${y}" r="${s+8}" fill="${c}" opacity=".12"/><circle cx="${x}" cy="${y}" r="${s}" fill="${c}"/><text x="${x}" y="${y+4}" text-anchor="middle" fill="#111827" font-size="10" font-weight="700">${score(r)}</text></g>`;
    });
    $("constellation").innerHTML=`<svg viewBox="0 0 520 300"><ellipse cx="260" cy="150" rx="185" ry="128" fill="none" stroke="var(--line)"/><ellipse cx="260" cy="150" rx="145" ry="100" fill="none" stroke="var(--line)" stroke-dasharray="3 8"/>${lines}<circle cx="260" cy="150" r="37" fill="var(--panel)" stroke="var(--accent)" stroke-width="2"/><path d="M242 168L260 132L278 168H268L260 148L252 168Z" fill="var(--accent)"/>${shapes}</svg>`;
}

function choices(field,names){
    $(field+"Choices").innerHTML=names.map((n,i)=>`<button type="button" class="choice" aria-pressed="false" onclick="choose('${field}',${i+1})">${i+1}<span>${n}</span></button>`).join("");
}
choices("likelihood",["Rare","Unlikely","Possible","Likely","Certain"]);
choices("impact",["Minimal","Minor","Moderate","Major","Severe"]);
function choose(field,value){
    $(field).value=value;
    [...$(field+"Choices").children].forEach((b,i)=>{
        b.classList.toggle("selected",i+1===value);
        b.setAttribute("aria-pressed",String(i+1===value));
    });
    preview();
}
function formValues(){return Object.fromEntries(new FormData($("assessmentForm")))}
function preview(){
    let r=formValues(),s=score(r);
    let q=r.likelihood!==""&&r.impact!=="";
    let single=["av","ef"].every(k=>r[k]!==""&&$(k).checkValidity());
    let annual=single&&r.aro!==""&&$("aro").checkValidity();
    let html=metric("Risk score",q?s+"/25":"—","var(--accent)","activity","Likelihood × impact")+
        metric("Severity",q?levels[sev(s)]:"—",q?colors[sev(s)]:"#94a3b8","alert")+
        metric("Single loss expectancy",single?money(sle(r)):"—","var(--cyan)","wallet","AV × EF / 100")+
        metric("Annual loss expectancy",annual?money(ale(r)):"—","#6ee7b7","chart","SLE × ARO");
    $("preview").innerHTML=html;$("finalPreview").innerHTML=html;
    $("recommendations").innerHTML=r.threat.trim()?recommend(r.threat).map(c=>`<div class="legend-row"><span style="color:var(--green)">${icon("shield")}</span>${esc(c)}</div>`).join(""):empty("Identify a threat first.");
    $("formulaDetails").innerHTML=
        insight("Risk score",q?`${r.likelihood} × ${r.impact} = ${s}`:"Complete qualitative parameters.")+
        insight("Single Loss Expectancy",single?`${money(r.av)} × ${r.ef} / 100 = ${money(sle(r))}`:"Complete AV and EF.")+
        insight("Annual Loss Expectancy",annual?`${money(sle(r))} × ${r.aro} = ${money(ale(r))}`:"Complete financial parameters.");
}
function showStep(n){
    clearTimeout(analysisTimer);wizardStep=n;
    for(let i=1;i<=3;i++){
        $("step"+i).classList.toggle("hide",i!==n);
        $("indicator"+i).classList.toggle("active",i===n);
        $("indicator"+i).classList.toggle("complete",i<n);
    }
    $("analysisReveal").classList.add("hide");
    $("analysisResults").classList.remove("hide");
    preview();
}
function checkStep(n){
    let fields=n===1?["asset","threat","vulnerability","av"]:["ef","aro"];
    for(let k of fields){
        if(!$(k).value.trim()||!$(k).checkValidity()){
            toast("Complete all required fields.",true);return false;
        }
    }
    if(n===2&&(!$("likelihood").value||!$("impact").value)){
        toast("Select likelihood and impact.",true);return false;
    }
    return true;
}
function nextStep(){
    if(wizardStep===3||!checkStep(wizardStep))return;
    if(wizardStep===1){showStep(2);return}
    showStep(3);
    if(moving()&&document.body.dataset.motion==="full"){
        $("analysisResults").classList.add("hide");
        $("analysisReveal").classList.remove("hide");
        analysisTimer=setTimeout(()=>{
            $("analysisReveal").classList.add("hide");
            $("analysisResults").classList.remove("hide");
        },700);
    }
}
function resetForm(){
    editingId=null;$("assessmentForm").reset();
    $("editNotice").classList.add("hide");
    $("saveButton").textContent="Register assessment";
    ["likelihood","impact"].forEach(k=>{
        $(k).value="";
        [...$(k+"Choices").children].forEach(b=>{
            b.classList.remove("selected");b.setAttribute("aria-pressed","false");
        });
    });
    showStep(1);
}
$("assessmentForm").oninput=preview;
$("assessmentForm").onsubmit=async e=>{
    e.preventDefault();
    if(wizardStep!==3){nextStep();return}
    if(!checkStep(1)){showStep(1);return}
    if(!checkStep(2)){showStep(2);return}
    $("saveButton").disabled=true;
    try{
        await post(editingId?"edit/"+editingId:"risks",formValues());
        toast(editingId?"Assessment updated.":"Assessment registered.");
        resetForm();matrixFilter=null;
        ["search","filter","statusFilter"].forEach(k=>$(k).value="");
        renderRows();go("register");
    }catch(e){toast(e.message,true)}
    finally{$("saveButton").disabled=false}
};

function filterMatrix(l,i){
    matrixFilter=[l,i];$("search").value="";$("filter").value="";
    $("statusFilter").value="Open";renderRows();go("register");
}
function renderRows(){
    let q=$("search").value.toLowerCase(),f=$("filter").value,s=$("statusFilter").value;
    let filtered=records.filter(r=>(r.asset+" "+r.threat+" "+r.vulnerability).toLowerCase().includes(q)&&(!f||levels[sev(score(r))]===f)&&(!s||r.status===s)&&(!matrixFilter||(r.likelihood===matrixFilter[0]&&r.impact===matrixFilter[1])));
    $("matrixNotice").classList.toggle("hide",!matrixFilter);
    if(matrixFilter)$("matrixText").textContent=`Likelihood ${matrixFilter[0]} · Impact ${matrixFilter[1]}`;
    $("recordCount").textContent=`${filtered.length} of ${records.length} assessments`;
    $("rows").innerHTML=filtered.map(r=>{
        let p=getPlan(r.id);
        return `<tr><td><button class="text-button" onclick="openDrawer(${r.id})">${esc(r.asset)}</button> ${r.demo?'<span class="demo-label">DEMO</span>':""}<br><small>${esc(r.threat)}</small></td><td>${score(r)}/25</td><td>${pill(sev(score(r)))}</td><td>${money(ale(r))}</td><td><button class="btn small" onclick="openTreatment(${r.id})">${p?esc(p.strategy):"Plan treatment"}</button></td><td><button class="btn small" onclick="toggleStatus(${r.id})">${esc(r.status)}</button></td><td><button class="btn small" title="Edit" aria-label="Edit" onclick="editRisk(${r.id})">${icon("edit")}</button> <button class="btn danger small" title="Delete" aria-label="Delete" onclick="deleteRisk(${r.id})">${icon("trash")}</button></td></tr>`;
    }).join("")||`<tr><td colspan="7">${empty("No matching assessments.")}</td></tr>`;
}
$("search").oninput=renderRows;
$("filter").onchange=renderRows;
$("statusFilter").onchange=renderRows;
function editRisk(id){
    let r=getRisk(id);if(!r)return;
    $("drawer").close();resetForm();editingId=id;
    ["asset","threat","vulnerability","av","ef","aro"].forEach(k=>$(k).value=r[k]);
    choose("likelihood",r.likelihood);choose("impact",r.impact);
    $("editNotice").classList.remove("hide");
    $("saveButton").textContent="Save changes";
    showStep(1);go("assessment");
}
async function toggleStatus(id){
    if(await perform("status/"+id,{},"Risk status updated.")){
        if($("drawer").open)openDrawer(id);
    }
}
function deleteRisk(id){
    $("drawer").close();
    confirmAction("Delete this assessment?","The risk and its linked treatment and scenario will be permanently removed.",async()=>{
        if(await perform("delete/"+id,{},"Assessment removed.")){
            if(editingId===id)resetForm();
        }
    });
}
function openDrawer(id){
    let r=getRisk(id);if(!r)return;
    let p=getPlan(id);
    let fields=[
        ["Asset",r.asset],["Threat",r.threat],["Vulnerability",r.vulnerability],
        ["Asset value",money(r.av)],["Likelihood",r.likelihood+"/5"],
        ["Impact",r.impact+"/5"],["Risk score",score(r)+"/25"],
        ["Exposure factor",r.ef+"%"],["Annual occurrence rate",r.aro],
        ["SLE",money(sle(r))],["ALE",money(ale(r))],["Status",r.status],
        ["Record type",r.demo?"Demonstration":"Personal"],
        ["Treatment",p?p.strategy:"Not planned"],
        ["Risk owner",p?p.owner||"Unassigned":"Unassigned"],
        ["Review deadline",p?p.deadline||"Not set":"Not set"]
    ];
    $("drawerContent").innerHTML=pill(sev(score(r)))+
        fields.map(([k,v])=>`<div class="detail-row"><small>${esc(k)}</small><strong>${esc(v)}</strong></div>`).join("")+
        `<h2 style="margin-top:24px">Recommended defence</h2>`+
        recommend(r.threat).map(c=>`<div class="insight">${esc(c)}</div>`).join("")+
        (p&&p.controls?insight("Planned controls",p.controls):"")+
        `<div class="actions"><button class="btn primary" onclick="editRisk(${id})">Edit assessment</button><button class="btn" onclick="openTreatment(${id})">Treatment plan</button><button class="btn" onclick="simulateRisk(${id})">Simulate defence</button><button class="btn" onclick="toggleStatus(${id})">${r.status==="Open"?"Close risk":"Reopen risk"}</button></div>`;
    if(!$("drawer").open)$("drawer").showModal();
}

const strategies={
    Mitigate:"Reduce likelihood or impact using appropriate controls.",
    Accept:"Retain the risk within organizational risk tolerance.",
    Avoid:"Eliminate the activity that creates the risk.",
    Transfer:"Share specified financial consequences through insurance or contracts."
};
function strategyHelp(){$("strategyHelp").textContent=strategies[$("strategy").value]||"Choose a treatment strategy."}
$("strategy").onchange=strategyHelp;
function openTreatment(id){
    treatmentId=id;let p=getPlan(id);
    $("drawer").close();
    $("strategy").value=p?p.strategy:"";
    $("plannedControls").value=p?p.controls:"";
    $("riskOwner").value=p?p.owner:"";
    $("reviewDate").value=p?p.deadline:"";
    strategyHelp();$("treatmentDialog").showModal();
}
$("treatmentForm").onsubmit=async e=>{
    e.preventDefault();
    try{
        await post("treatment/"+treatmentId,{
            strategy:$("strategy").value,
            controls:$("plannedControls").value,
            owner:$("riskOwner").value,
            deadline:$("reviewDate").value
        });
        $("treatmentDialog").close();toast("Treatment plan saved.");
    }catch(e){toast(e.message,true)}
};

function clearScenarioFields(){["rl","ri","ref","rar","cost"].forEach(k=>$(k).value="")}
function simulateRisk(id){
    $("drawer").close();$("pick").value=String(id);
    clearScenarioFields();calculateMitigation();go("mitigation");
}
function scenarioValues(){
    return {likelihood:$("rl").value,impact:$("ri").value,ef:$("ref").value,aro:$("rar").value,cost:$("cost").value};
}
function scenarioValid(){
    return getRisk($("pick").value)&&["rl","ri","ref","rar","cost"].every(k=>$(k).value!==""&&$(k).checkValidity());
}
function calculateMitigation(){
    let r=getRisk($("pick").value);
    $("originalDetails").textContent=r?`Original score: ${score(r)}/25 | EF: ${r.ef}% | ARO: ${r.aro} | ALE: ${money(ale(r))}`:"Select an assessment to begin.";
    if(!scenarioValid()){
        $("mitigationResult").innerHTML=metric("Original ALE",r?money(ale(r)):"—","#ff759b","wallet")+metric("Residual ALE","—","var(--cyan)","shield")+metric("Net benefit","—","#6ee7b7","chart")+metric("ROSI","—","var(--accent)","activity");
        $("comparison").innerHTML=empty("Complete the defence scenario.");
        $("mitigationInsight").innerHTML="";return;
    }
    let s=scenarioValues(),original=ale(r),residual=r.av*s.ef/100*s.aro,cost=Number(s.cost);
    let savings=original-residual,benefit=savings-cost;
    let rosi=cost?(benefit/cost*100).toFixed(1)+"%":"N/A";
    let reduction=original?(savings/original*100).toFixed(1)+"%":"N/A";
    $("mitigationResult").innerHTML=metric("Original ALE",money(original),"#ff759b","wallet")+metric("Residual ALE",money(residual),"var(--cyan)","shield")+metric("Net annual benefit",money(benefit),benefit>=0?"#6ee7b7":"#ff759b","chart")+metric("Return on security investment",rosi,"var(--accent)","activity");
    let max=Math.max(original,residual,cost,1);
    $("comparison").innerHTML=bar("Original annual loss",original,max,"#ff759b")+bar("Residual annual loss",residual,max,"#6ee7b7")+bar("Annual control cost",cost,max,"var(--accent)");
    $("mitigationInsight").innerHTML=insight("Qualitative comparison",`${score(r)}/25 → ${score(s)}/25`)+insight("Financial risk reduction",reduction)+insight("Annual loss avoided",money(savings))+insight("Financial interpretation",benefit>0?"Positive estimated net financial benefit.":benefit===0?"Estimated break-even.":"Estimated control costs exceed expected savings.");
}
["rl","ri","ref","rar","cost"].forEach(k=>$(k).oninput=calculateMitigation);
$("pick").onchange=()=>{clearScenarioFields();calculateMitigation()};
async function saveScenario(){
    if(!scenarioValid()){toast("Complete all scenario fields.",true);return}
    await perform("scenario/"+$("pick").value,scenarioValues(),"Defence scenario saved.");
}
function loadScenario(){
    let s=scenarios.find(x=>x.risk_id===Number($("pick").value));
    if(!s){toast("No saved scenario for this risk.",true);return}
    $("rl").value=s.likelihood;$("ri").value=s.impact;
    $("ref").value=s.ef;$("rar").value=s.aro;$("cost").value=s.cost;
    calculateMitigation();toast("Saved scenario restored.");
}

function openCommand(){
    document.querySelectorAll("dialog[open]").forEach(d=>d.close());
    $("commandSearch").value="";renderCommands();
    $("commandDialog").showModal();$("commandSearch").focus();
}
function renderCommands(){
    let q=$("commandSearch").value.toLowerCase().trim();
    let result=pages.filter(p=>p[1].toLowerCase().includes(q)).map(p=>`<button class="command-result" onclick="commandGo('${p[0]}')">${icon(p[2])}${p[1]}<small class="push">Workspace</small></button>`);
    result.push(...records.filter(r=>(r.asset+" "+r.threat+" "+r.vulnerability).toLowerCase().includes(q)).slice(0,12).map(r=>`<button class="command-result" onclick="commandRisk(${r.id})">${icon("shield")}<span>${esc(r.asset)}<br><small>${esc(r.threat)}</small></span><span class="push">${pill(sev(score(r)))}</span></button>`));
    $("commandResults").innerHTML=result.join("")||empty("No matching results.");
}
function commandGo(id){$("commandDialog").close();go(id)}
function commandRisk(id){$("commandDialog").close();openDrawer(id)}
$("commandSearch").oninput=renderCommands;
$("commandSearch").onkeydown=e=>{
    if(e.key==="Enter"){e.preventDefault();$("commandResults").querySelector("button")?.click()}
};
document.addEventListener("keydown",e=>{
    if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==="k"){
        e.preventDefault();openCommand();return;
    }
    if(document.querySelector("dialog[open]"))return;
    if(["INPUT","TEXTAREA","SELECT"].includes(e.target.tagName)||e.target.isContentEditable)return;
    if(e.altKey&&e.key==="ArrowLeft"){e.preventDefault();backPage();return}
    if(e.altKey&&e.key==="ArrowRight"){e.preventDefault();forwardPage();return}
    if(e.ctrlKey||e.altKey||e.metaKey)return;
    if(["1","2","3","4","5","6"].includes(e.key))go(pages[Number(e.key)-1][0]);
    if(e.key.toLowerCase()==="f")toggleFocus();
    if(e.key.toLowerCase()==="p")presentation();
});

function download(content,name,type){
    let a=document.createElement("a");
    a.href=URL.createObjectURL(new Blob([content],{type}));
    a.download=name;a.click();
    setTimeout(()=>URL.revokeObjectURL(a.href),1000);
}
function exportCSV(){
    let keys=["id","asset","threat","vulnerability","av","likelihood","impact","ef","aro","status","demo","risk_score","severity","SLE","ALE","treatment","owner","deadline"];
    let data=records.map(r=>{
        let p=getPlan(r.id);
        return {...r,risk_score:score(r),severity:levels[sev(score(r))],SLE:sle(r),ALE:ale(r),treatment:p?p.strategy:"",owner:p?p.owner:"",deadline:p?p.deadline:""};
    });
    function quote(v){
        let s=String(v);
        if(/^\s*[=+@-]/.test(s))s="'"+s;
        return '"'+s.replace(/"/g,'""')+'"';
    }
    download("\ufeff"+[keys.join(","),...data.map(r=>keys.map(k=>quote(r[k])).join(","))].join("\n"),"AEGIS_Sovereign_Risk_Register.csv","text/csv;charset=utf-8");
    toast("Risk register exported.");
}
function printReport(){
    let active=activeRisks();
    let report=`<!DOCTYPE html><html><head><meta charset="UTF-8"><title>AEGIS Executive Security Report</title><style>body{font-family:Arial,sans-serif;color:#172033;margin:35px}header{background:#151827;color:white;padding:30px;border-radius:15px}h2{color:#5943a1;margin-top:30px}table{width:100%;border-collapse:collapse;font-size:11px}th,td{padding:10px;border:1px solid #d1d5db;text-align:left;overflow-wrap:anywhere}th{background:#ede9fe}.summary{background:#f4f2fa;padding:20px;margin:20px 0;border-radius:10px}@media print{body{margin:10px}tr{break-inside:avoid}}</style></head><body><header><h1>A E G I S</h1><p>SIGNATURE — EXECUTIVE SECURITY REPORT</p><p>${esc(new Date().toLocaleString())}</p></header><div class="summary"><h2>Executive summary</h2><p>Total assessments: ${records.length}</p><p>Active risks: ${active.length}</p><p>Critical risks: ${active.filter(r=>score(r)>=20).length}</p><p>Estimated annual exposure: ${money(active.reduce((s,r)=>s+ale(r),0))}</p><p>Treatment plans: ${treatments.length}</p><p>Saved scenarios: ${scenarios.length}</p></div><h2>Risk register</h2><table><tr><th>Asset</th><th>Threat</th><th>Vulnerability</th><th>Score</th><th>Severity</th><th>ALE</th><th>Status</th></tr>${records.map(r=>`<tr><td>${esc(r.asset)}${r.demo?" (Demo)":""}</td><td>${esc(r.threat)}</td><td>${esc(r.vulnerability)}</td><td>${score(r)}</td><td>${levels[sev(score(r))]}</td><td>${money(ale(r))}</td><td>${esc(r.status)}</td></tr>`).join("")}</table><h2>Treatment plans</h2>${treatments.map(t=>`<p><strong>${esc(getRisk(t.risk_id)?.asset||"Risk")}</strong> — ${esc(t.strategy)}<br>Controls: ${esc(t.controls)}<br>Owner: ${esc(t.owner)}<br>Deadline: ${esc(t.deadline)}</p>`).join("")||"<p>No plans recorded.</p>"}<h2>Saved scenarios</h2>${scenarios.map(s=>{let r=getRisk(s.risk_id);if(!r)return "";let residual=r.av*s.ef/100*s.aro;return `<p><strong>${esc(r.asset)}</strong><br>Original ALE: ${money(ale(r))}<br>Residual ALE: ${money(residual)}<br>Annual control cost: ${money(s.cost)}<br>Net annual benefit: ${money(ale(r)-residual-s.cost)}</p>`}).join("")||"<p>No scenarios saved.</p>"}<h2>Methodology</h2><p>Risk Score = Likelihood × Impact</p><p>SLE = Asset Value × Exposure Factor / 100</p><p>ALE = SLE × ARO</p><p>ROSI = (Original ALE − Residual ALE − Control Cost) / Control Cost × 100</p><p>Manually entered estimates and rule-based recommendations. Not a verified security or compliance assessment. Summed estimates may overlap.</p></body></html>`;
    let url=URL.createObjectURL(new Blob([report],{type:"text/html"}));
    let tab=window.open(url,"_blank");
    if(!tab)download(report,"AEGIS_Security_Report.html","text/html");
    setTimeout(()=>URL.revokeObjectURL(url),60000);
    toast("Report generated. Use Ctrl+P to save as PDF.");
}

// HOLOGRAPHIC GRAPHICS ENGINE

const canvas=$("globe"),ctx=canvas.getContext("2d");
let pointer={x:0,y:0},smooth={x:0,y:0};
const points=[];
for(let lat=-80;lat<=80;lat+=8){
    for(let lon=0;lon<360;lon+=10){
        let a=lat*Math.PI/180,b=lon*Math.PI/180;
        points.push([Math.cos(a)*Math.cos(b),Math.sin(a),Math.cos(a)*Math.sin(b)]);
    }
}
canvas.addEventListener("pointermove",e=>{
    let r=canvas.getBoundingClientRect();
    pointer.x=(e.clientX-r.left)/r.width-.5;
    pointer.y=(e.clientY-r.top)/r.height-.5;
});
canvas.addEventListener("pointerleave",()=>pointer={x:0,y:0});

function drawGlobe(time){
    let w=canvas.clientWidth,h=canvas.clientHeight;
    if(!w||!h)return;
    let dpr=Math.min(devicePixelRatio||1,2);
    if(canvas.width!==Math.round(w*dpr)||canvas.height!==Math.round(h*dpr)){
        canvas.width=Math.round(w*dpr);canvas.height=Math.round(h*dpr);
    }
    ctx.setTransform(dpr,0,0,dpr,0,0);
    ctx.clearRect(0,0,w,h);
    let css=getComputedStyle(document.body);
    let accent=css.getPropertyValue("--accent").trim(),cyan=css.getPropertyValue("--cyan").trim();
    let speed=document.body.dataset.motion==="subtle"?.3:1;
    let t=moving()?time*.00023*speed:0;
    smooth.x+=(pointer.x-smooth.x)*.04;
    smooth.y+=(pointer.y-smooth.y)*.04;
    let cx=w*.52,cy=h*.48,R=Math.min(w,h)*.33;
    let glow=ctx.createRadialGradient(cx,cy,0,cx,cy,R*1.8);
    glow.addColorStop(0,accent+"35");glow.addColorStop(1,accent+"00");
    ctx.fillStyle=glow;ctx.fillRect(0,0,w,h);

    if(currentPage!=="overview"){
        ctx.save();ctx.translate(cx,cy);ctx.lineWidth=1.3;
        let mode=pages.findIndex(p=>p[0]===currentPage);
        if(mode===1){
            const spin=t*2.8;
            for(let k=0;k<5;k++){
                let phase=(t*.8+k/5)%1, radius=R*(.25+phase*1.05);
                ctx.beginPath();ctx.ellipse(0,0,radius,radius*.76,0,0,Math.PI*2);
                ctx.globalAlpha=(1-phase)*.7;ctx.strokeStyle=k%2?accent:cyan;ctx.stroke();
            }
            ctx.globalAlpha=1;
            for(let k=0;k<3;k++){
                ctx.save();ctx.rotate(spin*(k%2?-1:1)+k*2.1);
                ctx.beginPath();ctx.ellipse(0,0,R*1.12,R*.8,0,0,Math.PI*2);
                ctx.setLineDash([5,10]);ctx.strokeStyle=accent+"65";ctx.stroke();ctx.setLineDash([]);ctx.restore();
            }
            ctx.save();ctx.scale(1,.76);ctx.rotate(spin);
            for(let k=0;k<24;k++){
                ctx.beginPath();ctx.moveTo(0,0);ctx.arc(0,0,R*1.25,-k*.025-.025,-k*.025);ctx.closePath();
                ctx.globalAlpha=.22*(1-k/24);ctx.fillStyle=cyan;ctx.fill();
            }
            ctx.globalAlpha=1;ctx.beginPath();ctx.moveTo(0,0);ctx.lineTo(R*1.25,0);ctx.strokeStyle=cyan;ctx.stroke();ctx.restore();
            for(let k=0;k<8;k++){
                let a=k*Math.PI/4+t*(k%2?.6:-.45),r=R*(.65+.27*Math.sin(t*2+k));
                let x=Math.cos(a)*r,y=Math.sin(a)*r*.76;
                ctx.beginPath();ctx.arc(x,y,3+Math.sin(t*3+k),0,Math.PI*2);ctx.fillStyle=k%2?accent:cyan;ctx.shadowColor=ctx.fillStyle;ctx.shadowBlur=12;ctx.fill();
            }
            ctx.shadowBlur=0;ctx.save();ctx.translate(0,Math.sin(t*4)*4);ctx.rotate(t*.45);
            ctx.beginPath();for(let k=0;k<6;k++){let a=k*Math.PI/3;let x=Math.cos(a)*R*.28,y=Math.sin(a)*R*.28;k?ctx.lineTo(x,y):ctx.moveTo(x,y)}ctx.closePath();ctx.fillStyle="#111624";ctx.fill();ctx.strokeStyle=accent;ctx.lineWidth=2;ctx.stroke();ctx.restore();
            ctx.beginPath();ctx.moveTo(-R*.09,0);ctx.lineTo(-R*.025,R*.07);ctx.lineTo(R*.12,-R*.09);ctx.strokeStyle=cyan;ctx.lineWidth=3;ctx.stroke();
            ctx.font="12px Consolas";ctx.textAlign="center";ctx.fillStyle=accent;ctx.fillText("ASSESS / MODEL",0,R*1.3);ctx.restore();return;
        }
        for(let k=0;k<9;k++){
            ctx.beginPath();
            for(let j=0;j<=120;j++){
                let a=j/120*Math.PI*2, x,y;
                if(mode===1){let r=R*(.35+k*.09);x=r*Math.cos(a);y=r*Math.sin(a)*.72;}
                else if(mode===2){let r=R*(.45+k*.07);x=r*Math.cos(a)*Math.cos(t+k*.2);y=r*Math.sin(a)+Math.sin(t+k)*9;}
                else if(mode===3){x=R*Math.sin(a*2+t+k*.13);y=R*.65*Math.cos(a*3+k*.18);}
                else if(mode===4){let r=R*(.6+k*.045)*(1+.18*Math.cos(a*6));x=r*Math.cos(a+t*.4);y=r*Math.sin(a+t*.4);}
                else{x=R*1.35*(j/60-1);y=R*.32*Math.sin(a*2+t+k*.45)+ (k-4)*9;}
                if(j===0)ctx.moveTo(x,y);else ctx.lineTo(x,y);
            }
            ctx.strokeStyle=(k%2?accent:cyan)+"70";ctx.stroke();
        }
        ctx.font="12px Consolas";ctx.textAlign="center";ctx.fillStyle=accent;
        ctx.fillText(["","ASSESS / MODEL","RECORD / RETAIN","SIMULATE / COMPARE","CONTROL / PROTECT","TRACE / REVIEW"][mode],0,R*1.3);
        ctx.restore();return;
    }
    // Dimensional atmosphere
    for(let k=0;k<4;k++){
        ctx.beginPath();
        ctx.ellipse(cx,cy,R*(1.12+k*.1),R*(.3+k*.1),t*.3+k*.8,0,Math.PI*2);
        ctx.strokeStyle=k%2?accent+"65":cyan+"55";
        ctx.lineWidth=1;ctx.stroke();
    }

    // Rotating holographic point sphere
    let a=t+(moving()?smooth.x*.6:0),tilt=.3+(moving()?smooth.y*.5:0);
    for(let p of points){
        let x=p[0]*Math.cos(a)-p[2]*Math.sin(a);
        let z=p[0]*Math.sin(a)+p[2]*Math.cos(a);
        let y=p[1]*Math.cos(tilt)-z*Math.sin(tilt);
        let depth=p[1]*Math.sin(tilt)+z*Math.cos(tilt);
        let perspective=3/(3-depth);
        ctx.globalAlpha=depth>0?.3+depth*.65:.07;
        ctx.beginPath();ctx.arc(cx+x*R*perspective,cy+y*R*perspective,depth>0?1.4:.8,0,Math.PI*2);
        ctx.fillStyle=depth>0?cyan:accent;ctx.fill();
    }
    ctx.globalAlpha=1;

    // Orbital energy particles
    for(let k=0;k<12;k++){
        let a=t*(1+k*.03)+k*.8;
        let x=cx+Math.cos(a)*R*1.35,y=cy+Math.sin(a)*R*.75;
        ctx.beginPath();ctx.arc(x,y,k%3===0?2.8:1.2,0,Math.PI*2);
        ctx.fillStyle=k%2?accent:cyan;ctx.shadowColor=cyan;
        ctx.shadowBlur=k%3===0?12:0;ctx.fill();
    }
    ctx.shadowBlur=0;

    // Rotating scan beam
    ctx.save();ctx.translate(cx,cy);ctx.rotate(t*2);
    ctx.beginPath();ctx.moveTo(0,0);ctx.arc(0,0,R*1.2,-.35,0);ctx.closePath();
    ctx.fillStyle=cyan+"12";ctx.fill();
    ctx.beginPath();ctx.moveTo(0,0);ctx.lineTo(R*1.2,0);
    ctx.strokeStyle=cyan+"70";ctx.stroke();ctx.restore();

    // Faceted sovereign crest
    let s=R*.72,bob=moving()?Math.sin(t*5)*4:0;
    ctx.save();ctx.translate(cx,cy+bob);ctx.scale(s/50,s/50);
    function facet(points,fill,stroke,width=1){ctx.beginPath();points.forEach(([x,y],i)=>i?ctx.lineTo(x,y):ctx.moveTo(x,y));ctx.closePath();if(fill){ctx.fillStyle=fill;ctx.fill()}if(stroke){ctx.strokeStyle=stroke;ctx.lineWidth=width;ctx.stroke()}}
    let metal=ctx.createLinearGradient(-45,-50,45,50);metal.addColorStop(0,"#ffffff");metal.addColorStop(.3,accent);metal.addColorStop(.55,"#59658b");metal.addColorStop(1,cyan);
    ctx.shadowColor=accent;ctx.shadowBlur=18;
    facet([[0,-50],[44,-26],[44,24],[0,54],[-44,24],[-44,-26]],"#0a1020",metal,2);
    ctx.shadowBlur=0;
    facet([[0,-43],[36,-22],[36,20],[0,45],[-36,20],[-36,-22]],null,cyan+"70");
    facet([[0,-36],[32,30],[13,21],[0,-9],[-13,21],[-32,30]],metal);
    facet([[0,-36],[0,-9],[-13,21],[-32,30]],"#ffffff65");
    facet([[-15,26],[0,8],[15,26],[0,38]],cyan);
    facet([[-15,26],[0,8],[0,38]],"#ffffff88");
    ctx.restore();
}
let lastFrame=0,lastVisual="";
function animationLoop(t){
    let visual=currentPage+document.body.dataset.theme+document.body.dataset.motion+canvas.clientWidth+":"+canvas.clientHeight;
    if(!document.hidden&&(visual!==lastVisual||(moving()&&t-lastFrame>30))){
        drawGlobe(t);lastFrame=t;lastVisual=visual;
    }
    requestAnimationFrame(animationLoop);
}

go("overview",false);
showStep(1);
calculateMitigation();
requestAnimationFrame(animationLoop);

async function initialize(){
    let start=performance.now();
    try{await load()}catch(e){toast(e.message,true)}
    finally{
        let delay=moving()?Math.max(0,1400-(performance.now()-start)):0;
        setTimeout(()=>$("boot").classList.add("done"),delay);
    }
}
initialize();
</script>
</body>
</html>
'''

if __name__ == "__main__":
    print()
    print("=" * 58)
    print("             A E G I S")
    print("             SOVEREIGN / 09")
    print("             BEYOND THE THREAT")
    print("=" * 58)

    server = None
    for port in range(8765, 8775):
        try:
            server = make_server(
                "127.0.0.1", port, app, threaded=True
            )
            break
        except (OSError, SystemExit):
            continue

    if server is None:
        print("No available local port found.")
        raise SystemExit(1)

    url = f"http://127.0.0.1:{port}"
    print("Database connected.")
    print("Launching AEGIS Sovereign...")
    print("Local address:", url)
    print("Press CTRL+C to close.")
    threading.Timer(.7, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nAEGIS workspace closed.")
    finally:
        server.server_close()
