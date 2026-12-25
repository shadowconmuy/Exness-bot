#!/usr/bin/env python3
"""ExnessBot — multi-user autonomous trading terminal (single application file).

Install:  pip install -r requirements.txt
Run:      python bot.py        ->  http://localhost:27043   (sign in at /login; accounts at /app)
Needs:    database.py in the same folder (the only other application file).

Environment variables (names only; never commit real values)
  KEYS_PASSPHRASE     REQUIRED, 20+ chars. Derives the key that encrypts broker credentials.
  SESSION_SECRET      cookie-signing secret (default: generated once and kept in ./secure/)
  OWNER_EMAIL         the single address allowed to hold the owner role
  SQLITE_DB_PATH      absolute path of the SQLite file (default ./data/exnessbot.sqlite3)
  GMAIL_USER / GMAIL_APP_PASSWORD   sender (the platform owner's Gmail) for verification / reset e-mails; recipients
                      are always the user's own address
  PUBLIC_BASE_URL     https://your-domain  (optional; adds one-click links to e-mails)
  TRUST_PROXY_HEADERS true (default) uses X-Forwarded-For for per-user rate limits behind a proxy; TRUSTED_PROXY_HOPS=1
  HOST / PORT         listen address (default 0.0.0.0 / 27043; put a TLS proxy in front)
  SESSION_COOKIE_SECURE=false       only for plain-http local testing (default true)
  EXNESSBOT_DISABLE_REAL_TRADING=1  server-level switch that turns REAL trading OFF for everyone. REAL is available by
                                    default; each user must still authorize their own REAL account, and the owner can
                                    also switch REAL off from the dashboard.
  EXNESSBOT_DISABLE_EXECUTION=1     master kill switch: no engine may place orders
  EXNESSBOT_AUTO_INSTALL_DEPS=1     opt-in: pip-install websocket-client into ./.packages
  DROP_FORMING_CANDLE=0             set if your API only ever returns closed candles
  DB_BACKUP_KEEP, EXNESS_MIN_GET_INTERVAL, SCALP_SCAN_BATCH_SIZE, EXNESSBOT_BRIDGE_TOKEN

Mandatory risk limits (DEMO and REAL alike, enforced by RiskManager, not configurable):
  10% max risk per trade | 10 max open positions per strategy | independently configurable daily loss up to 20% per strategy
  There is no account-wide open-position ceiling; strategies are independent under those caps.
"""
import os, json, time, hashlib, hmac, base64, secrets, smtplib, threading, math, copy
from concurrent.futures import ThreadPoolExecutor, as_completed
import sys, subprocess, importlib.util, re, asyncio, ssl
from pathlib import Path
from contextlib import asynccontextmanager
from dataclasses import dataclass, field

# Copyright footer link destination for dashboards.
# Replace with your official website or profile URL before production.
# Visible footer text remains: "© 2026 ExnessBot | Created by Conrad"
# Env override: EXNESSBOT_COPYRIGHT_URL
COPYRIGHT_URL = (os.getenv("EXNESSBOT_COPYRIGHT_URL") or "https://exnessbot-cloud.coalbyte.fun").strip()


# Optional, opt-in dependency bootstrap (off by default: no network or pip at import time).
_APP_PACKAGES = Path(__file__).resolve().parent / ".packages"
if _APP_PACKAGES.is_dir() and str(_APP_PACKAGES) not in sys.path:
    sys.path.insert(0, str(_APP_PACKAGES))
if os.getenv("EXNESSBOT_AUTO_INSTALL_DEPS", "") == "1" and importlib.util.find_spec("websocket") is None:
    _APP_PACKAGES.mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, str(_APP_PACKAGES))
    subprocess.check_call([
        sys.executable, "-m", "pip", "install", "--disable-pip-version-check",
        "--no-warn-script-location", "--target", str(_APP_PACKAGES), "websocket-client>=1.8.0"])
    importlib.invalidate_caches()

from datetime import datetime, timezone, timedelta
from email.message import EmailMessage
from email.utils import parsedate_to_datetime
from typing import Optional
from urllib.parse import urlparse, parse_qs

import requests
try:
    from dotenv import load_dotenv
except ImportError:                                    # python-dotenv is optional
    def load_dotenv(*_a, **_k): return False
# Load owner identity and security settings before importing the database module.
load_dotenv(Path(__file__).resolve().parent / ".env", override=False)
import database as app_database
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as _ser

try:
    from fastapi import FastAPI, Depends, HTTPException, Request, BackgroundTasks
    from fastapi.responses import HTMLResponse, Response, RedirectResponse, JSONResponse
    from fastapi.exceptions import RequestValidationError
    from pydantic import BaseModel, Field
    from starlette.middleware.sessions import SessionMiddleware
    FASTAPI_AVAILABLE = True
except ImportError:
    # FastAPI is required to SERVE the app (see the __main__ guard). Without it this module
    # still imports so the trading core, risk manager and database can be exercised and tested;
    # route handlers are recorded in app.routes instead of being served over HTTP.
    FASTAPI_AVAILABLE = False
    import types as _types

    class HTTPException(Exception):
        def __init__(self, status_code=500, detail=None):
            super().__init__(detail)
            self.status_code, self.detail = status_code, detail

    class Request: pass
    class BackgroundTasks:
        def add_task(self, *a, **k): pass
    def Depends(dependency=None): return dependency
    def Field(default=None, **_k): return default

    class BaseModel:
        def __init__(self, **kw):
            names = {}
            for klass in reversed(type(self).__mro__):
                names.update(getattr(klass, "__annotations__", {}))
            for name in names:
                value = kw.get(name, getattr(type(self), name, Ellipsis))
                if value is Ellipsis:
                    raise HTTPException(422, f"{name} is required")
                setattr(self, name, value)

    class _Resp:
        def __init__(self, content=None, status_code=200, headers=None, media_type=None, **_k):
            self.body, self.status_code, self.headers, self.media_type = content, status_code, headers or {}, media_type
    HTMLResponse = Response = _Resp
    class RedirectResponse(_Resp):
        def __init__(self, url, status_code=307, headers=None):
            super().__init__(None, status_code, {"location": url, **(headers or {})})
    SessionMiddleware = None
    class RequestValidationError(Exception): pass
    class JSONResponse(_Resp): pass

    class FastAPI:
        def __init__(self, **_k):
            self.routes = {}
            self.router = _types.SimpleNamespace(lifespan_context=None)
        def _reg(self, method, path):
            def decorator(fn):
                self.routes[(method, path)] = fn
                return fn
            return decorator
        def get(self, path, **_k): return self._reg("GET", path)
        def post(self, path, **_k): return self._reg("POST", path)
        def put(self, path, **_k): return self._reg("PUT", path)
        def delete(self, path, **_k): return self._reg("DELETE", path)
        def add_middleware(self, *a, **k): pass
        def exception_handler(self, _exc): return lambda fn: fn

# ---------- EMBEDDED ADAPTIVE LEARNING ENGINE ----------
# Self-contained in bot.py: no runtime import of adaptive_learning.py is required.
from collections import defaultdict, deque

_al_LOCK = threading.RLock()
_al_STRATEGIES = ("scalp", "day", "swing", "scalp_money", "cash")
_al_DEFAULTS = {"max_spread_atr_pct":25.0,"symbol_cooldown_minutes":3,"max_open_positions":3,"max_atr_ratio_pct":250.0,"currency_exposure_cap_pct":20.0,"max_slippage_atr_pct":10.0}
_al_BOUNDS = {"max_spread_atr_pct":(1.0,100.0),"symbol_cooldown_minutes":(0,240),"max_open_positions":(1,10),"max_atr_ratio_pct":(110.0,1000.0),"currency_exposure_cap_pct":(0.05,20.0),"max_slippage_atr_pct":(1.0,50.0)}
_al_MIN_SAMPLE, _al_WINDOW, _al_CONTEXT_MIN, _al_MAX_STORED = 30, 60, 24, 2000
_al_MAX_AGE = 180 * 86400

def _al_num(v, default=None):
    try:
        n=float(v)
        return n if math.isfinite(n) else default
    except (TypeError,ValueError): return default

def _al_read(path):
    try:
        d=json.loads(Path(path).read_text(encoding="utf-8"))
        return d if isinstance(d,dict) else {}
    except (OSError,ValueError,TypeError): return {}

def _al_write(path,data):
    p=Path(path); p.parent.mkdir(parents=True,exist_ok=True)
    tmp=p.with_name(p.name+".tmp")
    tmp.write_text(json.dumps(data,separators=(",",":"),allow_nan=False),encoding="utf-8")
    os.replace(tmp,p)

def _al_base(base):
    out=dict(_al_DEFAULTS)
    for k,d in _al_DEFAULTS.items():
        v=base.get(k,d) if isinstance(base,dict) else d
        if k in ("symbol_cooldown_minutes","max_open_positions"):
            try: v=int(v)
            except (TypeError,ValueError): v=d
        else: v=_al_num(v,d)
        lo,hi=_al_BOUNDS[k]; out[k]=max(lo,min(hi,v))
    return out

def _al_clean(row):
    if not isinstance(row,dict): return None
    pnl=_al_num(row.get("pnl"))
    if pnl is None: return None
    strategy=str(row.get("strategy","scalp")).lower()
    if strategy not in _al_STRATEGIES: return None
    side=str(row.get("side","unknown")).lower()
    if side not in ("buy","sell"): side="unknown"
    session=str(row.get("session","unknown")).lower()
    if session not in ("asia","london","new_york","rollover","unknown"): session="unknown"
    r=_al_num(row.get("r_multiple"))
    return {"time":int(_al_num(row.get("time"),time.time())),"strategy":strategy,
      "symbol":str(row.get("symbol","UNKNOWN")).strip().upper()[:32] or "UNKNOWN",
      "side":side,"session":session,"pnl":round(pnl,6),
      "r_multiple":round(r,5) if r is not None else None,
      "reason":str(row.get("reason",""))[:60], "setup_type":str(row.get("setup_type","general")).lower()[:32]}

def _al_state_file(path):
    raw=_al_read(path).get("strategies",{})
    out={}
    for name in _al_STRATEGIES:
        item=raw.get(name,{}) if isinstance(raw,dict) else {}
        rows=item.get("outcomes",[]) if isinstance(item,dict) else []
        if not isinstance(rows,list): rows=[]
        out[name]=[x for x in (_al_clean(r) for r in rows[-_al_MAX_STORED:]) if x]
    return out

_al_migrated_users = set()
_al_migration_lock = threading.Lock()

class LearningScope:
    """Per-user learning namespace. CASH has a private scope; existing strategies keep their prior scope."""
    __slots__ = ("user_id", "account_label", "learning_label", "strategy")
    def __init__(self, user_id, account_label, strategy=None, environment=None):
        self.user_id = int(user_id)
        self.account_label = str(account_label)
        self.strategy = str(strategy or "").lower() or None
        self.environment = str(environment or "").lower() or None
        self.learning_label = f"__cash_strategy_learning__:{self.account_label}:{self.environment or 'unknown'}" if self.strategy == "cash" else "__user_shared_learning__"
        if self.strategy != "cash":
            with _al_migration_lock:
                if self.user_id not in _al_migrated_users:
                    app_database.migrate_user_learning_outcomes_to_shared(self.user_id, self.learning_label)
                    _al_migrated_users.add(self.user_id)

def _al_state(src):
    """Per-strategy outcomes from the user's shared DEMO+REAL learning namespace."""
    if isinstance(src, LearningScope):
        return {name: [x for x in (_al_clean(r) for r in app_database.list_learning_outcomes(
                    src.user_id, src.learning_label, name, limit=_al_MAX_STORED)) if x]
                for name in _al_STRATEGIES}
    return _al_state_file(src)

def _al_record_closed_trade(src, trade):
    """Pool only broker-realised net P&L. Prefix broker IDs with the source account so
    identical broker position IDs on separate accounts cannot suppress each other."""
    if isinstance(src, LearningScope):
        item = dict(trade or {})
        broker_id = item.get("id") or item.get("broker_trade_id")
        if broker_id is not None:
            item["id"] = f"{src.account_label}:{broker_id}"
            item.pop("broker_trade_id", None)
        return bool(app_database.record_learning_outcome(src.user_id, src.learning_label, item))
    return _al_record_closed_trade_file(src, trade)

def _al_money_metrics(rows):
    pnl = [r["pnl"] for r in rows if r.get("pnl") is not None]
    wins = [p for p in pnl if p > 0]; losses = [-p for p in pnl if p < 0]
    peak = cum = dd = 0.0
    for p in pnl:
        cum += p; peak = max(peak, cum); dd = max(dd, peak - cum)
    return {"trades": len(pnl), "net_pnl": round(sum(pnl), 4) if pnl else None,
            "win_rate_pct": round(100.0 * len(wins) / len(pnl), 1) if pnl else None,
            "profit_factor": round(sum(wins) / sum(losses), 3) if losses else None,
            "expectancy": round(sum(pnl) / len(pnl), 4) if pnl else None,
            "max_drawdown": round(dd, 4) if pnl else None}

def _al_scorecard(src):
    """Evidence per strategy: R-multiple metrics, money metrics and a 'weak' flag. Nothing is
    inferred for strategies with too few verified closes."""
    state = _al_state(src); card = {}
    for name in _al_STRATEGIES:
        rows = state[name]; m = _al_metrics(rows); ci = m["win_rate_95ci_pct"] or [0, 100]
        weak = (m["sample"] >= _al_MIN_SAMPLE and m["expectancy_r"] is not None and m["expectancy_r"] < -0.05
                and m["profit_factor_r"] is not None and m["profit_factor_r"] < 0.90 and ci[1] < 55)
        card[name] = {"r_metrics": m, "money": _al_money_metrics(rows), "stored_trades": len(rows), "weak": bool(weak)}
    return card

def _al_strategy_gate(src, strategy):
    """Cautious strategy selection. New entries for a strategy are paused (never boosted) only when
    a chronological 70/30 split shows clearly negative expectancy in BOTH the training part and the
    unseen holdout, with at least 50 verified trades. The pause ends 24 hours after the last close
    so a weak strategy is retested rather than permanently disabled.
    Returns (allowed, reason, detail)."""
    name = str(strategy or "").lower()
    if name not in _al_STRATEGIES:
        return True, "", {}
    # Only this strategy's history is needed for its gate decision. Loading
    # all four strategies here multiplied SQLite reads by four for every worker
    # and serialized otherwise-independent strategy scans behind _al_LOCK.
    with _al_LOCK:
        if isinstance(src, LearningScope):
            raw_rows = app_database.list_learning_outcomes(
                src.user_id, src.learning_label, name, limit=_al_MAX_STORED
            )
        else:
            raw_rows = _al_state_file(src).get(name, [])
        rows = sorted(
            (r for r in (_al_clean(item) for item in raw_rows)
             if r and r["r_multiple"] is not None),
            key=lambda r: r["time"]
        )
    n = len(rows)
    if n < 50:
        return True, "", {"status": "COLLECTING", "sample": n, "minimum": 50}
    split = int(n * 0.70)
    train, hold = _al_metrics(rows[:split]), _al_metrics(rows[split:])
    train_bad = (train["expectancy_r"] is not None and train["expectancy_r"] < -0.05
                 and train["profit_factor_r"] is not None and train["profit_factor_r"] < 0.90)
    hold_bad = (hold["sample"] >= 10 and hold["expectancy_r"] is not None and hold["expectancy_r"] < -0.05
                and hold["profit_factor_r"] is not None and hold["profit_factor_r"] < 0.95)
    detail = {"status": "EVALUATED", "sample": n, "train": train, "holdout": hold}
    if train_bad and hold_bad and time.time() - rows[-1]["time"] < 86400:
        return False, (f"learning pause: {name} has negative expectancy in training ({train['expectancy_r']}R) "
                       f"and unseen holdout ({hold['expectancy_r']}R); retest after 24h"), detail
    return True, "", detail

def _al_wilson(wins,n,z=1.96):
    if not n: return None
    p=wins/n; den=1+z*z/n
    c=(p+z*z/(2*n))/den
    m=z*math.sqrt((p*(1-p)+z*z/(4*n))/n)/den
    return [max(0,c-m),min(1,c+m)]

def _al_metrics(rows):
    now=time.time()
    rows=[r for r in rows if now-r["time"]<=_al_MAX_AGE][-_al_WINDOW:]
    known=[r for r in rows if r["r_multiple"] is not None]
    vals=[r["r_multiple"] for r in known]
    wins=[v for v in vals if v>0]; losses=[-v for v in vals if v<0]
    pf=sum(wins)/sum(losses) if sum(losses)>0 else (999.0 if wins else None)
    eq=peak=dd=0.0
    for v in vals:
        eq+=v; peak=max(peak,eq); dd=max(dd,peak-eq)
    ci=_al_wilson(len(wins),len(vals))
    return {"sample":len(vals),"legacy_pnl_only":len(rows)-len(known),
      "win_rate_pct":round(100*len(wins)/len(vals),1) if vals else None,
      "win_rate_95ci_pct":[round(x*100,1) for x in ci] if ci else None,
      "profit_factor_r":round(pf,3) if pf is not None else None,
      "expectancy_r":round(sum(vals)/len(vals),4) if vals else None,
      "net_r":round(sum(vals),3) if vals else None,"max_drawdown_r":round(dd,3) if vals else None}


def _al_direction_summary(rows):
    """Summarise independent BUY/SELL samples by strategy, symbol, session and setup."""
    groups=defaultdict(lambda:{"buy":0,"sell":0})
    cutoff=time.time()-_al_MAX_AGE
    buy=sell=0
    for r in rows:
        if r["r_multiple"] is None or r["time"]<cutoff or r["side"] not in ("buy","sell"):
            continue
        groups[(r["symbol"],r["session"],r["setup_type"])][r["side"]]+=1
        if r["side"]=="buy": buy+=1
        else: sell+=1
    ready=sum(1 for counts in groups.values()
              if counts["buy"]>=24 and counts["sell"]>=24)
    return {"enabled":True,"buy_samples":buy,"sell_samples":sell,
            "minimum_per_side_per_context":24,"ready_contexts":ready,
            "scope":"This strategy only; exact symbol, session and setup type."}


def _al_direction_decision(path,strategy,symbol,session,setup_type,signal_side):
    """Flip a signal only when the opposite side wins both chronological train and holdout tests."""
    name=str(strategy or "").lower()
    original=str(signal_side or "").lower()
    if name not in _al_STRATEGIES or original not in ("buy","sell"):
        return {"side":original,"original_side":original,"changed":False,"status":"NOT_APPLICABLE"}
    key_symbol=str(symbol or "").strip().upper()
    key_session=str(session or "unknown").lower()
    key_setup=str(setup_type or "general").lower()
    with _al_LOCK:
        rows=list(_al_state(path)[name])
    cutoff=time.time()-_al_MAX_AGE
    matched=sorted((r for r in rows if r["time"]>=cutoff and r["r_multiple"] is not None
                    and r["symbol"]==key_symbol and r["session"]==key_session
                    and r["setup_type"]==key_setup and r["side"] in ("buy","sell")),
                   key=lambda r:r["time"])
    by_side={"buy":[r for r in matched if r["side"]=="buy"],
             "sell":[r for r in matched if r["side"]=="sell"]}
    opposite="sell" if original=="buy" else "buy"
    minimum=24
    if len(by_side[original])<minimum or len(by_side[opposite])<minimum:
        return {"side":original,"original_side":original,"changed":False,"status":"COLLECTING",
                "buy_samples":len(by_side["buy"]),"sell_samples":len(by_side["sell"]),
                "minimum_per_side":minimum,"reason":"Not enough closed, broker-realised trades in both directions for this exact context."}
    # Split the combined chronology once so no BUY/SELL training sample can
    # leak later in time than the opposite side's holdout sample.
    split=int(len(matched)*0.70)
    train_rows,holdout_rows=matched[:split],matched[split:]
    train={side:_al_metrics([r for r in train_rows if r["side"]==side])
           for side in ("buy","sell")}
    holdout={side:_al_metrics([r for r in holdout_rows if r["side"]==side])
             for side in ("buy","sell")}
    candidate_train=train[opposite]
    current_train=train[original]
    candidate_test=holdout[opposite]
    current_test=holdout[original]
    enough=(candidate_train["sample"]>=16 and current_train["sample"]>=16
            and candidate_test["sample"]>=7 and current_test["sample"]>=7)
    train_pass=(enough and candidate_train["expectancy_r"] is not None
                and current_train["expectancy_r"] is not None
                and candidate_train["profit_factor_r"] is not None
                and candidate_train["expectancy_r"]>=0.10
                and candidate_train["profit_factor_r"]>=1.15
                and candidate_train["expectancy_r"]>=current_train["expectancy_r"]+0.15)
    holdout_pass=(enough and candidate_test["expectancy_r"] is not None
                  and current_test["expectancy_r"] is not None
                  and candidate_test["profit_factor_r"] is not None
                  and candidate_test["expectancy_r"]>=0.05
                  and candidate_test["profit_factor_r"]>=1.05
                  and candidate_test["expectancy_r"]>=current_test["expectancy_r"]+0.08
                  and candidate_test["net_r"]>current_test["net_r"]
                  and candidate_test["max_drawdown_r"]<=current_test["max_drawdown_r"]+0.25)
    approved=bool(train_pass and holdout_pass)
    return {"side":opposite if approved else original,"original_side":original,
            "changed":approved,"status":"VALIDATED_OPPOSITE" if approved else "HOLD",
            "buy_samples":len(by_side["buy"]),"sell_samples":len(by_side["sell"]),
            "training_opposite":candidate_train,"training_original":current_train,
            "holdout_opposite":candidate_test,"holdout_original":current_test,
            "reason":("Opposite direction beat the original direction in chronological training and unseen holdout data."
                      if approved else "Opposite direction did not pass every training and unseen holdout threshold; original signal retained.")}

def _al_clamp(k,v):
    lo,hi=_al_BOUNDS[k]
    if k in ("symbol_cooldown_minutes","max_open_positions"): return int(max(lo,min(hi,round(v))))
    return round(max(lo,min(hi,v)),2 if k=="currency_exposure_cap_pct" else 1)

def _al_profile(name,base,rows):
    baseline=_al_base(base); settings=dict(baseline); m=_al_metrics(rows)
    mode="OBSERVING"; lesson="Collecting risk-normalised outcomes; no changes until 30 valid R-multiple trades."
    if m["sample"]>=_al_MIN_SAMPLE:
        exp,pf=m["expectancy_r"],m["profit_factor_r"]; ci=m["win_rate_95ci_pct"] or [0,100]
        weak=exp is not None and exp < -0.05 and pf is not None and pf < 0.90 and ci[1] < 55
        strong=exp is not None and exp > 0.10 and pf is not None and pf >= 1.25 and ci[0] > 35
        if weak:
            mode="DEFENSIVE"
            settings["max_spread_atr_pct"]=_al_clamp("max_spread_atr_pct",baseline["max_spread_atr_pct"]*.90)
            settings["symbol_cooldown_minutes"]=_al_clamp("symbol_cooldown_minutes",baseline["symbol_cooldown_minutes"]*1.20)
            settings["max_atr_ratio_pct"]=_al_clamp("max_atr_ratio_pct",baseline["max_atr_ratio_pct"]*.90)
            settings["max_slippage_atr_pct"]=_al_clamp("max_slippage_atr_pct",baseline["max_slippage_atr_pct"]*.90)
            settings["currency_exposure_cap_pct"]=_al_clamp("currency_exposure_cap_pct",baseline["currency_exposure_cap_pct"]*.90)
            lesson="Negative expectancy, poor profit factor and confidence bounds agree. Tightened execution filters; risk size and signals unchanged."
        elif strong:
            mode="POSITIVE-EVIDENCE"; lesson="Positive risk-normalised evidence. Keeping configured baseline; no loosening beyond your limits."
        else: mode="HOLD"; lesson="Evidence is mixed or inconclusive. No setting changes."
    return settings,{"strategy":name,"mode":mode,**m,"last_lesson":lesson}

def _al_context_warnings(rows):
    groups=defaultdict(list); cutoff=time.time()-_al_MAX_AGE
    for r in rows:
        if r["time"]>=cutoff and r["r_multiple"] is not None:
            groups[(r["symbol"],r["session"],r["side"])].append(r)
    found=[]
    for (symbol,session,side),items in groups.items():
        m=_al_metrics(items[-40:]); ci=m["win_rate_95ci_pct"] or [0,100]
        if m["sample"]>=_al_CONTEXT_MIN and m["expectancy_r"] is not None and m["expectancy_r"]<=-.15 and m["profit_factor_r"] is not None and m["profit_factor_r"]<.60 and ci[1]<45:
            found.append({"symbol":symbol,"session":session,"side":side,"sample":m["sample"],"expectancy_r":m["expectancy_r"],"profit_factor_r":m["profit_factor_r"],"win_rate_95ci_pct":m["win_rate_95ci_pct"],"reason":"Repeated losses in this exact market context."})
    return sorted(found,key=lambda x:(x["expectancy_r"],-x["sample"]))

def _al_record_closed_trade_file(path,trade):
    row=_al_clean(trade)
    if row is None: return False
    with _al_LOCK:
        state=_al_state(path); rows=state[row["strategy"]]; rows.append(row)
        state[row["strategy"]]=rows[-_al_MAX_STORED:]
        _al_write(path,{"version":2,"strategies":{k:{"outcomes":v} for k,v in state.items()}})
    return True

def _al_get_settings(path,strategy,base):
    name=str(strategy or "scalp").lower()
    if name not in _al_STRATEGIES: name="scalp"
    with _al_LOCK: rows=_al_state(path)[name]
    return _al_profile(name,_al_base(base),rows)[0]

def _al_validation_report(rows):
    """Chronological 70/30 policy replay. Only train-discovered contexts may be proposed."""
    now=time.time()
    valid=sorted((r for r in rows if r["r_multiple"] is not None and now-r["time"]<=_al_MAX_AGE),key=lambda r:r["time"])
    n=len(valid)
    if n < 40:
        return {"status":"COLLECTING","sample":n,"minimum_sample":40,"train_sample":int(n*.70),"holdout_sample":n-int(n*.70),"approved_contexts":[],"reason":"Need at least 40 recent risk-normalised closes before an out-of-sample policy replay."}
    split=int(n*.70)
    train,holdout=valid[:split],valid[split:]
    proposed=_al_context_warnings(train)
    baseline=_al_metrics(holdout)
    blocked={(x["symbol"],x["session"],x["side"]) for x in proposed}
    kept=[r for r in holdout if (r["symbol"],r["session"],r["side"]) not in blocked]
    candidate=_al_metrics(kept)
    enough=baseline["sample"]>=10 and candidate["sample"]>=5 and candidate["sample"]>=baseline["sample"]*.50
    improvement=(candidate["expectancy_r"]-baseline["expectancy_r"]) if enough else None
    approved=bool(proposed and enough and improvement is not None and improvement>=.05
                  and candidate["net_r"]>baseline["net_r"]
                  and candidate["max_drawdown_r"]<=baseline["max_drawdown_r"]+.10)
    contexts=[{"symbol":x["symbol"],"session":x["session"],"side":x["side"]} for x in proposed] if approved else []
    return {"status":"APPROVED" if approved else "REJECTED",
      "sample":n,"train_sample":len(train),"holdout_sample":len(holdout),
      "baseline_holdout":baseline,"candidate_holdout":candidate,
      "expectancy_improvement_r":round(improvement,4) if improvement is not None else None,
      "proposed_contexts":len(proposed),"approved_contexts":contexts,
      "reason":("Candidate filtering improved unseen holdout expectancy and net R without materially worsening drawdown." if approved
        else "Candidate did not meet every holdout sample, retention, expectancy, net-R and drawdown requirement; nothing was applied.")}

def _al_should_allow_context(path,strategy,symbol,session,side):
    name=str(strategy or "scalp").lower()
    if name not in _al_STRATEGIES: return True,""
    key=(str(symbol or "").upper(),str(session or "unknown").lower(),str(side or "unknown").lower())
    with _al_LOCK: rows=_al_state(path)[name]
    report=_al_validation_report(rows)
    approved={(x["symbol"],x["session"],x["side"]) for x in report.get("approved_contexts",[])}
    if key in approved:
        matching=[r for r in rows if (r["symbol"],r["session"],r["side"])==key and r["r_multiple"] is not None]
        last_result=max((r["time"] for r in matching),default=0)
        # A validated context pause lasts 24 hours, then permits a controlled DEMO retest.
        if time.time()-last_result < 86400:
            item=next((x for x in _al_context_warnings(rows) if (x["symbol"],x["session"],x["side"])==key),None)
            sample=item["sample"] if item else report["train_sample"]
            exp=item["expectancy_r"] if item else 0.0
            pf=item["profit_factor_r"] if item else 0.0
            return False,f"validated learning guard: {key[0]} {key[1]} {key[2]} ({sample} training trades, expectancy {exp:.2f}R, PF {pf:.2f}); paused for 24h before DEMO retest"
    return True,""

def _al_get_status(path,base):
    with _al_LOCK: state=_al_state(path)
    profiles={}
    for name in _al_STRATEGIES:
        settings,info=_al_profile(name,base,state[name])
        profiles[name]={**info,"settings":settings,"stored_trades":len(state[name]),"context_warnings":_al_context_warnings(state[name])[:10],"validation":_al_validation_report(state[name]),"direction_learning":_al_direction_summary(state[name]),"setup_performance":{setup:_al_metrics([r for r in state[name] if r.get("setup_type")==setup]) for setup in ("trend_pullback","range_breakout","liquidity_sweep")} if name=="scalp_money" else {}}
    return {"enabled":True,"version":4,"method":"independent per-strategy risk learning plus validated opposite-direction selection using chronological 70/30 holdout evidence","minimum_trades":_al_MIN_SAMPLE,"window_trades":_al_WINDOW,"context_minimum_trades":_al_CONTEXT_MIN,"validation_minimum_trades":40,"validation_split":"chronological 70/30","strategies":profiles,"safety":{"changes_risk_size":False,"changes_direction_or_signal_rules":True,"direction_changes_require_24_closed_broker_realised_trades_per_side_in_exact_context_and_train_holdout_approval":True,"market_regime_adapts_stop_target":True,"learned_outcomes_change_stop_target":False,"can_raise_risk":False,"can_bypass_risk_manager":False,"can_authorize_trading":False,"mandatory_limits":{"risk_per_trade_pct":HARD_MAX_RISK_PER_TRADE*100.0,"max_positions":HARD_MAX_OPEN_POSITIONS,"max_daily_loss_per_strategy_pct":HARD_MAX_DAILY_LOSS_LIMIT*100.0},"demo_testing_only":False,"unvalidated_context_proposals_are_not_applied":True}}


class _AdaptiveLearningFacade:
    get_settings = staticmethod(_al_get_settings)
    record_closed_trade = staticmethod(_al_record_closed_trade)
    should_allow_context = staticmethod(_al_should_allow_context)
    choose_direction = staticmethod(_al_direction_decision)
    get_status = staticmethod(_al_get_status)
    strategy_gate = staticmethod(_al_strategy_gate)
    scorecard = staticmethod(_al_scorecard)

adaptive = _AdaptiveLearningFacade()
# ---------- END EMBEDDED ADAPTIVE LEARNING ENGINE ----------

# ---------- CONFIG ----------
BASE_DIR = Path(__file__).parent.resolve()
# Load private local settings when the host does not inject environment variables.
# Existing host environment variables take precedence over values in .env.
load_dotenv(BASE_DIR / ".env", override=False)
DATA_DIR = BASE_DIR / "data"; DATA_DIR.mkdir(exist_ok=True)
SECURE_DIR = BASE_DIR / "secure"; SECURE_DIR.mkdir(exist_ok=True)
KEYS_FILE = SECURE_DIR / "keys.json"
WL_FILE = DATA_DIR / "whitelist.json"
EQUITY_FILE = DATA_DIR / "equity.json"
POS_FILE = DATA_DIR / "positions.json"
TRADES_FILE = DATA_DIR / "trades.json"
DAY_FILE = DATA_DIR / "day.json"
DAY_TRADES_FILE = DATA_DIR / "day_trades.json"
ACCOUNT_RISK_FILE = DATA_DIR / "risk_settings.json"
EXECUTION_FILE = DATA_DIR / "execution_settings.json"
MANAGEMENT_LOG_FILE = DATA_DIR / "management_log.json"
ADAPTIVE_LEARNING_FILE = DATA_DIR / "adaptive_learning.json"
STRATEGY_RISK_FILE = DATA_DIR / "strategy_risk.json"
SCALP_MONEY_STAGE_FILE = DATA_DIR / "scalp_money_stage.json"
SCALP_MONEY_STAGES = {"A": {"name":"Balanced Fast Scalper","entry_tf":"M5","context_tf":"M15","lookback":12,"pullback_adx":16,"breakout_adx":14,"sweep_adx":0,"momentum_pad":0,"cooldown_seconds":180,"max_hold_minutes":60}, "B": {"name":"Aggressive Fast Scalper","entry_tf":"M5","context_tf":"M15","lookback":10,"pullback_adx":12,"breakout_adx":11,"sweep_adx":0,"momentum_pad":8,"cooldown_seconds":90,"max_hold_minutes":30}, "C": {"name":"Ultra-fast Scalper","entry_tf":"M1","context_tf":"M5","lookback":8,"pullback_adx":10,"breakout_adx":9,"sweep_adx":0,"momentum_pad":12,"cooldown_seconds":45,"max_hold_minutes":10}}

BOT_PASSWORD = os.getenv("BOT_PASSWORD", "")
ACCOUNT_SWITCH_PASSWORD = os.getenv("ACCOUNT_SWITCH_PASSWORD", "")
LIVE_AUTH_FILE = SECURE_DIR / "live_authorization.json"
# Required to save broker keys: keys.json is encrypted at rest (AES-256-GCM, key derived with scrypt/HKDF).
KEYS_PASSPHRASE = os.getenv("KEYS_PASSPHRASE", "")
# Signals only use CLOSED candles. If your API already returns only closed candles, set to 0.
DROP_FORMING_CANDLE = os.getenv("DROP_FORMING_CANDLE", "1") != "0"
# REAL trading still requires explicit authorization; risk ceilings are account-specific.
MAX_CONFIGURED_RISK_PER_TRADE = 0.10   # equals HARD_MAX_RISK_PER_TRADE (asserted below)
GMAIL_USER = os.getenv("GMAIL_USER", "")
GMAIL_APP_PASSWORD = os.getenv("GMAIL_APP_PASSWORD", "")

def _persisted_secret():
    """Session secret that survives restarts (env var wins, else a 0600 file)."""
    if os.getenv("SESSION_SECRET"): return os.environ["SESSION_SECRET"]
    f = SECURE_DIR / "session_secret"
    try:
        if f.exists() and f.read_text().strip(): return f.read_text().strip()
    except Exception: pass
    s = secrets.token_hex(32)
    try:
        fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh: fh.write(s)
    except Exception: pass
    return s
SESSION_SECRET = _persisted_secret()

# ---------- SAFETY CORE: MANDATORY RISK LIMITS, BROKER ERRORS, MARKET STRUCTURE ----------
# These limits are code constants, not settings. Strategy signals, user settings and the
# adaptive learner can only make trading MORE conservative than this; none can exceed it.
HARD_MAX_RISK_PER_TRADE = 0.10        # 10% maximum configured risk per trade
HARD_MAX_OPEN_POSITIONS = 10          # per strategy (not an account-wide total)
HARD_MAX_DAILY_LOSS_LIMIT = 0.20    # Maximum configurable daily loss per strategy

def _fin(value, default=None):
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return number if math.isfinite(number) else default


class BrokerError(RuntimeError):
    """Base class for broker failures (subclasses RuntimeError for backward compatibility)."""
class BrokerTransientError(BrokerError):
    """Timeouts, 5xx, rate limits: reading again later is safe."""
class BrokerAuthError(BrokerError):
    """Credentials or request signature refused."""
class BrokerRejectedError(BrokerError):
    """The broker definitively refused the request. No position or order exists."""
class BrokerAmbiguousError(BrokerError):
    """The outcome is unknown (timeout after sending, operation still pending). The caller must
    reconcile against the broker snapshot and must NEVER blindly resubmit."""


@dataclass(frozen=True)
class RiskDecision:
    allowed: bool
    risk_fraction: float = 0.0
    reason: str = ""
    open_risk_usd: float = 0.0
    daily_loss_fraction: float = 0.0
    details: dict = field(default_factory=dict)


class RiskManager:
    """Pure risk arithmetic with no I/O. Every order path must pass approve_entry()."""

    @staticmethod
    def clamp_risk_fraction(value, ceiling=HARD_MAX_RISK_PER_TRADE):
        v, c = _fin(value), _fin(ceiling, HARD_MAX_RISK_PER_TRADE)
        if v is None or v <= 0 or c is None or c <= 0:
            return 0.0
        return min(v, c, HARD_MAX_RISK_PER_TRADE)

    @staticmethod
    def position_risk_usd(position, equity_usd=None):
        """USD lost if this position's CURRENT stop-loss is hit; None when it cannot be known.

        Uses the real stop distance (so a stop moved to break-even correctly frees risk budget).
        Falls back to the entry-time risk recorded on the position, never to zero."""
        if not isinstance(position, dict):
            return None
        side = str(position.get("side", "")).lower()
        entry, sl = _fin(position.get("entry")), _fin(position.get("sl"))
        per_unit = _fin(position.get("usd_per_unit"))
        if side in ("buy", "sell") and entry and entry > 0 and sl and sl > 0 and per_unit and per_unit > 0:
            adverse = (entry - sl) if side == "buy" else (sl - entry)
            return max(0.0, adverse) * per_unit
        for key in ("risk_usd", "risk_budget_usd"):
            stored = _fin(position.get(key))
            if stored is not None and stored >= 0:
                return stored
        fraction, eq = _fin(position.get("risk")), _fin(equity_usd)
        if fraction is not None and fraction >= 0 and eq and eq > 0:
            return fraction * eq
        return None

    @classmethod
    def open_risk_usd(cls, positions, equity_usd=None):
        total, unknown = 0.0, []
        for position in positions or []:
            if isinstance(position, dict) and position.get("pending_close"):
                continue                      # already closed at the broker; awaiting P&L details
            risk = cls.position_risk_usd(position, equity_usd)
            if risk is None:
                unknown.append(str(position.get("id", "?")) if isinstance(position, dict) else "?")
            else:
                total += risk
        return total, unknown

    @staticmethod
    def daily_loss_fraction(day_start_equity, equity):
        start, now = _fin(day_start_equity), _fin(equity)
        if start is None or now is None or start <= 0 or now <= 0:
            return None
        return max(0.0, (start - now) / start)

    @staticmethod
    def validate_stops(side, entry, sl, tp, *, atr, spread=0.0, min_distance=0.0, max_sl_atr=8.0):
        """Stop-loss and take-profit sanity: finite, on the correct side, far enough from price."""
        side = str(side).lower()
        entry, sl, tp = _fin(entry), _fin(sl), _fin(tp)
        atr, spread, min_distance = _fin(atr), _fin(spread, 0.0), _fin(min_distance, 0.0)
        if side not in ("buy", "sell"):
            return False, "side must be buy or sell"
        if None in (entry, sl, tp, atr) or entry <= 0 or sl <= 0 or tp <= 0 or atr <= 0:
            return False, "entry, stop-loss, take-profit and ATR must be positive finite numbers"
        if side == "buy" and not (sl < entry < tp):
            return False, "BUY requires stop-loss < entry < take-profit"
        if side == "sell" and not (tp < entry < sl):
            return False, "SELL requires take-profit < entry < stop-loss"
        sl_dist, tp_dist = abs(entry - sl), abs(tp - entry)
        floor_sl = max(min_distance, 2.0 * spread, 0.1 * atr)
        floor_tp = max(min_distance, 2.0 * spread)
        if sl_dist < floor_sl:
            return False, f"stop-loss distance {sl_dist:.8g} is below the minimum {floor_sl:.8g}"
        if tp_dist < floor_tp:
            return False, f"take-profit distance {tp_dist:.8g} is below the minimum {floor_tp:.8g}"
        if sl_dist > max_sl_atr * atr * 1.001:
            return False, "stop-loss is wider than the maximum ATR multiple"
        return True, ""

    @classmethod
    def approve_entry(cls, *, equity, day_start_equity, positions, requested_risk,
                      max_positions=HARD_MAX_OPEN_POSITIONS,
                      daily_limit=HARD_MAX_DAILY_LOSS_LIMIT, daily_halted=False, emergency_stopped=False,
                      strategy=None, strategy_daily_loss_fraction=None):
        """Decide whether a new position may open and how much risk it may carry.

        When `strategy` is set (normal path for Scalp/Day/Swing/Scalp Money):
          - max open positions is counted only for that strategy
          - daily loss is measured only for that strategy (see strategy_daily_loss_fraction)
        There is no account-wide position or combined-open-risk ceiling. Each strategy is
        independently limited by its per-trade risk, position count and daily-loss setting.
        """
        def deny(reason, **details):
            return RiskDecision(False, 0.0, reason, details=details)
        if emergency_stopped:
            return deny("emergency stop is active")
        eq, start = _fin(equity), _fin(day_start_equity)
        if eq is None or eq <= 0:
            return deny("account equity is missing or invalid")
        if start is None or start <= 0:
            return deny("day-start equity is missing or invalid")
        try:
            max_pos = min(int(max_positions), HARD_MAX_OPEN_POSITIONS)
        except (TypeError, ValueError, OverflowError):
            return deny("maximum position setting is invalid")
        dlimit = min(_fin(daily_limit, 0.0) or 0.0, HARD_MAX_DAILY_LOSS_LIMIT)
        if max_pos < 1 or dlimit <= 0:
            return deny("risk limits are invalid")
        strategy_key = str(strategy or "").strip().lower() or None
        live_all = [p for p in (positions or []) if not (isinstance(p, dict) and p.get("pending_close"))]
        if strategy_key:
            live = [p for p in live_all if str(p.get("strategy", "")).strip().lower() == strategy_key]
        else:
            live = live_all
        # Daily loss: prefer explicit per-strategy fraction; else account equity drawdown
        if strategy_key and strategy_daily_loss_fraction is not None:
            loss = _fin(strategy_daily_loss_fraction, 0.0) or 0.0
            if loss < 0:
                loss = 0.0
        else:
            loss = cls.daily_loss_fraction(start, eq) or 0.0
            # Legacy account-level halt only applies when not strategy-scoped
            if not strategy_key and daily_halted:
                return deny("daily loss limit already reached today")
        if loss >= dlimit - 1e-12:
            scope = strategy_key or "account"
            return RiskDecision(False, 0.0,
                                f"daily loss limit reached for {scope} ({loss * 100:.2f}% of {dlimit * 100:.2f}%)",
                                daily_loss_fraction=loss,
                                details={"strategy": strategy_key})
        if len(live) >= max_pos:
            scope = strategy_key or "account"
            return RiskDecision(False, 0.0,
                                f"maximum open positions reached for {scope} ({len(live)}/{max_pos})",
                                daily_loss_fraction=loss,
                                details={"strategy": strategy_key, "strategy_positions": len(live),
                                         "account_positions": len(live_all)})
        # No combined-open-risk budget: each approved trade is bounded by its own
        # configured risk and the hard 10% per-trade ceiling. Daily loss is tracked
        # independently per strategy using realized plus floating P&L.
        open_usd, unknown = cls.open_risk_usd(live, eq)
        if unknown:
            return RiskDecision(False, 0.0, "an open position has unknown stop-loss risk; refusing new entries",
                                daily_loss_fraction=loss, details={"unknown_positions": unknown})
        request = cls.clamp_risk_fraction(requested_risk)
        if request <= 0:
            return RiskDecision(False, 0.0, "requested risk is not a positive finite fraction",
                                open_risk_usd=open_usd, daily_loss_fraction=loss)
        daily_left = max(0.0, dlimit * start - loss * start)
        allowed_usd = min(request * eq, daily_left)
        if allowed_usd <= eq * 1e-6:
            scope = strategy_key or "account"
            return RiskDecision(False, 0.0, f"daily-loss budget exhausted for {scope}", open_risk_usd=open_usd,
                                daily_loss_fraction=loss, details={"daily_left_usd": daily_left, "strategy": strategy_key})
        return RiskDecision(True, min(allowed_usd / eq, HARD_MAX_RISK_PER_TRADE), "", open_usd, loss,
                            {"daily_left_usd": daily_left, "open_positions": len(live_all),
                             "strategy_positions": len(live), "strategy": strategy_key})



def strategy_day_loss_fraction(day_start_equity, positions, trades, strategy):
    """Per-strategy daily loss as a fraction of day-start equity.

    Uses realized P&L from today's closed trades for that strategy plus marked floating
    P&L on its open positions. Returns 0 when the strategy is flat or net positive."""
    start = _fin(day_start_equity)
    if start is None or start <= 0:
        return None
    key = str(strategy or "").strip().lower()
    if not key:
        return None
    realized = 0.0
    today_utc = datetime.now(timezone.utc).date()
    for t in trades or []:
        if str(t.get("strategy", "")).strip().lower() != key:
            continue
        stamp = _fin(t.get("time") or t.get("closed_at"))
        if stamp is not None:
            try:
                if datetime.fromtimestamp(stamp, timezone.utc).date() != today_utc:
                    continue
            except (OverflowError, OSError, ValueError):
                continue
        pnl = _fin(t.get("pnl") if t.get("pnl") is not None else t.get("realized_pnl"))
        if pnl is not None:
            realized += pnl
    floating = 0.0
    for p in positions or []:
        if isinstance(p, dict) and p.get("pending_close"):
            continue
        if str(p.get("strategy", "")).strip().lower() != key:
            continue
        pnl = _fin(p.get("pnl") if p.get("pnl") is not None else p.get("unrealized_pnl"))
        if pnl is not None:
            floating += pnl
    total = realized + floating
    if total >= 0:
        return 0.0
    return min(1.0, (-total) / start)



def broker_min_stop_distance(conditions):
    """Minimum SL/TP distance in price units if the broker publishes one. Exness' exact field
    name is not confirmed, so several plausible names are checked; RiskManager.validate_stops
    also applies a conservative spread/ATR-based minimum regardless."""
    if not isinstance(conditions, dict):
        return 0.0
    digits = _fin(conditions.get("point_digits"))
    point = 10.0 ** (-int(digits)) if digits is not None and 0 <= digits <= 12 else None
    for key in ("stops_level", "stop_level", "trade_stops_level"):
        value = _fin(conditions.get(key))
        if value and value > 0 and point:
            return value * point
    for key in ("min_stop_distance", "stops_distance"):
        value = _fin(conditions.get(key))
        if value and value > 0:
            return value
    return 0.0


# ---- Market structure (swing points, BOS, CHOCH, order blocks, liquidity) ----
# Added in this release (the previous files only contained the liquidity-sweep entry inside
# Scalp Money). It is analysis only: results are attached to signals and may VETO an entry
# when the account opts in. It never creates a trade and never changes risk.
def swing_points(candles, left=2, right=2):
    highs, lows = [], []
    n = len(candles)
    for i in range(left, n - right):
        h, l = candles[i]["high"], candles[i]["low"]
        if all(h > candles[j]["high"] for j in range(i - left, i)) and all(h >= candles[j]["high"] for j in range(i + 1, i + right + 1)):
            highs.append((i, h))
        if all(l < candles[j]["low"] for j in range(i - left, i)) and all(l <= candles[j]["low"] for j in range(i + 1, i + right + 1)):
            lows.append((i, l))
    return highs, lows

def market_structure(candles, left=2, right=2, recent=6):
    """Classify trend and detect BOS / CHOCH / order block / liquidity sweep on closed candles."""
    out = {"trend": "unknown", "bos": None, "choch": None, "order_block": None,
           "liquidity_sweep": None, "equal_highs": False, "equal_lows": False}
    try:
        data = [{k: float(c[k]) for k in ("open", "high", "low", "close")} for c in candles]
    except (TypeError, KeyError, ValueError):
        return out
    if len(data) < 12 or any(not all(math.isfinite(v) for v in c.values()) for c in data):
        return out
    highs, lows = swing_points(data, left, right)
    if len(highs) < 2 or len(lows) < 2:
        return out
    (_, h1), (hi_idx, h2) = highs[-2], highs[-1]
    (_, l1), (lo_idx, l2) = lows[-2], lows[-1]
    out["trend"] = "bullish" if (h2 > h1 and l2 > l1) else "bearish" if (h2 < h1 and l2 < l1) else "range"
    last = len(data) - 1
    tol = max((sum(c["high"] - c["low"] for c in data[-14:]) / 14.0) * 0.1, 1e-12)
    out["equal_highs"] = abs(h2 - h1) <= tol
    out["equal_lows"] = abs(l2 - l1) <= tol
    window = range(max(0, last - recent + 1), last + 1)
    break_up = next((i for i in window if i > hi_idx and data[i]["close"] > h2), None)
    break_dn = next((i for i in window if i > lo_idx and data[i]["close"] < l2), None)
    if break_up is not None:
        kind = "choch" if out["trend"] == "bearish" else "bos"
        out[kind] = {"direction": "bullish", "level": h2, "index": break_up}
    if break_dn is not None:
        kind = "choch" if out["trend"] == "bullish" else "bos"
        if out[kind] is None or break_dn > out[kind]["index"]:
            out[kind] = {"direction": "bearish", "level": l2, "index": break_dn}
    event = out["choch"] or out["bos"]
    if event:
        i = event["index"]
        want_down_candle = event["direction"] == "bullish"
        for j in range(i - 1, max(-1, i - 11), -1):
            bearish_candle = data[j]["close"] < data[j]["open"]
            if bearish_candle == want_down_candle:
                out["order_block"] = {"direction": event["direction"], "low": data[j]["low"],
                                      "high": data[j]["high"], "index": j}
                break
    c = data[-1]
    if c["high"] > h2 and c["close"] < h2 and last > hi_idx:
        out["liquidity_sweep"] = {"direction": "bearish", "level": h2}
    elif c["low"] < l2 and c["close"] > l2 and last > lo_idx:
        out["liquidity_sweep"] = {"direction": "bullish", "level": l2}
    return out

def structure_veto(side, structure):
    """(veto, reason). Veto-only: may stop an entry that fights a fresh structure shift."""
    side = str(side).lower()
    if not isinstance(structure, dict) or structure.get("trend") == "unknown":
        return False, ""
    opposite = "bearish" if side == "buy" else "bullish"
    choch = structure.get("choch")
    if choch and choch.get("direction") == opposite:
        return True, f"recent {opposite} change of character against a {side.upper()} entry"
    if structure.get("trend") == opposite and not (choch and choch.get("direction") != opposite):
        return True, f"market structure is {opposite}; {side.upper()} entry vetoed"
    return False, ""


# ---------- INLINE UI ----------
INDEX_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
<meta name="color-scheme" content="dark">
<meta name="theme-color" content="#0D0D0D">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<link rel="manifest" href="/manifest.webmanifest">
<link rel="icon" href="/app-icon.svg" type="image/svg+xml">
<title>ExnessBot Terminal</title>
<style>
:root{color-scheme:dark;--bg:#0D0D0D;--sf:#141414;--bd:#2A2A2A;--pr:#00D4AA;--ls:#FF4757;--wn:#FFB800;--tx:#FFFFFF;--tx2:#AAAAAA;--tx3:#828282;--mn:ui-monospace,'SF Mono',Menlo,Consolas,monospace;--sn:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif}
*{margin:0;padding:0;box-sizing:border-box;-webkit-tap-highlight-color:transparent}
html,body{background:#0D0D0D!important;color:#FFFFFF!important;font-family:var(--sn);font-size:14px;line-height:1.4;min-height:100vh}
.strategy-picker{display:grid;grid-template-columns:1fr;gap:9px;padding:12px 0 6px}.strategy-card{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:7px;align-items:center;padding:9px;background:#101010;border:1px solid #303030}.strategy-card .strategy-choice{grid-row:span 2;min-height:66px}.strategy-engine-status{font:9px var(--mn);color:#828282;text-align:right}.strategy-engine-status.on{color:#00D4AA}.strategy-run{width:auto!important;min-width:138px;padding:9px 10px!important;font-size:9px!important}
.strategy-choice{width:100%!important;height:auto!important;line-height:1.3!important;min-width:0;min-height:76px;padding:12px 8px;background:#101010;border:1px solid #353535;color:#AAAAAA;text-align:left;display:flex;flex-direction:column;justify-content:center;gap:7px;cursor:pointer;font-family:var(--mn);border-radius:3px}
.strategy-choice-name{font-size:10px;font-weight:800;letter-spacing:.04em;color:#FFFFFF}
.strategy-choice-detail{font-size:9px;line-height:1.3;color:#828282}
.strategy-choice.selected{border:1px solid #00D4AA;background:rgba(0,212,170,.12);box-shadow:inset 0 0 0 1px rgba(0,212,170,.15)}
.strategy-choice.selected .strategy-choice-name{color:#00D4AA}
.strategy-choice:disabled{opacity:.45;cursor:not-allowed}
.strategy-selection-note{font-family:var(--mn);font-size:9px;letter-spacing:.1em;color:#828282;padding:0 0 10px}
@media(max-width:380px){.strategy-picker{gap:6px}.strategy-choice{padding:9px 5px}.strategy-choice-name{font-size:9px}.strategy-choice-detail{font-size:8px}.strategy-run{min-width:118px;font-size:8px!important}}
input,textarea,select{background:#0D0D0D!important;color:#FFFFFF!important;-webkit-text-fill-color:#FFFFFF!important;caret-color:#00D4AA!important;border:1px solid #2A2A2A!important;border-radius:0!important;font-family:var(--mn)!important;font-size:13px!important;padding:12px!important;outline:none!important;width:100%;appearance:none}
input:focus,textarea:focus{border-color:#00D4AA!important}
input::placeholder,textarea::placeholder{color:#5A5A5A!important;-webkit-text-fill-color:#5A5A5A!important;opacity:1}
input:-webkit-autofill{-webkit-text-fill-color:#FFFFFF!important;-webkit-box-shadow:0 0 0 1000px #0D0D0D inset!important;caret-color:#00D4AA!important;transition:background-color 9999s}
#login{display:flex;align-items:center;justify-content:center;min-height:100vh;padding:16px}
.login-panel{width:100%;max-width:380px;background:#141414;border:1px solid #2A2A2A;padding:32px 24px}
.login-brand{font-family:var(--mn);font-size:16px;font-weight:700;color:#FFFFFF!important;margin-bottom:4px}
.login-brand .accent{color:#00D4AA!important}
.login-sub{font-family:var(--mn);font-size:10px;letter-spacing:0.1em;color:#828282!important;margin-bottom:28px;text-transform:uppercase}
.btn{display:block;width:100%;font-family:var(--mn);font-size:11px;font-weight:600;letter-spacing:0.1em;text-transform:uppercase;padding:14px 16px;border:1px solid #2A2A2A;background:#141414;color:#FFFFFF!important;cursor:pointer;border-radius:0;text-align:center;text-decoration:none}
.btn-primary{background:#00D4AA!important;color:#0D0D0D!important;border-color:#00D4AA!important;font-weight:700}
.btn-danger{background:#141414!important;color:#FF4757!important;border-color:#FF4757!important}
.btn-ghost{background:transparent!important;color:#AAAAAA!important}
#app{display:none;padding-bottom:60px;min-height:100vh}
.topbar{display:flex;justify-content:space-between;align-items:center;padding:12px 16px;background:#141414;border-bottom:1px solid #2A2A2A;position:sticky;top:0;z-index:100}
.topbar-brand{font-family:var(--mn);font-size:13px;font-weight:700;color:#FFFFFF!important}
.topbar-brand .accent{color:#00D4AA!important}
.topbar-right{display:flex;align-items:center;gap:14px;font-family:var(--mn);font-size:10px}
.status-pill{display:inline-flex;align-items:center;gap:6px;color:#AAAAAA!important;text-transform:uppercase}
.status-dot{width:6px;height:6px;border-radius:50%;background:#828282}
.status-dot.on{background:#00D4AA}
.status-dot.off{background:#FF4757}
.page{display:none}
.page.active{display:block}
.pad{padding:16px}
.panel{background:#141414;border:1px solid #2A2A2A;margin-bottom:16px}
.panel-header{display:flex;justify-content:space-between;align-items:center;padding:12px 16px;border-bottom:1px solid #2A2A2A}
.panel-title{font-family:var(--mn);font-size:11px;letter-spacing:0.1em;text-transform:uppercase;color:#AAAAAA!important}
.panel-body{padding:16px}
.text-micro{font-family:var(--mn);font-size:10px;color:#828282!important}
.data-grid{display:grid;grid-template-columns:repeat(4,1fr);background:#141414;border:1px solid #2A2A2A;margin-bottom:16px}
.data-cell{padding:14px 12px;border-right:1px solid #2A2A2A}
.data-cell:last-child{border-right:none}
.data-cell .lbl{font-family:var(--mn);font-size:9px;letter-spacing:0.1em;text-transform:uppercase;color:#828282!important;margin-bottom:4px}
.data-cell .val{font-family:var(--mn);font-size:16px;font-weight:600;color:#FFFFFF!important}
.val.gain{color:#00D4AA!important}
.val.loss{color:#FF4757!important}
.mode-tabs{display:flex;border-bottom:1px solid #2A2A2A}
.mode-tab{flex:1;padding:12px;text-align:center;font-family:var(--mn);font-size:10px;letter-spacing:0.1em;text-transform:uppercase;color:#828282!important;cursor:pointer;border-right:1px solid #2A2A2A}
.mode-tab:last-child{border-right:none}
.mode-tab.active{color:#00D4AA!important;background:rgba(0,212,170,0.06);box-shadow:inset 0 -2px 0 #00D4AA}
.config-row{display:flex;justify-content:space-between;align-items:center;padding:14px 16px;border-bottom:1px solid #2A2A2A}
.config-row:last-child{border-bottom:none}
.config-key{font-family:var(--mn);font-size:11px;color:#AAAAAA!important;text-transform:uppercase}
.config-val{font-family:var(--mn);font-size:14px;font-weight:600;color:#00D4AA!important}
.stepper{display:flex;align-items:center;gap:10px}
.stepper button{width:28px!important;height:28px;background:#0D0D0D;border:1px solid #2A2A2A;color:#FFFFFF!important;font-family:var(--mn);font-size:16px;font-weight:700;cursor:pointer;padding:0!important;line-height:1}
.stepper button:hover:not(:disabled){border-color:#00D4AA;color:#00D4AA!important}
.stepper button:disabled{opacity:0.3;cursor:not-allowed}
.stepper .num{font-family:var(--mn);font-size:15px;font-weight:700;color:#FFFFFF!important;min-width:24px;text-align:center}
.scan-row{display:grid;grid-template-columns:24px 70px 1fr 50px;gap:10px;align-items:center;padding:10px 16px;border-bottom:1px solid #2A2A2A;font-family:var(--mn);font-size:12px}
.scan-row:last-child{border-bottom:none}
.scan-row.locked{background:rgba(0,212,170,0.06)}
.scan-row .rank{color:#828282!important}
.scan-row .sym{color:#FFFFFF!important;font-weight:600}
.scan-row.locked .sym{color:#00D4AA!important}
.scan-row .bar{height:3px;background:#2A2A2A;position:relative;overflow:hidden}
.scan-row .bar-fill{height:100%;background:#00D4AA}
.scan-row .score{text-align:right;color:#00D4AA!important;font-weight:600}
.chart-wrap{width:100%;height:280px;background:#0D0D0D;position:relative}
.chart-wrap canvas{display:block;width:100%;height:100%}
.data-table{width:100%;border-collapse:collapse;font-family:var(--mn);font-size:11px}
.data-table th{text-align:left;padding:10px 16px;font-size:9px;letter-spacing:0.1em;text-transform:uppercase;color:#828282!important;border-bottom:1px solid #2A2A2A;background:#141414}
.data-table td{padding:10px 16px;border-bottom:1px solid #2A2A2A;color:#FFFFFF!important}
.data-table .num{text-align:right;font-variant-numeric:tabular-nums}
.data-table .side-buy{color:#00D4AA!important;font-weight:700}
.data-table .side-sell{color:#FF4757!important;font-weight:700}
.data-table .gain{color:#00D4AA!important}
.data-table .loss{color:#FF4757!important}
.data-table .empty-row td{text-align:center;padding:32px 16px;color:#828282!important;font-size:11px}
.log-box{max-height:240px;overflow-y:auto;padding:8px 0}
.log-entry{display:flex;gap:10px;padding:6px 16px;font-family:var(--mn);font-size:11px;color:#AAAAAA!important;line-height:1.5;border-bottom:1px solid rgba(42,42,42,0.5)}
.log-entry .ts{color:#5A5A5A!important;flex-shrink:0}
.log-entry.ok{color:#00D4AA!important}
.log-entry.warn{color:#FFB800!important}
.log-entry.err{color:#FF4757!important}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:12px;min-height:24px}
.chips-empty{font-family:var(--mn);font-size:11px;color:#5A5A5A!important;font-style:italic}
.chip{display:inline-flex;align-items:center;gap:8px;background:rgba(0,212,170,0.08);border:1px solid #00D4AA;color:#00D4AA!important;padding:5px 10px;font-family:var(--mn);font-size:11px;font-weight:600}
.chip .x{cursor:pointer;color:#00D4AA!important;opacity:0.7;font-size:14px;font-weight:700}
.chip .x:hover{opacity:1;color:#FF4757!important}
.add-row{display:flex;gap:8px}
.add-row input{flex:1}
.add-row .btn{width:auto;padding:12px 20px;flex-shrink:0}
.field{margin-bottom:12px}
.field-label{display:block;font-family:var(--mn);font-size:10px;letter-spacing:0.08em;text-transform:uppercase;color:#AAAAAA!important;margin-bottom:6px;font-weight:500}
.bottom-nav{position:fixed;bottom:0;left:0;right:0;display:flex;background:#141414;border-top:1px solid #2A2A2A;z-index:100}
.nav-item{flex:1;padding:12px 4px;text-align:center;font-family:var(--mn);font-size:9px;letter-spacing:0.08em;text-transform:uppercase;color:#828282!important;cursor:pointer;border-right:1px solid #2A2A2A}
.nav-item:last-child{border-right:none}
.nav-item.active{color:#00D4AA!important;box-shadow:inset 0 2px 0 #00D4AA}
.toast-container{position:fixed;top:64px;right:16px;z-index:1000;max-width:300px}
.toast{background:#141414;border:1px solid #2A2A2A;border-left:2px solid #00D4AA;padding:12px 14px;font-family:var(--mn);font-size:11px;color:#FFFFFF!important;margin-bottom:8px;animation:sl .25s}
.toast.err{border-left-color:#FF4757}
.toast.warn{border-left-color:#FFB800}
@keyframes sl{from{transform:translateX(120%);opacity:0}to{transform:translateX(0);opacity:1}}
@media(max-width:600px){
  .data-grid{grid-template-columns:repeat(2,1fr)}
  .data-cell:nth-child(2){border-right:none}
  .data-cell:nth-child(3),.data-cell:nth-child(4){border-top:1px solid #2A2A2A}
  .chart-wrap{height:220px}
  .scan-row{grid-template-columns:20px 60px 1fr 44px;font-size:11px;padding:8px 12px}
}
/* Mobile strategy controls: preserve usable checkboxes on small screens. */
.strategy-switches{padding:14px 16px!important;gap:12px!important}
.strategy-switches label{min-height:44px;gap:14px;padding:6px 0;cursor:pointer;touch-action:manipulation}
.strategy-switches label>span{display:block;flex:1;line-height:1.5}
.strategy-switches label small{display:block;margin-top:2px}
.strategy-switches input[type="checkbox"]{
  -webkit-appearance:checkbox!important;appearance:auto!important;display:block!important;
  flex:0 0 24px!important;width:24px!important;min-width:24px!important;max-width:24px!important;
  height:24px!important;min-height:24px!important;margin:0 2px 0 10px!important;padding:0!important;
  border:1px solid #00D4AA!important;border-radius:3px!important;background:#0D0D0D!important;
  accent-color:#00D4AA;cursor:pointer;
}
.strategy-switches input[type="checkbox"]:focus-visible{outline:2px solid #00D4AA!important;outline-offset:3px}
.strategy-switches input[type="checkbox"]:disabled{opacity:.45;cursor:not-allowed}


/* EXNESSBOT PRO TERMINAL — visual refresh; preserves all existing IDs and actions */
:root{--bg:#080d18;--sf:#101827;--bd:#233149;--pr:#36d6c3;--ls:#ff647c;--wn:#f5bd55;--tx:#eef4ff;--tx2:#a9b8ce;--tx3:#71839e;--mn:ui-monospace,'SF Mono',Menlo,Consolas,monospace;--sn:Inter,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif}
html,body{background:radial-gradient(ellipse at 50% -18%,#172c48 0%,#0a1220 43%,#070b13 100%)!important;color:var(--tx)!important;font-family:var(--sn);letter-spacing:.01em}
body{padding-bottom:env(safe-area-inset-bottom)}
#app{max-width:1440px;margin:0 auto;padding-bottom:92px}
.topbar{padding:15px clamp(14px,3vw,30px);background:rgba(10,17,29,.88);backdrop-filter:blur(18px);border-bottom:1px solid rgba(120,153,194,.18);box-shadow:0 8px 30px #0003}
.topbar-brand{font-family:var(--sn);font-size:16px;letter-spacing:.12em;font-weight:850}
.topbar-brand:before{content:'◈';color:var(--pr);margin-right:9px}
.topbar-brand .accent,.login-brand .accent{color:var(--pr)!important}
.topbar-right{gap:12px;font-size:9px;flex-wrap:wrap}
.status-pill{padding:6px 10px;border:1px solid #29445a;border-radius:99px;background:#102337}
.status-dot{width:7px;height:7px;box-shadow:0 0 10px currentColor}
#account-mode-label{padding:6px 9px;border-radius:99px;background:#302817;border:1px solid #6a542c}
.page{animation:proFade .24s ease}
@keyframes proFade{from{opacity:.5;transform:translateY(4px)}to{opacity:1;transform:none}}
.pad{padding:clamp(13px,2.5vw,28px)}
.panel{background:linear-gradient(145deg,rgba(19,31,49,.96),rgba(12,21,35,.98));border:1px solid rgba(115,149,191,.2);border-radius:16px;margin-bottom:18px;overflow:hidden;box-shadow:0 12px 34px #0003}
.panel-header{padding:14px 17px;border-bottom:1px solid rgba(115,149,191,.16);background:rgba(255,255,255,.018)}
.panel-title{font-family:var(--sn);font-size:10px;font-weight:800;letter-spacing:.14em;color:#b8c9df!important}
.text-micro{font-family:var(--mn);font-size:9px;color:#8095b1!important}
.data-grid{gap:1px;background:#26364d;border:1px solid #26364d;border-radius:15px;overflow:hidden;margin-bottom:18px;box-shadow:0 12px 30px #0003}
.data-cell{background:linear-gradient(145deg,#15243a,#101a2a);padding:16px 15px;border:0;min-width:0}
.data-cell .lbl{font-family:var(--sn);font-size:9px;font-weight:750;letter-spacing:.13em;color:#91a6c1!important}
.data-cell .val{font-family:var(--mn);font-size:clamp(17px,3vw,23px);font-weight:750;letter-spacing:-.04em}
.val.gain{color:#39ddbd!important}.val.loss{color:#ff6c82!important}
.strategy-picker{padding:13px 14px 7px;gap:10px}
.strategy-card{grid-template-columns:minmax(0,1fr) auto;gap:8px;padding:11px;background:#0e1929;border:1px solid #2a3b54;border-radius:12px}
.strategy-choice{border:1px solid #30435e;border-radius:10px;background:linear-gradient(145deg,#14243a,#101a2a);padding:13px;min-height:74px}
.strategy-choice-name{font-family:var(--sn);font-size:12px;letter-spacing:.08em}
.strategy-choice-detail{font-family:var(--sn);font-size:10px;color:#93a7c1}
.strategy-choice.selected{border-color:var(--pr);background:linear-gradient(145deg,rgba(54,214,195,.16),rgba(20,43,62,.8));box-shadow:0 0 0 1px #36d6c333,0 8px 24px #36d6c314}
.strategy-choice.selected .strategy-choice-name{color:var(--pr)}
.strategy-engine-status{font:9px var(--mn);color:#8294ad}
.strategy-run{border-radius:9px;min-width:150px;padding:10px!important}
.strategy-selection-note{font:9px var(--mn);letter-spacing:.12em;padding:4px 15px 13px;color:#8095b1}
.config-row{padding:14px 17px;border-bottom:1px solid rgba(115,149,191,.13)}
.config-key{font-family:var(--sn);font-size:10px;font-weight:750;letter-spacing:.1em;color:#9fb1c9!important}
.config-val{font-family:var(--mn);font-size:14px;color:var(--pr)!important}
.stepper button{width:34px!important;height:34px;border-radius:9px;background:#14243a;border:1px solid #344b68}
.stepper .num{font-size:15px}
.btn{font-family:var(--sn);font-size:10px;font-weight:800;letter-spacing:.09em;border-radius:10px;padding:13px 16px;transition:transform .16s ease,filter .16s ease,background .16s ease}
.btn:active{transform:scale(.985)}
.btn-primary{background:linear-gradient(135deg,#42e1ca,#18b9aa)!important;color:#07151c!important;border:1px solid #5be9d5!important;box-shadow:0 7px 22px #1dc8b52a}
.btn-danger{background:linear-gradient(135deg,#ff7488,#e84765)!important;color:#fff!important;border:1px solid #ff8092!important}
.btn-ghost{border:1px solid #31445f;color:#b7c8df!important;background:#142137!important}
input,textarea,select{background:#0a1422!important;color:#edf5ff!important;border:1px solid #30435d!important;border-radius:9px!important;font-family:var(--sn)!important}
input:focus,textarea:focus,select:focus{border-color:var(--pr)!important;box-shadow:0 0 0 3px #36d6c31b}
#login{background:radial-gradient(ellipse at 50% 30%,#172f4b,#080d18 68%)}
.login-panel{max-width:410px;padding:34px 28px;background:linear-gradient(145deg,#15253b,#0d1727);border:1px solid #344967;border-radius:20px;box-shadow:0 24px 80px #0008}
.login-brand{font-family:var(--sn);font-size:21px;letter-spacing:.13em}
.login-sub{font-family:var(--sn);letter-spacing:.16em;color:#8da3bf!important}
.scan-row{padding:12px 17px;border-bottom:1px solid rgba(115,149,191,.12);font-family:var(--mn)}
.scan-row.locked{background:linear-gradient(90deg,#36d6c31b,transparent)}
.scan-row .sym{font-weight:800}
.scan-row .bar{height:5px;border-radius:99px;background:#293a52}
.scan-row .bar-fill{border-radius:99px;background:linear-gradient(90deg,#36d6c3,#6ca8ff)}
.chart-wrap{height:300px;background:#0a1422;border-radius:0 0 14px 14px}
.data-table{font-family:var(--sn);font-size:11px}
.data-table th{background:#132139;color:#90a6c3!important;font-family:var(--sn);font-weight:800}
.data-table td{border-bottom:1px solid #26364c}
.log-box{background:#0a1422}
.log-entry{font-size:10px;border-bottom:1px solid #1b2a3e}
.chip{border-radius:99px;background:#12343b;border:1px solid #287c7c;color:#67e6d5!important}
.bottom-nav{left:50%;transform:translateX(-50%);width:min(100%,1440px);padding-bottom:env(safe-area-inset-bottom);background:rgba(9,16,27,.94);backdrop-filter:blur(18px);border-top:1px solid #2a3c55;box-shadow:0 -12px 32px #0004}
.nav-item{font-family:var(--sn);font-size:9px;font-weight:750;letter-spacing:.07em;border:0;padding:13px 3px;color:#8497b2!important}
.nav-item.active{color:var(--pr)!important;box-shadow:inset 0 2px 0 var(--pr);background:linear-gradient(180deg,#36d6c314,transparent)}
.toast{border-radius:11px;background:#15253a;border:1px solid #38516e;border-left:3px solid var(--pr);box-shadow:0 12px 28px #0005}
.strategy-switches{background:#0d192a!important}
@media(min-width:900px){.pad{padding-top:24px}.data-grid{grid-template-columns:repeat(4,minmax(0,1fr))}.panel{border-radius:18px}.chart-wrap{height:360px}}
@media(max-width:600px){.topbar{padding:12px}.topbar-right{gap:7px}.data-cell{padding:13px 11px}.data-cell .val{font-size:18px}.strategy-card{grid-template-columns:minmax(0,1fr) auto}.strategy-run{min-width:118px;font-size:8px!important}.chart-wrap{height:230px}.scan-row{grid-template-columns:20px 60px 1fr 44px}.nav-item{font-size:8px;padding:12px 2px}}


/* AURORA UI POLISH — visual-only layer */
:root{
 --bg:#070d18;--sf:#0d1728;--bd:#203550;--pr:#42f5d7;--ls:#ff647c;
 --wn:#ffc66d;--tx:#edf6ff;--tx2:#9bb0c9;--tx3:#7188a5;
 --glow:0 0 28px rgba(66,245,215,.10);
}
html,body{background:radial-gradient(ellipse at 15% -10%,#15345a 0,transparent 38%),radial-gradient(ellipse at 95% 10%,#103b40 0,transparent 30%),#070d18!important;color:var(--tx)!important}
body{background-attachment:fixed!important}
.topbar{position:sticky;top:0;z-index:30;background:rgba(7,14,26,.88)!important;border-bottom:1px solid #28445f!important;backdrop-filter:blur(22px) saturate(150%);box-shadow:0 10px 35px #02071188}
.topbar:after{content:"";position:absolute;bottom:-1px;left:0;width:34%;height:1px;background:linear-gradient(90deg,var(--pr),transparent);box-shadow:0 0 12px var(--pr)}
.panel,.card,.strategy-card,.data-cell,.config-row{background:linear-gradient(145deg,rgba(17,34,55,.96),rgba(9,20,36,.96))!important;border:1px solid rgba(105,157,202,.20)!important;box-shadow:0 12px 32px rgba(0,0,0,.20),inset 0 1px rgba(255,255,255,.025);border-radius:15px}
.panel{position:relative;overflow:hidden}
.panel:before{content:"";position:absolute;inset:0 0 auto;height:1px;background:linear-gradient(90deg,transparent,rgba(66,245,215,.45),transparent);pointer-events:none}
.panel h2,.panel h3,.section-title{letter-spacing:.045em;color:#e8f7ff!important}
.data-grid{gap:11px}
.data-cell{transition:transform .18s ease,border-color .18s ease,box-shadow .18s ease}
.data-cell:hover,.strategy-card:hover{transform:translateY(-2px);border-color:rgba(66,245,215,.48)!important;box-shadow:var(--glow),0 14px 30px #02071188}
.data-cell .val{font-variant-numeric:tabular-nums;letter-spacing:-.035em;text-shadow:0 0 18px rgba(66,245,215,.12)}
button,.btn{border-radius:10px!important;font-weight:800!important;letter-spacing:.025em;transition:transform .16s ease,filter .16s ease,box-shadow .16s ease}
button:hover,.btn:hover{filter:brightness(1.12);transform:translateY(-1px);box-shadow:0 7px 22px rgba(66,245,215,.14)}
button:active,.btn:active{transform:translateY(0) scale(.985)}
.btn-primary,.primary,.btn.start{background:linear-gradient(110deg,#13bcae,#4cebd5)!important;color:#04131b!important;border:1px solid #71ffe9!important;box-shadow:0 5px 20px rgba(40,220,196,.18)}
input,select,textarea{background:#091526!important;color:#eaf6ff!important;border:1px solid #2a4563!important;border-radius:9px!important;accent-color:var(--pr)}
input:focus,select:focus,textarea:focus{outline:none!important;border-color:var(--pr)!important;box-shadow:0 0 0 3px rgba(66,245,215,.10)!important}
.chip,.badge,.status-pill{box-shadow:inset 0 0 12px rgba(66,245,215,.06);letter-spacing:.035em}
.chart-wrap{background:linear-gradient(180deg,#091729,#081321)!important;border:1px solid #203b58;border-top:0;box-shadow:inset 0 0 35px #0b263533}
.scan-row{transition:background .15s ease}
.scan-row:hover{background:rgba(66,245,215,.055)}
.scan-row .bar{background:#1b3049}
.scan-row .bar-fill{box-shadow:0 0 10px rgba(66,245,215,.28)}
.data-table th{background:#12243a!important;color:#a9c6dc!important}
.data-table td{color:#dce9f5}
.log-box{border:1px solid #203b58;border-radius:12px}
.bottom-nav{background:rgba(6,13,24,.94)!important;border-top:1px solid #28445f!important;backdrop-filter:blur(22px)}
.nav-item.active{color:var(--pr)!important;text-shadow:0 0 12px rgba(66,245,215,.38)}
a{color:#6debdc}
*{scrollbar-color:#2b4c68 #091526;scrollbar-width:thin}
@media(prefers-reduced-motion:no-preference){
 .topbar:after{animation:aurora-line 5s ease-in-out infinite alternate}
 @keyframes aurora-line{from{opacity:.45;width:20%}to{opacity:1;width:48%}}
}
@media(max-width:600px){
 .panel,.card{border-radius:13px}
 .data-grid{gap:8px}
 .data-cell{min-width:0}
 .topbar{backdrop-filter:blur(16px)}
}
/* Market asset-class labels */
.scan-row{grid-template-columns:22px minmax(86px,auto) minmax(40px,1fr) 48px;gap:9px}
.scan-row .sym-wrap{display:flex;flex-direction:column;align-items:flex-start;gap:3px;min-width:0}
.scan-row .sym{font-size:11px;letter-spacing:.015em;white-space:nowrap}
.market-tag{display:inline-flex;align-items:center;width:max-content;padding:2px 6px;border-radius:5px;font:700 8px/1.2 var(--sn);letter-spacing:.08em;border:1px solid #36516b;background:#14283d;color:#b8cee3}
.market-tag.tag-forex{color:#8ebaff;background:#122844;border-color:#31547c}
.market-tag.tag-metal{color:#ffd27a;background:#382b16;border-color:#77582b}
.market-tag.tag-energy{color:#ffad82;background:#392318;border-color:#78452e}
.market-tag.tag-crypto{color:#c6a6ff;background:#291d40;border-color:#584080}
.market-tag.tag-index{color:#75e7c2;background:#12352f;border-color:#286b59}
.market-tag.tag-market{color:#b8cee3}
@media(max-width:600px){.scan-row{grid-template-columns:18px 76px minmax(30px,1fr) 42px;gap:7px;padding:10px 11px}.market-tag{font-size:7px;padding:2px 5px}}
/* Individual market identity icons */
.scan-row .sym-line{display:flex;align-items:center;gap:7px;min-width:0}
.pair-flags{display:inline-flex;align-items:center;flex-shrink:0;padding:2px 4px;border-radius:7px;background:#14263b;border:1px solid #304b68;font:15px/1 var(--sn);letter-spacing:-5px;padding-right:8px}
.pair-flags span{display:inline-block;filter:saturate(1.12)}
.asset-icon{width:25px;height:25px;flex:0 0 25px;display:inline-flex;align-items:center;justify-content:center;border-radius:50%;font:800 12px/1 var(--sn);border:1px solid #49627d;background:#152a40;color:#dcecff}
.asset-icon.gold{color:#ffd27a;background:#3a2d16;border-color:#80602d}
.asset-icon.silver{color:#e1edf7;background:#293746;border-color:#657b91}
.asset-icon.platinum,.asset-icon.palladium{color:#c7d9e8;background:#263747}
.asset-icon.crypto{color:#d0b4ff;background:#2b2042;border-color:#634b8b;font-size:15px}
.asset-icon.energy{color:#ffb17e;background:#3a241a;border-color:#81502f;font-size:15px}
.asset-icon.index{color:#7be8c5;background:#14362f;border-color:#32725f;font-size:15px}
.asset-icon.other{color:#a9c5df}
@media(max-width:600px){.asset-icon{width:23px;height:23px;flex-basis:23px}.pair-flags{font-size:13px}.scan-row .sym-line{gap:5px}}

/* PREMIUM TERMINAL FINISH — CSS ONLY; preserves all application behavior */
:root{
 --bg:#07101d;--sf:#0c1929;--bd:#263d56;--pr:#48e6d0;
 --tx:#edf5ff;--tx2:#a7bad0;--tx3:#7890aa;
}
html,body{background-color:#07101d!important}
#app{max-width:1500px;margin:0 auto;min-height:100vh}
.topbar{min-height:62px;padding:12px clamp(14px,2.5vw,30px)!important}
.topbar-brand{font-size:18px!important;font-weight:900!important;letter-spacing:.075em;text-shadow:0 0 22px #45e7d033}
.topbar-right{align-items:center}
.status-pill{padding:7px 10px;border:1px solid #2b5361;border-radius:999px;background:#0c2330;font-size:9px;font-weight:850;letter-spacing:.08em}
.pad{width:min(100%,1180px);margin:0 auto;padding:18px clamp(12px,2vw,24px) 105px}
.data-grid{gap:12px;margin-bottom:14px}
.data-cell{min-height:92px;padding:16px!important;border-radius:14px!important}
.data-cell .lbl{font-size:9px!important;font-weight:850;letter-spacing:.13em;color:#8fa9c3!important}
.data-cell .val{font-size:clamp(20px,3vw,27px)!important;font-weight:850;line-height:1.15;margin-top:9px}
.panel{margin-bottom:14px;border-radius:16px!important}
.panel-header{min-height:48px;padding:13px 16px!important;border-bottom:1px solid rgba(125,166,203,.13)}
.panel-title{font-size:10px!important;font-weight:900!important;letter-spacing:.14em!important;color:#d9eafa!important}
.text-micro{font-size:9px!important;letter-spacing:.08em;color:#8fa9c3!important}
.strategy-picker{gap:10px;padding:14px!important}
.strategy-card{padding:12px!important;border-radius:12px!important;grid-template-columns:minmax(0,1fr) minmax(115px,auto)!important;gap:8px 12px!important}
.strategy-choice{border-radius:10px!important;background:#10243a!important;border:1px solid #2b4661!important}
.strategy-choice-name{font-weight:900!important;letter-spacing:.06em}
.strategy-choice-detail{color:#9db4ca!important}
.strategy-run{min-height:42px!important;font-size:9px!important}
.strategy-engine-status{font-size:9px!important}
.config-row{min-height:48px;padding:10px 15px!important;border-top:1px solid rgba(125,166,203,.10)}
.config-key{font-size:9px!important;font-weight:850!important;letter-spacing:.11em;color:#9bb2c9!important}
.config-val{font-size:11px!important;font-weight:800!important;color:#e5f5ff!important}
#start-btn{width:100%;min-height:48px;margin:2px 0 16px!important;font-size:11px!important;letter-spacing:.12em!important}
#ranking{padding:5px 10px 9px}
.scan-row{min-height:62px;padding:10px 9px!important;border-bottom:1px solid rgba(128,163,196,.12)!important;border-radius:9px;grid-template-columns:24px minmax(96px,auto) minmax(36px,1fr) 52px!important;gap:10px!important}
.scan-row.locked{background:linear-gradient(90deg,rgba(72,230,208,.09),transparent 78%)}
.scan-row .rank{font-size:10px!important;font-weight:900;color:#8fa9c3}
.scan-row.locked .rank{color:#ffd477}
.scan-row .sym{font-size:12px!important;font-weight:900!important;letter-spacing:.025em;color:#eff8ff!important}
.scan-row .sym-wrap{gap:4px!important}
.market-tag{font-size:7px!important;letter-spacing:.1em!important;border-radius:4px!important}
.pair-flags,.asset-icon{box-shadow:0 3px 10px #0004,inset 0 1px #ffffff12}
.scan-row .bar{height:5px!important;border-radius:99px!important;overflow:hidden}
.scan-row .bar-fill{height:100%;border-radius:99px!important;background:linear-gradient(90deg,#1caa9e,#59f2d9)!important}
.scan-row .score{font:800 10px var(--mn)!important;color:#cce5f4!important;text-align:right}
.chart-wrap{border-radius:0 0 14px 14px!important;min-height:245px}
#chart-symbol,#chart-timeframe{min-height:42px;padding:0 12px!important;font-size:12px!important;font-weight:750}
.bottom-nav{max-width:1500px!important;min-height:65px}
.nav-item{min-height:52px!important}
input,select,textarea{min-height:40px}
button:focus-visible,a:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid #48e6d0!important;outline-offset:2px}
@media(min-width:900px){
 .pad{padding-top:24px}
 .data-grid{grid-template-columns:repeat(4,minmax(0,1fr))}
 #page-dashboard .pad{display:grid;grid-template-columns:minmax(0,1.1fr) minmax(360px,.9fr);gap:14px;align-items:start}
 #page-dashboard .data-grid{grid-column:1/-1}
 #page-dashboard .data-grid,.panel{margin-bottom:0}
 #page-dashboard #start-btn{grid-column:1/-1}
 #page-dashboard .panel:has(#ranking){grid-column:2;grid-row:2/span 2}
 #page-dashboard .panel:has(.strategy-picker){grid-column:1;grid-row:2/span 2}
}
@media(max-width:600px){
 .topbar{min-height:56px;padding:10px 12px!important}
 .topbar-brand{font-size:15px!important}
 .topbar-right{gap:6px!important}
 #user-email-label{display:none}
 .pad{padding:12px 10px 100px}
 .data-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}
 .data-cell{min-height:78px;padding:12px!important}
 .data-cell .val{font-size:20px!important}
 .panel{border-radius:13px!important}
 .panel-header{padding:12px!important}
 .strategy-picker{padding:10px!important}
 .strategy-card{grid-template-columns:minmax(0,1fr) 112px!important;padding:9px!important;gap:7px!important}
 .strategy-choice{min-height:58px!important}
 .strategy-run{min-width:0!important;min-height:39px!important;padding:0 7px!important;font-size:8px!important}
 .scan-row{grid-template-columns:18px 82px minmax(25px,1fr) 42px!important;gap:6px!important;min-height:59px;padding:9px 5px!important}
 .scan-row .sym{font-size:10px!important}
 .market-tag{font-size:6px!important}
 .pair-flags{font-size:12px!important}
 .asset-icon{width:22px!important;height:22px!important;flex-basis:22px!important}
 .chart-wrap{min-height:220px}
 .bottom-nav{min-height:60px}
}
@media(prefers-reduced-motion:reduce){
 *,*::before,*::after{scroll-behavior:auto!important;animation:none!important;transition:none!important}
}
/* Exness-inspired market badges: compact circular currency flags and refined asset marks */
.pair-flags{width:29px;height:23px;box-sizing:border-box;padding:0 2px 0 0;gap:0;justify-content:center;overflow:hidden;border-radius:8px;background:linear-gradient(145deg,#152b40,#0b1828);border:1px solid #35516d;letter-spacing:0;font:15px/1 var(--sn)}
.pair-flags span{width:17px;height:17px;display:inline-flex;align-items:center;justify-content:center;flex:0 0 17px;border-radius:50%;overflow:hidden;background:#20354a;filter:saturate(1.08);font-size:14px}
.pair-flags span+span{margin-left:-5px;border:1px solid #0b1828}
.asset-icon{box-shadow:inset 0 1px 0 rgba(255,255,255,.09),0 2px 7px rgba(0,0,0,.22);font-weight:800;letter-spacing:-.3px}
.asset-icon.gold{background:linear-gradient(145deg,#59431e,#211b12);border-color:#a17a36;color:#ffe0a0}
.asset-icon.silver,.asset-icon.platinum,.asset-icon.palladium{background:linear-gradient(145deg,#43576a,#1b2938);border-color:#71869a;color:#f0f6fc}
.asset-icon.crypto{background:linear-gradient(145deg,#463366,#211a34);border-color:#795ca5;color:#e2d1ff}
.asset-icon.energy{background:linear-gradient(145deg,#58351f,#281b15);border-color:#95603c;color:#ffd0a5}
.asset-icon.index{background:linear-gradient(145deg,#1b5145,#122b29);border-color:#438d78;color:#a6f5dc}
@media(max-width:600px){.pair-flags{width:27px;height:22px}.pair-flags span{width:16px;height:16px;flex-basis:16px}}
</style>
</head>
<body>
<div style="position:fixed;top:10px;right:12px;z-index:99999;font:13px system-ui"><a href="/app" style="color:#00D4AA;text-decoration:none;border:1px solid #00D4AA;padding:8px 10px;border-radius:8px;background:#141414">Multi-user accounts</a></div>
<div class="toast-container" id="toasts"></div>
<div id="app">
  <div class="topbar">
    <div class="topbar-brand">EXNESS<span class="accent">BOT</span></div>
    <div class="topbar-right">
      <button id="install-app" class="btn btn-ghost" style="width:auto;min-height:32px;padding:6px 10px;font-size:10px;" type="button">INSTALL EXNESSBOT</button>
      <div class="status-pill"><div class="status-dot off" id="status-dot"></div><span id="status-text">HALTED</span></div>
      <span id="account-mode-label" style="color:#FFB800;font-size:10px;">ACCOUNT UNVERIFIED</span>
      <span id="user-email-label" style="color:#AAAAAA;font-size:10px;">—</span>
      <span style="color:#828282;cursor:pointer;font-weight:700;" onclick="doLogout()">EXIT</span>
    </div>
  </div>
  <div class="page active" id="page-dashboard">
    <div class="pad">
      <div class="data-grid">
        <div class="data-cell"><div class="lbl">EQUITY</div><div class="val" id="eq-equity">—</div></div>
        <div class="data-cell"><div class="lbl">TODAY P&L</div><div class="val" id="eq-pnl">—</div></div>
        <div class="data-cell"><div class="lbl">OPEN RISK</div><div class="val" id="eq-risk">0.0%</div></div>
        <div class="data-cell"><div class="lbl">WIN RATE</div><div class="val" id="eq-winrate">—</div></div>
      </div>
      <div class="panel">
        <div class="panel-header"><span class="panel-title">TRADING MODE</span><span class="text-micro" id="mode-meta">SCALP · 4 INDEPENDENT ENGINES</span></div>
        <div class="strategy-picker" aria-label="Independent strategy engines">
          <div class="strategy-card"><button type="button" id="strategy-scalp" class="strategy-choice" aria-pressed="false" onclick="setMode('scalp')"><span class="strategy-choice-name">SCALPING</span><span class="strategy-choice-detail">M5 · Fast entries</span></button><div class="strategy-engine-status" id="status-scalp">ENGINE STOPPED</div><button type="button" class="btn btn-primary strategy-run" id="run-scalp" onclick="controlStrategy('scalp')">START SCALP ENGINE</button></div>
          <div class="strategy-card"><button type="button" id="strategy-day" class="strategy-choice" aria-pressed="false" onclick="setMode('day')"><span class="strategy-choice-name">DAY TRADING</span><span class="strategy-choice-detail">Intraday setups</span></button><div class="strategy-engine-status" id="status-day">ENGINE STOPPED</div><button type="button" class="btn btn-primary strategy-run" id="run-day" onclick="controlStrategy('day')">START DAY ENGINE</button></div>
          <div class="strategy-card"><button type="button" id="strategy-swing" class="strategy-choice" aria-pressed="false" onclick="setMode('swing')"><span class="strategy-choice-name">SWING TRADING</span><span class="strategy-choice-detail">Longer moves</span></button><div class="strategy-engine-status" id="status-swing">ENGINE STOPPED</div><button type="button" class="btn btn-primary strategy-run" id="run-swing" onclick="controlStrategy('swing')">START SWING ENGINE</button></div>
          <div class="strategy-card"><button type="button" id="strategy-scalp_money" class="strategy-choice" aria-pressed="false" onclick="setMode('scalp_money')"><span class="strategy-choice-name">SCALP MONEY</span><span class="strategy-choice-detail">Trend · Breakout · Liquidity · M5</span></button><div class="strategy-engine-status" id="status-scalp_money">ENGINE STOPPED</div><button type="button" class="btn btn-primary strategy-run" id="run-scalp_money" onclick="controlStrategy('scalp_money')">START SCALP MONEY</button></div>
        </div>
        <div class="panel-body" style="padding:12px 14px;margin:0 14px 10px;border:1px solid rgba(54,214,195,.22);border-radius:12px;background:rgba(10,28,42,.45);">
          <div class="panel-title" style="margin-bottom:7px;">SCALP MONEY · ADAPTIVE LEARNING</div>
          <div id="scalp-money-learning" class="text-micro" style="white-space:pre-line;line-height:1.65;">Collecting DEMO close-outcomes for trend, breakout and liquidity setups.</div>
          <div style="display:flex;align-items:center;gap:10px;margin-top:12px;flex-wrap:wrap;">
            <label for="scalp-money-stage" class="text-micro">TRADING STAGE</label>
            <select id="scalp-money-stage" onchange="saveScalpMoneyStage(this.value)" style="min-width:190px;padding:10px;background:#101820;color:#fff;border:1px solid #526171;border-radius:6px;">
              <option value="A">A · Balanced Fast Scalper</option>
              <option value="B">B · Aggressive Fast Scalper</option>
              <option value="C">C · Ultra-fast Scalper</option>
            </select>
          </div>
          <div id="scalp-money-stage-detail" class="text-micro" style="margin-top:7px;">A · M5 entries with M15 trend context. Position count adapts to market quality within your saved maximum.</div>
        </div>
        <div class="strategy-selection-note" id="strategy-selection-note">EACH STRATEGY HAS ITS OWN ENGINE</div>
        <div class="config-row"><span class="config-key">MAX POSITIONS</span>
          <div class="stepper" id="strategy-position-stepper"><button onclick="changeMax(-1)" id="max-minus">−</button><div class="num" id="max-trades">1</div><button onclick="changeMax(1)" id="max-plus">+</button></div>
        </div>
        <div class="config-row"><span class="config-key">RISK / TRADE</span><span class="config-val" id="risk-per-trade">0.5%</span></div>
        <div style="margin-top:14px;padding:14px;border:1px solid #3B4652;border-radius:12px;background:rgba(18,25,34,.72);">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:8px;">
            <span style="font-size:12px;font-weight:800;letter-spacing:1px;color:#fff;">RISK MANAGEMENT</span>
          </div>
          <label for="risk-per-trade-input" style="display:block;font-size:11px;color:#B8C2CC;margin-bottom:7px;">RISK PER TRADE (%)</label>
          <div style="display:flex;align-items:center;gap:9px;margin-bottom:8px;">
            <input id="risk-per-trade-input" type="number" min="0.1" max="10" step="0.1" value="1" inputmode="decimal" aria-label="Risk per trade percentage" style="width:100px;min-height:42px;background:#101820;color:#fff;border:1px solid #526171;border-radius:8px;padding:8px;font-size:16px;">
            <button type="button" class="btn btn-primary" id="save-risk-per-trade-btn" onclick="saveRiskPerTrade()" style="min-height:42px;padding:0 18px;white-space:nowrap;">SAVE RISK</button>
          </div>
          <div id="risk-per-trade-current" style="font-size:10px;color:#00D4AA;margin-bottom:12px;">CURRENT RISK: 1% PER TRADE</div>
          <label for="daily-loss-limit-input" style="display:block;font-size:11px;color:#B8C2CC;margin:10px 0 7px;">STRATEGY DAILY LOSS LIMIT (0.1–20%)</label>
          <div style="display:flex;align-items:center;gap:9px;margin-bottom:8px;">
            <input id="daily-loss-limit-input" type="number" min="0.1" max="20" step="0.1" value="5" inputmode="decimal" aria-label="Strategy daily loss limit percentage" style="width:100px;min-height:42px;background:#101820;color:#fff;border:1px solid #526171;border-radius:8px;padding:8px;font-size:16px;">
            <button type="button" class="btn btn-primary" onclick="saveDailyLossLimit()" style="min-height:42px;padding:0 18px;white-space:nowrap;">SAVE DAILY LIMIT</button>
          </div>
          <div id="daily-loss-current" class="text-micro">This strategy pauses new entries when its own daily loss limit is reached.</div>
          <div id="scalp-money-basket-settings" style="display:none;margin-top:10px;">
            <label style="font-size:10px;color:#B8C2CC;">BASKET TAKE-PROFIT R:R<input id="basket-tp-rr" type="number" min="0.5" max="3" step="0.1" value="1"></label>
            <button type="button" class="btn" onclick="saveBasketRR()" style="margin-top:8px;">SAVE BASKET R:R</button>
            <div class="text-micro">Basket loss limit is calculated from the combined stop-risk of its entries.</div>
          </div>
          <div style="border-top:1px solid #303A45;margin-top:14px;padding-top:12px;">
            <label style="display:flex;align-items:center;gap:9px;font-size:11px;color:#fff;margin-bottom:12px;"><input id="adaptive-mode" type="checkbox" checked style="width:18px;height:18px;accent-color:#00D4AA;"> ADAPT SL / TP / COOLDOWN TO MARKET</label>
            <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
              <label style="font-size:10px;color:#B8C2CC;">STOP LOSS (ATR)<input id="stop-loss-atr" type="number" min="0.5" max="8" step="0.1" value="1.5" inputmode="decimal"></label>
              <label style="font-size:10px;color:#B8C2CC;">TAKE PROFIT (ATR)<input id="take-profit-atr" type="number" min="0.5" max="12" step="0.1" value="2" inputmode="decimal"></label>
              <label style="font-size:10px;color:#B8C2CC;">COOLDOWN (SECONDS)<input id="strategy-cooldown" type="number" min="0" max="7200" step="15" value="180" inputmode="numeric"></label>
            </div>
            <button type="button" class="btn btn-primary" onclick="saveStrategyExitSettings()" style="margin-top:10px;">SAVE EXIT SETTINGS</button>
            <div class="text-micro" style="margin-top:7px;">Manual values are used when adaptive mode is OFF. ATR means stop/target distance as a multiple of current ATR. Cooldown is per strategy and symbol.</div>
          </div>
        </div>
        <div class="config-row"><span class="config-key">UNIVERSE</span><span class="config-val" id="universe" style="font-size:11px;">SCANNER</span></div>
      </div>
      <button class="btn btn-primary" id="start-btn" style="margin-bottom:16px;" onclick="toggleBot()">START ENGINE</button>
      <div class="panel">
        <div class="panel-header"><span class="panel-title">MARKET SCANNER</span><span class="text-micro" id="scan-updated">LIVE</span></div>
        <div id="ranking"></div>
      </div>
    </div>
  </div>
  <div class="page" id="page-charts">
    <div class="pad">
      <div class="panel">
        <div class="panel-header"><span class="panel-title">MARKET CHART</span><span class="text-micro" id="chart-price-label">LIVE DATA</span></div>
        <div class="panel-body" style="display:flex;gap:8px;padding:10px 12px;">
          <select id="chart-symbol" aria-label="Market symbol" onchange="drawChart()" style="flex:1;min-width:0;"><option value="XAUUSD">XAUUSD</option></select>
          <select id="chart-timeframe" aria-label="Chart timeframe" onchange="drawChart()" style="width:92px;"><option>M5</option><option>M15</option><option>M30</option><option>H1</option><option>H4</option><option>D1</option></select>
        </div>
        <div class="panel-header"><span class="panel-title" id="chart-symbol-label">XAUUSD</span><span class="text-micro" id="chart-tf-label">M5</span></div>
        <div class="chart-wrap"><canvas id="chart-canvas"></canvas></div>
      </div>
    </div>
  </div>
  <div class="page" id="page-positions">
    <div class="pad">
      <div class="panel">
        <div class="panel-header"><span class="panel-title">OPEN POSITIONS</span><span class="text-micro" id="pos-count-label">0 OPEN</span></div>
        <table class="data-table">
          <thead><tr><th>SYMBOL</th><th>SIDE</th><th>LOTS</th><th class="num">P&L</th><th>ACTION</th></tr></thead>
          <tbody id="positions-body"><tr class="empty-row"><td colspan="5">NO OPEN POSITIONS</td></tr></tbody>
        </table>
      </div>
      <div style="display:flex;gap:8px;margin-bottom:16px;">
        
        <button class="btn btn-danger" style="flex:1;" onclick="closeAll()">CLOSE ALL</button>
      </div>
      <div class="panel">
        <div class="panel-header"><span class="panel-title">ACTIVITY LOG</span><span class="text-micro" id="log-count">0 EVENTS</span></div>
        <div class="log-box" id="log-box"><div class="log-entry"><span class="ts">--:--:--</span><span>Waiting…</span></div></div>
      </div>
    </div>
  </div>
  <div class="page" id="page-performance">
    <div class="pad">
      <div class="panel">
        <div class="panel-header"><span class="panel-title">EQUITY CURVE</span><span class="text-micro">ALL TIME</span></div>
        <div class="chart-wrap" style="height:240px;"><canvas id="equity-canvas"></canvas></div>
      </div>
      <div class="data-grid">
        <div class="data-cell"><div class="lbl">TOTAL TRADES</div><div class="val" id="perf-total">0</div></div>
        <div class="data-cell"><div class="lbl">WON / LOST</div><div class="val" id="perf-wl">0 / 0</div></div>
        <div class="data-cell"><div class="lbl">PROFIT FACTOR</div><div class="val" id="perf-pf">—</div></div>
        <div class="data-cell"><div class="lbl">MAX DRAWDOWN</div><div class="val" id="perf-dd">—</div></div>
      </div>
      <div class="panel" style="margin-top:16px;">
        <div class="panel-header"><span class="panel-title">BACKTEST</span><span class="text-micro" id="bt-status">READY</span></div>
        <div class="panel-body">
          <div style="display:flex;gap:8px;margin-bottom:12px;">
            <select id="bt-strategy" style="flex:1;"><option value="scalp">Scalp (M5)</option><option value="scalp_money">Scalp Money (M5)</option><option value="swing">Swing (H4 breakout)</option><option value="day">Day (H1 Bollinger + RSI)</option></select>
            <button class="btn" style="width:auto;padding:10px 20px;" onclick="runBT()">RUN</button>
          </div>
          <div class="field"><label class="field-label">ROUND-TRIP COMMISSION FRACTION</label><input id="bt-commission" type="number" min="0" max="0.01" step="0.00001" value="0.0002"></div>
          <div class="field"><label class="field-label">ROUND-TRIP SLIPPAGE FRACTION</label><input id="bt-slippage" type="number" min="0" max="0.01" step="0.00001" value="0"></div>
          <div class="text-micro">Current quoted spread is included as a proxy. These are price fractions, not account-currency amounts.</div>
          <div id="bt-results" style="font-family:var(--mn);font-size:11px;color:#AAAAAA;line-height:1.8;"></div>
        </div>
      </div>
    </div>
  </div>
  <div class="page" id="page-settings">
    <div class="pad">
      <div class="panel">
        <div class="panel-header"><span class="panel-title">ACCOUNT MODE</span><span class="text-micro" id="live-mode-status">DEMO / LIVE</span></div>
        <div class="panel-body">
          <div class="text-micro">Connect a verified DEMO or REAL account. REAL trading requires explicit account-specific authorization.</div>
          <button class="btn" style="margin-top:10px;" onclick="authorizeLive()">AUTHORIZE LIVE ACCOUNT</button>
          <div id="live-auth-result" class="text-micro" style="margin-top:8px;"></div>
        </div>
      </div>
      <div class="panel">
        <div class="panel-header"><span class="panel-title">EXNESS API KEYS</span><span class="text-micro" id="keys-badge">NOT SET</span></div>
        <div class="panel-body">
          <div class="field"><label class="field-label">API KEY</label><input type="password" id="api-key" placeholder="exnsk-..."></div>
          <div class="field"><label class="field-label">PRIVATE KEY (HEX)</label><textarea id="priv-key" placeholder="ed25519 private key" style="min-height:60px;resize:vertical;"></textarea></div>
          <div class="field"><label class="field-label">ACCOUNT ID</label><input type="text" id="acct-id" placeholder="e.g. 12345678"></div>
          <div class="field"><label class="field-label">GATEWAY HOST (FROM EXNESS DNS WIDGET)</label><input type="url" id="gateway-host" placeholder="https://your-gateway-host"></div>
          <button class="btn btn-primary" onclick="saveKeys()">VERIFY & SAVE ACCOUNT</button>
          <button class="btn" style="margin-top:8px;" onclick="testBroker()">TEST BROKER CONNECTION</button>
          <div id="broker-test-result" class="text-micro" style="margin-top:8px;"></div>
        </div>
      </div>
      <div class="panel">
        <div class="panel-header"><span class="panel-title">AUTO EXECUTION INTELLIGENCE</span><span class="text-micro">LIVE MARKET ADAPTATION</span></div>
        <div class="panel-body">
          <div class="text-micro" id="execution-auto-status" style="color:#36d6c3;white-space:pre-line;line-height:1.7;">AUTO MODE: waiting for live market data.</div>
          <div class="text-micro" id="learning-status" style="margin-top:10px;color:#36d6c3;white-space:pre-line;line-height:1.7;">LEARNING: collecting closed-trade evidence separately for Scalp, Day, Swing and Scalp Money.</div>
          <div class="text-micro" style="margin-top:10px;">Spread is measured and recorded; high spread reduces DEMO position risk instead of automatically rejecting a valid signal. Position, currency-exposure and daily-loss safeguards remain active.</div>
        </div>
      </div>
      <div class="panel">
        <div class="panel-header"><span class="panel-title">MARKET NEWS · FREE CALENDAR</span><span class="text-micro" id="news-feed-status">LOADING</span></div>
        <div class="panel-body">
          <div class="text-micro" id="news-filter-status" style="white-space:pre-line;line-height:1.7;margin-bottom:10px;">Checking economic calendar and entry protection…</div>
          <div id="news-events" style="font-family:var(--mn);font-size:10px;line-height:1.6;">Loading upcoming events…</div>
          <div class="text-micro" id="news-updated" style="margin-top:10px;">Source: Forex Factory public calendar · refreshes every 5 minutes · times shown in Uganda time.</div>
          <button class="btn" style="margin-top:10px;" onclick="loadNewsCalendar(true)">REFRESH NEWS</button>
          <div class="text-micro" style="margin-top:8px;">Calendar data is supplied by a third party and may be delayed or unavailable. A failed feed keeps the news entry filter fail-closed.</div>
        </div>
      </div>
      <div class="panel">
        <div class="panel-header"><span class="panel-title">DAY MODE WHITELIST</span><span class="text-micro" id="wl-badge">0 SYMBOLS</span></div>
        <div class="panel-body">
          <div class="chips" id="wl-chips"></div>
          <div class="add-row">
            <input type="text" id="wl-input" placeholder="e.g. AUDUSD" style="text-transform:uppercase;">
            <button class="btn" onclick="addWL()">ADD</button>
          </div>
        </div>
      </div>
    </div>
  </div>
  <div class="bottom-nav">
    <div class="nav-item active" data-page="dashboard" onclick="showPage('dashboard')">DASHBOARD</div>
    <div class="nav-item" data-page="charts" onclick="showPage('charts')">CHARTS</div>
    <div class="nav-item" data-page="positions" onclick="showPage('positions')">POSITIONS</div>
    <div class="nav-item" data-page="performance" onclick="showPage('performance')">PERF</div>
    <div class="nav-item" data-page="settings" onclick="showPage('settings')">SETTINGS</div>
  </div>
</div>
<script>
let mode='scalp',maxT=1,run=false,pos=[],lc=0,SYM='XAUUSD',wl=['EURUSD','GBPUSD'],eqHist=[],email='demo@local',demo=false,userRole='user';
let S={},lastHalt='';
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function showPage(n){
  document.querySelectorAll('.page').forEach(p=>p.classList.remove('active'));
  document.getElementById('page-'+n).classList.add('active');
  document.querySelectorAll('.nav-item').forEach(x=>x.classList.toggle('active',x.dataset.page===n));
  if(n==='charts')drawChart();
  if(n==='positions')loadManagementLog();
  if(n==='performance')loadEq();
  if(n==='settings'){loadKeys();loadWL();loadExecutionSettings();loadNewsCalendar();}
}
(function(){const nativeFetch=window.fetch.bind(window);window.fetch=async function(){const r=await nativeFetch.apply(null,arguments);
  try{const u=String((arguments[0]&&arguments[0].url)||arguments[0]||'');if(r.status===401&&u.indexOf('/api/')===0&&u.indexOf('/api/me')!==0&&u.indexOf('/api/users/login')!==0&&!window.__exbLeaving){window.__exbLeaving=true;location.replace('/login?reason=expired&next=/');}}catch(_){}
  return r;};})();
async function checkAuth(){
  try{
    const r=await fetch('/api/me',{credentials:'same-origin',cache:'no-store',headers:{'Accept':'application/json'}});
    const d=await r.json().catch(()=>({}));
    if(r.ok&&d.authenticated&&d.user&&d.user.role==='owner'){
      email=d.user.email;userRole='owner';
      document.getElementById('app').style.display='block';
      document.getElementById('user-email-label').textContent=d.user.full_name||d.user.email;
      await initApp();return true;
    }
    window.__exbLeaving=true;
    if(r.ok&&d.authenticated){location.replace('/app');return false;}
    location.replace('/login?next=/'+(d.reason==='session_expired'?'&reason=expired':''));return false;
  }catch(e){
    document.body.insertAdjacentHTML('beforeend','<div style="position:fixed;inset:0;display:grid;place-items:center;background:#0D0D0D;color:#ddd;font-family:sans-serif;text-align:center;padding:24px"><div>Cannot reach the server.<br><a style="color:#00D4AA" href="/">Try again</a></div></div>');
    return false;
  }
}
async function doLogout(){
  try{if(run){await toggleBot();}}catch(e){}
  try{await fetch('/api/users/logout',{method:'POST',credentials:'same-origin'});}catch(e){}
  window.__exbLeaving=true;location.replace('/login?reason=signedout');
}
async function initApp(){
  // Render the core dashboard first; secondary panels load without holding up sign-in.
  await loadStatus();
  void Promise.allSettled([renderRanking(),loadWL(),loadChartSymbols(),loadKeys(),loadEq(),loadScalpMoneyLearning(),loadScalpMoneyStage()]);
}
async function loadStatus(){
  try{
    const r=await fetch('/api/status');
    if(r.ok){
      const d=await r.json();S=d;
      run=d.running;maxT=d.max_trades;pos=d.positions||[];
      updateUI();updateBtn();fillPerf();
      if(d.halt_reason&&!d.running){if(d.halt_reason!==lastHalt){lastHalt=d.halt_reason;toast(d.halt_reason,'err');log(d.halt_reason,'err');}}
      else if(!d.halt_reason)lastHalt='';
    }
  }catch(e){}
}
function updateUI(){
  const enabled=(S&&S.enabled_strategies)||{scalp:true,day:true,swing:true,scalp_money:false};
  const running=(S&&S.strategy_running)||{};
  ['scalp','day','swing','scalp_money'].forEach(k=>{
    const el=document.getElementById('strategy-'+k),isOn=!!running[k];
    if(el){el.classList.toggle('selected',mode===k);el.setAttribute('aria-pressed',String(mode===k));el.disabled=false;}
    const st=document.getElementById('status-'+k),btn=document.getElementById('run-'+k);
    if(st){st.textContent=isOn?'ENGINE RUNNING':'ENGINE STOPPED';st.classList.toggle('on',isOn);}
    if(btn){const label=k==='scalp_money'?'SCALP MONEY':k.toUpperCase();btn.textContent=isOn?'STOP '+label+' ENGINE':'START '+label+' ENGINE';btn.classList.toggle('btn-danger',isOn);btn.classList.toggle('btn-primary',!isOn);}
  });
  const active=Object.keys(enabled).filter(k=>enabled[k]);
  document.getElementById('mode-meta').textContent='SELECTED: '+mode.toUpperCase();
  const note=document.getElementById('strategy-selection-note');
  if(note)note.textContent=Object.keys(running).filter(k=>running[k]).length+' INDEPENDENT ENGINES RUNNING';
  const accountMode=(S&&S.account_mode)||'UNKNOWN';
  const accountLabel=document.getElementById('account-mode-label');
  if(accountLabel){accountLabel.textContent=accountMode==='DEMO'?'EXNESS DEMO':accountMode==='REAL'?'EXNESS REAL':'ACCOUNT UNVERIFIED';accountLabel.style.color=accountMode==='REAL'?'#FFB800':accountMode==='DEMO'?'#00D4AA':'#FFB800';}
  const riskInput=document.getElementById('risk-per-trade-input');
  const selectedRiskProfile=((S&&S.strategy_risk_profiles)||{})[mode]||{};
  if(selectedRiskProfile.max_positions)maxT=Number(selectedRiskProfile.max_positions);
  const configuredRiskPct=Number(selectedRiskProfile.risk_per_trade_pct||1);
  const basketPanel=document.getElementById('scalp-money-basket-settings');
  if(basketPanel)basketPanel.style.display=mode==='scalp_money'?'block':'none';
  const basketRR=document.getElementById('basket-tp-rr');
  if(basketRR&&document.activeElement!==basketRR)basketRR.value=Number(selectedRiskProfile.basket_tp_rr||1);
  const effectiveRiskPct=configuredRiskPct;
  const openRiskPct=((S&&S.positions)||[]).filter(p=>String(p.strategy||'scalp')===mode).reduce((sum,p)=>sum+Number(p.risk||0),0)*100;
  const dailyLimitInput=document.getElementById('daily-loss-limit-input');
  const dailyLossLimit=Number(selectedRiskProfile.daily_loss_limit_pct||5);
  if(dailyLimitInput&&document.activeElement!==dailyLimitInput)dailyLimitInput.value=dailyLossLimit.toString();
  const dailyLossLabel=document.getElementById('daily-loss-current');
  if(dailyLossLabel)dailyLossLabel.textContent=mode.toUpperCase()+' DAILY LOSS STOP: '+dailyLossLimit.toFixed(1)+'% · OTHER STRATEGIES CONTINUE';
  if(riskInput){riskInput.min='0.1';riskInput.max='10';if(document.activeElement!==riskInput)riskInput.value=configuredRiskPct.toFixed(2).replace(/0+$/,'').replace(/\.$/,'');}
  const riskCurrent=document.getElementById('risk-per-trade-current');
  if(riskCurrent)riskCurrent.textContent=mode==='scalp_money'?'SCALP MONEY OWN RISK: '+effectiveRiskPct.toFixed(2)+'% PER ENTRY · MARKET-ADAPTIVE POSITIONS UP TO '+maxT:'TARGET RISK: '+effectiveRiskPct.toFixed(3).replace(/0+$/,'').replace(/\.$/,'')+'% PER TRADE · OPEN: '+openRiskPct.toFixed(3)+'%';
  const adaptiveInput=document.getElementById('adaptive-mode');
  if(adaptiveInput)adaptiveInput.checked=selectedRiskProfile.adaptive_mode!==false;
  const stopInput=document.getElementById('stop-loss-atr');
  if(stopInput&&document.activeElement!==stopInput)stopInput.value=Number(selectedRiskProfile.stop_loss_atr||1.5);
  const targetInput=document.getElementById('take-profit-atr');
  if(targetInput&&document.activeElement!==targetInput)targetInput.value=Number(selectedRiskProfile.take_profit_atr||2);
  const cooldownInput=document.getElementById('strategy-cooldown');
  if(cooldownInput&&document.activeElement!==cooldownInput)cooldownInput.value=Number(selectedRiskProfile.cooldown_seconds??180);
  const liveStatus=document.getElementById('live-mode-status');
  if(liveStatus)liveStatus.textContent=accountMode==='DEMO'?'DEMO ONLY · CONNECTED':'DEMO ONLY · NOT CONNECTED';
  document.getElementById('risk-per-trade').textContent=effectiveRiskPct.toFixed(2).replace(/0+$/,'').replace(/\.$/,'')+'% '+mode.toUpperCase();
  document.getElementById('universe').textContent='INDEPENDENT';
  document.getElementById('max-trades').textContent=String(maxT);
  const positionStepper=document.getElementById('strategy-position-stepper');if(positionStepper)positionStepper.style.display='flex';
  renderPos();updateEq();
}
async function toggleStrategy(strategy,enabled){
  const el=document.getElementById('strategy-'+strategy);
  try{
    const r=await fetch('/api/strategies',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({strategy,enabled})});
    const d=await r.json().catch(()=>({}));
    if(!r.ok)throw new Error(d.detail||'HTTP '+r.status);
    S={...(S||{}),enabled_strategies:d.enabled_strategies,running:d.running};
    run=!!d.running;updateUI();updateBtn();
    log(strategy.toUpperCase()+(enabled?' ENABLED':' DISABLED'),enabled?'ok':'warn');
  }catch(e){if(el)el.checked=!enabled;toast('Strategy update failed: '+e.message,'err');}
}
function setMode(m){mode=m;const p=((S&&S.strategy_risk_profiles)||{})[mode]||{};if(p.max_positions)maxT=p.max_positions;updateUI();}
async function saveDailyLossLimit(){
  const input=document.getElementById('daily-loss-limit-input');
  const value=Number(input&&input.value);
  if(!Number.isFinite(value)||value<0.1||value>20){toast('Set this strategy daily loss limit between 0.1% and 20%.','err');return;}
  try{
    const r=await fetch('/api/strategy-risk/'+mode,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({daily_loss_limit_pct:value})});
    const d=await r.json().catch(()=>({}));if(!r.ok)throw new Error(d.detail||('HTTP '+r.status));
    S={...(S||{}),strategy_risk_profiles:{...(S.strategy_risk_profiles||{}),[mode]:d}};
    updateUI();toast(mode.toUpperCase()+' daily loss limit saved: '+d.daily_loss_limit_pct+'%','ok');
  }catch(e){toast('Could not save daily loss limit: '+e.message,'err');}
}
async function saveBasketRR(){
  const value=Number(document.getElementById('basket-tp-rr').value);
  if(!Number.isFinite(value)||value<0.5||value>3){toast('Basket R:R must be 0.5–3.0.','err');return;}
  try{const r=await fetch('/api/strategy-risk/scalp_money',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({basket_tp_rr:value})});const d=await r.json().catch(()=>({}));if(!r.ok)throw new Error(d.detail||('HTTP '+r.status));S={...(S||{}),strategy_risk_profiles:{...(S.strategy_risk_profiles||{}),scalp_money:d}};updateUI();toast('Scalp Money basket R:R saved for new baskets.','ok');}catch(e){toast('Could not save basket R:R: '+e.message,'err');}
}
async function saveRiskPerTrade(){
  const input=document.getElementById('risk-per-trade-input');
  const value=Number(input&&input.value);
  const accountMode=(S&&S.account_mode)||'UNKNOWN';
  if(!Number.isFinite(value)||value<0.1||value>10){toast('Enter strategy risk from 0.1% to 10%.','err');return;}
  try{
    const r=await fetch('/api/strategy-risk/'+mode,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({risk_per_trade_pct:value})});
    const d=await r.json().catch(()=>({}));
    if(!r.ok)throw new Error(d.detail||('HTTP '+r.status));
    S={...(S||{}),strategy_risk_profiles:{...(S.strategy_risk_profiles||{}),[mode]:d}};
    input.value=Number(d.risk_per_trade_pct).toString();
    updateUI();
    toast(mode.toUpperCase()+' risk per trade saved: '+d.risk_per_trade_pct+'%','ok');
  }catch(e){toast('Could not save per-trade risk: '+e.message,'err');}
}
async function controlStrategy(strategy){
  const active=!!((S.strategy_running||{})[strategy]);
  try{
    const r=await fetch('/api/strategies/'+strategy+'/'+(active?'stop':'start'),{method:'POST'});
    const d=await r.json().catch(()=>({}));if(!r.ok)throw new Error(d.detail||'HTTP '+r.status);
    S={...(S||{}),...d};run=!!d.running;updateUI();updateBtn();
    log(strategy.toUpperCase()+(active?' ENGINE STOPPED':' ENGINE STARTED'),active?'warn':'ok');
  }catch(e){toast(strategy.toUpperCase()+' engine: '+e.message,'err');}
}
async function saveStrategyExitSettings(){
  const adaptiveMode=!!document.getElementById('adaptive-mode').checked;
  const stop=Number(document.getElementById('stop-loss-atr').value);
  const target=Number(document.getElementById('take-profit-atr').value);
  const cooldown=Number(document.getElementById('strategy-cooldown').value);
  if(!Number.isFinite(stop)||stop<0.5||stop>8||!Number.isFinite(target)||target<0.5||target>12||!Number.isInteger(cooldown)||cooldown<0||cooldown>7200){
    toast('Check SL (0.5–8 ATR), TP (0.5–12 ATR) and cooldown (0–7200 seconds).','err');return;
  }
  try{
    const r=await fetch('/api/strategy-risk/'+mode,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({adaptive_mode:adaptiveMode,stop_loss_atr:stop,take_profit_atr:target,cooldown_seconds:cooldown})});
    const d=await r.json().catch(()=>({}));if(!r.ok)throw new Error(d.detail||'HTTP '+r.status);
    S={...(S||{}),strategy_risk_profiles:{...(S.strategy_risk_profiles||{}),[mode]:d}};
    updateUI();toast(mode.toUpperCase()+' exit settings saved independently.','ok');
  }catch(e){toast('Exit settings update failed: '+e.message,'err');}
}
async function changeMax(d){
  const cap=10,n=Math.max(1,Math.min(cap,maxT+d));
  if(n===maxT)return;
  try{
    const r=await fetch('/api/strategy-risk/'+mode,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({max_positions:n})});
    const j=await r.json().catch(()=>({}));if(!r.ok)throw new Error(j.detail||'HTTP '+r.status);
    maxT=j.max_positions;S={...(S||{}),strategy_risk_profiles:{...(S.strategy_risk_profiles||{}),[mode]:j}};
  }catch(e){toast('Position limit update failed: '+e.message,'err');}
  document.getElementById('max-trades').textContent=maxT;
}
async function loadExecutionSettings(){
  try{
    const r=await fetch('/api/execution-settings');if(!r.ok)return;
    const d=await r.json();
    const auto=document.getElementById('execution-auto-status');
    if(auto){
      const rows=Object.entries(d.market_profiles||{}).map(([k,v])=>
        k.toUpperCase()+': '+v.regime+' | spread limit '+v.max_spread_atr_pct+'% ATR | volatility cap '+v.max_atr_ratio_pct+'% | cooldown '+v.symbol_cooldown_minutes+'m | slippage '+v.max_slippage_atr_pct+'% ATR'
      );
      auto.textContent='AUTO MODE: ON · thresholds recalculated from current market conditions\n'+(rows.join('\n')||'Market profiles appear when a strategy evaluates a live quote.');
    }
    const learning=document.getElementById('learning-status');
    if(learning && d.per_strategy){learning.textContent=Object.entries(d.per_strategy).map(([k,v])=>{const exp=v.expectancy_r===null?'n/a':v.expectancy_r+'R';const pf=v.profit_factor_r===null?'n/a':v.profit_factor_r;const warnings=(v.context_warnings||[]).length;const validation=v.validation||{};const validationText=validation.status||'COLLECTING';const setups=v.setup_performance||{};const setupText=Object.entries(setups).map(([n,m])=>n+': '+m.sample+' closes / '+(m.expectancy_r===null?'n/a':m.expectancy_r+'R')).join(', ');return k.toUpperCase()+': '+v.mode+' | '+v.sample+'/'+d.minimum_trades+' valid trades | expectancy '+exp+' | PF '+pf+' | context warnings '+warnings+' | OOS validation '+validationText+' ('+(validation.holdout_sample||0)+' holdout)'+(setupText?' | setups: '+setupText:'');}).join('\n');}
  }catch(e){}
}
async function loadScalpMoneyStage(){
  try{
    const r=await fetch("/api/scalp-money/stage");if(!r.ok)throw new Error("HTTP "+r.status);
    const d=await r.json();const el=document.getElementById("scalp-money-stage");
    if(el)el.value=d.stage||"A";updateScalpMoneyStageDetail(d);
  }catch(e){const d=document.getElementById("scalp-money-stage-detail");if(d)d.textContent="Stage settings unavailable; default stage A will be used."}
}
function updateScalpMoneyStageDetail(d){
  const el=document.getElementById("scalp-money-stage-detail");if(!el)return;
  const cfg=(d&&d.config)||{};el.textContent=(d.stage||"A")+" · "+(cfg.name||"Balanced Fast Scalper")+" · "+(cfg.entry_tf||"M5")+" entries / "+(cfg.context_tf||"M15")+" context · market-adaptive position count respects your saved maximum.";
}
async function saveScalpMoneyStage(stage){
  try{
    const r=await fetch("/api/scalp-money/stage",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({stage})});
    const d=await r.json().catch(()=>({}));if(!r.ok)throw new Error(d.detail||"HTTP "+r.status);
    updateScalpMoneyStageDetail(d);toast("Scalp Money stage set to "+stage+". Restart its engine to apply.","ok");
  }catch(e){toast("Could not save Scalp Money stage: "+e.message,"err");await loadScalpMoneyStage();}
}
async function loadScalpMoneyLearning(){
  const el=document.getElementById('scalp-money-learning');
  if(!el)return;
  try{
    const r=await fetch('/api/learning-status');
    if(!r.ok)throw new Error('HTTP '+r.status);
    const d=await r.json(),v=((d.strategies||{}).scalp_money)||{},sets=v.setup_performance||{};
    const fmt=x=>x===null||x===undefined?'n/a':Number(x).toFixed(3)+'R';
    const row=(name,key)=>{const m=sets[key]||{};return name+': '+(m.sample||0)+' closes · expectancy '+fmt(m.expectancy_r);};
    el.textContent='MODE: '+(v.mode||'OBSERVING')+' · VALID R-MULTIPLE CLOSES: '+(v.sample||0)+' · EXPECTANCY: '+fmt(v.expectancy_r)+' · PF: '+(v.profit_factor_r===null||v.profit_factor_r===undefined?'n/a':v.profit_factor_r)+' · OOS: '+((v.validation||{}).status||'COLLECTING')+'\n'+row('TREND PULLBACK','trend_pullback')+'\n'+row('RANGE BREAKOUT','range_breakout')+'\n'+row('LIQUIDITY SWEEP','liquidity_sweep');
  }catch(e){el.textContent='Learning status unavailable. It will retry when the dashboard is refreshed.';}
}
function marketSymbolIcon(symbol){
  const s=String(symbol||'').toUpperCase().replace(/[^A-Z0-9]/g,'');
  const flags={USD:'🇺🇸',EUR:'🇪🇺',GBP:'🇬🇧',JPY:'🇯🇵',CHF:'🇨🇭',CAD:'🇨🇦',AUD:'🇦🇺',NZD:'🇳🇿',CNY:'🇨🇳',HKD:'🇭🇰',SGD:'🇸🇬',SEK:'🇸🇪',NOK:'🇳🇴',MXN:'🇲🇽',ZAR:'🇿🇦',TRY:'🇹🇷',PLN:'🇵🇱',DKK:'🇩🇰'};
  if(s.length>=6 && flags[s.slice(0,3)] && flags[s.slice(3,6)])return '<span class="pair-flags"><span>'+flags[s.slice(0,3)]+'</span><span>'+flags[s.slice(3,6)]+'</span></span>';
  if(/^(XAU|GOLD)/.test(s))return '<span class="asset-icon gold">Au</span>';
  if(/^(XAG|SILVER)/.test(s))return '<span class="asset-icon silver">Ag</span>';
  if(/^(XPT|PLATINUM)/.test(s))return '<span class="asset-icon platinum">Pt</span>';
  if(/^(XPD|PALLADIUM)/.test(s))return '<span class="asset-icon palladium">Pd</span>';
  const coins={BTC:'₿',ETH:'◆',XRP:'✕',LTC:'Ł',BCH:'Ƀ',ADA:'₳',SOL:'◎',DOGE:'Ð',DOT:'●',AVAX:'▲',LINK:'⬡',BNB:'◆'};
  for(const code of Object.keys(coins)){if(s.startsWith(code))return '<span class="asset-icon crypto">'+coins[code]+'</span>';}
  if(/(USOIL|UKOIL|XTI|XBR|WTI|BRENT|NGAS|NATGAS)/.test(s))return '<span class="asset-icon energy">⚡</span>';
  if(/(US30|US500|NAS100|USTEC|UK100|GER40|DE40|JP225|AUS200|FRA40|EU50)/.test(s))return '<span class="asset-icon index">▥</span>';
  return '<span class="asset-icon other">◆</span>';
}
function marketAssetLabel(symbol){
  const s=String(symbol||'').toUpperCase().replace(/[^A-Z0-9]/g,'');
  if(/^(XAU|XAG|XPT|XPD)/.test(s)||/(GOLD|SILVER|PLATINUM|PALLADIUM)/.test(s))return 'METAL';
  if(/(BTC|ETH|XRP|LTC|BCH|ADA|SOL|DOGE|DOT|AVAX|LINK|BNB)/.test(s))return 'CRYPTO';
  if(/(USOIL|UKOIL|XTI|XBR|WTI|BRENT|NGAS|NATGAS)/.test(s))return 'ENERGY';
  if(/(US30|US500|NAS100|USTEC|UK100|GER40|DE40|JP225|AUS200|FRA40|EU50)/.test(s))return 'INDEX';
  if(/^[A-Z]{6}$/.test(s))return 'FOREX';
  return 'MARKET';
}
async function renderRanking(){
  let ranked=[];window.scannerError='';
  const box=document.getElementById('ranking');
  if(!box)return;
  try{
    const r=await fetch('/api/scanner',{cache:'no-store'});
    const d=await r.json().catch(()=>({}));
    if(!r.ok)throw new Error(d.detail||d.error||('HTTP '+r.status));
    if(d.error)throw new Error(d.error);
    ranked=Array.isArray(d.ranking)?d.ranking.filter(x=>x&&typeof x.symbol==='string'&&x.symbol.trim()&&Number.isFinite(Number(x.net))).map(x=>({...x,net:Number(x.net)})):[];
    if(ranked.length)SYM=ranked[0].symbol;
  }catch(e){window.scannerError=e&&e.message?e.message:'Unknown scanner error';}
  if(!ranked.length){
    box.innerHTML='<div class="chips-empty" style="padding:12px;">'+(window.scannerError?'SCANNER ERROR: '+esc(window.scannerError):'NO QUALIFYING MARKETS YET - check broker connection and scan logs')+'</div>';
    return;
  }
  const mx=Math.max(0,...ranked.map(r=>r.net));
  box.innerHTML=ranked.map((r,i)=>{
    const asset=marketAssetLabel(r.symbol),width=mx>0?Math.max(0,Math.min(100,(r.net/mx)*100)):0;
    return `<div class="scan-row ${i===0?'locked':''}">
      <div class="rank">${i===0?'★':i+1}</div>
      <div class="sym-wrap"><div class="sym-line">${marketSymbolIcon(r.symbol)}<div class="sym">${esc(r.symbol)}</div></div><span class="market-tag tag-${asset.toLowerCase()}">${asset}</span></div>
      <div class="bar"><div class="bar-fill" style="width:${width.toFixed(1)}%"></div></div>
      <div class="score">${r.net.toFixed(2)}</div>
    </div>`;
  }).join('');
}
const cc={};let chartRequestId=0;
async function getCandles(sym,tf){
  const k=sym+'_'+tf;
  if(cc[k]&&Date.now()-cc[k].t<30000)return {candles:cc[k].d,error:''};
  try{
    const r=await fetch(`/api/candles/${encodeURIComponent(sym)}?timeframe=${encodeURIComponent(tf)}&count=200`,{cache:'no-store'});
    let j={};try{j=await r.json();}catch(e){return {candles:[],error:'Invalid chart response (HTTP '+r.status+')'};}
    if(!r.ok)return {candles:[],error:j.detail||j.error||('HTTP '+r.status)};
    if(j.error)return {candles:[],error:String(j.error)};
    const raw=Array.isArray(j.candles)?j.candles:(Array.isArray(j.data)?j.data:[]);
    const d=raw.map(c=>({o:Number(c.open??c.o),h:Number(c.high??c.h),l:Number(c.low??c.l),c:Number(c.close??c.c)}))
      .filter(c=>[c.o,c.h,c.l,c.c].every(Number.isFinite)&&c.h>=c.l&&c.h>=Math.max(c.o,c.c)&&c.l<=Math.min(c.o,c.c));
    if(d.length){cc[k]={d,t:Date.now()};return {candles:d,error:''};}
    return {candles:[],error:'No valid candles returned for '+sym+' '+tf+' (received '+raw.length+')'};
  }catch(e){return {candles:[],error:'Chart request failed: '+(e&&e.message?e.message:'network error')};}
}
async function drawChart(){
  const requestId=++chartRequestId;
  const sym=document.getElementById('chart-symbol')?.value||SYM||'XAUUSD';
  const tf=document.getElementById('chart-timeframe')?.value||'M5';
  document.getElementById('chart-symbol-label').textContent=sym;
  document.getElementById('chart-tf-label').textContent=tf;
  document.getElementById('chart-price-label').textContent='LOADING…';
  const result=await getCandles(sym,tf);
  if(requestId!==chartRequestId)return;
  if(result.candles.length){
    drawCandles('chart-canvas',result.candles);
    const last=result.candles[result.candles.length-1];
    document.getElementById('chart-price-label').textContent='LAST '+last.c.toFixed(last.c>100?2:5);
  }else{
    document.getElementById('chart-price-label').textContent='NO DATA';
    noData('chart-canvas',result.error);
  }
}
async function loadChartSymbols(){
  try{
    const r=await fetch('/api/instruments');
    if(!r.ok)return;
    const d=await r.json(),items=d.symbols||[],sel=document.getElementById('chart-symbol');
    if(!sel)return;
    const current=sel.value||SYM||'XAUUSD';
    const all=[...new Set([...items,...wl,SYM].filter(Boolean))].sort();
    sel.innerHTML=all.map(x=>'<option value="'+esc(x)+'">'+esc(x)+'</option>').join('');
    sel.value=all.includes(current)?current:(all[0]||'XAUUSD');
  }catch(e){}
}
function noData(id,message=''){
  const cv=document.getElementById(id);if(!cv)return;
  const dpr=window.devicePixelRatio||1,rc=cv.getBoundingClientRect();if(!rc.width)return;
  cv.width=rc.width*dpr;cv.height=rc.height*dpr;
  const ctx=cv.getContext('2d');ctx.scale(dpr,dpr);
  ctx.fillStyle='#5A5A5A';ctx.font='11px ui-monospace,monospace';ctx.textAlign='center';
  ctx.fillText('NO DATA',rc.width/2,rc.height/2-9);
  if(message){ctx.font='9px ui-monospace,monospace';ctx.fillText(String(message).slice(0,90),rc.width/2,rc.height/2+12);}
}
function drawCandles(id,candles){
  const cv=document.getElementById(id);if(!cv||!candles.length)return;
  const dpr=window.devicePixelRatio||1,rc=cv.getBoundingClientRect();
  if(!rc.width)return;
  cv.width=rc.width*dpr;cv.height=rc.height*dpr;
  const ctx=cv.getContext('2d');ctx.scale(dpr,dpr);
  const W=rc.width,H=rc.height,pad={t:12,r:60,b:20,l:8};
  const cw=W-pad.l-pad.r,ch=H-pad.t-pad.b;
  const mn=Math.min(...candles.map(c=>c.l)),mx=Math.max(...candles.map(c=>c.h));
  const rng=mx-mn||0.0001,yMin=mn-rng*0.05,yMax=mx+rng*0.05,yR=yMax-yMin;
  const yF=p=>pad.t+ch-((p-yMin)/yR)*ch;
  const st=cw/candles.length,xF=i=>pad.l+st*i+st/2,bw=Math.max(1.5,st*0.62);
  ctx.font='10px ui-monospace,monospace';ctx.textAlign='left';ctx.textBaseline='middle';
  for(let i=0;i<=5;i++){
    const y=pad.t+(i/5)*ch,p=yMax-(i/5)*yR;
    ctx.strokeStyle='#2A2A2A';ctx.beginPath();ctx.moveTo(pad.l,y);ctx.lineTo(W-pad.r,y);ctx.stroke();
    ctx.fillStyle='#828282';ctx.fillText(p.toFixed(p>100?2:5),W-pad.r+6,y);
  }
  candles.forEach((c,i)=>{
    const b=c.c>=c.o,col=b?'#00D4AA':'#FF4757',x=xF(i);
    const tp=yF(Math.max(c.o,c.c)),bt=yF(Math.min(c.o,c.c));
    ctx.strokeStyle=col;ctx.lineWidth=1;ctx.beginPath();ctx.moveTo(x,yF(c.h));ctx.lineTo(x,yF(c.l));ctx.stroke();
    ctx.fillStyle=col;ctx.fillRect(x-bw/2,tp,bw,Math.max(1,bt-tp));
  });
  const last=candles[candles.length-1],ly=yF(last.c),lc=last.c>=last.o?'#00D4AA':'#FF4757';
  ctx.setLineDash([3,3]);ctx.strokeStyle=lc;ctx.lineWidth=1;
  ctx.beginPath();ctx.moveTo(pad.l,ly);ctx.lineTo(W-pad.r,ly);ctx.stroke();ctx.setLineDash([]);
  ctx.fillStyle=lc;ctx.fillRect(W-pad.r+2,ly-9,pad.r-4,18);
  ctx.fillStyle='#0D0D0D';ctx.font='bold 10px ui-monospace,monospace';
  ctx.fillText(last.c.toFixed(last.c>100?2:5),W-pad.r+6,ly);
}
async function loadEq(){
  try{const r=await fetch('/api/equity');if(r.ok){const d=await r.json();eqHist=d.curve||[];}}catch(e){eqHist=[];}
  drawEq();
}
function drawEq(){
  const cv=document.getElementById('equity-canvas');if(!cv)return;
  const dpr=window.devicePixelRatio||1,rc=cv.getBoundingClientRect();
  if(!rc.width)return;
  cv.width=rc.width*dpr;cv.height=rc.height*dpr;
  const ctx=cv.getContext('2d');ctx.scale(dpr,dpr);
  const W=rc.width,H=rc.height,pad={t:16,r:50,b:24,l:8};
  const cw=W-pad.l-pad.r,ch=H-pad.t-pad.b;
  if(eqHist.length<2){
    ctx.fillStyle='#5A5A5A';ctx.font='11px ui-monospace,monospace';ctx.textAlign='center';
    ctx.fillText('NO DATA YET',W/2,H/2);return;
  }
  const mn=Math.min(...eqHist.map(p=>p.value)),mx=Math.max(...eqHist.map(p=>p.value));
  const rng=mx-mn||1,yMin=mn-rng*0.1,yMax=mx+rng*0.1,yR=yMax-yMin;
  const yF=v=>pad.t+ch-((v-yMin)/yR)*ch;
  const st=cw/(eqHist.length-1),xF=i=>pad.l+st*i;
  for(let i=0;i<=4;i++){
    const y=pad.t+(i/4)*ch,v=yMax-(i/4)*yR;
    ctx.strokeStyle='#2A2A2A';ctx.beginPath();ctx.moveTo(pad.l,y);ctx.lineTo(W-pad.r,y);ctx.stroke();
    ctx.fillStyle='#828282';ctx.font='10px ui-monospace,monospace';
    ctx.textAlign='left';ctx.textBaseline='middle';
    ctx.fillText('$'+v.toFixed(0),W-pad.r+6,y);
  }
  ctx.beginPath();ctx.moveTo(xF(0),yF(eqHist[0].value));
  eqHist.forEach((p,i)=>ctx.lineTo(xF(i),yF(p.value)));
  ctx.lineTo(xF(eqHist.length-1),pad.t+ch);ctx.lineTo(xF(0),pad.t+ch);ctx.closePath();
  ctx.fillStyle='rgba(0,212,170,0.08)';ctx.fill();
  ctx.beginPath();ctx.moveTo(xF(0),yF(eqHist[0].value));
  eqHist.forEach((p,i)=>ctx.lineTo(xF(i),yF(p.value)));
  ctx.strokeStyle='#00D4AA';ctx.lineWidth=2;ctx.stroke();
}
async function toggleBot(){
  const url=run?'/api/stop':'/api/start';
  try{
    const r=await fetch(url,{method:'POST'});
    const d=await r.json().catch(()=>({}));
    if(!r.ok)throw new Error(d.detail||('HTTP '+r.status));
  }catch(e){toast('Request failed: '+e.message,'err');return;}
  log(run?'Engine STOPPED':'Engine STARTED · '+mode.toUpperCase(),run?'warn':'ok');
  await loadStatus();
}
function updateBtn(){
  const b=document.getElementById('start-btn');
  b.textContent=run?'STOP ENGINE':'START ENGINE';
  b.classList.toggle('btn-danger',run);b.classList.toggle('btn-primary',!run);
  const d=document.getElementById('status-dot');
  d.classList.toggle('on',run);d.classList.toggle('off',!run);
  document.getElementById('status-text').textContent=run?'RUNNING':'HALTED';
}

async function closePosition(id){
  if(!id)return;
  if(!confirm('Manually close this position at Exness market price?'))return;
  try{
    const r=await fetch('/api/positions/'+encodeURIComponent(id)+'/close',{method:'POST'});
    const d=await r.json().catch(()=>({}));
    if(!r.ok)throw new Error(d.detail||('HTTP '+r.status));
    log('Manually closed '+(d.symbol||'position'),'ok');
  }catch(e){toast('Manual close failed: '+e.message,'err');}
  await loadStatus();
}
async function closeAll(){
  if(!pos.length){toast('No open positions','warn');return;}
  const message=run?'Stop the engine and close all bot-tracked positions?':'Close all bot-tracked positions now?';
  if(!confirm(message))return;
  try{
    if(run){
      const stopped=await fetch('/api/stop',{method:'POST'});
      if(!stopped.ok)throw new Error('Could not stop engine (HTTP '+stopped.status+')');
      await loadStatus();
    }
    const r=await fetch('/api/close-all',{method:'POST'});
    if(!r.ok)throw new Error('HTTP '+r.status);
    const d=await r.json();
    log('Closed '+d.closed+' position(s)'+(d.failed?', '+d.failed+' failed':''),d.failed?'err':'ok');
  }catch(e){toast('Close failed: '+e.message,'err');}
  await loadStatus();
}
function renderPos(){
  document.getElementById('pos-count-label').textContent=pos.length+' OPEN';
  const b=document.getElementById('positions-body');
  if(!pos.length){b.innerHTML='<tr class="empty-row"><td colspan="5">NO OPEN POSITIONS</td></tr>';return;}
  b.innerHTML=pos.map(p=>{
    const v=p.pnl||0;
    return `<tr>
    <td>${esc(p.symbol)}</td>
    <td class="side-${p.side==='buy'?'buy':'sell'}">${esc(p.side).toUpperCase()}</td>
    <td>${(p.lots||0.01).toFixed(2)}</td>
    <td class="num ${v>=0?'gain':'loss'}">${v>=0?'+':'-'}$${Math.abs(v).toFixed(2)}</td>
    <td><button type="button" class="btn btn-danger" onclick="closePosition('${esc(p.id||'')}')" style="min-height:32px;padding:4px 9px;">CLOSE</button></td>
  </tr>`;}).join('');
}
function updateEq(){
  const ok=S.equity>0,t=S.today_pnl||0;
  document.getElementById('eq-equity').textContent=ok?'$'+S.equity.toFixed(2):'—';
  const e=document.getElementById('eq-pnl');
  e.textContent=ok?(t>=0?'+':'-')+'$'+Math.abs(t).toFixed(2):'—';
  e.className='val '+(ok?(t>=0?'gain':'loss'):'');
  const r=S.open_risk_pct||0,rk=document.getElementById('eq-risk');
  rk.textContent=r.toFixed(1)+'%';rk.className='val '+(r>4?'loss':'');
  const wr=S.stats&&S.stats.win_rate_pct;
  document.getElementById('eq-winrate').textContent=wr==null?'—':wr+'%';
}
function fillPerf(){
  const s=S.stats||{},f=(v,x)=>v==null?'—':v+(x||'');
  document.getElementById('perf-total').textContent=s.total||0;
  document.getElementById('perf-wl').textContent=(s.won||0)+' / '+(s.lost||0);
  document.getElementById('perf-pf').textContent=f(s.profit_factor);
  document.getElementById('perf-dd').textContent=f(s.max_drawdown_pct,'%');
}
async function saveKeys(){
  const k=document.getElementById('api-key').value.trim();
  const p=document.getElementById('priv-key').value.trim();
  const a=document.getElementById('acct-id').value.trim();
  const h=document.getElementById('gateway-host').value.trim();
   if(!k||!p||!a||!h){toast('All 4 fields required','err');return;}
  try{
    const r=await fetch('/api/keys',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({api_key:k,private_key:p,account_id:a,gateway_host:h})});
    if(!r.ok){let m=await r.text();try{const j=JSON.parse(m);m=(j.detail&&j.detail.message)||j.detail||m;}catch(_){}throw new Error(m);}
    toast('Keys saved','ok');log('API keys saved','ok');
    document.getElementById('api-key').value='';
    document.getElementById('priv-key').value='';
    await loadKeys();
  }catch(e){toast('Save failed: '+e.message,'err');}
}
async function authorizeLive(){
  const out=document.getElementById('live-auth-result');
  if(!confirm('Authorize this verified Exness REAL account for live trading? Real money can be lost.'))return;
  try{
    const r=await fetch('/api/live/authorize',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({confirmed:true})});
    const d=await r.json().catch(()=>({}));
    if(!r.ok)throw new Error(d.detail||'Authorization failed');
    out.textContent='LIVE ACCOUNT AUTHORIZED. Press START ENGINE separately.';
    toast('Live account authorized','warn');await loadStatus();
  }catch(e){out.textContent=e.message;toast(e.message,'err');}
}
async function testBroker(){
  const out=document.getElementById('broker-test-result');
  out.textContent='Testing read-only Exness connection…';
  try{
    const r=await fetch('/api/debug'); const d=await r.json();
    if(!r.ok||!d.connected) throw new Error(d.error||('HTTP '+r.status));
    S.account_mode=d.account_mode||'UNKNOWN';updateUI();
    out.textContent='CONNECTED · '+S.account_mode+' ACCOUNT · Equity: '+(d.equity??'not returned')+' · '+(d.currency||'');
    toast('Broker connection successful','ok');
  }catch(e){out.textContent='CONNECTION FAILED · '+e.message;toast('Connection failed','err');}
}
async function loadKeys(){
  try{
    const r=await fetch('/api/keys/status');
    if(r.ok){
      const s=await r.json(),b=document.getElementById('keys-badge');
      if(s.api_key_set&&s.private_key_set){
        b.textContent=s.encrypted?'READY · ENCRYPTED':'READY · PLAINTEXT';b.style.color=s.encrypted?'#00D4AA':'#FFB800';
      }else{b.textContent='NOT SET';b.style.color='#FFB800';}
    }
  }catch(e){}
}
async function loadWL(){
  try{const r=await fetch('/api/whitelist');if(r.ok){const d=await r.json();wl=d.whitelist||[];}}catch(e){}
  renderWL();await loadChartSymbols();
}
function renderWL(){
  document.getElementById('wl-badge').textContent=wl.length+' SYMBOLS';
  const box=document.getElementById('wl-chips');
  if(!wl.length){box.innerHTML='<span class="chips-empty">No symbols</span>';return;}
  box.innerHTML=wl.map(s=>`<div class="chip">${esc(s)}<span class="x" data-s="${esc(s)}" onclick="removeWL(this.dataset.s)">×</span></div>`).join('');
}
async function addWL(){
  const i=document.getElementById('wl-input'),s=i.value.trim().toUpperCase();
  if(!s||s.length<3){toast('Invalid symbol','err');return;}
  try{
    const r=await fetch('/api/whitelist',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({symbol:s})});
    if(!r.ok){let m='Rejected';try{m=(await r.json()).detail||m;}catch(e){}toast(m,'err');return;}
    wl=(await r.json()).whitelist;
  }catch(e){toast('Server unreachable','err');return;}
  i.value='';renderWL();log('Whitelist += '+s,'ok');
}
async function removeWL(s){
  if(wl.length<=1){toast('Keep at least 1','err');return;}
  try{
    const r=await fetch('/api/whitelist/'+encodeURIComponent(s),{method:'DELETE'});
    if(!r.ok)throw new Error('HTTP '+r.status);
    wl=(await r.json()).whitelist;
  }catch(e){toast('Remove failed: '+e.message,'err');return;}
  renderWL();log('Whitelist −= '+s,'warn');
}
async function runBT(){
  const st=document.getElementById('bt-strategy').value;
  const commission=Number(document.getElementById('bt-commission')?.value);
  const slippage=Number(document.getElementById('bt-slippage')?.value);
  const status=document.getElementById('bt-status');
  const res=document.getElementById('bt-results');
  if(!Number.isFinite(commission)||commission<0||commission>0.01||!Number.isFinite(slippage)||slippage<0||slippage>0.01){toast('Backtest cost fractions must be 0–0.01.','err');return;}
  status.textContent='RUNNING...';res.innerHTML='Running...';
  try{
    const r=await fetch('/api/backtest',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({strategy:st,symbol:SYM,commission:commission,slippage_fraction:slippage,compare_strategies:true})});
    if(!r.ok)throw new Error(await r.text());
    const d=await r.json(),s=d.stats;
    res.innerHTML=`<div style="color:${s.return_pct>=0?'#00D4AA':'#FF4757'};">RETURN: ${s.return_pct.toFixed(2)}%</div>
      <div>MAX DD: ${s.max_drawdown_pct.toFixed(2)}%</div>
      <div>WIN RATE: ${s.win_rate_pct.toFixed(2)}%</div>
      <div>PROFIT FACTOR: ${s.profit_factor.toFixed(2)}</div>
      <div>EXPECTANCY: ${s.expectancy_r.toFixed(3)} R/trade</div>
      <div>TRADES: ${s.trades} · ${esc(d.symbol)}</div>
      <div>OUT-OF-SAMPLE: ${d.out_of_sample_stats.trades} trades · ${d.out_of_sample_stats.expectancy_r.toFixed(3)}R expectancy</div>
      <div>WALK-FORWARD FOLDS: ${d.walk_forward.folds.map(f=>f.stats.expectancy_r.toFixed(2)+'R').join(' / ')}</div>
      <div>STRATEGY COMPARISON: ${d.strategy_comparison.filter(x=>x.available).map(x=>x.strategy.toUpperCase()+' '+x.out_of_sample_stats.expectancy_r.toFixed(2)+'R').join(' · ')}</div>`;
    status.textContent='DONE';
  }catch(e){res.innerHTML='<span style="color:#FF4757;">Failed: '+esc(e.message)+'</span>';status.textContent='ERROR';}
}
async function loadNewsCalendar(force=false){
  const status=document.getElementById('news-feed-status');
  const info=document.getElementById('news-filter-status');
  const box=document.getElementById('news-events');
  const updated=document.getElementById('news-updated');
  if(!box)return;
  if(status&&force)status.textContent='REFRESHING';
  try{
    const r=await fetch('/api/news-calendar'+(force?'?refresh=1':''),{cache:'no-store'});
    if(!r.ok)throw new Error('HTTP '+r.status);
    const d=await r.json();
    if(status)status.textContent=d.ok?'FEED ONLINE':'FEED UNAVAILABLE';
    if(info)info.textContent=d.ok
      ?('NEWS FILTER: '+(d.filter_enabled?'ON':'OFF')+' · '+(d.entry_blocked_for_scan_symbol?'ENTRIES PAUSED':'NO CURRENT NEWS PAUSE')+'\\nSCAN SYMBOL: '+esc(d.scan_symbol)+(d.block_reason?' · '+esc(d.block_reason):''))
      :'NEWS FILTER: '+(d.filter_enabled?'ON — FAIL-CLOSED':'OFF')+' · '+esc(d.error||'Calendar unavailable')+'\\nNew entries '+(d.filter_enabled?'remain blocked until the feed recovers.':'are not paused by the news filter.');
    if(!d.ok){
      box.innerHTML='<div style="color:#FFB800;">Calendar feed unavailable. '+esc(d.error||'No details')+'</div>';
    }else{
      const events=(d.events||[]).filter(e=>['high','medium'].includes(String(e.impact).toLowerCase())).slice(0,18);
      box.innerHTML=events.length?events.map(e=>{
        const impact=String(e.impact).toUpperCase();
        const color=impact==='HIGH'?'#FF4757':'#FFB800';
        const timing=e.minutes_until<0?Math.abs(Math.round(e.minutes_until))+'m ago':Math.round(e.minutes_until)+'m';
        return '<div style="padding:9px 0;border-bottom:1px solid #2A2A2A;">'
          +'<div style="display:flex;justify-content:space-between;gap:8px;"><span style="color:'+color+';font-weight:700;">'+esc(impact)+' · '+esc(e.currency)+'</span><span style="color:#AAAAAA;">'+esc(e.time_kampala)+' · '+timing+'</span></div>'
          +'<div style="color:#FFFFFF;margin-top:3px;">'+esc(e.title)+'</div>'
          +'<div style="color:#828282;margin-top:2px;">Previous: '+esc(e.previous||'—')+' · Forecast: '+esc(e.forecast||'—')+' · Actual: '+esc(e.actual||'—')+'</div>'
          +(e.in_block_window?'<div style="color:#FF4757;margin-top:2px;">ENTRY BLOCK WINDOW ACTIVE</div>':'')
          +'</div>';
      }).join(''):'<div style="color:#828282;">No upcoming high/medium impact events in the next 7 days.</div>';
    }
    if(updated)updated.textContent='Source: '+esc(d.source||'Free calendar')+' · Timezone: '+esc(d.timezone||'Africa/Kampala')+' · Last refresh: '+(d.updated_at?new Date(d.updated_at*1000).toLocaleString():'not yet refreshed');
  }catch(e){
    if(status)status.textContent='FEED ERROR';
    if(info)info.textContent='Could not load market news: '+e.message;
    box.textContent='News feed unavailable.';
  }
}
async function loadManagementLog(){
  try{
    const r=await fetch('/api/management-log',{cache:'no-store'});if(!r.ok)return;
    const d=await r.json(),events=Array.isArray(d.events)?d.events:[];
    const box=document.getElementById('log-box');if(!box)return;
    box.innerHTML=events.slice().reverse().map(e=>{
      const stamp=new Date(Number(e.time||0)*1000).toLocaleTimeString();
      const cls=e.level==='error'?'err':e.level==='warn'?'warn':e.level==='success'?'ok':'';
      return '<div class="log-entry '+cls+'"><span class="ts">'+esc(stamp)+'</span><span>'+esc((e.symbol?e.symbol+' · ':'')+e.message)+'</span></div>';
    }).join('')||'<div class="log-entry"><span class="ts">--:--:--</span><span>No management events yet.</span></div>';
    const count=document.getElementById('log-count');if(count)count.textContent=events.length+' EVENTS';
  }catch(e){}
}
function log(msg,type){
  lc++;
  const b=document.getElementById('log-box'),ts=new Date().toTimeString().slice(0,8);
  b.insertAdjacentHTML('afterbegin',`<div class="log-entry ${type||''}"><span class="ts">${ts}</span><span>${esc(msg)}</span></div>`);
  document.getElementById('log-count').textContent=lc+' EVENTS';
}
function toast(msg,type){
  const e=document.createElement('div');
  e.className='toast '+(type||'');e.textContent=msg;
  document.getElementById('toasts').appendChild(e);
  setTimeout(()=>e.remove(),3000);
}
window.addEventListener('resize',()=>{
  if(document.getElementById('page-charts').classList.contains('active'))drawChart();
  if(document.getElementById('page-performance').classList.contains('active'))drawEq();
});
setInterval(()=>{if(document.getElementById('page-charts')?.classList.contains('active'))drawChart();},15000);
setInterval(()=>{if(document.getElementById('page-settings')?.classList.contains('active'))loadNewsCalendar();},300000);
let installPromptEvent = null;
const installButton = document.getElementById('install-app');
window.addEventListener('beforeinstallprompt', event => { event.preventDefault(); installPromptEvent = event; if (installButton) installButton.style.display = 'inline-flex'; });
if (installButton) installButton.addEventListener('click', async () => { if (!installPromptEvent) { toast('Use Chrome menu > Install app or Add to Home screen.'); return; } installPromptEvent.prompt(); await installPromptEvent.userChoice; installPromptEvent = null; installButton.style.display = 'none'; });
window.addEventListener('appinstalled', () => toast('ExnessBot installed.'));
if ('serviceWorker' in navigator) window.addEventListener('load', () => navigator.serviceWorker.register('/sw.js').catch(() => {}));
checkAuth();
let dashboardRefreshBusy=false;
setInterval(async()=>{
  if(dashboardRefreshBusy||document.getElementById('app').style.display==='none')return;
  dashboardRefreshBusy=true;
  try{
    await loadStatus();
    if(document.getElementById('page-performance').classList.contains('active'))await loadEq();
  }finally{dashboardRefreshBusy=false;}
},15000);
</script>
<footer class="creator-risk-footer" role="contentinfo" style="max-width:1100px;margin:28px auto 18px;padding:18px 20px;border-top:1px solid #334155;color:#aebdca;font:13px/1.6 system-ui,sans-serif">
  <div style="color:#e8f1f7;font-weight:700;letter-spacing:.04em">Created by Conrad</div>
  <div style="margin-top:8px"><strong>Risk disclaimer:</strong> ExnessBot is a software tool, not a financial adviser, broker, or investment service. Forex and CFD trading involve substantial risk and may result in the loss of some or all of your capital. Trading signals, automation, backtests, statistics, and adaptive-learning outputs do not guarantee future results. Past performance is not indicative of future performance. Prices, spreads, slippage, execution delays, outages, and broker conditions can cause losses, including losses greater than expected. Use DEMO mode to test, monitor the system, and only trade funds you can afford to lose. You are solely responsible for your account, settings, and trading decisions. Nothing in this dashboard is financial, investment, tax, or legal advice.</div>
  <div style="margin-top:9px"><a href="__COPYRIGHT_URL__" target="_blank" rel="noopener noreferrer" style="color:#828282;text-decoration:none;border-bottom:1px solid transparent" onmouseover="this.style.color='#00D4AA';this.style.borderBottomColor='#00D4AA'" onmouseout="this.style.color='#828282';this.style.borderBottomColor='transparent'">© 2026 ExnessBot | Created by Conrad</a></div>
  <div style="margin-top:6px;font-size:11px;color:#666">Exness is a third-party trademark; this project is not affiliated with or endorsed by Exness.</div>
</footer>
</body>
</html>"""

assert MAX_CONFIGURED_RISK_PER_TRADE <= HARD_MAX_RISK_PER_TRADE

# ---------- STORAGE ----------
_IO = threading.RLock()

def _save(path, data):
    """Atomic write, owner-only permissions from the first byte."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    with _IO:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f: json.dump(data, f)
        os.replace(tmp, path)

def _load(path, default=None):
    if not path.exists(): return default or {}
    try:
        with open(path) as f: return json.load(f)
    except Exception: return default or {}

DEMO_RISK_MAX_PCT=10.0
DEMO_MAX_POSITIONS=10
LIVE_MAX_RISK_PER_TRADE=0.10
LIVE_MAX_POSITIONS=10
LIVE_MAX_COMBINED_OPEN_RISK=0.10

def account_risk_profile(mode=None):
    mode = mode if mode in ("DEMO","REAL") else "DEMO"
    data = _load(ACCOUNT_RISK_FILE,{})
    profiles = data.get("profiles",{}) if isinstance(data,dict) else {}
    item = profiles.get(mode,{}) if isinstance(profiles,dict) else {}
    if not isinstance(item,dict): item={}
    if mode=="REAL":
        defaults={"risk_per_trade_pct":1.0,"max_positions":3}
        rmax,pmax=LIVE_MAX_RISK_PER_TRADE*100,LIVE_MAX_POSITIONS
    else:
        defaults={"risk_per_trade_pct":1.0,"max_positions":3}
        rmax,pmax=DEMO_RISK_MAX_PCT,DEMO_MAX_POSITIONS
        item={**defaults,**{k:data[k] for k in defaults if k in data},**item}
    def num(k,default,lo,hi):
        try:v=float(item.get(k,default))
        except (TypeError,ValueError):v=default
        if not math.isfinite(v):v=default
        return round(max(lo,min(v,hi)),2)
    rmin=0.25
    risk=num("risk_per_trade_pct",defaults["risk_per_trade_pct"],0.1,min(rmax,HARD_MAX_RISK_PER_TRADE*100.0))
    try:slots=int(item.get("max_positions",defaults["max_positions"]))
    except (TypeError,ValueError):slots=defaults["max_positions"]
    daily_loss=num("daily_loss_limit_pct",5.0,0.1,20.0)
    return {"risk_per_trade_pct":risk,"max_positions":max(1,min(slots,pmax,10)),"daily_loss_limit_pct":daily_loss}

def save_account_risk_profile(mode,**updates):
    if mode not in ("DEMO","REAL"): raise ValueError("Verified DEMO or REAL account required.")
    data=_load(ACCOUNT_RISK_FILE,{})
    if not isinstance(data,dict):data={}
    profiles=data.get("profiles",{})
    if not isinstance(profiles,dict):profiles={}
    profile=account_risk_profile(mode);profile.update(updates);profiles[mode]=profile
    data["profiles"]=profiles
    if BOT_STATE.get("account_mode")==mode:
        data["risk_per_trade_pct"]=profile["risk_per_trade_pct"]
    _save(ACCOUNT_RISK_FILE,data)
    return profile

def apply_account_risk_profile(mode):
    p=account_risk_profile(mode)
    BOT_STATE["risk_per_trade"]=p["risk_per_trade_pct"]/100.0
    BOT_STATE["max_trades"]=p["max_positions"]
    return p

def load_risk_per_trade(mode=None):
    active=mode or globals().get("BOT_STATE",{}).get("account_mode") or "DEMO"
    return account_risk_profile(active)["risk_per_trade_pct"]/100.0

def load_execution_settings():
    """System-owned execution guardrails; legacy manual values are intentionally ignored."""
    return {"max_spread_atr_pct": 25.0, "symbol_cooldown_minutes": 3,
            "max_open_positions": 10,
            "max_atr_ratio_pct": 250.0, "currency_exposure_cap_pct": 20.0,
            "max_slippage_atr_pct": 10.0}

def adaptive_execution_settings(strategy, base=None):
    """Evidence-based strategy profile, bounded by fixed system guardrails."""
    return adaptive.get_settings(ADAPTIVE_LEARNING_FILE, strategy, base or load_execution_settings())

_MARKET_EXECUTION_STATE = {}

def volatility_atr_baseline(candles, period=14, window=30, step=5):
    """Compare latest ATR with a median of prior rolling ATR windows.

    The baseline excludes the newest ATR period, avoiding comparisons against
    expanding prefixes that can mix older price regimes with current volatility.
    """
    if not isinstance(candles, (list, tuple)) or len(candles) < window + period:
        return None, None
    historical = []
    last_end = len(candles) - period
    for end in range(window, last_end + 1, step):
        value = atr(candles[end - window:end], period)
        if math.isfinite(value) and value > 0:
            historical.append(value)
    if len(historical) < 3:
        return None, None
    historical.sort()
    middle = len(historical) // 2
    baseline = (historical[middle] if len(historical) % 2
                else (historical[middle - 1] + historical[middle]) / 2.0)
    current = atr(candles, period)
    if not math.isfinite(current) or current <= 0 or baseline <= 0:
        return None, None
    return current, current / baseline * 100.0


def market_adaptive_execution_settings(strategy, learned, atr_ratio_pct=None):
    """Recalculate entry-quality thresholds from the current volatility regime."""
    strategy = str(strategy or "scalp").lower()
    defaults = {
        "scalp": {"spread": 22.0, "cooldown": 3, "atr_cap": 230.0, "slippage": 6.0},
        "day":   {"spread": 24.0, "cooldown": 10, "atr_cap": 280.0, "slippage": 8.0},
        "swing": {"spread": 28.0, "cooldown": 20, "atr_cap": 350.0, "slippage": 10.0},
    }.get(strategy, {"spread": 13.0, "cooldown": 6, "atr_cap": 230.0, "slippage": 6.0})
    ratio = float(atr_ratio_pct) if atr_ratio_pct is not None and math.isfinite(float(atr_ratio_pct)) else 100.0
    stress = max(0.0, min(1.5, (ratio - 100.0) / 200.0))
    learned = learned if isinstance(learned, dict) else {}
    # Historical evidence may make the profile more defensive, never less strict
    # than the live-market calculation below.
    spread_base = min(float(learned.get("max_spread_atr_pct", defaults["spread"])), defaults["spread"])
    cooldown_base = max(float(learned.get("symbol_cooldown_minutes", defaults["cooldown"])), defaults["cooldown"])
    slippage_base = min(float(learned.get("max_slippage_atr_pct", defaults["slippage"])), defaults["slippage"])
    atr_cap_base = min(float(learned.get("max_atr_ratio_pct", defaults["atr_cap"])), defaults["atr_cap"])
    out = dict(learned)
    out.update({
        "max_spread_atr_pct": round(max(4.0, min(30.0, spread_base * (1.0 - 0.30 * min(stress, 1.0)))), 1),
        "symbol_cooldown_minutes": int(max(0, min(90, round(cooldown_base * (1.0 + 1.5 * stress))))),
        "max_atr_ratio_pct": round(max(140.0, min(500.0, atr_cap_base - 35.0 * min(stress, 1.0))), 1),
        "max_slippage_atr_pct": round(max(2.0, min(15.0, slippage_base * (1.0 - 0.25 * min(stress, 1.0)))), 1),
        "max_open_positions": min(int(learned.get("max_open_positions", 10)), 10),
        "currency_exposure_cap_pct": min(float(learned.get("currency_exposure_cap_pct", 20.0)), 20.0),
        "market_regime": "HIGH_VOLATILITY" if stress >= 0.75 else ("ELEVATED" if stress >= 0.25 else "NORMAL"),
        "volatility_stress": round(stress, 2),
    })
    return out

def adaptive_session_utc():
    hour = datetime.now(timezone.utc).hour
    if 0 <= hour < 7: return "asia"
    if 7 <= hour < 13: return "london"
    if 13 <= hour < 21: return "new_york"
    return "rollover"

def configured_risk_per_trade():
    try:risk=float(BOT_STATE.get("risk_per_trade",0.01))
    except (TypeError,ValueError):risk=0.01
    if not math.isfinite(risk):risk=0.01
    cap=DEMO_RISK_MAX_PCT/100.0
    return max(0.001,min(risk,cap))



_kc = {"m": None, "d": {}}
def _kdf(salt): return hashlib.scrypt(KEYS_PASSPHRASE.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)

_KEYS_FILE_AAD = b"exnessbot|owner-keys-file|v2"

def save_keys(k, p, a, gateway_host):
    gateway_host = gateway_host.strip().rstrip("/")
    if not gateway_host.startswith("https://"):
        raise ValueError("Gateway host must be the HTTPS host copied from the Exness DNS widget")
    if not app_database.credential_encryption_ready():
        # Fail closed: broker secrets are never written to disk in plaintext.
        raise ValueError("KEYS_PASSPHRASE (20+ characters) must be set before broker keys can be saved")
    data = {"api_key": k, "private_key_hex": p, "account_id": a, "gateway_host": gateway_host}
    blob = app_database.encrypt_secret(json.dumps(data).encode(), _KEYS_FILE_AAD)
    _save(KEYS_FILE, {"v": 2, "blob": base64.b64encode(blob).decode()}); _kc["m"] = None

def load_keys():
    try: m = KEYS_FILE.stat().st_mtime_ns
    except OSError: return {}
    if _kc["m"] == m: return _kc["d"]
    d = _load(KEYS_FILE, {})
    if d.get("v") == 2:
        try:
            d = json.loads(app_database.decrypt_secret(base64.b64decode(d["blob"]), _KEYS_FILE_AAD))
        except Exception:
            print("[keys] cannot decrypt keys.json (wrong or missing KEYS_PASSPHRASE?)"); d = {}
    elif d.get("v") == 1:                      # written by an earlier release (PyNaCl SecretBox)
        try:
            import nacl.secret
            d = json.loads(nacl.secret.SecretBox(_kdf(base64.b64decode(d["salt"]))).decrypt(base64.b64decode(d["blob"])))
        except Exception:
            print("[keys] cannot read legacy keys.json (wrong KEYS_PASSPHRASE, or PyNaCl is not installed)"); d = {}
    _kc.update(m=m, d=d); return d

def live_authorization_valid():
    """Validate the owner's explicit REAL authorization against the currently connected account."""
    try:
        keys = load_keys()
        auth = _load(LIVE_AUTH_FILE, {})
        return bool(
            BOT_STATE.get("account_mode") == "REAL"
            and keys.get("account_id")
            and auth.get("authorized") is True
            and str(auth.get("account_id") or "") == str(keys.get("account_id"))
            and auth.get("confirmed_at")
        )
    except Exception:
        return False

def keys_status():
    k = load_keys(); a = k.get("account_id", "")
    return {"api_key_set": bool(k.get("api_key")), "private_key_set": bool(k.get("private_key_hex")),
            "gateway_host_set": bool(k.get("gateway_host") or os.getenv("EXN_DISCOVERY_BASE_URL")),
            "account_id": ("****" + a[-4:]) if a else "", "api_key_hint": "****" + (k.get("api_key", "")[-4:] or ""),
            "encrypted": _load(KEYS_FILE, {}).get("v") in (1, 2)}

def _migrate_keys():
    d = _load(KEYS_FILE, {})
    if app_database.credential_encryption_ready() and d.get("api_key") and d.get("private_key_hex"):
        save_keys(d["api_key"], d["private_key_hex"], d.get("account_id", ""), d.get("gateway_host", os.getenv("EXN_DISCOVERY_BASE_URL", ""))); print("[keys] encrypted existing keys.json")
try: _migrate_keys()
except Exception as e: print(f"[keys] migrate failed: {e}")

def load_whitelist(): return _load(WL_FILE, {"whitelist": ["EURUSD", "GBPUSD"]}).get("whitelist", [])
def save_whitelist(s): _save(WL_FILE, {"whitelist": s})
def load_equity(): return _load(EQUITY_FILE, {"curve": []}).get("curve", [])
def record_equity(v):
    with _IO:
        c = load_equity(); c.append({"time": int(time.time()), "value": round(v, 2)})
        _save(EQUITY_FILE, {"curve": c[-5000:]})

_position_store_account_id = ""
_position_store_account_mismatch = False
def load_positions():
    global _position_store_account_id, _position_store_account_mismatch
    data = _load(POS_FILE, {"positions": []})
    positions = data.get("positions", []) if isinstance(data, dict) else []
    saved_account = str(data.get("account_id", "") or "") if isinstance(data, dict) else ""
    current_account = str(load_keys().get("account_id", "") or "")
    _position_store_account_id = saved_account
    _position_store_account_mismatch = bool(positions and (not saved_account or not current_account or saved_account != current_account))
    return positions if isinstance(positions, list) else []
def load_trades(): return _load(TRADES_FILE, {"trades": []}).get("trades", [])
def record_trade(t):
    with _IO:
        d = load_trades(); d.append(t); _save(TRADES_FILE, {"trades": d[-5000:]})
    # Only broker-realized outcomes train adaptive profiles. Price-only estimates
    # remain visible but exclude fees and must not bias the learning engine.
    if t.get("pnl_status") != "estimate_excludes_broker_fees" and t.get("pnl_status") != "pending_broker_close_details":
        try:
            adaptive.record_closed_trade(ADAPTIVE_LEARNING_FILE, t)
        except Exception as exc:
            print(f"[learning] outcome saved but adaptive update failed: {type(exc).__name__}")

def perf_stats():
    pn = [float(x["pnl"]) for x in load_trades()
          if isinstance(x.get("pnl"), (int, float))
          and x.get("pnl_status") != "estimate_excludes_broker_fees"
          and math.isfinite(float(x["pnl"]))]
    w = [x for x in pn if x > 0]; l = [-x for x in pn if x <= 0]
    curve = [x["value"] for x in load_equity()]; peak = mdd = 0.0
    for v in curve:
        peak = max(peak, v)
        if peak > 0: mdd = max(mdd, (peak - v) / peak)
    return {"total": len(pn), "won": len(w), "lost": len(l),
            "win_rate_pct": round(100 * len(w) / len(pn), 1) if pn else None,
            "profit_factor": (round(sum(w) / sum(l), 2) if sum(l) > 0 else (999.0 if w else None)),
            "max_drawdown_pct": round(mdd * 100, 2) if len(curve) > 1 else None}

class _RateGate:
    """GET pacing, short-lived response cache and 429 cool-down for ONE broker connection.

    Every user-scoped ExnessClient owns its own gate, so one account's rate limit or slow request
    can never pause or delay another user's engine. Only the legacy single-owner client shares
    the module-level gate, which also persists its cool-down across restarts."""
    def __init__(self, persist_file=None):
        self.lock = threading.Lock()
        self.cache = {}
        self.failures = [0]
        self.last_request_at = [0.0]
        self.persist_file = persist_file
        saved = 0.0
        if persist_file is not None:
            try:
                saved = float(_load(persist_file, {}).get("retry_until", 0) or 0)
            except (TypeError, ValueError):
                saved = 0.0
        self.retry_until = [max(0.0, saved)]

    def persist(self, value):
        if self.persist_file is not None:
            _save(self.persist_file, {"retry_until": value})

_EXNESS_RATE_FILE = DATA_DIR / "exness_rate_limit.json"
_LEGACY_GATE = _RateGate(_EXNESS_RATE_FILE)
_exness_http_lock = _LEGACY_GATE.lock
_exness_retry_until = _LEGACY_GATE.retry_until
_exness_429_failures = _LEGACY_GATE.failures
_exness_get_cache = _LEGACY_GATE.cache
_exness_last_request_at = _LEGACY_GATE.last_request_at
EXNESS_MIN_GET_INTERVAL = max(1.0, min(5.0, float(os.getenv("EXNESS_MIN_GET_INTERVAL", "1.5"))))

def _exness_get_ttl(path):
    """Short, endpoint-specific cache windows to reduce repeated read traffic.

    Never cache operation status. Position/tick data gets only a very short
    window; account and configuration data changes less frequently.
    """
    if "/instruments" in path and "/conditions" not in path: return 300
    if path.endswith("/account"): return 120
    if path.endswith("/snapshot"): return 5
    if "/conditions" in path: return 120
    if "/positions" in path: return 5
    if "/ticks" in path: return 5
    if "/candles" in path:
        from urllib.parse import parse_qs, urlsplit
        tf = (parse_qs(urlsplit(path).query).get("timeframe") or [""])[0]
        return {"M5": 20, "M15": 45, "M30": 60, "H1": 120, "H4": 300, "D1": 900}.get(tf, 30)
    return 0

# ---------- EXNESS CLIENT ----------
class ExnessClient:
    def __init__(self, credentials=None):
        # Per-user callers pass credentials decrypted for their authenticated user.
        # The no-argument legacy path remains for offline/backward compatibility only;
        # public multi-user routes must never call get_client().
        if credentials is None:
            k = load_keys()
        else:
            if not isinstance(credentials, dict):
                raise ValueError("Broker credentials must be an object")
            k = dict(credentials)
            if not k.get("private_key_hex"):
                k["private_key_hex"] = k.get("private_key", "")
        if not k.get("api_key") or not k.get("private_key_hex") or not k.get("account_id"):
            raise ValueError("Exness API key, private key and account ID are required")
        self.api_key = k["api_key"]; self.account_id = k["account_id"]
        self.gateway_host = (k.get("gateway_host") or os.getenv("EXN_DISCOVERY_BASE_URL", "")).strip().rstrip("/")
        parsed_gateway = urlparse(self.gateway_host)
        gateway_name = (parsed_gateway.hostname or "").lower().rstrip(".")
        try:
            gateway_port = parsed_gateway.port
        except ValueError:
            gateway_port = -1
        trusted_gateway = (
            gateway_name == "exness.com" or gateway_name.endswith(".exness.com")
            or gateway_name == "exness-api.com" or gateway_name.endswith(".exness-api.com")
        )
        if (parsed_gateway.scheme != "https" or not trusted_gateway
                or parsed_gateway.username or parsed_gateway.password
                or gateway_port not in (None, 443)
                or parsed_gateway.path not in ("", "/")
                or parsed_gateway.query or parsed_gateway.fragment):
            raise ValueError("Gateway host must be the HTTPS hostname copied from Exness Key Management DNS Hostnames")
        key_text = k["private_key_hex"].strip()
        try:
            raw = bytes.fromhex(key_text)
        except ValueError:
            raise ValueError("Private key must be the Exness 128-character hexadecimal key")
        if len(raw) == 64:
            self.signing_key = Ed25519PrivateKey.from_private_bytes(raw[:32])
            public_half = self.signing_key.public_key().public_bytes(_ser.Encoding.Raw, _ser.PublicFormat.Raw)
            if public_half != raw[32:]:
                raise ValueError("Private key seed and public-key half do not match; re-enter the original Exness private key")
        elif len(raw) == 32:
            # Retain compatibility with a 32-byte Ed25519 seed.
            self.signing_key = Ed25519PrivateKey.from_private_bytes(raw)
        else:
            raise ValueError("Exness private key must be 128 hexadecimal characters (64 bytes)")
        self.base_url = None
        # Credentials supplied by the caller => a user-scoped client with its own rate gate,
        # no shared candle cache and no shared instrument metadata.
        self.user_scoped = credentials is not None
        self.no_cache = self.user_scoped
        self._instrument_specs = {}
        self._gate = _RateGate() if self.user_scoped else _LEGACY_GATE
        # Reuse HTTP keep-alive connections across signed requests; GET pacing
        # remains governed by the global Exness rate limiter below.
        self._http = requests.Session()
        # Millisecond adjustment learned from Exness' HTTP Date header.
        self.clock_offset_ms = 0
        # Dedicated Exness live-tick WebSocket; REST has no per-symbol tick route.
        self._tick_connect_lock = threading.RLock()
        self._tick_condition = threading.Condition()
        self._tick_ws = None
        self._tick_thread = None
        self._tick_subscribed = set()
        self._tick_cache = {}
        self._api_limits_cache = None
        self._api_limits_cached_at = 0.0

    def _b64(self, d): return base64.urlsafe_b64encode(d).rstrip(b'=').decode('ascii')

    def _sign(self, method, path, body=b'', idem=""):
        # Match Exness' documented payload field order and sign the exact UTF-8
        # bytes that are placed in EXN-DATA.
        ts = int(time.time() * 1000) + int(self.clock_offset_ms)
        payload = {"api_key": self.api_key, "idempotency_key": idem, "timestamp": ts,
                   "sign_version": 1, "method": method.upper(), "path": path,
                   "body_hash": self._b64(hashlib.sha256(body).digest())}
        encoded = json.dumps(payload, separators=(',', ':'), ensure_ascii=False).encode("utf-8")
        return {"EXN-API-KEY": self.api_key, "EXN-IDEMPOTENCY-KEY": idem, "EXN-TIMESTAMP": str(ts),
                "EXN-SIGN-VERSION": "1", "EXN-DATA": self._b64(encoded),
                "EXN-SIGN": self._b64(self.signing_key.sign(encoded)),
                "Accept": "application/json", "Content-Type": "application/json",
                "User-Agent": "ExnessBot/1.2"}

    @staticmethod
    def _check_response(response, label):
        if response.status_code == 401 or not response.ok:
            code = ""; name = ""; description = ""
            try:
                data = response.json()
                if isinstance(data, dict):
                    code = str(data.get("code", ""))
                    name = str(data.get("error_message", ""))
                    description = str(data.get("description", data.get("message", "")))
            except Exception:
                description = "non-JSON response"
            parts = [f"HTTP {response.status_code}"]
            if code: parts.append(f"code {code}")
            if name: parts.append(name)
            if description: parts.append(description[:240])
            retry_after = response.headers.get("Retry-After")
            if retry_after: parts.append(f"retry-after {retry_after}")
            message = f"{label}: " + " — ".join(parts)
            status = response.status_code
            if status in (401, 403):
                raise BrokerAuthError(message)
            if status in (408, 425, 429) or status >= 500:
                raise BrokerTransientError(message)
            raise BrokerRejectedError(message)
        return response

    def _learn_server_time(self, response):
        """Estimate Exness clock offset from its HTTP Date header (UTC)."""
        value = response.headers.get("Date")
        if not value:
            return False
        try:
            server_dt = parsedate_to_datetime(value)
            if server_dt.tzinfo is None:
                server_dt = server_dt.replace(tzinfo=timezone.utc)
            server_ms = int(server_dt.timestamp() * 1000)
            local_ms = int(time.time() * 1000)
            offset = server_ms - local_ms
            # Reject implausible values; HTTP Date has one-second precision.
            if abs(offset) > 24 * 60 * 60 * 1000:
                return False
            self.clock_offset_ms = offset
            return True
        except Exception:
            return False

    def _send(self, prepared, timeout):
        try:
            return self._http.send(prepared, timeout=timeout, allow_redirects=False)
        except requests.exceptions.RequestException as exc:
            raise BrokerTransientError(f"Exness request failed: {type(exc).__name__}") from exc

    def _get_json(self, host, path, timeout=15, fresh=False):
        # A 429 on Gateway discovery must pause every Exness GET, not just
        # equity snapshots. Serialize the check/request so dashboard polling
        # cannot stampede the API after a rate-limit response.
        gate = self._gate
        url = host + path
        # Prepare the URL before signing. Exness verifies the exact request
        # target (path + query) received on the wire; sign the prepared target.
        request = requests.Request("GET", url)
        prepared = request.prepare()
        signed_path = prepared.path_url
        # Candle URLs include a moving "from" timestamp. Exclude only that
        # parameter from the cache key so identical symbol/timeframe/count
        # requests share one result during the short timeframe cache window.
        from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
        parts = urlsplit(path)
        query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != "from"]
        cache_path = urlunsplit(("", "", parts.path, urlencode(query), ""))
        cache_key = (host, cache_path)
        ttl = _exness_get_ttl(path)
        with gate.lock:
            now = time.time()
            cached_item = gate.cache.get(cache_key) if (ttl and not fresh) else None
            if cached_item and now - cached_item[0] < ttl:
                return copy.deepcopy(cached_item[1])
            if now < gate.retry_until[0]:
                wait = max(1, int(math.ceil(gate.retry_until[0] - now)))
                raise BrokerTransientError(f"Exness API rate-limit cooldown active; retry-after {wait}")
            # Pace every GET globally. The lock is deliberately held during the
            # wait and request so concurrent dashboard/engine calls cannot burst.
            wait_for_slot = EXNESS_MIN_GET_INTERVAL - (now - gate.last_request_at[0])
            if wait_for_slot > 0:
                time.sleep(wait_for_slot)
            if time.time() < gate.retry_until[0]:
                wait = max(1, int(math.ceil(gate.retry_until[0] - time.time())))
                raise BrokerTransientError(f"Exness API rate-limit cooldown active; retry-after {wait}")
            # Never forward signed authentication headers to a redirect destination.
            gate.last_request_at[0] = time.time()
            prepared.headers.update(self._sign("GET", signed_path))
            session = self._http
            response = self._send(prepared, timeout)
            if response.status_code == 429:
                retry = response.headers.get("Retry-After", "")
                delay = 120
                try:
                    delay = max(delay, min(1800, int(float(retry))))
                except (TypeError, ValueError):
                    pass
                gate.failures[0] = min(gate.failures[0] + 1, 4)
                delay = max(delay, min(1800, 120 * (2 ** (gate.failures[0] - 1))))
                gate.retry_until[0] = time.time() + delay
                gate.persist(gate.retry_until[0])
                print(f"[Exness API] HTTP 429 on {path.split('?')[0]}; pausing all GET requests for {delay} seconds")
            self._learn_server_time(response)
            if response.status_code == 401:
                try:
                    err = response.json()
                except Exception:
                    err = {}
                description = str(err.get("description", err.get("message", ""))) if isinstance(err, dict) else ""
                is_clock_error = (str(err.get("code", "")) == "1001" and
                                  "timestamp" in description.lower() and
                                  ("window" in description.lower() or "time" in description.lower()))
                # Retry exactly once, and only for an explicitly identified clock-window error.
                if is_clock_error and self._learn_server_time(response):
                    # Re-sign the same prepared request with the corrected clock offset.
                    prepared.headers.update(self._sign("GET", signed_path))
                    response = self._send(prepared, timeout)
                    self._learn_server_time(response)
                    if response.status_code == 429:
                        retry = response.headers.get("Retry-After", "")
                        try:
                            delay = max(120, min(1800, int(float(retry))))
                        except (TypeError, ValueError):
                            delay = 120
                        gate.failures[0] = min(gate.failures[0] + 1, 4)
                        delay = max(delay, min(1800, 120 * (2 ** (gate.failures[0] - 1))))
                        gate.retry_until[0] = time.time() + delay
                        gate.persist(gate.retry_until[0])
                        print(f"[Exness API] HTTP 429 on retry; pausing all GET requests for {delay} seconds")
        self._check_response(response, "Exness GET " + path.split("?")[0])
        try:
            data = response.json()
            if gate.retry_until[0] and response.status_code < 400:
                gate.failures[0] = 0
                gate.retry_until[0] = 0.0
                gate.persist(0.0)
            if ttl:
                with gate.lock:
                    gate.cache[cache_key] = (time.time(), copy.deepcopy(data))
            return data
        except Exception:
            raise RuntimeError("Exness returned an invalid JSON response")

    def _ap(self):
        """Resolve and cache the account Access Point using the DNS-widget Gateway host."""
        if self.base_url: return self.base_url
        path = f"/v1/trading/access-point?account_id={self.account_id}"
        data = self._get_json(self.gateway_host, path)
        host = data.get("access_point") if isinstance(data, dict) else None
        if not isinstance(host, str) or not host.strip():
            raise RuntimeError("Exness Gateway response did not include access_point")
        from urllib.parse import urlsplit
        parsed = urlsplit(host.strip())
        if parsed.scheme != "https" or not parsed.netloc or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise RuntimeError("Exness returned an invalid Access Point URL")
        self.base_url = f"https://{parsed.netloc}"
        return self.base_url

    def get_account(self, fresh=False):
        """Return account configuration/details (not the live floating equity).
        fresh=True bypasses the short response cache; used for DEMO/REAL verification."""
        p = f"/v1/configuration/accounts/{self.account_id}/account"
        data = self._get_json(self._ap(), p, fresh=fresh)
        if isinstance(data, str):
            try:
                data = json.loads(data)
            except Exception:
                raise RuntimeError("Exness account endpoint returned text instead of a JSON object")
        if not isinstance(data, dict):
            raise RuntimeError("Exness account endpoint returned " + type(data).__name__ + " instead of a JSON object")
        if isinstance(data.get("account"), dict):
            data = data["account"]
        return data

    def get_trading_snapshot(self):
        """Fetch current trading state; Exness snapshot includes account_state."""
        p = f"/v1/trading/accounts/{self.account_id}/snapshot"
        data = self._get_json(self._ap(), p)
        if not isinstance(data, dict):
            raise RuntimeError("Exness trading snapshot returned " + type(data).__name__ + " instead of an object")
        snapshot = data.get("payload") if isinstance(data.get("payload"), dict) else data
        state = snapshot.get("account_state") if isinstance(snapshot, dict) else None
        if not isinstance(state, dict):
            raise RuntimeError("Exness trading snapshot did not include account_state")
        return snapshot

    def get_position_close_summary(self, position_id, opened_at=None, account_currency=None):
        """Reconcile a closed position from Exness deal history, including signed fees.

        Multi-user callers pass their account currency explicitly; never consult
        the legacy process-global BOT_STATE for a user-scoped broker client.
        """
        now = datetime.now(timezone.utc)
        if self._api_limits_cache is None or time.time() - self._api_limits_cached_at > 3600:
            limits_path = f"/v1/configuration/accounts/{self.account_id}/limits"
            limits_data = self._get_json(self._ap(), limits_path)
            limits_root = limits_data.get("limits", {}) if isinstance(limits_data, dict) else {}
            rest = limits_root.get("rest", {}) if isinstance(limits_root, dict) else {}
            methods = rest.get("methods", []) if isinstance(rest, dict) else []
            method = next((x for x in methods if isinstance(x, dict)
                           and x.get("api_operation_id") == "getDealsHistory"), None)
            request_limits = method.get("limits") if isinstance(method, dict) else None
            if not isinstance(request_limits, dict):
                raise RuntimeError("Exness did not provide deal-history request limits")
            age_days = request_limits.get("history_age_days")
            range_days = request_limits.get("history_range_days")
            if not isinstance(age_days, (int, float)) or not isinstance(range_days, (int, float)) or age_days < 1 or range_days < 1:
                raise RuntimeError("Exness deal-history age/range limits are unavailable")
            self._api_limits_cache = (int(age_days), int(range_days))
            self._api_limits_cached_at = time.time()
        age_days, range_days = self._api_limits_cache
        age_start = now - timedelta(days=age_days)
        range_start = now - timedelta(days=range_days)
        try:
            opened = datetime.fromtimestamp(float(opened_at), timezone.utc) - timedelta(minutes=5)
        except (TypeError, ValueError, OverflowError, OSError):
            opened = range_start
        start = max(opened, age_start, range_start)
        if start >= now:
            return None
        from urllib.parse import urlencode
        start_text = start.isoformat(timespec="milliseconds").replace("+00:00", "Z")
        end_text = now.isoformat(timespec="milliseconds").replace("+00:00", "Z")
        query = urlencode({"from": start_text, "to": end_text, "limit": 200})
        path = f"/v1/history/accounts/{self.account_id}/deals?{query}"
        records = []
        for page in range(10):
            data = self._get_json(self._ap(), path)
            if not isinstance(data, dict):
                raise RuntimeError("Exness deal-history response is not an object")
            items = data.get("items")
            if not isinstance(items, list):
                raise RuntimeError("Exness deal-history response did not include items")
            records.extend(items)
            cursor = data.get("next_cursor")
            if not cursor:
                break
            path = f"/v1/history/accounts/{self.account_id}/deals?" + urlencode({"cursor": str(cursor), "limit": 200})
        target = str(position_id)
        matched = []
        for row in records:
            deal = row.get("deal") if isinstance(row, dict) else None
            if isinstance(deal, dict) and str(deal.get("position_id", "")) == target:
                matched.append(deal)
        closes = [d for d in matched if str(d.get("type", "")).lower() == "close"]
        if not closes:
            return None
        account_currency = str(account_currency or "").upper()
        if not account_currency:
            account = self.get_account()
            account_currency = str(account.get("currency") or account.get("account_currency") or "").upper()
        if not account_currency:
            raise RuntimeError("Exness account currency is unavailable for realized P&L conversion")
        net_usd = 0.0
        fees_usd = 0.0
        weighted_price = 0.0
        total_close_volume = 0.0
        latest_close_time = ""
        for deal in matched:
            deal_type = str(deal.get("type", "")).lower()
            if deal_type not in ("open", "close", "swap_fee", "admin_fee", "null_compensation"):
                continue
            profit = deal.get("profit") if isinstance(deal.get("profit"), dict) else {}
            currency = str(profit.get("currency") or account_currency).upper()
            rate = account_currency_to_usd(self, currency)
            try:
                amount = float(profit.get("amount", 0) or 0)
                commission = float(deal.get("commission", 0) or 0)
            except (TypeError, ValueError, OverflowError):
                raise RuntimeError("Exness deal history contains an invalid profit or commission amount")
            if not math.isfinite(amount) or not math.isfinite(commission):
                raise RuntimeError("Exness deal history contains a non-finite profit or commission amount")
            if deal_type in ("close", "swap_fee", "admin_fee", "null_compensation"):
                net_usd += (amount + commission) * rate
            elif deal_type == "open":
                net_usd += commission * rate
            fees_usd += commission * rate
            if deal_type in ("swap_fee", "admin_fee"):
                fees_usd += amount * rate
            if deal_type == "close":
                try:
                    volume = float(deal.get("volume", 0) or 0)
                    price = float(deal.get("price", 0) or 0)
                except (TypeError, ValueError, OverflowError):
                    volume, price = 0.0, 0.0
                if volume > 0 and price > 0 and math.isfinite(volume) and math.isfinite(price):
                    weighted_price += volume * price
                    total_close_volume += volume
                latest_close_time = str(deal.get("create_time") or latest_close_time)
        if not math.isfinite(net_usd):
            raise RuntimeError("Exness realized P&L conversion returned a non-finite value")
        average_price = weighted_price / total_close_volume if total_close_volume > 0 else float(closes[-1].get("price", 0) or 0)
        return {
            "position_id": target,
            "exit_price": average_price if average_price > 0 else None,
            "net_pnl_usd": round(net_usd, 8),
            "fees_usd": round(fees_usd, 8),
            "close_deals": len(closes),
            "closed_at": latest_close_time,
        }

    def get_instruments(self):
        """Return a consistent list of instrument dictionaries.

        Exness deployments/API versions may return instruments as either
        ["EURUSD", ...] or [{"symbol": "EURUSD", ...}, ...]. The strategy
        engine expects dictionaries, so normalize both forms here.
        """
        p = f"/v1/configuration/accounts/{self.account_id}/instruments?tradable_only=true"
        data = self._get_json(self._ap(), p)
        if isinstance(data, str):
            try:
                data = json.loads(data)
            except Exception:
                raise RuntimeError("Exness instruments response was text, not valid JSON")
        if isinstance(data, dict):
            raw = data.get("instruments")
            if raw is None:
                raw = data.get("items", data.get("symbols", []))
        elif isinstance(data, list):
            raw = data
        else:
            raise RuntimeError("Exness instruments response must be a list or an object containing instruments")
        if isinstance(raw, dict):
            raw = list(raw.values())
        if not isinstance(raw, list):
            raise RuntimeError("Exness instruments field is not a list")
        normalized = []
        seen = set()
        for item in raw:
            if isinstance(item, str):
                symbol = item.strip()
                record = {"symbol": symbol}
            elif isinstance(item, dict):
                symbol = item.get("symbol", item.get("instrument", item.get("name", "")))
                if not isinstance(symbol, str):
                    continue
                symbol = symbol.strip()
                record = dict(item)
                record["symbol"] = symbol
            else:
                continue
            if not symbol or symbol in seen:
                continue
            seen.add(symbol)
            normalized.append(record)
        if raw and not normalized:
            raise RuntimeError("Exness returned instruments, but none contained a usable symbol")
        return normalized

    def get_instrument_conditions(self, sym):
        p = f"/v1/configuration/accounts/{self.account_id}/instruments/{sym}/conditions"
        data = self._get_json(self._ap(), p, timeout=8)
        if not isinstance(data, dict) or data.get("instrument") != sym:
            raise RuntimeError("Exness did not return trading conditions for " + sym)
        return data

    def get_candles(self, sym, tf="H4", n=100, closed_only=True):
        # Exness may return fewer bars than requested when the lookback crosses
        # weekends, market closures, or gaps in its available history. Fetch
        # earlier windows until we have enough valid candles or hit a safe limit.
        timeframe_seconds = {
            "M1": 60, "M3": 180, "M5": 300, "M10": 600, "M15": 900,
            "M30": 1800, "H1": 3600, "H2": 7200, "H4": 14400,
            "D1": 86400, "W1": 604800, "MN": 2592000
        }
        if tf not in timeframe_seconds:
            raise ValueError("unsupported candle timeframe: " + str(tf))
        count = max(1, min(int(n), 1000))
        seconds = timeframe_seconds[tf]
        page_count = count
        # Start with a small alignment buffer. Subsequent pages move backwards
        # by a full page plus two intervals to avoid requesting the same window.
        cursor = time.time() - (page_count + 2) * seconds
        pages = []
        total_valid = 0
        max_pages = 6

        for page in range(max_pages):
            start = datetime.fromtimestamp(cursor, timezone.utc).isoformat(
                timespec="seconds"
            ).replace("+00:00", "Z")
            p = (f"/v1/market-data/accounts/{self.account_id}/candles"
                 f"?instrument={sym}&timeframe={tf}&from={start}"
                 f"&count={page_count}&price_type=bid")
            data = self._get_json(self._ap(), p)
            if not isinstance(data, dict):
                raise RuntimeError("Exness candle response is not an object")
            cs = data.get("candles", [])
            if not isinstance(cs, list):
                raise RuntimeError("Exness candle response has an invalid candles field")

            valid = [
                c for c in cs if isinstance(c, dict)
                and all(k in c for k in ("open", "high", "low", "close"))
            ]
            if not valid and cs:
                raise RuntimeError("Exness returned candles in an unsupported format")
            # Store each page separately; pages are fetched newest-to-oldest.
            pages.append(valid)
            total_valid += len(valid)
            if total_valid >= count:
                break
            cursor -= (page_count + 2) * seconds

        # Restore chronological order and remove duplicate bars at page edges.
        combined = []
        seen = set()
        for page in reversed(pages):
            for candle in page:
                stamp = next((candle.get(k) for k in
                              ("time", "timestamp", "datetime", "date")
                              if candle.get(k) is not None), None)
                # Only deduplicate when the broker supplies a candle timestamp.
                # Identical OHLC values can legitimately occur on separate bars.
                if stamp is None:
                    combined.append(candle)
                else:
                    key = ("time", str(stamp))
                    if key not in seen:
                        seen.add(key)
                        combined.append(candle)

        # Drop only the newest bar once, not one bar per fetched page.
        if closed_only and DROP_FORMING_CANDLE and combined:
            combined = combined[:-1]
        return combined[-count:]

    @staticmethod
    def _find_tick_message(value):
        """Find a tick object in direct or wrapped Exness event messages."""
        if isinstance(value, list):
            for item in value:
                found = ExnessClient._find_tick_message(item)
                if found: return found
            return None
        if not isinstance(value, dict):
            return None
        instrument = value.get("instrument", value.get("symbol"))
        bid, ask = value.get("bid"), value.get("ask")
        if instrument and bid is not None and ask is not None:
            try:
                b, a = float(bid), float(ask)
                if math.isfinite(b) and math.isfinite(a) and b > 0 and a > b:
                    return str(instrument), {"bid": b, "ask": a}
            except (TypeError, ValueError):
                pass
        for key in ("payload", "data", "tick", "ticks", "items", "result"):
            if key in value:
                found = ExnessClient._find_tick_message(value[key])
                if found: return found
        return None

    def _read_tick_stream(self, ws):
        """Read ticks continuously and keep only the latest valid bid/ask per symbol."""
        while True:
            try:
                raw = ws.recv()
                if raw is None: continue
                message = json.loads(raw)
                found = self._find_tick_message(message)
                if found:
                    symbol, quote = found
                    with self._tick_condition:
                        self._tick_cache[symbol] = (quote, time.monotonic())
                        self._tick_condition.notify_all()
                elif isinstance(message, dict) and message.get("code"):
                    print(f"[Exness ticks] stream response: {message.get('code')} {message.get('message', message.get('description', ''))}")
            except Exception as exc:
                # websocket-client reports socket read timeouts with this exception.
                try:
                    import websocket
                    if isinstance(exc, websocket.WebSocketTimeoutException):
                        continue
                except Exception:
                    pass
                with self._tick_connect_lock:
                    if self._tick_ws is ws:
                        self._tick_ws = None
                        self._tick_subscribed.clear()
                with self._tick_condition:
                    self._tick_condition.notify_all()
                print(f"[Exness ticks] stream disconnected: {type(exc).__name__}: {str(exc)[:180]}")
                try: ws.close()
                except Exception: pass
                return

    def _subscribe_ticks(self, sym):
        """Open the signed ticks stream once and subscribe each requested symbol."""
        with self._tick_connect_lock:
            if self._tick_ws is None:
                path = f"/v1/server-events/accounts/{self.account_id}/ws/ticks"
                base = self._ap()
                uri = "wss://" + base.split("://", 1)[1] + path
                try:
                    # CoalByte installs requirements with pip --prefix .local.
                    # That prefix is not automatically on the system interpreter's sys.path.
                    import sys
                    # pip --prefix .local resolves .local from CoalByte's working
                    # directory, which may be /home/container while this script
                    # lives in /home/container/bot. Check both locations.
                    version_site = (Path("lib") /
                                    f"python{sys.version_info.major}.{sys.version_info.minor}" /
                                    "site-packages")
                    local_sites = [
                        Path.cwd() / ".local" / version_site,
                        Path(__file__).resolve().parent / ".local" / version_site,
                        Path("/home/container/.local") / version_site,
                    ]
                    for local_site in local_sites:
                        if local_site.is_dir() and str(local_site) not in sys.path:
                            sys.path.insert(0, str(local_site))
                    import websocket
                    headers = [f"{key}: {value}" for key, value in self._sign("GET", path).items()]
                    ws = websocket.create_connection(
                        uri, header=headers, timeout=12, enable_multithread=True,
                        suppress_origin=True, skip_utf8_validation=False
                    )
                    ws.settimeout(1)
                except Exception as exc:
                    raise BrokerTransientError(f"Exness live-tick WebSocket connection failed: {type(exc).__name__}: {str(exc)[:180]}") from exc
                self._tick_ws = ws
                self._tick_subscribed.clear()
                self._tick_thread = threading.Thread(
                    target=self._read_tick_stream, args=(ws,),
                    name="exness-live-ticks", daemon=True)
                self._tick_thread.start()
            if sym not in self._tick_subscribed:
                payload = {
                    "id": "ticks-" + secrets.token_hex(8),
                    "subscribe": {
                        "event": "ticks",
                        "instruments": [sym],
                        "send-last-ticks-on-subscribe": True
                    }
                }
                try:
                    self._tick_ws.send(json.dumps(payload, separators=(",", ":")))
                    self._tick_subscribed.add(sym)
                except Exception:
                    try: self._tick_ws.close()
                    except Exception: pass
                    self._tick_ws = None
                    self._tick_subscribed.clear()
                    raise

    def get_tick(self, sym, timeout=3):
        """Return a fresh bid/ask from Exness' signed WebSocket ticks stream."""
        symbol = str(sym).strip()
        if not symbol:
            raise ValueError("instrument is required for live tick lookup")
        self._subscribe_ticks(symbol)
        deadline = time.monotonic() + max(1, min(float(timeout), 10))
        with self._tick_condition:
            while True:
                item = self._tick_cache.get(symbol)
                if item:
                    quote, received = item
                    age = time.monotonic() - received
                    if age <= 10:
                        return dict(quote)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise BrokerTransientError(f"Exness live-tick stream has not delivered a fresh quote for {symbol} within 10 seconds")
                self._tick_condition.wait(timeout=min(1, remaining))

    def get_positions(self):
        """Return currently open positions from Exness' trading-state snapshot.

        Exness does not expose GET /positions. That collection route supports
        POST to open a position; current open positions are returned by GET
        /snapshot alongside account_state.
        """
        snapshot = self.get_trading_snapshot()
        positions = snapshot.get("positions")
        if not isinstance(positions, list):
            raise ValueError("Exness trading snapshot did not include a positions list")
        if any(not isinstance(item, dict) for item in positions):
            raise ValueError("Exness trading snapshot contains an invalid position")
        # Normalize broker enum casing and position identifiers. Exness payloads
        # may use position_id, positionId, or id; downstream close/recovery code
        # must see one canonical key so a confirmed close is not misreported.
        opened = []
        for item in positions:
            state = item.get("state")
            if not isinstance(state, str) or not state.strip():
                raise ValueError("Exness trading snapshot contains a position without a state; recovery cannot safely continue")
            if state.strip().lower() == "open":
                normalized = dict(item)
                pid = normalized.get("position_id", normalized.get("positionId", normalized.get("id")))
                if pid is None or not str(pid).strip():
                    raise ValueError("Exness open position has no recognised position identifier; refusing unsafe recovery")
                normalized["position_id"] = str(pid)
                if not normalized.get("instrument") and normalized.get("symbol"):
                    normalized["instrument"] = normalized["symbol"]
                opened.append(normalized)
        return opened

    def _operation_status(self, operation_id):
        p = f"/v1/trading/accounts/{self.account_id}/operations/{operation_id}"
        data = self._get_json(self._ap(), p, timeout=10)
        if not isinstance(data, dict) or data.get("status") not in ("pending", "confirmed", "rejected", "failed"):
            raise RuntimeError("Exness returned an invalid operation status")
        return data

    def _wait_operation(self, ack, timeout=20):
        operation_id = str(ack.get("operation_id", "")) if isinstance(ack, dict) else ""
        if not operation_id:
            raise BrokerAmbiguousError("Exness did not return an operation_id; reconcile account positions before retrying")
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                state = self._operation_status(operation_id)
            except BrokerTransientError:
                time.sleep(0.75)
                continue
            if state["status"] == "confirmed": return state
            if state["status"] in ("rejected", "failed"):
                raise BrokerRejectedError("Exness operation " + state["status"] + ": " + str(state.get("error_message") or state.get("description") or "no reason supplied"))
            time.sleep(0.75)
        raise BrokerAmbiguousError("Exness operation is still pending; do not submit a duplicate order. Operation ID: " + operation_id)

    def place_order(self, sym, side, vol, sl=None, tp=None, idempotency_key=None):
        if side not in ("buy", "sell"): raise ValueError("side must be buy or sell")
        cond = self.get_instrument_conditions(sym)
        digits = int(cond.get("point_digits", -1))
        vmin, vmax, step = (float(cond.get(k, 0) or 0) for k in ("volume_min", "volume_max", "volume_step"))
        if digits < 0 or step <= 0 or vmin <= 0 or vmax < vmin:
            raise BrokerRejectedError("Missing or invalid Exness trading conditions for " + sym)
        volume = float(vol)
        if not math.isfinite(volume) or volume < vmin - 1e-9 or volume > vmax + 1e-9:
            raise BrokerRejectedError(f"{sym}: volume {volume} is outside broker limits {vmin}..{vmax}")
        steps = (volume - vmin) / step
        if abs(steps - round(steps)) > 1e-6:
            raise BrokerRejectedError(f"{sym}: volume {volume} does not match broker step {step}")
        if cond.get("trade_mode") != "enabled":
            raise BrokerRejectedError(sym + ": Exness reports trading disabled for this instrument")
        p = f"/v1/trading/accounts/{self.account_id}/positions"
        # Capture existing IDs so same-symbol Scalp Money add-ons are linked to
        # the newly created broker position, never to an older basket entry.
        before_ids = {str(x.get("position_id", x.get("positionId", x.get("id"))))
                      for x in self.get_positions() if isinstance(x, dict)}
        body = {"instrument": sym, "side": side, "volume": f"{volume:.8f}".rstrip("0").rstrip(".")}
        if sl is not None: body["stop_loss_price"] = f"{float(sl):.{digits}f}"
        if tp is not None: body["take_profit_price"] = f"{float(tp):.{digits}f}"
        bb = json.dumps(body, separators=(",", ":")).encode()
        idem = ("exb-" + re.sub(r"[^A-Za-z0-9_-]", "", str(idempotency_key))[:48]) if idempotency_key else "exb-" + secrets.token_hex(16)
        try:
            response = self._http.post(f"{self._ap()}{p}", headers=self._sign("POST", p, bb, idem),
                                     data=bb, timeout=15, allow_redirects=False)
        except requests.exceptions.RequestException as exc:
            # The request may have reached Exness. Never resubmit blindly; reconcile first.
            raise BrokerAmbiguousError(f"Exness open-position request outcome unknown ({type(exc).__name__}); idempotency key {idem}") from exc
        self._learn_server_time(response)
        try:
            self._check_response(response, "Exness open position")
        except BrokerTransientError as exc:
            raise BrokerAmbiguousError(f"{exc}; the order may have been accepted, reconcile before retrying") from exc
        try: ack = response.json()
        except Exception: raise BrokerAmbiguousError("Exness open-position response was not JSON; reconcile before retrying")
        final = self._wait_operation(ack)
        for _ in range(5):
            for item in self.get_positions():
                if not isinstance(item, dict): continue
                instrument = item.get("instrument", item.get("symbol"))
                direction = str(item.get("direction", item.get("side", item.get("type", "")))).lower()
                if instrument == sym and direction == side:
                    pid = item.get("position_id", item.get("positionId", item.get("id")))
                    if pid is not None and str(pid) not in before_ids:
                        return {"position_id": str(pid), "position": item, "operation": final, "idempotency_key": idem}
            time.sleep(1)
        raise BrokerAmbiguousError("Exness confirmed the open operation, but the position is not yet visible. Engine will not create a false local position.")

    def close_position(self, pid, volume=None, idempotency_key=None):
        """Close all or part of a position; verify the broker snapshot before returning."""
        p = f"/v1/trading/accounts/{self.account_id}/positions/{pid}"
        before = next((x for x in self.get_positions() if str(x.get("position_id", x.get("positionId", x.get("id")))) == str(pid)), None)
        if before is None:
            # The broker snapshot is authoritative. If this ID is no longer open,
            # reconcile the stale local record instead of issuing a duplicate close.
            return {"status": "already_closed", "position_id": str(pid), "reconciled": True}
        old_volume = float(before.get("volume", 0) or 0)
        if volume is not None:
            volume = float(volume)
            if not math.isfinite(volume) or volume <= 0 or volume >= old_volume:
                raise ValueError("Partial-close volume must be positive and smaller than the open position")
            from urllib.parse import urlencode
            p += "?" + urlencode({"volume": f"{volume:.8f}".rstrip("0").rstrip(".")})
        idem = ("exb-close-" + re.sub(r"[^A-Za-z0-9_-]", "", str(idempotency_key))[:40]) if idempotency_key else "exb-close-" + secrets.token_hex(12)
        try:
            response = self._http.delete(f"{self._ap()}{p}", headers=self._sign("DELETE", p, b"", idem),
                                       timeout=15, allow_redirects=False)
        except requests.exceptions.RequestException as exc:
            raise BrokerAmbiguousError(f"Exness close request outcome unknown ({type(exc).__name__}); verify the position at the broker") from exc
        self._learn_server_time(response)
        try:
            self._check_response(response, "Exness close position")
        except BrokerTransientError as exc:
            raise BrokerAmbiguousError(f"{exc}; the close may have been accepted, verify before retrying") from exc
        try: ack = response.json()
        except Exception: raise BrokerAmbiguousError("Exness close response was not JSON; verify the position at the broker")
        final = self._wait_operation(ack)
        for _ in range(8):
            current = next((x for x in self.get_positions()
                            if str(x.get("position_id", x.get("positionId", x.get("id")))) == str(pid)), None)
            if volume is None and current is None:
                return final
            if volume is not None and current is not None:
                new_volume = float(current.get("volume", 0) or 0)
                if new_volume <= old_volume - volume + 1e-6:
                    return final
            time.sleep(1)
        raise BrokerAmbiguousError("Exness confirmed the close operation but the snapshot did not verify the requested volume change")

    def modify_position_sltp(self, pid, stop_loss):
        """Modify the active SLTP order linked to a position and verify the snapshot."""
        snapshot = self.get_trading_snapshot()
        orders = snapshot.get("orders", [])
        order = next((x for x in orders if isinstance(x, dict)
                      and str(x.get("position_id", x.get("positionId", x.get("id", "")))) == str(pid)
                      and x.get("order_type") == "sltp"
                      and x.get("state") in ("placed", "pending_new")), None)
        if not order or not order.get("order_id"):
            raise BrokerRejectedError("No active broker SLTP order is linked to this position; stop was not changed")
        cond = self.get_instrument_conditions(str(order.get("instrument") or ""))
        digits = int(cond.get("point_digits", -1))
        if digits < 0:
            raise RuntimeError("Instrument price precision is unavailable")
        price = f"{float(stop_loss):.{digits}f}"
        path = f"/v1/trading/accounts/{self.account_id}/orders/{order['order_id']}"
        body = json.dumps({"stop_loss_price": price}, separators=(",", ":")).encode()
        idem = "exb-sltp-" + secrets.token_hex(12)
        try:
            response = self._http.patch(f"{self._ap()}{path}", headers=self._sign("PATCH", path, body, idem),
                                      data=body, timeout=15, allow_redirects=False)
        except requests.exceptions.RequestException as exc:
            raise BrokerAmbiguousError(f"Exness stop modification outcome unknown ({type(exc).__name__})") from exc
        self._learn_server_time(response)
        try:
            self._check_response(response, "Exness modify stop loss")
        except BrokerTransientError as exc:
            raise BrokerAmbiguousError(f"{exc}; stop modification outcome unknown") from exc
        try: ack = response.json()
        except Exception: raise BrokerAmbiguousError("Exness stop modification response was not JSON")
        final = self._wait_operation(ack)
        for _ in range(8):
            snap = self.get_trading_snapshot()
            updated = next((x for x in snap.get("orders", []) if isinstance(x, dict)
                            and str(x.get("order_id")) == str(order["order_id"])), None)
            try:
                if updated and abs(float(updated.get("stop_loss_price")) - float(price)) <= (10 ** -digits) / 2:
                    return final
            except (TypeError, ValueError):
                pass
            time.sleep(1)
        raise BrokerAmbiguousError("Exness confirmed stop modification but snapshot did not verify the new stop")

    def close(self):
        """Close this client's private stream and HTTP session."""
        try:
            with self._tick_connect_lock:
                ws = self._tick_ws
                self._tick_ws = None
                self._tick_subscribed.clear()
            if ws is not None:
                try: ws.close()
                except Exception: pass
        except Exception:
            pass
        try:
            self._http.close()
        except Exception:
            pass

_client = None; _client_lock = threading.Lock()
def get_client():
    """One shared client (keeps the resolved access point); rebuilt after the keys change."""
    global _client
    with _client_lock:
        if _client is None: _client = ExnessClient()
        return _client
def reset_client():
    global _client
    with _client_lock:
        old_client = _client
        _client = None
    # Close the old account's live stream before new credentials can be used.
    if old_client is not None:
        try:
            with old_client._tick_connect_lock:
                old_ws = old_client._tick_ws
                old_client._tick_ws = None
                old_client._tick_subscribed.clear()
            if old_ws is not None: old_ws.close()
        except Exception as exc:
            print(f"[Exness ticks] stream cleanup: {type(exc).__name__}")
    # Credentials/account may have changed; do not reuse account-scoped GET data.
    with _exness_http_lock: _exness_get_cache.clear()

# ---------- EMAIL ----------
_EMAIL_STATE = {"last_ok_at": None, "last_error": None, "last_error_at": None}

def email_status():
    """Owner diagnostics for the mail sender. Never includes the password."""
    return {"configured": bool(GMAIL_USER and GMAIL_APP_PASSWORD), "sender": mask_email(GMAIL_USER) if GMAIL_USER else None,
            **{k: _EMAIL_STATE[k] for k in ("last_ok_at", "last_error", "last_error_at")}}

def send_email_detailed(to, subject, body, html=None):
    """Send through the platform owner's Gmail (sender only; recipients are always the user's own address).
    Returns (ok, category). Category is one of: ok, not_configured, auth_failed, recipient_refused,
    unreachable, smtp_error. Tries STARTTLS on 587, then SSL on 465 (some hosts block one of them)."""
    user, password = (GMAIL_USER or "").strip(), (GMAIL_APP_PASSWORD or "").replace(" ", "").strip()
    if not user or not password:
        _EMAIL_STATE.update(last_error="not_configured", last_error_at=int(time.time()))
        print(f"[email] not sent ({subject}): GMAIL_USER / GMAIL_APP_PASSWORD are not set")
        return False, "not_configured"
    msg = EmailMessage()
    msg["Subject"] = subject; msg["From"] = f"ExnessBot <{user}>"; msg["To"] = to
    msg.set_content(body)
    if html: msg.add_alternative(html, subtype="html")
    category = "unreachable"
    for mode, port in (("starttls", 587), ("ssl", 465)):
        try:
            context = ssl.create_default_context()
            client = smtplib.SMTP_SSL("smtp.gmail.com", port, timeout=15, context=context) if mode == "ssl" else smtplib.SMTP("smtp.gmail.com", port, timeout=15)
            with client as smtp:
                if mode == "starttls": smtp.starttls(context=context)
                smtp.login(user, password); smtp.send_message(msg)
            _EMAIL_STATE.update(last_ok_at=int(time.time()), last_error=None)
            return True, "ok"
        except smtplib.SMTPAuthenticationError:
            category = "auth_failed"; break              # wrong credentials: the other port will not help
        except smtplib.SMTPRecipientsRefused:
            category = "recipient_refused"; break
        except smtplib.SMTPException:
            category = "smtp_error"
        except (OSError, TimeoutError):
            category = "unreachable"
    _EMAIL_STATE.update(last_error=category, last_error_at=int(time.time()))
    print(f"[email] send failed ({subject}): {category}")
    return False, category

def send_email(to, subject, body):
    return send_email_detailed(to, subject, body)[0]

def notify_async(to, action, sym, side, pnl=None):
    if not to or to.endswith("@local"): return          # demo user has no mailbox
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    body = f"{action} at {ts}\nSymbol: {sym}\nSide: {side.upper()}\n"
    if pnl is not None: body += f"P&L: {'+' if pnl >= 0 else ''}${pnl:.2f}\n"
    threading.Thread(target=send_email, args=(to, f"[ExnessBot] {action} {side.upper()} {sym}", body),
                     daemon=True).start()

# ---------- INDICATORS ----------
def ema(v, p):
    if len(v) < p: return v[-1] if v else 0
    k = 2 / (p + 1); e = sum(v[:p]) / p
    for x in v[p:]: e = x * k + e * (1 - k)
    return e

def rsi(c, p=14):
    """Wilder RSI (SMA seed, then Wilder smoothing)."""
    if len(c) < p + 1: return 50
    d = [c[i] - c[i-1] for i in range(1, len(c))]
    ag = sum(max(x, 0) for x in d[:p]) / p; al = sum(max(-x, 0) for x in d[:p]) / p
    for x in d[p:]:
        ag = (ag * (p - 1) + max(x, 0)) / p; al = (al * (p - 1) + max(-x, 0)) / p
    if al == 0: return 100 if ag > 0 else 50
    return 100 - (100 / (1 + ag / al))

def spread_cost_metrics(bid, ask, atr_value, target_atr):
    """Return auditable spread-cost metrics; invalid market data fails closed."""
    try:
        bid, ask, atr_value, target_atr = map(float, (bid, ask, atr_value, target_atr))
    except (TypeError, ValueError, OverflowError):
        return None
    if not all(math.isfinite(x) for x in (bid, ask, atr_value, target_atr)):
        return None
    if bid <= 0 or ask <= bid or atr_value <= 0 or target_atr <= 0:
        return None
    spread_price = ask - bid
    spread_atr_pct = (spread_price / atr_value) * 100.0
    spread_target_pct = spread_atr_pct / target_atr
    if not all(math.isfinite(x) for x in (spread_price, spread_atr_pct, spread_target_pct)):
        return None
    return {
        "spread_price": spread_price,
        "spread_atr_pct": spread_atr_pct,
        "spread_target_pct": spread_target_pct,
    }


def spread_cost_risk_multiplier(spread_target_pct, signal_strength=0.0):
    """Scale DEMO order risk for spread cost; never reject a valid signal on spread alone."""
    try:
        cost = float(spread_target_pct)
        strength = float(signal_strength or 0.0)
    except (TypeError, ValueError, OverflowError):
        return 0.25
    if not math.isfinite(cost) or cost < 0:
        return 0.25
    if not math.isfinite(strength):
        strength = 0.0
    # Higher spread-to-target cost reduces size smoothly. Stronger setups get
    # a modest relative allowance, but never increase risk above configured risk.
    cost_factor = 1.0 / (1.0 + cost / 100.0)
    strength_factor = 1.0 + 0.20 * max(0.0, min(1.0, strength))
    return max(0.25, min(1.0, cost_factor * strength_factor))


def atr(c, p=14):
    if len(c) < 2: return 0
    t = [max(c[i]["high"]-c[i]["low"], abs(c[i]["high"]-c[i-1]["close"]), abs(c[i]["low"]-c[i-1]["close"])) for i in range(1, len(c))]
    return sum(t[-p:]) / min(p, len(t))

def adx(c, p=14):
    """Wilder ADX: smoothed +DI/-DI -> DX series -> smoothed again. Needs 2*p+1 candles."""
    if len(c) < 2 * p + 1: return 0
    pdm, mdm, tr = [], [], []
    for i in range(1, len(c)):
        up = c[i]["high"] - c[i-1]["high"]; dn = c[i-1]["low"] - c[i]["low"]
        pdm.append(up if up > dn and up > 0 else 0); mdm.append(dn if dn > up and dn > 0 else 0)
        tr.append(max(c[i]["high"]-c[i]["low"], abs(c[i]["high"]-c[i-1]["close"]), abs(c[i]["low"]-c[i-1]["close"])))
    st, sp, sm = sum(tr[:p]), sum(pdm[:p]), sum(mdm[:p]); dx = []
    for i in range(p, len(tr) + 1):
        if i > p:
            st = st - st / p + tr[i-1]; sp = sp - sp / p + pdm[i-1]; sm = sm - sm / p + mdm[i-1]
        if st == 0: dx.append(0); continue
        pdi, mdi = 100 * sp / st, 100 * sm / st
        dx.append(0 if pdi + mdi == 0 else 100 * abs(pdi - mdi) / (pdi + mdi))
    a = sum(dx[:p]) / p
    for x in dx[p:]: a = (a * (p - 1) + x) / p
    return a

# ---------- CACHE & SIGNALS ----------
_cc = {}; _cl = threading.Lock()
TTL = {"M5": 60, "M15": 120, "H1": 300, "H4": 900, "D1": 3600}

def cached(client, sym, tf, n=100):
    if getattr(client, "no_cache", False): return client.get_candles(sym, tf, n)
    k = f"{sym}_{tf}_{n}"; now = time.time()
    with _cl:
        if k in _cc and now - _cc[k][0] < TTL.get(tf, 300): return _cc[k][1]
    d = client.get_candles(sym, tf, n)
    with _cl: _cc[k] = (now, d)
    return d

def _di_direction(c, p=14):
    """Return the latest +DI and -DI using Wilder-smoothed directional movement."""
    if len(c) < p + 1:
        return 0.0, 0.0
    plus_dm, minus_dm, true_ranges = [], [], []
    for i in range(1, len(c)):
        up = c[i]["high"] - c[i-1]["high"]
        down = c[i-1]["low"] - c[i]["low"]
        plus_dm.append(up if up > down and up > 0 else 0.0)
        minus_dm.append(down if down > up and down > 0 else 0.0)
        true_ranges.append(max(
            c[i]["high"] - c[i]["low"],
            abs(c[i]["high"] - c[i-1]["close"]),
            abs(c[i]["low"] - c[i-1]["close"]),
        ))
    tr = sum(true_ranges[:p])
    plus = sum(plus_dm[:p])
    minus = sum(minus_dm[:p])
    for i in range(p, len(true_ranges)):
        tr = tr - tr / p + true_ranges[i]
        plus = plus - plus / p + plus_dm[i]
        minus = minus - minus / p + minus_dm[i]
    if tr <= 0:
        return 0.0, 0.0
    return 100.0 * plus / tr, 100.0 * minus / tr


def scalp_signal_quality(adx_value, rsi_value, side):
    """Rank an already-valid scalp setup; never turns a rejected setup into a signal."""
    try:
        strength, momentum = float(adx_value), float(rsi_value)
    except (TypeError, ValueError, OverflowError):
        return 0.0
    if not all(math.isfinite(x) for x in (strength, momentum)) or strength < 0 or not 0 <= momentum <= 100:
        return 0.0
    ideal = 58.0 if str(side).lower() == "buy" else 42.0
    momentum_score = max(0.0, 15.0 - abs(momentum - ideal))
    return round(min(strength, 40.0) + momentum_score, 3)


def scalp_sig(client, sym):
    """Trend-following M5 momentum entry confirmed by M15 trend.

    Keep the higher-timeframe trend, EMA alignment, momentum, ADX and DI
    confirmation. Avoid stacking candle-shape/body filters on top of those
    conditions; they were suppressing otherwise valid setups. Every rejection
    is logged with its failed conditions so a quiet market is distinguishable
    from a data/API problem.
    """
    m5 = cached(client, sym, "M5", 80)
    # The trend filter needs 200 closed M15 bars. Request a small safety margin,
    # not 800 bars: oversized history requests can trigger multiple paged broker
    # reads and stall every strategy behind Exness' account-wide GET rate gate.
    m15 = cached(client, sym, "M15", 220)
    if len(m5) < 30 or len(m15) < 200:
        print(f"[signal diag] {sym}: insufficient candles M5={len(m5)}/30 M15={len(m15)}/200")
        return None

    c5 = [x["close"] for x in m5]
    c15 = [x["close"] for x in m15]
    fast, slow = ema(c5, 9), ema(c5, 21)
    trend_fast, trend_slow = ema(c15, 50), ema(c15, 200)
    momentum, strength = rsi(c5, 14), adx(m5, 14)
    plus_di, minus_di = _di_direction(m5, 14)
    volatility = atr(m5, 14)
    last, prev = m5[-1], m5[-2]

    values = (fast, slow, trend_fast, trend_slow, momentum, strength,
              plus_di, minus_di, volatility)
    if not all(math.isfinite(x) for x in values) or volatility <= 0:
        print(f"[signal diag] {sym}: invalid indicator data; setup rejected")
        return None

    # Wider momentum bands improve opportunity coverage without removing the
    # trend, directional-movement, or minimum trend-strength confirmations.
    buy_checks = {
        "M15_uptrend": trend_fast > trend_slow,
        "M5_EMA_bullish": fast > slow,
        "RSI_buy_zone_45_70": 45.0 < momentum < 70.0,
        "ADX_at_least_16": strength >= 16.0,
        "plus_DI_above_minus_DI": plus_di > minus_di,
        "latest_close_rising": last["close"] > prev["close"],
    }
    sell_checks = {
        "M15_downtrend": trend_fast < trend_slow,
        "M5_EMA_bearish": fast < slow,
        "RSI_sell_zone_30_55": 30.0 < momentum < 55.0,
        "ADX_at_least_16": strength >= 16.0,
        "minus_DI_above_plus_DI": minus_di > plus_di,
        "latest_close_falling": last["close"] < prev["close"],
    }

    if all(buy_checks.values()):
        print(f"[signal diag] {sym}: BUY confirmed | RSI={momentum:.1f} ADX={strength:.1f} +DI={plus_di:.1f} -DI={minus_di:.1f}")
        return {"symbol": sym, "side": "buy", "strategy": "scalp", "atr": volatility,
                "quality_score": scalp_signal_quality(strength, momentum, "buy")}
    if all(sell_checks.values()):
        print(f"[signal diag] {sym}: SELL confirmed | RSI={momentum:.1f} ADX={strength:.1f} +DI={plus_di:.1f} -DI={minus_di:.1f}")
        return {"symbol": sym, "side": "sell", "strategy": "scalp", "atr": volatility,
                "quality_score": scalp_signal_quality(strength, momentum, "sell")}

    buy_failed = [name for name, passed in buy_checks.items() if not passed]
    sell_failed = [name for name, passed in sell_checks.items() if not passed]
    print(
        f"[signal diag] {sym}: no setup | RSI={momentum:.1f} ADX={strength:.1f} "
        f"buy_failed={','.join(buy_failed)} sell_failed={','.join(sell_failed)}"
    )
    return None


def load_scalp_money_stage():
    try:
        data = json.loads(SCALP_MONEY_STAGE_FILE.read_text(encoding="utf-8"))
        stage = str(data.get("stage", "A")).upper()
        return stage if stage in SCALP_MONEY_STAGES else "A"
    except (OSError, ValueError, TypeError):
        return "A"

def save_scalp_money_stage(stage):
    stage = str(stage or "").upper()
    if stage not in SCALP_MONEY_STAGES:
        raise ValueError("Stage must be A, B or C")
    SCALP_MONEY_STAGE_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = SCALP_MONEY_STAGE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps({"stage": stage, "updated_at": datetime.now(timezone.utc).isoformat()}), encoding="utf-8")
    os.replace(tmp, SCALP_MONEY_STAGE_FILE)
    return stage

def scalp_money_sig(client, sym, stage=None):
    """Stage-aware Scalp Money signal engine. Uses closed candles and higher-TF context."""
    stage = str(stage or load_scalp_money_stage()).upper()
    cfg = SCALP_MONEY_STAGES.get(stage, SCALP_MONEY_STAGES["A"])
    entry_tf, context_tf = cfg["entry_tf"], cfg["context_tf"]
    entry = cached(client, sym, entry_tf, 100)
    context = cached(client, sym, context_tf, 220)
    if len(entry) < 30 or len(context) < 200: return None
    closes = [x["close"] for x in entry]
    context_closes = [x["close"] for x in context]
    e9, e21 = ema(closes, 9), ema(closes, 21)
    trend50, trend200 = ema(context_closes, 50), ema(context_closes, 200)
    strength, momentum, volatility = adx(entry, 14), rsi(closes, 14), atr(entry, 14)
    if not all(math.isfinite(x) for x in (e9,e21,trend50,trend200,strength,momentum,volatility)) or volatility <= 0: return None
    last = entry[-1]
    lookback = int(cfg["lookback"])
    prior = entry[-lookback-1:-1]
    if len(prior) < lookback: return None
    hi, lo = max(x["high"] for x in prior), min(x["low"] for x in prior)
    trend_up, trend_down = trend50 > trend200, trend50 < trend200
    pad = float(cfg["momentum_pad"])
    touched = min(abs(last["low"]-e21), abs(last["close"]-e21)) <= (.30 if stage == "A" else .40)*volatility
    candidates = []
    if trend_up and e9>e21 and touched and last["close"]>e9 and last["close"]>last["open"] and (45-pad)<momentum<(70+pad) and strength>=cfg["pullback_adx"]:
        candidates.append((scalp_signal_quality(strength,momentum,"buy")+8,"trend_pullback","buy"))
    if trend_down and e9<e21 and touched and last["close"]<e9 and last["close"]<last["open"] and (30-pad)<momentum<(55+pad) and strength>=cfg["pullback_adx"]:
        candidates.append((scalp_signal_quality(strength,momentum,"sell")+8,"trend_pullback","sell"))
    if hi-lo<=4.5*volatility and last["close"]>hi and last["close"]>last["open"] and strength>=cfg["breakout_adx"]:
        candidates.append((scalp_signal_quality(strength,momentum,"buy")+5,"range_breakout","buy"))
    if hi-lo<=4.5*volatility and last["close"]<lo and last["close"]<last["open"] and strength>=cfg["breakout_adx"]:
        candidates.append((scalp_signal_quality(strength,momentum,"sell")+5,"range_breakout","sell"))
    if last["low"]<lo and last["close"]>lo and last["close"]>last["open"] and momentum<(60+pad):
        candidates.append((scalp_signal_quality(strength,momentum,"buy")+10,"liquidity_sweep","buy"))
    if last["high"]>hi and last["close"]<hi and last["close"]<last["open"] and momentum>(40-pad):
        candidates.append((scalp_signal_quality(strength,momentum,"sell")+10,"liquidity_sweep","sell"))
    if not candidates: return None
    score, setup, side = max(candidates, key=lambda x:x[0])
    candle_key=json.dumps([sym,stage,last.get("time",last.get("timestamp",last.get("from"))),last.get("open"),last.get("high"),last.get("low"),last.get("close")],separators=(",",":"),default=str)
    signal_id=hashlib.sha256(candle_key.encode()).hexdigest()[:24]
    spread_atr_pct=1000.0
    try:
        tick=client.get_tick(sym)
        bid,ask=float(tick.get("bid",0)),float(tick.get("ask",0))
        if bid>0 and ask>bid: spread_atr_pct=(ask-bid)/volatility*100.0
    except Exception:
        pass
    atr_ratio_pct=100.0
    try:
        _, measured_ratio=volatility_atr_baseline(entry,period=14,window=30,step=5)
        if measured_ratio is not None and math.isfinite(float(measured_ratio)):
            atr_ratio_pct=float(measured_ratio)
    except Exception:
        pass
    return {"symbol":sym,"side":side,"strategy":"scalp_money","setup_type":setup,"atr":volatility,"quality_score":round(float(score),3),"stage":stage,"entry_timeframe":entry_tf,"context_timeframe":context_tf,"signal_id":signal_id,"spread_atr_pct":spread_atr_pct,"atr_ratio_pct":atr_ratio_pct}




_CASH_FX_CODES = {"USD","EUR","GBP","JPY","CHF","CAD","AUD","NZD","NOK","SEK","DKK","PLN","SGD","HKD","CNH","MXN","ZAR","ILS","THB"}


def cash_category_allowed(client, symbol, settings):
    """Map broker instrument category metadata to CASH user-selected categories."""
    selected = settings.get("cash_categories") or ["forex", "metals", "indices", "energies", "crypto", "other"]
    selected = {str(x).lower() for x in selected}
    try:
        meta = getattr(client, "_instrument_specs", {}).get(str(symbol).upper(), {})
        cond = meta.get("conditions", {}) if isinstance(meta, dict) else {}
        raw = str(cond.get("category", "") or "").lower()
    except Exception:
        raw = ""
    if raw in ("forex", "currencies", "currency", "fx"): category = "forex"
    elif "metal" in raw: category = "metals"
    elif "index" in raw or "indices" in raw: category = "indices"
    elif "energ" in raw or "oil" in raw or "gas" in raw: category = "energies"
    elif "crypto" in raw: category = "crypto"
    elif raw: category = "other"
    else:
        sym = str(symbol).upper()
        category = "forex" if len(sym) == 6 and sym.isalpha() and sym[:3] in _CASH_FX_CODES and sym[3:] in _CASH_FX_CODES else "other"
    return category in selected

def cash_currency_strength(client, symbols):
    """Relative currency strength from recent H1 returns across a broker-verified scan batch."""
    totals, counts = defaultdict(float), defaultdict(int)
    for symbol in symbols:
        sym = str(symbol or "").upper()
        if len(sym) != 6 or not sym.isalpha() or sym[:3] not in _CASH_FX_CODES or sym[3:] not in _CASH_FX_CODES:
            continue
        try:
            candles = cached(client, sym, "H1", 40)
            closes = [float(x["close"]) for x in candles]
            if len(closes) < 14 or closes[-14] <= 0: continue
            move = (closes[-1] / closes[-14] - 1.0) * 100.0
            if not math.isfinite(move): continue
            totals[sym[:3]] += move; counts[sym[:3]] += 1
            totals[sym[3:]] -= move; counts[sym[3:]] += 1
        except Exception:
            continue
    return {currency: totals[currency] / max(1, counts[currency]) for currency in totals}

def cash_grid_risk_multiplier(grid_level, basket_floating_pnl, equity, max_loss_pct):
    """Reduce each successive CASH grid entry's risk; never pyramid risk upward.

    The level factor decays with every existing basket member. A growing basket
    drawdown applies a second reduction. The result is always in [0.10, 1.0].
    """
    try:
        level = max(0, min(9, int(grid_level)))
        pnl = float(basket_floating_pnl)
        account_equity = float(equity)
        loss_pct = float(max_loss_pct)
    except (TypeError, ValueError, OverflowError):
        return 0.10
    if not all(math.isfinite(x) for x in (pnl, account_equity, loss_pct)) or account_equity <= 0 or loss_pct <= 0:
        return 0.10
    level_factor = 1.0 / (1.0 + 0.50 * level)
    loss_budget = max(1.0, account_equity * loss_pct / 100.0)
    drawdown_ratio = min(1.0, max(0.0, -pnl) / loss_budget)
    drawdown_factor = 1.0 - 0.50 * drawdown_ratio
    return max(0.10, min(1.0, level_factor * drawdown_factor))


def cash_sig(client, symbol, strength_map, existing_positions, settings, equity):
    """CASH trend/structure signal with confirmation-gated ATR-adaptive grid additions."""
    sym = str(symbol or "").upper()
    candles = cached(client, sym, "M15", 120)
    if len(candles) < 60: return None
    closes = [float(x["close"]) for x in candles]
    fast, slow = ema(closes, 20), ema(closes, 50)
    momentum, strength, volatility = rsi(closes, 14), adx(candles, 14), atr(candles, 14)
    if not all(math.isfinite(x) for x in (fast, slow, momentum, strength, volatility)) or volatility <= 0: return None
    last, prev = candles[-1], candles[-2]
    prior = candles[-21:-1]
    if len(prior) < 20: return None
    resistance = max(float(x["high"]) for x in prior)
    support = min(float(x["low"]) for x in prior)
    is_fx = len(sym) == 6 and sym.isalpha() and sym[:3] in _CASH_FX_CODES and sym[3:] in _CASH_FX_CODES
    gap = (float(strength_map.get(sym[:3], 0.0)) - float(strength_map.get(sym[3:], 0.0))) if is_fx else 0.0
    min_gap = float(settings.get("cash_min_strength_gap", 0.02))
    up = fast > slow and float(last["close"]) > fast and momentum >= 51 and strength >= 14
    down = fast < slow and float(last["close"]) < fast and momentum <= 49 and strength >= 14
    if is_fx:
        up = up and gap >= min_gap
        down = down and gap <= -min_gap
    buy_ok = up and (float(last["close"]) > float(prev["high"]) or
                     (float(last["low"]) <= fast + 0.20*volatility and float(last["close"]) > float(last["open"])))
    sell_ok = down and (float(last["close"]) < float(prev["low"]) or
                        (float(last["high"]) >= fast - 0.20*volatility and float(last["close"]) < float(last["open"])))
    if not buy_ok and not sell_ok: return None
    side = "buy" if buy_ok else "sell"
    quality = min(95.0, 42.0 + min(25.0, strength*0.65) + min(12.0, abs(momentum-50)*0.6) +
                  (min(12.0, abs(gap)*30.0) if is_fx else 6.0) +
                  (4.0 if (float(last["close"]) > resistance if side == "buy" else float(last["close"]) < support) else 0.0))
    if quality < float(settings.get("cash_min_entry_quality", 55.0)): return None
    ratio = 100.0
    try:
        _cur, measured = volatility_atr_baseline(candles, 14, 30, 5)
        if measured is not None and math.isfinite(float(measured)): ratio = float(measured)
    except Exception: pass
    basket_id = f"cash:{sym}:{side}"
    members = [p for p in existing_positions if str(p.get("basket_id") or "") == basket_id and not p.get("pending_close")]
    base_spacing = volatility * float(settings.get("cash_grid_sensitivity", 1.2))
    volatility_factor = max(0.75, min(1.60, ratio/100.0))
    trend_factor = max(0.85, min(1.35, 1.25-min(0.40,strength/100.0)))
    momentum_factor = 1.0 + min(0.35, max(0.0, (55.0-momentum)/40.0) if side == "buy" else max(0.0, (momentum-45.0)/40.0))
    obstacle_distance = max(0.0, (resistance-float(last["close"])) if side == "buy" else (float(last["close"])-support))
    structure_factor = 1.0 + 0.20 * max(0.0, 1.0-obstacle_distance/max(volatility,1e-12))
    basket_risk = sum(max(0.0,float(p.get("risk_usd",0) or 0)) for p in members)
    basket_pnl = sum(float(p.get("pnl",p.get("unrealized_pnl",0)) or 0) for p in members)
    max_basket_risk = max(1.0,float(equity)*float(settings.get("cash_max_basket_risk_pct",3.0))/100.0)
    exposure_factor = 1.0 + min(0.50, 0.50*basket_risk/max_basket_risk)
    floating_loss_factor = 1.0 + min(0.50, 0.25*max(0.0,-basket_pnl)/max(1.0,basket_risk))
    spacing = base_spacing * volatility_factor * trend_factor * momentum_factor * structure_factor * exposure_factor * floating_loss_factor
    if any(str(p.get("side","")).lower() != side for p in existing_positions
           if str(p.get("symbol","")).upper() == sym and not p.get("pending_close")): return None
    if members:
        latest_member = max(members, key=lambda p: _fin(p.get("opened_at"),0.0) or 0.0)
        latest_entry = float(latest_member.get("entry",0) or 0)
        adverse = latest_entry-float(last["close"]) if side=="buy" else float(last["close"])-latest_entry
        if adverse < spacing: return None
    key = json.dumps([sym,side,last.get("time",last.get("timestamp",last.get("from"))),last.get("open"),last.get("high"),last.get("low"),last.get("close")],separators=(",",":"),default=str)
    signal_id = hashlib.sha256(key.encode()).hexdigest()[:24]
    return {"symbol":sym,"side":side,"strategy":"cash","setup_type":"adaptive_grid_trend","atr":volatility,
            "quality_score":round(quality,3),"signal_id":signal_id,"basket_id":basket_id,
            "grid_level":len(members),"grid_spacing":spacing,"atr_ratio_pct":ratio,
            "currency_strength":{"base":strength_map.get(sym[:3]) if is_fx else None,
                                 "quote":strength_map.get(sym[3:]) if is_fx else None,"gap":gap if is_fx else None}}

def swing_sigs(client, syms):
    out = []
    for sym in syms:
        try:
            h4 = cached(client, sym, "H4", 60)
            h1 = cached(client, sym, "H1", 250)
            if len(h4) < 21 or len(h1) < 200:
                continue
            prior = h4[-21:-1]
            high_level = max(x["high"] for x in prior)
            low_level = min(x["low"] for x in prior)
            last = h4[-1]
            volatility = atr(h4, 14)
            if volatility <= 0:
                continue
            trend_fast, trend_slow = ema([x["close"] for x in h1], 50), ema([x["close"] for x in h1], 200)
            body = abs(last["close"] - last["open"])
            candle_range = max(last["high"] - last["low"], 1e-12)
            bullish_close = last["close"] > last["open"] and (last["high"] - last["close"]) / candle_range <= 0.30
            bearish_close = last["close"] < last["open"] and (last["close"] - last["low"]) / candle_range <= 0.30
            buy_extension = last["close"] - high_level
            sell_extension = low_level - last["close"]
            if (trend_fast > trend_slow and buy_extension >= 0.05 * volatility
                    and body >= 0.20 * volatility and bullish_close):
                out.append({"symbol": sym, "side": "buy", "strategy": "swing",
                            "strength": buy_extension / volatility, "atr": volatility})
            elif (trend_fast < trend_slow and sell_extension >= 0.05 * volatility
                    and body >= 0.20 * volatility and bearish_close):
                out.append({"symbol": sym, "side": "sell", "strategy": "swing",
                            "strength": sell_extension / volatility, "atr": volatility})
        except Exception as exc:
            print(f"[swing signal] {sym}: {type(exc).__name__}")
            continue
    out.sort(key=lambda x: x["strength"], reverse=True)
    return out


def day_sigs(client, wl):
    out = []
    for sym in wl:
        try:
            h = cached(client, sym, "H1", 120)
            if len(h) < 22:
                continue
            closes = [x["close"] for x in h]
            # Bands are calculated from the 20 completed bars BEFORE the latest bar.
            history = closes[-21:-1]
            mean = sum(history) / 20
            deviation = (sum((x - mean) ** 2 for x in history) / 20) ** 0.5
            upper, lower = mean + 2 * deviation, mean - 2 * deviation
            previous_rsi = rsi(closes[:-1], 14)
            current_rsi = rsi(closes, 14)
            last_close, previous_close = closes[-1], closes[-2]
            trend_strength = adx(h, 14)
            volatility = atr(h, 14)
            if volatility <= 0 or trend_strength >= 32:
                continue  # avoid fading exceptionally strong directional markets
            # Moderate re-entry conditions: retain the mean-reversion setup but
            # avoid requiring an unusually narrow RSI window.
            if previous_close < lower and last_close > lower and 25 < current_rsi < 50 and current_rsi > previous_rsi:
                out.append({"symbol": sym, "side": "buy", "strategy": "day", "atr": volatility})
            elif previous_close > upper and last_close < upper and 50 < current_rsi < 75 and current_rsi < previous_rsi:
                out.append({"symbol": sym, "side": "sell", "strategy": "day", "atr": volatility})
        except Exception as exc:
            print(f"[day signal] {sym}: {type(exc).__name__}")
            continue
    return out

# ---------- RISK / DYNAMIC INSTRUMENT DISCOVERY ----------
# Exness instrument conditions are authoritative; unknown instruments fail closed.
CONTRACT_SIZES = {"XAUUSD": 100, "XAGUSD": 5000}  # legacy fallback only
# Currency codes supported by Exness FX instruments and USD conversion quotes.
# Standard FX sizing is inferred only for an unambiguous six-letter currency pair;
# broker trade mode and volume constraints are still mandatory.
_FX = {"USD", "EUR", "GBP", "JPY", "CHF", "CAD", "AUD", "NZD",
       "NOK", "SEK", "DKK", "PLN", "SGD", "HKD", "CNH", "MXN",
       "ZAR", "ILS", "THB"}
_DIRECT = {"EUR", "GBP", "AUD", "NZD"}
_INSTRUMENT_SPECS = {}
_INSTRUMENT_SPECS_LOCK = threading.RLock()
_INSTRUMENT_SPEC_TTL = 120

def is_cent(sym):
    name = str(sym or "").strip().lower()
    return name.endswith("-c") or (name.endswith("c") and not name.endswith("usc"))

def cache_instrument_conditions(c, sym, force=False, *, sleep=time.sleep, stop=None):
    """Cache account-supported sizing metadata separately from current session permission.

    Exness' tradable_only instrument list is the account-level universe. Its
    conditions endpoint can temporarily report trade_mode=trading_disabled
    while a market session is closed. Keep valid instruments discoverable in
    that case, but preserve the exact broker conditions so order submission
    can still fail closed until Exness reports trade_mode=enabled.
    """
    name = str(sym or "").strip().upper()
    if not name: return False
    now = time.time()
    # Multi-user clients keep account-specific contract metadata on the client.
    # Legacy single-owner calls retain the original process-wide cache.
    if getattr(c, "user_scoped", False):
        spec_cache = getattr(c, "_instrument_specs", None)
        if not isinstance(spec_cache, dict):
            spec_cache = {}
            c._instrument_specs = spec_cache
    else:
        spec_cache = _INSTRUMENT_SPECS
    with _INSTRUMENT_SPECS_LOCK:
        cached = spec_cache.get(name)
        if cached and not force and now - cached["checked_at"] < _INSTRUMENT_SPEC_TTL:
            return bool(cached.get("eligible"))
    try:
        # Retry transient transport/rate-limit failures. They are not evidence that
        # an instrument is invalid and must never be cached as an ineligible result.
        cond = _with_retry(
            lambda: c.get_instrument_conditions(name),
            attempts=2, base_delay=0.5, sleep=sleep, stop=stop
        )
        if not isinstance(cond, dict):
            raise ValueError("invalid broker instrument conditions")
        category = str(cond.get("category", "") or "").strip().lower()
        mode = str(cond.get("trade_mode", "") or "").strip().lower()

        # The API documents only these two values. A disabled instrument is
        # retained in the account universe for scanning after its session opens;
        # it is NOT permission to place an order. Unknown values fail closed.
        if mode not in ("enabled", "trading_disabled"):
            raise ValueError("missing or unknown Exness instrument trade_mode")
        if category == "stocks":
            raise ValueError("stock instruments are not enabled for this bot")

        vmin = float(cond.get("volume_min") or 0)
        vmax = float(cond.get("volume_max") or 0)
        step = float(cond.get("volume_step") or 0)
        if not all(math.isfinite(x) and x > 0 for x in (vmin, vmax, step)) or vmax < vmin:
            raise ValueError("invalid broker volume constraints")

        # Exness may omit contract_size / quote_currency for a standard FX
        # symbol. Use the conventional size only for an unambiguous supported
        # six-letter pair; all non-FX instruments require broker metadata.
        is_standard_fx = (
            len(name) == 6 and name.isalpha()
            and name[:3] in _FX and name[3:] in _FX
        )
        size = float(cond.get("contract_size") or 0)
        broker_quote = str(cond.get("quote_currency", "") or "").strip().upper()
        if is_standard_fx:
            expected_quote = name[3:]
            if broker_quote and broker_quote != expected_quote:
                raise ValueError("broker quote currency conflicts with FX symbol")
            if not math.isfinite(size) or size <= 0:
                # Exness Standard Cent FX contracts represent 1,000 base units per
                # cent lot (rather than the 100,000-unit Standard FX contract).
                # Only use this account-specific fallback when broker metadata omits
                # contract_size; broker-provided values always take precedence.
                size = 1000.0 if is_cent_account(
                    getattr(c, "account_currency", ""),
                    getattr(c, "account_type", "")
                ) else 100000.0
            quote = expected_quote
        else:
            quote = broker_quote
            if not math.isfinite(size) or size <= 0 or quote not in _FX:
                raise ValueError("missing/unsupported contract size or quote currency")

        record = {
            "size": size, "quote": quote, "category": category,
            "conditions": cond, "eligible": True,
            "trade_enabled": mode == "enabled",
            "session_state": "open" if mode == "enabled" else "temporarily_disabled",
            "checked_at": now,
        }
    except BrokerTransientError:
        # Preserve the discovery cursor so the same symbol is retried next cycle.
        raise
    except Exception as exc:
        record = {"eligible": False, "trade_enabled": False,
                  "reason": str(exc)[:180], "checked_at": now}
    with _INSTRUMENT_SPECS_LOCK:
        spec_cache[name] = record
    if not record["eligible"]:
        print(f"[instrument skip] {name}: {record.get('reason', 'invalid instrument metadata')}")
    elif not record["trade_enabled"]:
        print(f"[instrument session] {name}: currently trading_disabled; retained for next open session")
    return bool(record["eligible"])

def instrument_session_is_open(c, sym):
    """Return the last broker-confirmed session permission for this account symbol."""
    name = str(sym or "").strip().upper()
    cache = (getattr(c, "_instrument_specs", {}) if getattr(c, "user_scoped", False)
             else _INSTRUMENT_SPECS)
    with _INSTRUMENT_SPECS_LOCK:
        item = cache.get(name)
        return bool(item and item.get("eligible") and item.get("trade_enabled"))


def discover_tradable_symbols(c, instruments, limit=None):
    """Discover account instruments whose broker metadata supports safe sizing."""
    out, seen = [], set()
    for item in instruments or []:
        sym = str((item.get("symbol", "") if isinstance(item, dict) else item) or "").strip().upper()
        if not sym or sym in seen: continue
        seen.add(sym)
        if cache_instrument_conditions(c, sym):
            out.append(sym)
            if limit and len(out) >= int(limit): break
    print(f"[instrument discovery] eligible={len(out)} checked={len(seen)}")
    return out

def contract_spec(sym, client=None):
    """Return verified contract size and quote currency for the selected account."""
    name = str(sym or "").strip().upper()
    if client is not None and getattr(client, "user_scoped", False):
        spec_cache = getattr(client, "_instrument_specs", {})
        with _INSTRUMENT_SPECS_LOCK:
            item = spec_cache.get(name)
        # Never fall back to another account's or the legacy global contract
        # metadata when a user-scoped broker lookup is missing or ineligible.
        if not item or not item.get("eligible"):
            return None
        return item["size"], item["quote"]
    with _INSTRUMENT_SPECS_LOCK:
        item = _INSTRUMENT_SPECS.get(name)
    if item and item.get("eligible"):
        # Broker contract_size is already account/instrument-specific; do not
        # apply the legacy cent-account adjustment a second time.
        return item["size"], item["quote"]
    b = name[:6]
    size = CONTRACT_SIZES.get(name, CONTRACT_SIZES.get(b))
    if size is None:
        if not (len(b) == 6 and b[:3] in _FX and b[3:] in _FX): return None
        size = 100000
    quote = b[3:] if len(b) == 6 and b.isalpha() else "USD"
    return size / (100 if is_cent(name) else 1), quote

def usd_per_quote(c, sym, quote, price):
    """Convert one unit of an instrument's quote currency into USD."""
    currency = str(quote or "").upper()
    if currency == "USD": return 1.0
    pair = f"{currency}USD" if currency in _DIRECT else f"USD{currency}"
    t = c.get_tick(pair)
    bid, ask = float(t["bid"]), float(t["ask"])
    if not all(math.isfinite(x) and x > 0 for x in (bid, ask)) or ask < bid:
        raise RuntimeError(f"Invalid USD conversion quote for {currency} via {pair}")
    mid = (bid + ask) / 2
    return mid if currency in _DIRECT else 1.0 / mid

def is_cent_account(currency=None, account_type=None):
    """Identify an Exness cent account from broker account metadata, not a symbol name."""
    code = str(currency or "").strip().upper()
    kind = str(account_type or "").strip().lower().replace("-", "_").replace(" ", "_")
    cent_codes = {"USC", "EUC", "GBC", "AUC", "CAC", "CHC", "JPC", "NZC"}
    currency_cent = code in cent_codes or (code.endswith("C") and code[:-1] in _FX)
    type_cent = "cent" in kind or kind.endswith("_cents")
    return bool(currency_cent or type_cent)


def apply_account_profile_to_client(client, account):
    """Attach this account's verified sizing profile to its isolated broker client."""
    account = account if isinstance(account, dict) else {}
    currency = str(account.get("currency") or account.get("account_currency") or "").strip().upper()
    account_type = str(account.get("account_type") or account.get("type") or "").strip()
    old_profile = (str(getattr(client, "account_currency", "") or "").upper(),
                   str(getattr(client, "account_type", "") or "").lower(),
                   bool(getattr(client, "is_cent_account", False)))
    if currency:
        client.account_currency = currency
    if account_type:
        client.account_type = account_type
    client.is_cent_account = is_cent_account(currency or getattr(client, "account_currency", ""),
                                             account_type or getattr(client, "account_type", ""))
    new_profile = (str(getattr(client, "account_currency", "") or "").upper(),
                   str(getattr(client, "account_type", "") or "").lower(),
                   bool(client.is_cent_account))
    if old_profile != new_profile:
        # Contract sizes can differ between Standard and Cent accounts for the
        # same symbol. Never reuse metadata fetched under the previous profile.
        if getattr(client, "user_scoped", False):
            client._instrument_specs = {}
        else:
            with _INSTRUMENT_SPECS_LOCK:
                _INSTRUMENT_SPECS.clear()
    return client.is_cent_account


def account_currency_to_usd(c, currency):
    """USD value of one account-currency unit; fail closed if conversion is unavailable."""
    code = str(currency or "").strip().upper()
    if code == "USD": return 1.0
    # Exness cent-account currencies represent 1/100 of the underlying currency.
    cent_codes = {"USC": "USD", "EUC": "EUR", "GBC": "GBP", "AUC": "AUD",
                  "CAC": "CAD", "CHC": "CHF", "JPC": "JPY", "NZC": "NZD"}
    cent = code in cent_codes or (code.endswith("C") and code[:-1] in _FX)
    base = cent_codes.get(code, code[:-1] if cent else code)
    if base not in _FX:
        raise RuntimeError(f"Unsupported Exness account currency {code!r}; trading disabled until its USD conversion is supported")
    if base == "USD":
        rate = 1.0
    else:
        pair = f"{base}USD" if base in _DIRECT else f"USD{base}"
        tick = c.get_tick(pair)
        bid, ask = float(tick["bid"]), float(tick["ask"])
        if not all(math.isfinite(x) and x > 0 for x in (bid, ask)) or ask < bid:
            raise RuntimeError(f"Invalid account-currency conversion quote for {pair}")
        mid = (bid + ask) / 2
        rate = mid if base in _DIRECT else 1.0 / mid
    return rate * (0.01 if cent else 1.0)

def broker_lot_size(sym, eq, risk, sl_dist, usd_per_q, conditions, client=None):
    """Size a trade using the selected account's contract and broker volume rules."""
    spec = contract_spec(sym, client)
    if not spec:
        raise RuntimeError(f"{sym}: no supported contract specification")
    try:
        vmin = float(conditions.get("volume_min", 0) or 0)
        vmax = float(conditions.get("volume_max", 0) or 0)
        step = float(conditions.get("volume_step", 0) or 0)
    except (TypeError, ValueError):
        raise RuntimeError(f"{sym}: invalid broker volume conditions")
    values = (eq, risk, sl_dist, usd_per_q, vmin, vmax, step)
    if not all(math.isfinite(float(x)) for x in values):
        raise RuntimeError(f"{sym}: non-finite value in risk or broker volume calculation")
    if eq <= 0 or risk <= 0 or sl_dist <= 0 or usd_per_q <= 0:
        raise RuntimeError(f"{sym}: invalid equity, risk, stop distance, or quote conversion")
    if vmin <= 0 or vmax < vmin or step <= 0:
        raise RuntimeError(f"{sym}: Exness returned invalid volume_min/volume_max/volume_step")
    loss_per_lot = sl_dist * spec[0] * usd_per_q
    if not math.isfinite(loss_per_lot) or loss_per_lot <= 0:
        raise RuntimeError(f"{sym}: invalid estimated stop-loss cost per lot")
    budget = eq * risk
    raw_lots = budget / loss_per_lot
    minimum_risk = vmin * loss_per_lot
    required_equity = minimum_risk / risk
    details = {
        "risk_budget": budget, "loss_per_lot": loss_per_lot,
        "minimum_volume": vmin, "minimum_trade_risk": minimum_risk,
        "required_equity": required_equity, "raw_volume": raw_lots,
        "stop_distance": sl_dist,
    }
    if raw_lots < vmin - 1e-10:
        return 0.0, details
    max_steps = math.floor((vmax - vmin) / step + 1e-9)
    wanted_steps = math.floor((raw_lots - vmin) / step + 1e-9)
    lots = vmin + min(wanted_steps, max_steps) * step
    # Normalize floating-point noise, then independently verify the risk cap.
    lots = round(lots, 8)
    estimated_risk = lots * loss_per_lot
    if lots < vmin - 1e-9 or lots > vmax + 1e-9 or estimated_risk > budget + max(1e-9, budget * 1e-8):
        return 0.0, details
    details["estimated_trade_risk"] = estimated_risk
    return lots, details

def pnl_usd(c, sym, side, entry, exit_px, lots, client=None):
    spec = contract_spec(sym, client)
    if not spec: return 0.0
    try:
        move = (exit_px - entry) if side == "buy" else (entry - exit_px)
        return move * lots * spec[0] * usd_per_quote(c, sym, spec[1], exit_px)
    except Exception as e:
        print(f"[pnl err] {sym}: {e}"); return 0.0


def broker_close_price(operation):
    """Use a close fill price only when Exness explicitly returns one."""
    if not isinstance(operation, dict):
        return None
    keys = ("close_price", "closePrice", "execution_price", "executionPrice", "fill_price", "fillPrice")
    queue = [operation]
    seen = set()
    while queue:
        item = queue.pop(0)
        if not isinstance(item, dict) or id(item) in seen:
            continue
        seen.add(id(item))
        for key in keys:
            try:
                value = float(item.get(key))
                if math.isfinite(value) and value > 0:
                    return value
            except (TypeError, ValueError, OverflowError):
                pass
        for key in ("result", "data", "position", "deal", "trade", "details"):
            child = item.get(key)
            if isinstance(child, dict):
                queue.append(child)
    return None

# ---------- STATE ----------
BOT_STATE = {"running": False, "mode": "scalp", "enabled_strategies": {"scalp": True, "day": True, "swing": True, "scalp_money": False}, "strategy_running": {"scalp": False, "day": False, "swing": False, "scalp_money": False},
             "max_trades": 3, "risk_per_trade": load_risk_per_trade(),
             "started_at": None, "positions": load_positions(), "equity": 0.0,
             "day_start_equity": 0.0, "scan_symbol": "XAUUSD", "user_email": "", "halt_reason": "",
             "account_mode": "UNKNOWN", "execution_settings": load_execution_settings()}
POS_LOCK = threading.RLock()
# Each strategy may perform its own analysis and risk checks concurrently.
# Only the final broker submission is serialized to protect the shared account.
STRATEGY_EXEC_LOCKS = {name: threading.RLock() for name in ("scalp", "day", "swing", "scalp_money")}
ORDER_SUBMIT_LOCK = threading.RLock()
STRATEGY_RISK_LOCK = threading.RLock()

STRATEGY_RISK_DEFAULTS = {
    "scalp": {"risk_per_trade_pct": 1.0, "max_positions": 2, "daily_loss_limit_pct": 5.0, "adaptive_mode": True, "stop_loss_atr": 1.5, "take_profit_atr": 2.0, "cooldown_seconds": 180},
    "day": {"risk_per_trade_pct": 1.0, "max_positions": 2, "daily_loss_limit_pct": 5.0, "adaptive_mode": True, "stop_loss_atr": 2.0, "take_profit_atr": 3.0, "cooldown_seconds": 900},
    "swing": {"risk_per_trade_pct": 1.0, "max_positions": 2, "daily_loss_limit_pct": 5.0, "adaptive_mode": True, "stop_loss_atr": 2.5, "take_profit_atr": 4.0, "cooldown_seconds": 3600},
    "scalp_money": {"risk_per_trade_pct": 1.0, "max_positions": 2, "daily_loss_limit_pct": 5.0, "adaptive_mode": True, "stop_loss_atr": 1.0, "take_profit_atr": 1.5, "cooldown_seconds": 180},
}
def _strategy_risk_state():
    data = _load(STRATEGY_RISK_FILE, {})
    if not isinstance(data, dict): data = {}
    normalized = {}
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    for name in ("scalp", "day", "swing", "scalp_money"):
        item = data.get(name, {}) if isinstance(data.get(name), dict) else {}
        try: losses = max(0, int(item.get("consecutive_losses", 0)))
        except (TypeError, ValueError): losses = 0
        try: paused_until = max(0.0, float(item.get("paused_until", 0.0)))
        except (TypeError, ValueError): paused_until = 0.0
        defaults = STRATEGY_RISK_DEFAULTS[name]
        def bounded(key, default, low, high):
            try: value = float(item.get(key, default))
            except (TypeError, ValueError): value = default
            if not math.isfinite(value): value = default
            return round(max(low, min(high, value)), 2)
        try: max_positions = int(item.get("max_positions", defaults["max_positions"]))
        except (TypeError, ValueError, OverflowError): max_positions = defaults["max_positions"]
        normalized[name] = {
            "consecutive_losses": losses, "paused_until": paused_until,
            "risk_per_trade_pct": bounded("risk_per_trade_pct", defaults["risk_per_trade_pct"], 0.1, HARD_MAX_RISK_PER_TRADE * 100.0),
            "max_positions": max(1, min(10, max_positions)),
            "daily_loss_limit_pct": bounded("daily_loss_limit_pct", defaults["daily_loss_limit_pct"], 0.1, 20.0),
            "basket_tp_rr": bounded("basket_tp_rr", 1.0, 0.5, 3.0),
            "adaptive_mode": True if "adaptive_mode" not in item else (item.get("adaptive_mode") is not False),
            "stop_loss_atr": bounded("stop_loss_atr", defaults["stop_loss_atr"], 0.5, 8.0),
            "take_profit_atr": bounded("take_profit_atr", defaults["take_profit_atr"], 0.5, 12.0),
            "cooldown_seconds": int(max(0, min(7200, bounded("cooldown_seconds", defaults["cooldown_seconds"], 0, 7200)))),
        }
    return normalized

def strategy_risk_profile(strategy):
    if strategy not in STRATEGY_RISK_DEFAULTS:
        raise ValueError("Unknown strategy risk profile")
    with STRATEGY_RISK_LOCK:
        state = _strategy_risk_state()
        profile = dict(state[strategy])
        return profile

def market_adaptive_exit_levels(strategy, atr_ratio_pct, signal_strength=0.0):
    """Bounded volatility/trend adaptation; returns ATR multipliers, never raw price guesses."""
    base_stop, base_target = strategy_atr_levels(strategy)
    try: ratio = float(atr_ratio_pct)
    except (TypeError, ValueError): ratio = 100.0
    if not math.isfinite(ratio): ratio = 100.0
    stress = max(0.0, min(1.5, (ratio - 100.0) / 200.0))
    try: strength = float(signal_strength)
    except (TypeError, ValueError): strength = 0.0
    if not math.isfinite(strength): strength = 0.0
    trend = max(0.0, min(1.0, (strength - 20.0) / 40.0))
    stop_factor = max(0.85, min(1.35, 1.0 + 0.22 * stress - 0.08 * (1.0 - min(stress, 1.0))))
    target_factor = max(0.80, min(1.45, 1.0 + 0.20 * trend - 0.12 * stress))
    return round(base_stop * stop_factor, 3), round(base_target * target_factor, 3), round(stress, 3)

def strategy_entry_block_reason(strategy):
    """Pause only the strategy whose own consecutive-loss guard was reached."""
    if strategy not in STRATEGY_RISK_DEFAULTS: return "unknown strategy"
    with STRATEGY_RISK_LOCK:
        state = _strategy_risk_state()
        item = state[strategy]
        now = time.time()
        if item["paused_until"] > now:
            until = datetime.fromtimestamp(item["paused_until"], timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            return f"{strategy} paused after 3 consecutive losses until {until}"
        if item["paused_until"]:
            item["paused_until"] = 0.0
            item["consecutive_losses"] = 0
            _save(STRATEGY_RISK_FILE, state)
        return ""

def record_strategy_outcome(strategy, pnl):
    if strategy not in ("scalp", "day", "swing", "scalp_money"): return
    with STRATEGY_RISK_LOCK:
        state = _strategy_risk_state()
        item = state[strategy]
        if pnl < 0:
            item["consecutive_losses"] += 1
            if item["consecutive_losses"] >= 3:
                now = datetime.now(timezone.utc)
                next_day = now.replace(hour=0, minute=0, second=0, microsecond=0).timestamp() + 86400
                item["paused_until"] = next_day
                record_management_event(
                    f"{strategy.title()} paused after 3 consecutive losing trades until "
                    f"{datetime.fromtimestamp(next_day, timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
                    "warn", strategy)
        elif pnl > 0:
            item["consecutive_losses"] = 0
        _save(STRATEGY_RISK_FILE, state)

def strategy_atr_levels(strategy):
    """Baseline stop/target distances in ATR; runtime values adapt to volatility and trend."""
    return {"scalp": (1.5, 2.0), "day": (2.0, 3.0), "swing": (2.5, 4.0), "scalp_money": (1.0, 1.5)}.get(strategy, (2.0, 3.0))

POSITION_RECOVERY = {"ready": False, "message": "Position recovery has not yet been verified.", "checked_at": 0.0}
_eq_ts = [0.0]
_symbol_last_closed = {}  # legacy global cooldown timestamps
_strategy_symbol_last_closed = {}
_NEWS_CACHE = {"at": 0.0, "events": None, "error": "", "source": "Forex Factory free calendar"}
_NEWS_LOCK = threading.Lock()

def _scanner_asset_group(item, symbol):
    """Identify only the requested market families; broker conditions still decide eligibility."""
    name = str(symbol or "").strip().upper()
    if len(name) == 6 and name.isalpha() and name[:3] in _FX and name[3:] in _FX:
        return "forex"
    if name in CONTRACT_SIZES:
        return "metals"

    metadata = []
    if isinstance(item, dict):
        for key in ("category", "asset_class", "instrument_type", "type", "group", "description"):
            value = item.get(key)
            if value is not None:
                metadata.append(str(value).strip().lower())
    meta = " ".join(metadata)

    if not name:
        return None

    index_terms = ("index", "indices", "index cfd")
    if any(term in meta for term in index_terms):
        return "indices"

    crypto_terms = ("crypto", "cryptocurrency", "digital asset")
    if any(term in meta for term in crypto_terms):
        return "crypto"

    # Common Exness oil CFD names. No contract size is inferred from the name.
    compact = name.replace("-", "").replace("_", "").replace(".", "")
    oil_names = ("USOIL", "UKOIL", "XTIUSD", "XBRUSD", "WTI", "BRENT",
                 "USCRUDE", "UKBRENT", "OILUSD")
    if any(compact.startswith(prefix) for prefix in oil_names) or "oil" in meta:
        return "oil"

    # Recognize common USD-quoted crypto CFDs even when the instrument list
    # omits its asset-class metadata. Conditions must still verify the contract.
    crypto_bases = (
        "BTC", "ETH", "BCH", "LTC", "XRP", "ADA", "DOT", "LINK", "SOL",
        "DOGE", "BNB", "TRX", "AVAX", "MATIC", "EOS", "XLM", "ETC",
        "UNI", "AAVE", "FIL", "ATOM", "NEAR", "SAND", "MANA"
    )
    if any(compact.startswith(base) and compact[len(base):].startswith(("USD", "USDT"))
           for base in crypto_bases):
        return "crypto"
    # Include broker-listed indices, CFDs, and other markets in discovery.
    # Every candidate still must pass strict Exness conditions and sizing checks.
    return "other"


_SCALP_MAJOR_FX = frozenset({
    "EURUSD", "GBPUSD", "USDJPY", "USDCHF", "USDCAD", "AUDUSD", "NZDUSD"
})
_SCALP_LIQUID_CROSSES = frozenset({
    "EURGBP", "EURJPY", "GBPJPY", "AUDJPY", "NZDJPY", "EURCHF",
    "EURCAD", "EURAUD", "GBPAUD", "GBPCAD", "AUDCAD", "CADJPY",
    "CHFJPY", "AUDNZD", "NZDCAD"
})


def _scalp_scan_priority(symbol):
    """Rank only the known liquid FX set first; recognise broker symbol suffixes."""
    name = str(symbol or "").strip().upper()
    base = name[:6] if len(name) >= 6 else name
    if base in _SCALP_MAJOR_FX:
        return 0
    if base in _SCALP_LIQUID_CROSSES:
        return 1
    return 99


def rank_tradable(c, insts, scan=10, offset=0, return_meta=False):
    """Rank a rotating batch from the same broker-verified universe as the engines.

    Discovery is performed once against the complete account instrument list.
    No separate name-based allowlist can silently shrink the dashboard scanner.
    """
    supported = []
    seen = set()
    groups = {"forex": 0, "metals": 0, "oil": 0, "crypto": 0,
              "indices": 0, "other": 0}
    for symbol in discover_tradable_symbols(c, insts):
        # The broker's account universe includes instruments whose sessions are
        # temporarily closed. Keep them discoverable, but rank only instruments
        # Exness currently permits to trade.
        if symbol in seen or not contract_spec(symbol, c) or not instrument_session_is_open(c, symbol):
            continue
        seen.add(symbol)
        supported.append(symbol)
        group = _scanner_asset_group({}, symbol) or "other"
        groups[group] = groups.get(group, 0) + 1

    print(f"[market scanner] eligible_universe={len(supported)} "
          f"(forex={groups['forex']} metals={groups['metals']} "
          f"oil={groups['oil']} crypto={groups['crypto']} "
          f"indices={groups['indices']} other={groups['other']})")

    total = len(supported)
    if total:
        start = int(offset) % total
        rotated = supported[start:] + supported[:start]
    else:
        start, rotated = 0, []
    batch = rotated[:max(1, min(int(scan), 20))]
    rejected = {"candles": 0, "quote": 0, "data": 0}
    out = []

    def _score_scan_symbol(index_symbol):
        index, symbol = index_symbol
        try:
            h1 = cached(c, symbol, "H1", 30)
            if len(h1) < 15:
                return None, "candles", symbol, "insufficient candles"
            close = float(h1[-1]["close"])
            volatility = atr(h1, 14)
            if not math.isfinite(close) or close <= 0 or not math.isfinite(volatility) or volatility <= 0:
                return None, "data", symbol, "invalid candle/ATR data"
            tick = c.get_tick(symbol, timeout=3)
            bid, ask = float(tick.get("bid", 0)), float(tick.get("ask", 0))
            if not math.isfinite(bid) or not math.isfinite(ask) or bid <= 0 or ask <= bid:
                return None, "quote", symbol, "invalid live quote"
            spread_pct = ((ask - bid) / ((ask + bid) / 2)) * 100
            atr_pct = (volatility / close) * 100
            net = atr_pct - spread_pct
            if not math.isfinite(net):
                return None, "data", symbol, "non-finite ranking score"
            return {"symbol": symbol, "net": net, "atr_pct": atr_pct, "spread_pct": spread_pct}, None, symbol, ""
        except Exception as exc:
            return None, "data", symbol, _safe_err(exc)

    # Bounded parallel requests avoid waiting for each symbol's candle and
    # quote calls serially while keeping broker/API pressure controlled.
    workers = min(6, len(batch)) if batch else 1
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="scanner") as pool:
        futures = [pool.submit(_score_scan_symbol, (i, symbol))
                   for i, symbol in enumerate(batch, 1)]
        for future in as_completed(futures):
            row, rejected_kind, symbol, error = future.result()
            if row is not None:
                out.append(row)
            elif rejected_kind:
                rejected[rejected_kind] += 1
                print(f"[scalp scan] {symbol} rejected: {error}")

    out.sort(key=lambda item: item["net"], reverse=True)
    end = min(total, start + len(batch))
    print(f"[scalp scan] batch={start+1}-{end}/{total} ranked={len(out)} "
          f"rejected_candles={rejected['candles']} rejected_quotes={rejected['quote']} "
          f"rejected_data={rejected['data']}")
    if return_meta:
        return out, {"eligible": total, "checked": len(batch), "start": start,
                     "rejected": rejected}
    return out

def save_positions():
    with POS_LOCK:
        account_id = str(load_keys().get("account_id", "") or "")
        _save(POS_FILE, {"account_id": account_id, "positions": BOT_STATE["positions"]})

# Exness account snapshots are expensive/rate-limited. Share one snapshot across
# dashboard polling and engine cycles; use server Retry-After and exponential backoff.
_eq_retry_after = [0.0]
_eq_failures = [0]
_eq_refresh_lock = threading.Lock()

def reconcile_positions(force=False):
    """Verify persisted bot positions against the connected broker before allowing new entries."""
    now = time.time()
    if POSITION_RECOVERY["ready"] and not force and now - POSITION_RECOVERY["checked_at"] < 30:
        return True
    if _position_store_account_mismatch:
        POSITION_RECOVERY.update(ready=False, message="Saved positions belong to an unknown or different Exness account; manual reconciliation required.", checked_at=now)
        print("[recovery] " + POSITION_RECOVERY["message"])
        return False
    try:
        broker = get_client().get_positions()
        if not isinstance(broker, list):
            raise RuntimeError("Exness positions response is not a list")
        broker_by_id = {}
        for item in broker:
            if not isinstance(item, dict): continue
            pid = item.get("position_id", item.get("positionId", item.get("id")))
            if pid is not None: broker_by_id[str(pid)] = item
        with POS_LOCK:
            local = list(BOT_STATE["positions"])
        local_ids = {str(p.get("id")) for p in local if p.get("id") is not None}
        broker_ids = set(broker_by_id)
        missing = sorted(local_ids - broker_ids)
        unmanaged = sorted(broker_ids - local_ids)
        if missing or unmanaged or len(local_ids) != len(local):
            parts = []
            if missing:
                missing_records = [p for p in local if str(p.get("id")) in missing]
                details = [f"{p.get('symbol', 'UNKNOWN')}#{p.get('id')}" for p in missing_records[:5]]
                parts.append("saved positions missing at broker: " + ", ".join(details or missing[:5]))
            if unmanaged:
                details = []
                for pid in unmanaged[:5]:
                    item = broker_by_id.get(pid, {})
                    details.append(f"{item.get('instrument', item.get('symbol', 'UNKNOWN'))}#{pid}")
                parts.append("broker positions not tracked by this bot: " + ", ".join(details or unmanaged[:5]))
            if len(local_ids) != len(local): parts.append("a saved position has no broker ID")
            account_id = str(getattr(get_client(), "account_id", "") or "")
            account_hint = ("account ending " + account_id[-4:]) if account_id else "account ID unavailable"
            broker_symbols = sorted({str(x.get("instrument", x.get("symbol", "?"))) for x in broker_by_id.values()})
            parts.append(f"connected Exness {account_hint}; broker snapshot reports {len(broker_ids)} open position(s)")
            if broker_symbols: parts.append("broker symbols: " + ", ".join(broker_symbols[:12]))
            message = "; ".join(parts) or "Position records do not match."
            POSITION_RECOVERY.update(ready=False, message=message, checked_at=now)
            print("[recovery] trading blocked: " + message)
            return False
        POSITION_RECOVERY.update(ready=True, message=f"Verified {len(local_ids)} saved position(s) against Exness.", checked_at=now)
        if local_ids: print("[recovery] verified persisted positions against Exness")
        else: print("[recovery] verified; no open positions")
        return True
    except Exception as exc:
        _record_diagnostic("position_reconciliation", exc)
        POSITION_RECOVERY.update(ready=False, message="Could not verify broker positions: " + _safe_err(exc), checked_at=now)
        print("[recovery] trading blocked: " + POSITION_RECOVERY["message"])
        return False

def refresh_equity(max_age=60):
    """Read fresh equity normalized to USD; never trade on stale or unconverted equity."""
    now = time.time()
    if BOT_STATE["equity"] > 0 and now - _eq_ts[0] < max(1, max_age):
        return BOT_STATE["equity"]
    if now < _eq_retry_after[0]:
        return None
    with _eq_refresh_lock:
        now = time.time()
        if BOT_STATE["equity"] > 0 and now - _eq_ts[0] < max(1, max_age):
            return BOT_STATE["equity"]
        if now < _eq_retry_after[0]:
            return None
        try:
            client = get_client()
            snapshot = client.get_trading_snapshot()
            state = snapshot.get("account_state", {}) if isinstance(snapshot, dict) else {}
            if not isinstance(state, dict):
                raise RuntimeError("Exness snapshot account_state was not an object")
            account = client.get_account()
            settings = account.get("settings") if isinstance(account.get("settings"), dict) else {}
            currency = (account.get("currency") or account.get("account_currency") or
                        state.get("currency") or state.get("account_currency") or
                        settings.get("currency") or settings.get("account_currency"))
            if not currency:
                raise RuntimeError("Exness account currency is missing; refusing to size trades using unconverted equity")
            apply_account_profile_to_client(client, {
                "currency": currency,
                "account_type": account.get("account_type") or account.get("type")
            })
            fx_to_usd = account_currency_to_usd(client, currency)
            raw_eq = state.get("equity")
            if raw_eq is None or str(raw_eq).strip() == "":
                raise RuntimeError("Exness snapshot account_state did not include equity")
            raw_eq = float(raw_eq)
            if not math.isfinite(raw_eq) or raw_eq <= 0:
                raise RuntimeError("Exness snapshot returned non-positive or invalid equity")
            eq = raw_eq * fx_to_usd
            raw_balance = state.get("balance")
            if raw_balance is not None: BOT_STATE["balance"] = float(raw_balance) * fx_to_usd
            raw_margin = state.get("used_margin")
            if raw_margin is not None: BOT_STATE["used_margin"] = float(raw_margin) * fx_to_usd
            BOT_STATE["account_currency"] = str(currency).upper()
            BOT_STATE["account_currency_to_usd"] = fx_to_usd
            BOT_STATE["equity_native"] = raw_eq
            BOT_STATE["connection_error"] = ""
            BOT_STATE["equity"] = eq
            _eq_ts[0] = time.time()
            _eq_retry_after[0] = 0.0
            _eq_failures[0] = 0
            return eq
        except Exception as e:
            _record_diagnostic("account_snapshot", e)
            msg = _safe_err(e)
            BOT_STATE["connection_error"] = msg
            if "rate-limit cooldown active" in msg.lower():
                # The shared GET gate already knows the broker's Retry-After.
                # Avoid repeatedly attempting the snapshot while that gate is closed.
                _eq_retry_after[0] = max(_eq_retry_after[0], _exness_retry_until[0])
                print(f"[account] waiting for shared Exness cooldown ({max(1, int(_eq_retry_after[0] - time.time()))}s)")
            elif "429" in str(e) or "429" in msg:
                _eq_failures[0] = min(_eq_failures[0] + 1, 4)
                delay = min(900, 120 * (2 ** (_eq_failures[0] - 1)))
                # Honour a numeric Retry-After value when Exness supplies one.
                marker = "retry-after "
                if marker in msg.lower():
                    try:
                        value = msg.lower().split(marker, 1)[1].split()[0].strip(";,")
                        delay = max(delay, min(900, float(value)))
                    except (ValueError, IndexError):
                        pass
                _eq_retry_after[0] = time.time() + delay
                print(f"[account] Exness rate limit (429); next snapshot attempt in {int(delay)} seconds")
            else:
                print(f"[account] refresh failed: {msg}")
            return None

def day_start(eq):
    """Persist UTC-day starting and peak equity; a restart cannot reset either reference."""
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    with _IO:
        d = _load(DAY_FILE, {})
        if d.get("date") != today or not d.get("equity") or d.get("currency") != "USD":
            d = {"date": today, "equity": float(eq), "peak_equity": float(eq), "currency": "USD"}
            _save(DAY_FILE, d)
            record_equity(eq)
        else:
            peak = float(d.get("peak_equity", d.get("equity", eq)) or eq)
            if math.isfinite(float(eq)) and float(eq) > peak:
                d["peak_equity"] = float(eq)
                _save(DAY_FILE, d)
    BOT_STATE["day_start_equity"] = d["equity"]
    return d["equity"]

def record_management_event(message, level="info", symbol=None):
    event = {"time": int(time.time()), "level": str(level)[:12], "symbol": str(symbol or "")[:24], "message": str(message)[:240]}
    with _IO:
        data = _load(MANAGEMENT_LOG_FILE, {"events": []})
        events = data.get("events", []) if isinstance(data, dict) else []
        if not isinstance(events, list): events = []
        events.append(event)
        _save(MANAGEMENT_LOG_FILE, {"events": events[-300:]})
    print("[management log] " + event["message"])
    return event

def _currency_exposure(symbol, side):
    """Signed base/quote currency exposure for common FX and USD-quoted metals."""
    name = str(symbol or "").upper().replace("/", "").replace("_", "").replace(".", "")
    if len(name) < 6: return {}
    base, quote = name[:3], name[3:6]
    if base not in _FX and base not in ("XAU", "XAG", "XPT", "XPD"): return {}
    if quote not in _FX: return {}
    sign = 1.0 if str(side).lower() == "buy" else -1.0
    return {base: sign, quote: -sign}

def _currency_exposure_allowed(symbol, side, risk_fraction, positions, cap_fraction):
    proposed = _currency_exposure(symbol, side)
    if not proposed: return True, ""
    totals = {}
    for position in positions:
        exposure = _currency_exposure(position.get("symbol"), position.get("side"))
        prisk = abs(float(position.get("risk", 0.0) or 0.0))
        for currency, direction in exposure.items():
            totals[currency] = totals.get(currency, 0.0) + direction * prisk
    for currency, direction in proposed.items():
        combined = totals.get(currency, 0.0) + direction * risk_fraction
        if abs(combined) > cap_fraction + 1e-9:
            return False, f"{currency} directional exposure would reach {abs(combined)*100:.2f}% (cap {cap_fraction*100:.2f}%)"
    return True, ""

def _load_news_calendar(force=False):
    """Load the public Forex Factory weekly JSON feed; no API key or paid account required.

    The feed's ISO timestamps include their source timezone offset. They are parsed
    as aware datetimes and converted to UTC/Kampala only for display.
    """
    url = "https://nfs.faireconomy.media/ff_calendar_thisweek.json"
    refresh_seconds = max(300, int(os.getenv("NEWS_REFRESH_SECONDS", "300")))
    with _NEWS_LOCK:
        if (_NEWS_CACHE.get("at", 0) > 0
                and time.time() - _NEWS_CACHE.get("at", 0) < refresh_seconds):
            return dict(_NEWS_CACHE)
        try:
            response = requests.get(url, headers={"Accept": "application/json", "User-Agent": "ExnessBot/1.0 calendar"}, timeout=10, allow_redirects=False)
            response.raise_for_status()
            payload = response.json()
            if not isinstance(payload, list):
                raise ValueError("calendar feed did not return a JSON array")
            events = []
            for item in payload:
                if not isinstance(item, dict):
                    continue
                raw_time = item.get("date") or item.get("Date") or item.get("time") or item.get("datetime")
                currency = str(item.get("country") or item.get("currency") or item.get("Currency") or "").strip().upper()
                title = str(item.get("title") or item.get("event") or item.get("Event") or "Economic event").strip()
                impact_raw = str(item.get("impact") or item.get("Impact") or "").strip().lower()
                impact = {"red": "high", "high": "high", "orange": "medium", "medium": "medium",
                          "yellow": "low", "low": "low", "holiday": "holiday"}.get(impact_raw, impact_raw)
                if not raw_time or not currency or not impact:
                    continue
                stamp = datetime.fromisoformat(str(raw_time).replace("Z", "+00:00"))
                if stamp.tzinfo is None:
                    raise ValueError("calendar event timestamp has no timezone offset")
                events.append({
                    "time": stamp.astimezone(timezone.utc).isoformat(),
                    "currency": currency, "impact": impact, "title": title[:180],
                    "actual": str(item.get("actual") or item.get("Actual") or ""),
                    "forecast": str(item.get("forecast") or item.get("Forecast") or ""),
                    "previous": str(item.get("previous") or item.get("Previous") or ""),
                    "country": str(item.get("country") or item.get("Country") or currency),
                })
            events.sort(key=lambda row: row["time"])
            if not events:
                raise ValueError("calendar feed contained no usable events")
            _NEWS_CACHE.update({"at": time.time(), "events": events, "error": "", "source": "Forex Factory free weekly calendar"})
        except Exception as exc:
            _NEWS_CACHE.update({"at": time.time(), "events": None, "error": type(exc).__name__, "source": "Forex Factory free weekly calendar"})
        return dict(_NEWS_CACHE)


def _news_event_datetime(event):
    try:
        stamp = datetime.fromisoformat(str(event.get("time", "")).replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)
        return stamp.astimezone(timezone.utc)
    except Exception:
        return None


def _high_impact_news_blocked(symbol, now=None):
    """Block entries around high-impact releases using the free Forex Factory feed."""
    if os.getenv("NEWS_FILTER_ENABLED", "1").strip() != "1":
        return False, "disabled"
    cache = _load_news_calendar()
    events = cache.get("events")
    if events is None:
        return True, "free news calendar unavailable; entries blocked (" + str(cache.get("error") or "unknown error") + ")"
    now = now or datetime.now(timezone.utc)
    clean = str(symbol or "").upper()
    currencies = {clean[:3], clean[3:6]} if len(clean) >= 6 else {"USD"}
    before = max(0, int(os.getenv("NEWS_BLOCK_MINUTES_BEFORE", "30")))
    after = max(0, int(os.getenv("NEWS_BLOCK_MINUTES_AFTER", "15")))
    for event in events:
        if not isinstance(event, dict) or str(event.get("impact", "")).lower() != "high":
            continue
        currency = str(event.get("currency", "")).upper()
        if currency not in currencies and currency != "ALL":
            continue
        stamp = _news_event_datetime(event)
        if stamp is None:
            return True, "calendar event timestamp invalid; entries blocked"
        delta = (stamp - now.astimezone(timezone.utc)).total_seconds() / 60.0
        if -after <= delta <= before:
            return True, f"high-impact {currency} news window ({delta:+.0f} min)"
    return False, ""

def _market_session_allowed(now=None, trade_mode=None):
    """Apply UTC maintenance guards; weekends require explicit per-instrument Exness permission."""
    now = now or datetime.now(timezone.utc)
    weekday, minute = now.weekday(), now.hour * 60 + now.minute
    weekend = weekday == 5 or (weekday == 6 and minute < 22 * 60)
    if weekend and str(trade_mode or "").strip().lower() != "enabled":
        return False, "weekend entry blocked: Exness has not confirmed this instrument is trading-enabled"
    if weekday == 4 and minute >= 20 * 60: return False, "late-Friday liquidity window"
    if 21 * 60 + 55 <= minute < 22 * 60 + 10: return False, "daily rollover window"
    return True, ""

def daily_trade_count(strategy=None):
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    with _IO:
        data = _load(DAY_TRADES_FILE, {})
        if data.get("date") != today:
            data = {"date": today, "count": 0, "strategies": {}, "legacy_count": 0}
            _save(DAY_TRADES_FILE, data)
        try:
            if strategy:
                counts = data.get("strategies", {})
                if not isinstance(counts, dict): counts = {}
                # Conservatively attribute pre-upgrade entries to every strategy for this UTC day.
                legacy = max(0, int(data.get("legacy_count", data.get("count", 0) if not counts else 0)))
                return legacy + max(0, int(counts.get(str(strategy), 0)))
            return max(0, int(data.get("count", 0)))
        except (TypeError, ValueError): return 0

def record_daily_entry(strategy=None):
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    with _IO:
        data = _load(DAY_TRADES_FILE, {})
        if data.get("date") != today: data = {"date": today, "count": 0, "strategies": {}, "legacy_count": 0}
        counts = data.get("strategies")
        if not isinstance(counts, dict):
            data["legacy_count"] = max(0, int(data.get("count", 0)))
            counts = data["strategies"] = {}
        elif "legacy_count" not in data:
            data["legacy_count"] = 0
        data["count"] = max(0, int(data.get("count", 0))) + 1
        if strategy:
            counts[str(strategy)] = max(0, int(counts.get(str(strategy), 0))) + 1
        _save(DAY_TRADES_FILE, data)
        return data["count"]

# ---------- ENGINE ----------

class Engine:
    def __init__(self, strategy=None):
        self.strategy = strategy
        self.running = False; self.scan_sym = None; self.scan_day = None
        self.scan_offset = 0; self.strategy_offset = 0
        self._ev = None; self._lk = threading.Lock(); self._cycle = threading.RLock()

    def start(self):
        with self._lk:
            if self._ev is not None and not self._ev.is_set(): return
            ev = threading.Event(); self._ev = ev; self.running = True
            if self.strategy:
                BOT_STATE.setdefault("strategy_running", {})[self.strategy] = True
                BOT_STATE["running"] = any(BOT_STATE["strategy_running"].values())
            t = threading.Thread(target=self._loop, args=(ev,), daemon=True, name="engine-"+(self.strategy or "all")); t.ev = ev; t.start()
        print("[engine] started")

    def stop(self):
        with self._lk:
            if self._ev is not None: self._ev.set()
            self.running = False
            if self.strategy:
                BOT_STATE.setdefault("strategy_running", {})[self.strategy] = False
                BOT_STATE["running"] = any(BOT_STATE["strategy_running"].values())

    def _loop(self, ev):
        while not ev.is_set():
            slp = 30
            try:
                if ev.is_set(): break
                if self.strategy:
                    {"scalp": self._scalp, "day": self._day, "swing": self._swing, "scalp_money": self._scalp_money}[self.strategy]()
                else:
                    self._all_strategies()
                # Strategy scans run concurrently; only one active worker manages
                # the shared broker-position snapshot to avoid duplicate SL/TP actions.
                slp = 10
                active = BOT_STATE.get("strategy_running") or {}
                monitor_owner = next((k for k in ("scalp", "day", "swing", "scalp_money") if active.get(k)), None)
                if self.strategy == monitor_owner:
                    self._monitor()
            except Exception as e:
                print(f"[engine err] {e}"); slp = 30
            ev.wait(slp)
        if self.strategy:
            with self._lk:
                if self._ev is ev:
                    self.running = False
                    BOT_STATE.setdefault("strategy_running", {})[self.strategy] = False
                    BOT_STATE["running"] = any(BOT_STATE["strategy_running"].values())

    def _worker_active(self):
        ev = getattr(threading.current_thread(), "ev", None)
        return ev is None or not ev.is_set()

    def _halt_check(self):
        """True = don't open trades this cycle. Broker/account safety checks remain active."""
        if not reconcile_positions():
            print("[engine] position recovery not verified; skipping entries safely")
            return True
        eq = refresh_equity(max_age=60)
        if eq is None:
            print("[engine] account equity unavailable (or snapshot rate-limited) - skipping this cycle safely"); return True
        ds = day_start(eq)
        day_data = _load(DAY_FILE, {})
        peak = max(float(ds), float(day_data.get("peak_equity", ds) or ds))
        loss_from_peak = max(0.0, (peak - eq) / peak) if peak > 0 else 0.0
        loss_from_start = max(0.0, (float(ds) - eq) / float(ds)) if float(ds) > 0 else 1.0
        loss = max(loss_from_peak, loss_from_start)
        # Each strategy enforces its own daily-loss threshold during risk approval.
        # A shared account-equity drawdown must never stop unrelated strategies.
        return False

    def _all_strategies(self):
        """Run each enabled strategy in a fair rotating order within one serialized engine cycle."""
        enabled = BOT_STATE.get("enabled_strategies") or {}
        runners = {"scalp": self._scalp, "day": self._day, "swing": self._swing, "scalp_money": self._scalp_money}
        active = [name for name in ("scalp", "day", "swing", "scalp_money") if enabled.get(name) is True]
        if not active:
            print("[engine] no strategies enabled; waiting for dashboard selection")
            return
        offset = self.strategy_offset % len(active)
        ordered = active[offset:] + active[:offset]
        self.strategy_offset = (offset + 1) % len(active)
        print("[engine] enabled strategies: " + ", ".join(ordered))
        for name in ordered:
            if not BOT_STATE.get("running"):
                break
            # Each strategy enforces its own position/risk budget in _exec.
            # The shared account-wide hard ceiling is checked immediately before submission.
            runners[name]()

    def _scalp(self):
        if self._halt_check(): return
        try:
            c = get_client()
            instruments = c.get_instruments()
            # Scalp only the liquid FX universe. Exotic/illiquid pairs can produce
            # technically valid signals whose spread is many times the ATR (for
            # example USDHKD); scanning them wastes cycles and cannot justify
            # bypassing the spread-cost guard.
            broker_symbols = discover_tradable_symbols(c, instruments)
            liquid_symbols = [
                sym for sym in broker_symbols
                if _scalp_scan_priority(sym) < 2
            ]
            liquid_symbols.sort(key=_scalp_scan_priority)

            supported_count = len(liquid_symbols)
            if not supported_count:
                print(
                    f"[engine] scalp: no supported major/liquid FX pairs "
                    f"(broker_eligible={len(broker_symbols)}); refusing to scan "
                    "exotic markets with unsuitable spread risk"
                )
                return
            symbols = liquid_symbols
            print(
                f"[scalp] liquid FX universe={supported_count}; "
                f"broker_eligible_universe={len(broker_symbols)}"
            )

            # Scan a bounded rotating batch per cycle. This keeps the engine
            # responsive for position management while covering every eligible
            # market over successive cycles. Never lower the broker API rate limit.
            try:
                batch_size = int(os.getenv("SCALP_SCAN_BATCH_SIZE", "12"))
            except (TypeError, ValueError):
                batch_size = 12
            batch_size = max(5, min(20, batch_size))
            offset = self.scan_offset % supported_count
            rotated = symbols[offset:] + symbols[:offset]
            scan_symbols = rotated[:min(batch_size, supported_count)]
            self.scan_offset = (offset + len(scan_symbols)) % supported_count
            print(
                f"[scalp] rotating scan batch starting at {offset + 1}; "
                f"checking {len(scan_symbols)}/{supported_count} supported markets"
            )

            checked = 0
            errors = 0
            candidates = []
            for index, sym in enumerate(scan_symbols, 1):
                if not self._worker_active():
                    break
                self.scan_sym = sym
                BOT_STATE["scan_symbol"] = sym
                checked += 1
                print(f"[engine] scalp checking {sym} (market {index}/{supported_count})")
                try:
                    sig = scalp_sig(c, sym)
                except Exception as exc:
                    errors += 1
                    print(f"[scalp scan] {sym} signal check failed: {_safe_err(exc)}; continuing")
                    continue

                if not sig:
                    print(f"[scalp] no qualifying signal for {sym}; checking next market")
                    continue

                candidates.append(sig)

            candidates.sort(key=lambda item: float(item.get("quality_score", 0.0)), reverse=True)
            batch_complete = checked == len(scan_symbols) and self._worker_active()
            print(
                f"[scalp ranking] valid_candidates={len(candidates)}; "
                f"batch_checked={checked}/{len(scan_symbols)}; "
                f"universe={supported_count}; errors={errors}; "
                f"batch_complete={batch_complete}; entering shared execution path"
            )
            for rank, sig in enumerate(candidates, 1):
                if not self._worker_active():
                    break
                sym = sig["symbol"]
                print(f"[scalp ranking] #{rank} {sym} {sig['side'].upper()} quality={sig.get('quality_score', 0.0):.2f}")
                before = len(BOT_STATE["positions"])
                self._exec(sig, c)
                if len(BOT_STATE["positions"]) > before:
                    print(f"[scalp] opened position on {sym}; evaluating next ranked setup")
                if not self._worker_active():
                    return

            print(
                f"[scalp] rotating batch {'complete' if batch_complete else 'interrupted'}: "
                f"checked={checked}/{len(scan_symbols)}, universe={supported_count}, "
                f"next_offset={self.scan_offset + 1}, candidates={len(candidates)}, errors={errors}"
            )
        except Exception as e:
            checked_count = locals().get("checked", 0)
            universe_count = locals().get("supported_count", 0)
            candidate_count = len(locals().get("candidates", []))
            error_count = locals().get("errors", 0)
            print(
                f"[scalp err] {e}; scan_progress={checked_count}/{universe_count}; "
                f"candidates={candidate_count}; errors={error_count}; "
                "ranking/execution phase may not have been reached"
            )

    def _scalp_money(self):
        """Independent fourth worker for trend, breakout and liquidity scalps."""
        if self._halt_check(): return
        try:
            client = get_client()
            universe = discover_tradable_symbols(client, client.get_instruments())
            stage = load_scalp_money_stage()
            stage_cfg = SCALP_MONEY_STAGES[stage]
            symbols = [s for s in universe if _scalp_scan_priority(s)<2 or str(s).upper().startswith(("XAU","GOLD"))]
            symbols.sort(key=lambda s:(0 if str(s).upper().startswith(("XAU","GOLD")) else 1,_scalp_scan_priority(s)))
            if not symbols:
                print("[scalp money] no eligible liquid FX or gold symbols")
                return
            batch_size = max(4,min(12,int(os.getenv("SCALP_MONEY_SCAN_BATCH_SIZE","8"))))
            offset = self.scan_offset % len(symbols)
            batch = (symbols[offset:]+symbols[:offset])[:batch_size]
            self.scan_offset = (offset+len(batch)) % len(symbols)
            candidates = []
            for symbol in batch:
                if not self._worker_active(): break
                try:
                    sig = scalp_money_sig(client,symbol,stage=stage)
                    if sig:
                        candidates.append(sig)
                        print("[scalp money signal] "+symbol+" "+str(sig.get("side","?")).upper()+" "+str(sig.get("setup_type"))+" score="+str(sig.get("quality_score")))
                except Exception as exc:
                    print("[scalp money scan] "+symbol+": "+_safe_err(exc))
            candidates.sort(key=lambda x:float(x.get("quality_score",0)),reverse=True)
            for sig in candidates:
                if not self._worker_active(): break
                self._exec(sig,client)
            print("[scalp money] stage="+stage+" ("+stage_cfg["name"]+") scanned "+str(len(batch))+"/"+str(len(symbols))+" symbols; signals="+str(len(candidates)))
        except Exception as exc:
            print("[scalp money err] "+_safe_err(exc))



    def _swing(self):
        if self._halt_check(): return
        try:
            c = get_client()
            syms = discover_tradable_symbols(c, c.get_instruments())
            held = {p["symbol"] for p in BOT_STATE["positions"]}
            sigs = [s for s in swing_sigs(c, syms) if s["symbol"] not in held]
            if not sigs: print(f"[swing] no H4 breakout signal across {len(syms)} eligible symbols")
            for s in sigs:
                if not self._worker_active(): break
                before = len(BOT_STATE["positions"])
                self._exec(s, c)
                if len(BOT_STATE["positions"]) > before:
                    print(f"[swing] opened position on {s['symbol']}; continuing scan for other valid H4 setups")
                    continue
        except Exception as e: print(f"[swing err] {e}")

    def _day(self):
        if self._halt_check(): return
        try:
            c = get_client()
            held = {p["symbol"] for p in BOT_STATE["positions"]}
            symbols = discover_tradable_symbols(c, c.get_instruments())
            sigs = [s for s in day_sigs(c, symbols) if s["symbol"] not in held]
            if not sigs: print(f"[day] no H1 Bollinger/RSI reversal signal across {len(symbols)} eligible markets")
            for s in sigs:
                if not self._worker_active(): break
                before = len(BOT_STATE["positions"])
                self._exec(s, c)
                if len(BOT_STATE["positions"]) > before:
                    print(f"[day] opened position on {s['symbol']}; continuing scan for other valid intraday setups")
                    continue
        except Exception as e: print(f"[day err] {e}")

    def _exec(self, sig, c):
        strategy = str(sig.get("strategy", "scalp"))
        lock = STRATEGY_EXEC_LOCKS.get(strategy)
        if lock is None:
            print(f"[exec skip] unknown strategy {strategy!r}")
            return
        with lock:
            return self._exec_strategy_locked(sig, c)

    def _exec_strategy_locked(self, sig, c):
        try:
            ev = getattr(threading.current_thread(), "ev", None)
            if ev is not None and ev.is_set(): return              # engine was stopped mid-cycle
            account_mode = BOT_STATE.get("account_mode")
            if account_mode not in ("DEMO", "REAL"):
                print("[exec skip] verified DEMO or REAL account required")
                return
            if account_mode == "REAL" and (not _live_execution_permitted() or not live_authorization_valid()):
                print("[exec skip] REAL trading requires platform permission and explicit authorization for this account")
                return
            sym = sig["symbol"]; a = sig.get("atr", 0)
            # Use a fresh broker equity snapshot for every order, never a cached value.
            eq = refresh_equity(max_age=0)
            if eq is None or not math.isfinite(eq) or eq <= 0:
                print(f"[exec skip] {sym}: fresh equity unavailable; order blocked")
                return
            strategy = str(sig.get("strategy", "scalp"))
            if strategy not in ("scalp", "day", "swing", "scalp_money"):
                print(f"[exec skip] {sym}: unknown strategy {strategy!r}")
                return
            original_signal_side = str(sig.get("side", "unknown")).lower()
            direction_decision = adaptive.choose_direction(
                ADAPTIVE_LEARNING_FILE, strategy, sym, adaptive_session_utc(),
                sig.get("setup_type", "general"), original_signal_side)
            sig["original_signal_side"] = original_signal_side
            sig["direction_learning"] = direction_decision
            sig["side"] = direction_decision.get("side", original_signal_side)
            if direction_decision.get("changed"):
                print(f"[direction learning] {strategy} {sym}: validated {original_signal_side.upper()} -> {sig['side'].upper()} | {direction_decision.get('reason')}")
                record_management_event(
                    f"{strategy.title()} learned direction override on {sym}: "
                    f"{original_signal_side.upper()} to {sig['side'].upper()} using validated holdout evidence",
                    "info", strategy)
            print(
                f"[exec route] strategy={strategy} symbol={sym} "
                f"side={sig.get('side', 'unknown')} entered shared execution checks"
            )
            pause_reason = strategy_entry_block_reason(strategy)
            if pause_reason:
                print(f"[exec skip] {sym}: {pause_reason}")
                return
            risk_profile = strategy_risk_profile(strategy)
            if not bool((BOT_STATE.get("enabled_strategies") or {}).get(strategy, False)):
                print(f"[exec skip] {sym}: {strategy} strategy is disabled")
                return
            stop_atr, target_atr = strategy_atr_levels(strategy)
            if not risk_profile.get("adaptive_mode", True):
                stop_atr = float(risk_profile["stop_loss_atr"])
                target_atr = float(risk_profile["take_profit_atr"])
            stop_distance = stop_atr * a
            risk = float(risk_profile["risk_per_trade_pct"]) / 100.0
            risk_ceiling = MAX_CONFIGURED_RISK_PER_TRADE
            if not math.isfinite(risk) or risk < 0.001 or risk > risk_ceiling:
                print(f"[exec skip] {sym}: configured risk exceeds the {account_mode} safety ceiling; order blocked")
                return
            if not math.isfinite(eq) or eq < 5:
                print(f"[exec skip] {sym}: equity {eq:.2f} is below the $5 minimum")
                return
            if not math.isfinite(a) or a <= 0:
                print(f"[exec skip] {sym}: signal ATR is missing or invalid")
                return
            learned_settings = adaptive_execution_settings(strategy, load_execution_settings())
            settings = dict(learned_settings)
            if strategy == "scalp_money" and str(sig.get("stage", load_scalp_money_stage())).upper() == "C":
                # Ultra-fast entries are viable only when execution costs are unusually low.
                settings["max_spread_atr_pct"] = min(float(settings.get("max_spread_atr_pct", 25.0)), 12.5)
                settings["max_slippage_atr_pct"] = min(float(settings.get("max_slippage_atr_pct", 10.0)), 5.0)
            # Every engine owns its position ceiling and risk budget. The only
            # shared position ceiling is a high hard stop against runaway concurrency.
            if strategy == "scalp_money":
                quality = float(sig.get("quality_score", 0.0) or 0.0)
                spread_quality = float(sig.get("spread_atr_pct", 0.0) or 0.0)
                atr_regime = float(sig.get("atr_ratio_pct", 100.0) or 100.0)
                configured_slots = max(1, min(10, int(risk_profile.get("max_positions") or 1)))
                dynamic_slots = 1
                if quality >= 35: dynamic_slots = 2
                if quality >= 45 and spread_quality <= 12.5 and atr_regime <= 250 and target_atr >= 1.5: dynamic_slots = 3
                if quality >= 52 and spread_quality <= 8.0 and 80 <= atr_regime <= 180 and target_atr >= 1.8: dynamic_slots = 4
                if quality >= 58 and spread_quality <= 6.0 and 80 <= atr_regime <= 150 and target_atr >= 2.0: dynamic_slots = 5
                if quality >= 64 and spread_quality <= 6.0 and 80 <= atr_regime <= 150: dynamic_slots = 6
                if quality >= 68 and spread_quality <= 5.0 and 80 <= atr_regime <= 145: dynamic_slots = 7
                if quality >= 72 and spread_quality <= 4.5 and 80 <= atr_regime <= 140: dynamic_slots = 8
                if quality >= 76 and spread_quality <= 4.0 and 80 <= atr_regime <= 135: dynamic_slots = 9
                if quality >= 80 and spread_quality <= 3.5 and 80 <= atr_regime <= 130: dynamic_slots = 10
                if atr_regime > 300 or spread_quality > 20: dynamic_slots = max(1, dynamic_slots - 1)
                max_open = min(configured_slots, dynamic_slots)
                if atr_regime > 300 or spread_quality > 20: risk *= 0.5
                elif atr_regime > 220 or spread_quality > 15: risk *= 0.75
            else:
                max_open = max(1, min(int(risk_profile["max_positions"]), 10))
            learning_session = adaptive_session_utc()
            context_ok, context_reason = adaptive.should_allow_context(
                ADAPTIVE_LEARNING_FILE, strategy, sym, learning_session, sig.get("side"))
            if not context_ok:
                print(f"[exec skip] {sym}: {context_reason}")
                return
            news_blocked, news_reason = _high_impact_news_blocked(sym)
            if news_blocked:
                print(f"[exec skip] {sym}: {news_reason}")
                return
            with POS_LOCK:
                strategy_positions = [p for p in BOT_STATE["positions"] if str(p.get("strategy", "scalp")) == strategy]
                if len(strategy_positions) >= max_open:
                    print(f"[exec skip] {sym}: {strategy} open-position limit reached ({len(strategy_positions)}/{max_open})")
                    return
                same_symbol=[p for p in BOT_STATE["positions"] if str(p.get("symbol","")).upper()==str(sym).upper()]
                if strategy != "scalp_money" and same_symbol:
                    print(f"[exec skip] {sym}: a position is already open on this symbol")
                    return
                if strategy == "scalp_money" and any(str(p.get("strategy"))!="scalp_money" or str(p.get("side"))!=str(sig.get("side")) for p in same_symbol):
                    print(f"[exec skip] {sym}: Scalp Money basket cannot mix strategies or opposite directions")
                    return
                if strategy == "scalp_money" and any(p.get("signal_id")==sig.get("signal_id") for p in same_symbol):
                    print(f"[exec skip] {sym}: this Scalp Money candle signal has already been used")
                    return
                # No combined-open-risk budget: each position uses its approved per-trade risk.
                risk = RiskManager.clamp_risk_fraction(risk)
                if not math.isfinite(risk) or risk < 0.001:
                    print(f"[exec skip] {sym}: configured per-trade risk is invalid")
                    return
                exposure_cap = float(settings.get("currency_exposure_cap_pct", 0.35)) / 100.0
                exposure_ok, exposure_reason = _currency_exposure_allowed(sym, sig["side"], risk, strategy_positions, exposure_cap)
                if not exposure_ok:
                    print(f"[exec skip] {sym}: {strategy} currency concentration limit: {exposure_reason}")
                    return
            _today_key = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            with POS_LOCK:
                try:
                    _owner_trades = load_trades()
                except Exception:
                    _owner_trades = []
                _sm_loss = strategy_day_loss_fraction(
                    BOT_STATE.get("day_start_equity") or eq, BOT_STATE["positions"],
                    _owner_trades, strategy)
                _decision = RiskManager.approve_entry(
                    equity=eq, day_start_equity=BOT_STATE.get("day_start_equity") or eq,
                    positions=BOT_STATE["positions"], requested_risk=risk,
                    max_positions=int(risk_profile.get("max_positions") or HARD_MAX_OPEN_POSITIONS),
                    strategy=strategy, strategy_daily_loss_fraction=_sm_loss,
                    daily_limit=float(risk_profile.get("daily_loss_limit_pct", 5.0)) / 100.0)
            if not _decision.allowed:
                print(f"[exec skip] {sym}: mandatory risk limit: {_decision.reason}")
                return
            risk = min(risk, _decision.risk_fraction)     # never above the 10% / 10 / 10% / 5% limits
            spec = contract_spec(sym)
            if not spec: print(f"[exec] {sym}: unknown contract size, skipped (add it to CONTRACT_SIZES)"); return
            # Weekend permission is instrument-specific: only an explicit current
            # Exness trade_mode=enabled response can pass. place_order rechecks
            # conditions again immediately before sending the broker order.
            conditions = c.get_instrument_conditions(sym)
            session_ok, session_reason = _market_session_allowed(trade_mode=conditions.get("trade_mode") if isinstance(conditions, dict) else None)
            if not session_ok:
                print(f"[exec skip] {sym}: {session_reason}")
                return
            t = c.get_tick(sym)
            bid, ask = float(t.get("bid", 0)), float(t.get("ask", 0))
            if not all(math.isfinite(v) and v > 0 for v in (bid, ask)) or ask <= bid:
                print(f"[exec skip] {sym}: invalid bid/ask quote"); return
            spread_metrics = spread_cost_metrics(bid, ask, a, target_atr)
            if spread_metrics is None:
                print(f"[exec skip] {sym}: invalid spread/ATR cost inputs; entry blocked")
                return
            spread_atr_pct = spread_metrics["spread_atr_pct"]
            # Calculate the volatility regime before deciding the spread threshold.
            # This avoids rejecting a quote using a stale, non-adaptive threshold.
            # Reject abnormal volatility when current ATR is far above its recent baseline.
            atr_ratio_pct = None
            try:
                volatility_tf = "M5" if strategy in ("scalp", "scalp_money") else "H4"
                recent = cached(c, sym, volatility_tf, 80)
                current_atr, atr_ratio_pct = volatility_atr_baseline(recent, period=14, window=30, step=5)
                if current_atr is None or atr_ratio_pct is None:
                    raise RuntimeError("insufficient valid rolling ATR history")
                settings = market_adaptive_execution_settings(strategy, learned_settings, atr_ratio_pct)
                spread_limit = float(settings.get("max_spread_atr_pct", 20.0))
                max_ratio = float(settings.get("max_atr_ratio_pct", 250.0))
                _MARKET_EXECUTION_STATE[strategy] = {**settings, "regime": settings.get("market_regime", "NORMAL"),
                    "symbol": sym, "atr_ratio_pct": round(atr_ratio_pct, 1) if atr_ratio_pct is not None else None,
                    "spread_now_pct": round(spread_atr_pct, 1) if math.isfinite(spread_atr_pct) else None,
                    "updated_at": datetime.now(timezone.utc).isoformat()}
                print(
                    f"[exec cost] {sym}: bid={bid:.8f} ask={ask:.8f} "
                    f"spread={spread_metrics['spread_price']:.8f} "
                    f"ATR={current_atr:.8f} baseline_ratio={atr_ratio_pct:.1f}% "
                    f"spread={spread_atr_pct:.1f}% ATR "
                    f"target={target_atr:.2f} ATR "
                    f"cost={spread_metrics['spread_target_pct']:.1f}% of target; "
                    f"limit={spread_limit:.1f}% ATR regime={settings.get('market_regime', 'UNKNOWN')}"
                )
                # Do not reject a technically valid signal solely because spread
                # exceeds the adaptive reference threshold. Instead, record the
                # actual cost and reduce the DEMO risk budget smoothly. This
                # preserves the signal while preventing high spread from receiving
                # the same position size as a low-cost entry.
                spread_risk_factor = spread_cost_risk_multiplier(
                    spread_metrics["spread_target_pct"], sig.get("strength", 0.0)
                )
                risk_before_spread = risk
                risk *= spread_risk_factor
                print(
                    f"[exec spread adaptation] {sym}: signal retained | "
                    f"spread={spread_atr_pct:.1f}% ATR "
                    f"({spread_metrics['spread_target_pct']:.1f}% of target) "
                    f"reference={spread_limit:.1f}% ATR "
                    f"risk={risk_before_spread*100:.3f}%->{risk*100:.3f}% "
                    f"factor={spread_risk_factor:.2f}"
                )
                if atr_ratio_pct is not None and atr_ratio_pct > max_ratio:
                    print(f"[exec skip] {sym}: abnormal volatility {atr_ratio_pct:.0f}% of recent ATR; limit {max_ratio:.0f}%")
                    return
                if risk_profile.get("adaptive_mode", True):
                    stop_atr, target_atr, exit_stress = market_adaptive_exit_levels(strategy, atr_ratio_pct, sig.get("strength", 0.0))
                else:
                    stop_atr = float(risk_profile["stop_loss_atr"])
                    target_atr = float(risk_profile["take_profit_atr"])
                    exit_stress = max(0.0, min(1.5, (float(atr_ratio_pct) - 100.0) / 200.0))
                stop_distance = stop_atr * a
                _MARKET_EXECUTION_STATE[strategy].update({"stop_atr": stop_atr, "target_atr": target_atr, "exit_stress": exit_stress})
            except Exception as volatility_error:
                print(f"[exec skip] {sym}: volatility baseline unavailable ({type(volatility_error).__name__}); entry blocked")
                return
            base_cooldown = int(risk_profile.get("cooldown_seconds", 180))
            if risk_profile.get("adaptive_mode", True):
                stress = float(_MARKET_EXECUTION_STATE.get(strategy, {}).get("volatility_stress", 0.0) or 0.0)
                cooldown = int(max(0, min(7200, base_cooldown * (1.0 + 0.65 * stress))))
            else:
                cooldown = max(0, min(7200, base_cooldown))
            cooldown_key = (strategy, str(sym).upper())
            remaining = cooldown - (time.time() - float(_strategy_symbol_last_closed.get(cooldown_key, 0.0)))
            if cooldown > 0 and remaining > 0:
                print(f"[exec skip] {sym}: symbol cooldown active for {int(remaining)}s")
                return
            entry = ask if sig["side"] == "buy" else bid
            quote_to_usd = usd_per_quote(c, sym, spec[1], entry)
            lots, sizing = broker_lot_size(sym, eq, risk, stop_distance, quote_to_usd, conditions)
            if lots <= 0:
                print(
                    f"[exec skip] {sym}: Exness minimum volume is unaffordable within risk limit | "
                    f"equity_usd={eq:.2f} risk={risk*100:.3f}% "
                    f"risk_budget_usd={sizing['risk_budget']:.4f} "
                    f"min_volume={sizing['minimum_volume']:.4f} "
                    f"estimated_min_trade_risk_usd={sizing['minimum_trade_risk']:.4f} "
                    f"required_equity_usd={sizing['required_equity']:.2f} "
                    f"stop_distance={sizing['stop_distance']:.8f} "
                    f"loss_per_lot_usd={sizing['loss_per_lot']:.4f}"
                )
                return
            print(
                f"[lot sizing] {sym}: lots={lots:.4f} min={sizing['minimum_volume']:.4f} "
                f"ATR={a:.8f} stop_distance={stop_distance:.8f} "
                f"estimated_SL_risk_usd={sizing.get('estimated_trade_risk', 0.0):.4f} "
                f"risk_budget_usd={sizing['risk_budget']:.4f}"
            )
            # Re-check the broker account type immediately before every opening order.
            account_check = c.get_account()
            verified_demo = account_check.get("is_demo")
            if not isinstance(verified_demo, bool):
                raise RuntimeError("Exness account mode could not be verified; order blocked.")
            actual_mode = "DEMO" if verified_demo else "REAL"
            if actual_mode != BOT_STATE.get("account_mode"):
                ENGINE.stop()
                raise RuntimeError("Exness account mode changed while the engine was running; all engines were stopped.")
            if actual_mode == "REAL" and (not _live_execution_permitted() or not live_authorization_valid()):
                ENGINE.stop()
                raise RuntimeError("REAL authorization or platform permission is no longer valid; all engines were stopped.")
            settings_check = account_check.get("settings") if isinstance(account_check.get("settings"), dict) else {}
            if settings_check.get("trade_mode") != "enabled" or settings_check.get("account_status") != "active":
                ENGINE.stop()
                raise RuntimeError("Verified Exness account is not active and trading-enabled; all engines stopped.")
            sl = entry - stop_distance if sig["side"]=="buy" else entry + stop_distance
            target_distance = target_atr * a
            tp = entry + target_distance if sig["side"]=="buy" else entry - target_distance
            # Serialize only the final broker submission. Strategy analysis and
            # risk checks remain independent, while the shared account cannot
            # receive duplicate-symbol or over-cap orders from racing workers.
            with ORDER_SUBMIT_LOCK:
                with POS_LOCK:
                    current_strategy_positions = [p for p in BOT_STATE["positions"] if str(p.get("strategy", "scalp")) == strategy]
                    if len(current_strategy_positions) >= max_open:
                        print(f"[exec skip] {sym}: {strategy} position limit reached at final submission ({len(current_strategy_positions)}/{max_open})")
                        return
                    current_strategy_risk = sum(max(0.0, float(p.get("risk", 0.0) or 0.0)) for p in current_strategy_positions)
                    if current_strategy_risk + risk > strategy_risk_cap + 1e-9:
                        print(f"[exec skip] {sym}: {strategy} risk budget was consumed by another worker before submission")
                        return
                    same_symbol=[p for p in BOT_STATE["positions"] if str(p.get("symbol","")).upper()==str(sym).upper()]
                    if strategy != "scalp_money" and same_symbol:
                        print(f"[exec skip] {sym}: another position opened this symbol during preflight")
                        return
                    if strategy == "scalp_money" and any(str(p.get("strategy"))!="scalp_money" or str(p.get("side"))!=str(sig.get("side")) for p in same_symbol):
                        print(f"[exec skip] {sym}: conflicting position appeared during Scalp Money preflight")
                        return
                    if strategy == "scalp_money" and any(p.get("signal_id")==sig.get("signal_id") for p in same_symbol):
                        print(f"[exec skip] {sym}: duplicate Scalp Money candle signal")
                        return
                    # No combined-open-risk ceiling; strategy position count remains enforced.
                with POS_LOCK:
                    try:
                        _owner_trades = load_trades()
                    except Exception:
                        _owner_trades = []
                    _sm_loss = strategy_day_loss_fraction(
                        BOT_STATE.get("day_start_equity") or eq, BOT_STATE["positions"],
                        _owner_trades, strategy)
                    _final = RiskManager.approve_entry(
                        equity=eq, day_start_equity=BOT_STATE.get("day_start_equity") or eq,
                        positions=BOT_STATE["positions"], requested_risk=risk,
                        max_positions=int(risk_profile.get("max_positions") or HARD_MAX_OPEN_POSITIONS),
                        strategy=strategy, strategy_daily_loss_fraction=_sm_loss)
                if not _final.allowed or _final.risk_fraction + 1e-9 < risk:
                    print(f"[exec skip] {sym}: mandatory risk limit at final submission: {_final.reason or 'budget consumed by another worker'}")
                    return
                r = c.place_order(sym, sig["side"], lots, sl, tp)
                pid = r.get("position_id")
                if not pid: raise RuntimeError("Broker did not confirm a trackable open position")
                with POS_LOCK:
                    BOT_STATE["positions"].append({"id": str(pid) if pid else None, "symbol": sym, "side": sig["side"], "original_signal_side": sig.get("original_signal_side", sig["side"]), "direction_learning": sig.get("direction_learning", {}),
                    "lots": lots, "entry": entry, "sl": sl, "tp": tp, "usd_per_unit": float(lots) * float(sizing["loss_per_lot"]) / float(stop_distance), "strategy": sig["strategy"], "setup_type": sig.get("setup_type", "general"), "pnl": 0.0,
                    "risk": risk, "risk_budget_usd": float(sizing.get("estimated_trade_risk", sizing["risk_budget"])), "initial_risk": stop_distance,
                    "basket_id": ("scalp_money:"+str(sym).upper()+":"+str(sig["side"]) if strategy=="scalp_money" else None),
                    "signal_id": sig.get("signal_id") if strategy=="scalp_money" else None,
                    "basket_tp_rr": (next((float(x.get("basket_tp_rr",1.0)) for x in BOT_STATE["positions"] if x.get("basket_id")=="scalp_money:"+str(sym).upper()+":"+str(sig["side"])),float(risk_profile.get("basket_tp_rr",1.0))) if strategy=="scalp_money" else None),
                    "basket_created_at": time.time() if strategy=="scalp_money" and not any(str(x.get("basket_id"))=="scalp_money:"+str(sym).upper()+":"+str(sig["side"]) for x in BOT_STATE["positions"]) else None,
                    "atr": a, "stop_atr": stop_atr, "target_atr": target_atr, "partial_taken": False,
                    "realized_partial_pnl": 0.0, "session": learning_session,
                    "spread_atr_pct": spread_atr_pct, "atr_ratio_pct": atr_ratio_pct,
                    "slippage_atr_pct": None, "opened_at": time.time(), "miss": 0,
                    "stage": sig.get("stage", "A") if strategy == "scalp_money" else None,
                    "max_hold_seconds": (int(SCALP_MONEY_STAGES.get(str(sig.get("stage", "A")).upper(), SCALP_MONEY_STAGES["A"])["max_hold_minutes"]) * 60 if strategy == "scalp_money" else None)})
                record_daily_entry(strategy)
                save_positions()
            broker_position = r.get("position") if isinstance(r.get("position"), dict) else {}
            fill_raw = broker_position.get("open_price", broker_position.get("entry_price"))
            if fill_raw is not None:
                try:
                    fill_price = float(fill_raw)
                    if math.isfinite(fill_price) and fill_price > 0:
                        with POS_LOCK:
                            local_position = next((x for x in BOT_STATE["positions"] if str(x.get("id")) == str(pid)), None)
                            if local_position: local_position["entry"] = fill_price
                        max_slippage = float(settings.get("max_slippage_atr_pct", 10.0))
                        adverse_slippage = max(0.0, fill_price - entry) if sig["side"] == "buy" else max(0.0, entry - fill_price)
                        slip_pct = adverse_slippage / a * 100.0
                        if local_position:
                            local_position["slippage_atr_pct"] = slip_pct
                            save_positions()
                        if slip_pct > max_slippage:
                            record_management_event(
                                f"Adverse fill slippage {slip_pct:.1f}% ATR exceeded {max_slippage:.1f}% "
                                f"(expected {entry:.8f}, actual {fill_price:.8f}, ATR {a:.8f}); closing position",
                                "warn", sym)
                            close_result = c.close_position(pid)
                            close_price = broker_close_price(close_result)
                            if local_position:
                                self._finalize(c, local_position, close_price, "slippage guard", pnl_known=close_price is not None)
                            return
                except (TypeError, ValueError):
                    print(f"[exec] {sym}: broker fill price could not be parsed; slippage not measured")
            else:
                print(f"[exec] {sym}: broker response omitted fill price; slippage could not be measured")
            if BOT_STATE["user_email"]: notify_async(BOT_STATE["user_email"], "OPENED", sym, sig["side"])
            print(f"[engine] OPENED {sig['side']} {sym} {lots}")
        except Exception as e:
            message = str(e)
            print(f"[exec err] {message}")
            if "still pending" in message or "confirmed the open operation" in message:
                BOT_STATE["halt_reason"] = "Broker order state needs reconciliation; engine stopped to prevent duplicate trades."
                ENGINE.stop()

    # ---- position bookkeeping -------------------------------------------------
    @staticmethod
    def _broker_ids(c):
        """IDs the broker reports as open, or None if that can't be determined (then candles are used)."""
        try:
            ids = set()
            for x in c.get_positions():
                pid = x.get("position_id", x.get("id")) if isinstance(x, dict) else None
                if pid is None: return None
                ids.add(str(pid))
            return ids
        except Exception: return None

    def _touched(self, c, p):
        """(level, 'SL'|'TP') if M5 candles since the position opened crossed its SL/TP, else None."""
        n = min(1000, int((time.time() - p.get("opened_at", time.time() - 3600)) / 300) + 2)
        cs = c.get_candles(p["symbol"], "M5", n, closed_only=False)
        t = c.get_tick(p["symbol"]); sp = max(0.0, float(t["ask"]) - float(t["bid"]))
        buy = p["side"] == "buy"
        for k in cs:
            hi, lo = float(k["high"]), float(k["low"])
            if buy:
                if lo <= p["sl"]: return p["sl"], "SL"
                if hi >= p["tp"]: return p["tp"], "TP"
            else:   # sells exit on the ask: a bid-high above SL is a sure hit; TP needs the bid a full spread lower
                if hi >= p["sl"]: return p["sl"], "SL"
                if lo <= p["tp"] - sp: return p["tp"], "TP"
        return None

    def _finalize(self, c, p, exit_px, reason, pnl_known=True):
        partial_pending = bool(p.get("partial_pnl_pending"))
        broker_summary = None
        if p.get("id"):
            for history_attempt in range(3):
                try:
                    broker_summary = c.get_position_close_summary(p["id"], p.get("opened_at"))
                except Exception as exc:
                    print(f"[history] {p.get('symbol', 'UNKNOWN')} close-deal reconciliation pending: {type(exc).__name__}")
                    break
                if broker_summary:
                    break
                if history_attempt < 2:
                    time.sleep(1)
        realized = None
        if isinstance(broker_summary, dict):
            try:
                candidate = float(broker_summary.get("net_pnl_usd"))
                if math.isfinite(candidate):
                    realized = candidate
                    summary_exit = broker_summary.get("exit_price")
                    if summary_exit is not None and float(summary_exit) > 0:
                        exit_px = float(summary_exit)
            except (TypeError, ValueError, OverflowError):
                realized = None
        try:
            valid_exit = exit_px is not None and math.isfinite(float(exit_px)) and float(exit_px) > 0
        except (TypeError, ValueError, OverflowError):
            valid_exit = False
        pnl = realized
        pnl_status = "broker_realized_net_includes_reported_commission_and_swap" if realized is not None else "pending_broker_close_details"
        if pnl is None and pnl_known and valid_exit and not partial_pending:
            pnl = pnl_usd(c, p["symbol"], p["side"], p["entry"], float(exit_px), p["lots"])
            pnl += float(p.get("realized_partial_pnl", 0.0) or 0.0)
            pnl_status = "estimate_excludes_broker_fees"
        risk_budget = float(p.get("risk_budget_usd", 0.0) or 0.0)
        r_multiple = pnl / risk_budget if pnl is not None and risk_budget > 0 else None
        with POS_LOCK:
            try: BOT_STATE["positions"].remove(p)
            except ValueError: return
        save_positions()
        record_trade({"time": int(time.time()), "opened_at": int(p.get("opened_at", 0)),
                      "symbol": p["symbol"], "side": p["side"], "original_signal_side": p.get("original_signal_side", p["side"]),
                      "direction_learning": p.get("direction_learning", {}),
                      "strategy": p.get("strategy", "scalp"), "setup_type": p.get("setup_type", "general"), "lots": p["lots"],
                      "entry": p.get("entry"), "exit": float(exit_px) if valid_exit else None, "stop_loss": p.get("sl"),
                      "take_profit": p.get("tp"), "initial_risk_distance": p.get("initial_risk"),
                      "atr_at_entry": p.get("atr"), "stop_atr": p.get("stop_atr"),
                      "target_atr": p.get("target_atr"), "pnl": round(pnl, 2) if pnl is not None else None,
                      "pnl_status": pnl_status,
                      "broker_fees_usd": broker_summary.get("fees_usd") if isinstance(broker_summary, dict) else None,
                      "broker_close_deals": broker_summary.get("close_deals") if isinstance(broker_summary, dict) else None,
                      "r_multiple": round(r_multiple, 5) if r_multiple is not None and math.isfinite(r_multiple) else None,
                      "risk_budget_usd": risk_budget, "session": p.get("session", "unknown"),
                      "spread_atr_pct": p.get("spread_atr_pct"), "atr_ratio_pct": p.get("atr_ratio_pct"),
                      "slippage_atr_pct": p.get("slippage_atr_pct"), "reason": reason})
        if realized is not None:
            record_strategy_outcome(str(p.get("strategy", "scalp")), pnl)
        closed_at = time.time()
        closed_symbol = str(p.get("symbol", "")).upper()
        _symbol_last_closed[closed_symbol] = closed_at
        _strategy_symbol_last_closed[(str(p.get("strategy", "scalp")), closed_symbol)] = closed_at
        eq = refresh_equity()
        if eq: record_equity(eq)
        if realized is not None and BOT_STATE["user_email"]:
            notify_async(BOT_STATE["user_email"], "CLOSED", p["symbol"], p["side"], pnl)
        if pnl is None:
            record_management_event(f"Position closed ({reason}); realized P&L pending Exness deal history", "warn", p["symbol"])
        elif realized is not None:
            record_management_event(f"Position closed ({reason}); broker realized net P&L " + str(round(pnl, 2)), "info", p["symbol"])
        else:
            record_management_event(f"Position closed ({reason}); P&L estimate before broker fees: " + str(round(pnl, 2)), "info", p["symbol"])

    def _check(self, c, p, ids, snapshot=None):
        if p.get("manual_closing"):
            return None
        has_id = bool(p.get("id")); gone = False
        if ids is not None and has_id:
            p["miss"] = 0 if p["id"] in ids else p.get("miss", 0) + 1
            gone = p["miss"] >= 2
        if gone:
            return self._finalize(c, p, None, "closed externally", pnl_known=False)
        if ids is None or not has_id:
            hit = self._touched(c, p)
            if hit: return self._finalize(c, p, None, hit[1] + " (broker fill unverified)", pnl_known=False)
        buy = p["side"] == "buy"
        t = c.get_tick(p["symbol"]); cur = float(t["bid"] if buy else t["ask"])
        p["pnl"] = round(pnl_usd(c, p["symbol"], p["side"], p["entry"], cur, p["lots"]), 2)
        # Enforce the basket holding deadline from its first entry.
        if p.get("strategy") == "scalp_money" and has_id:
            basket_id = p.get("basket_id")
            with POS_LOCK:
                basket_members = ([x for x in BOT_STATE["positions"]
                                   if x.get("basket_id") == basket_id and x.get("id")]
                                  if basket_id else [p])
            try:
                starts = [float(x.get("basket_created_at") or x.get("opened_at") or 0)
                          for x in basket_members]
                starts = [value for value in starts if math.isfinite(value) and value > 0]
                opened_at = min(starts) if starts else 0
                limits = [int(x.get("max_hold_seconds") or 0) for x in basket_members]
                limits = [value for value in limits if value > 0]
                max_hold = min(limits) if limits else 0
                hold_expired = (opened_at > 0 and max_hold > 0
                                and time.time() - opened_at >= max_hold)
            except (TypeError, ValueError, OverflowError):
                hold_expired = False
            if hold_expired:
                with POS_LOCK:
                    due = basket_members
                    for member in due:
                        member["basket_closing"] = True
                for member in due:
                    try:
                        close_result = c.close_position(member["id"])
                        close_price = broker_close_price(close_result)
                        self._finalize(c, member, close_price,
                                       "Scalp Money maximum holding time",
                                       pnl_known=close_price is not None)
                    except Exception as close_error:
                        member["basket_closing"] = False
                        print(f"[Scalp Money time exit] {member.get('symbol')}: {_safe_err(close_error)}")
                save_positions()
                return
        if p.get("strategy")=="scalp_money" and p.get("basket_id"):
            with POS_LOCK:
                basket=[x for x in BOT_STATE["positions"] if x.get("basket_id")==p.get("basket_id") and x.get("id")]
                closing=any(x.get("basket_closing") for x in basket)
            if basket and not closing:
                basket_pnl=0.0
                for member in basket:
                    try:
                        broker_rows=(snapshot or {}).get("positions",[]) if isinstance(snapshot,dict) else []
                        broker_row=next((z for z in broker_rows if isinstance(z,dict) and str(z.get("position_id",z.get("positionId",z.get("id",""))))==str(member["id"])),None)
                        if broker_row is not None and broker_row.get("profit") is not None:
                            fx=float(BOT_STATE.get("account_currency_to_usd",1.0) or 1.0)
                            net=float(broker_row.get("profit",0) or 0)+float(broker_row.get("swap",0) or 0)+float(broker_row.get("commission",0) or 0)
                            member["pnl"]=round(net*fx,2)
                        else:
                            q=c.get_tick(member["symbol"]); px=float(q["bid"] if member["side"]=="buy" else q["ask"])
                            member["pnl"]=round(pnl_usd(c,member["symbol"],member["side"],member["entry"],px,member["lots"]),2)
                        basket_pnl+=float(member["pnl"])
                    except Exception:
                        basket_pnl=float("nan"); break
                basket_risk=sum(max(0.0,float(x.get("risk_budget_usd",0.0) or 0.0)) for x in basket)
                rr=float(p.get("basket_tp_rr",1.0) or 1.0)
                if math.isfinite(basket_pnl) and basket_risk>0 and (basket_pnl>=basket_risk*rr or basket_pnl<=-basket_risk):
                    with POS_LOCK:
                        for member in basket: member["basket_closing"]=True
                    reason="Scalp Money basket take-profit" if basket_pnl>=basket_risk*rr else "Scalp Money basket maximum-loss"
                    for member in basket:
                        try:
                            close_result=c.close_position(member["id"]); close_price=broker_close_price(close_result)
                            self._finalize(c,member,close_price,reason,pnl_known=close_price is not None)
                        except Exception as close_error:
                            member["basket_closing"]=False
                            print(f"[basket close] {member.get('symbol')}: {_safe_err(close_error)}")
                    save_positions()
                    return
        sl_hit = cur <= p["sl"] if buy else cur >= p["sl"]
        tp_hit = cur >= p["tp"] if buy else cur <= p["tp"]
        if (sl_hit or tp_hit) and has_id:
            close_result = c.close_position(p["id"])
            close_price = broker_close_price(close_result)
            self._finalize(c, p, close_price, "SL" if sl_hit else "TP", pnl_known=close_price is not None)
            return
        # Preserve the broker-submitted SL/TP. The previous local breakeven,
        # trailing-stop and 50% partial manager could close trades before the
        # original levels. Basket thresholds are handled above for Scalp Money.
        return

    def _monitor(self):
        with POS_LOCK: ps = list(BOT_STATE["positions"])
        if not ps: return
        try:
            c = get_client()
            snapshot = c.get_trading_snapshot()
            broker_positions = snapshot.get("positions", [])
            ids = {str(x.get("position_id", x.get("id"))) for x in broker_positions
                   if isinstance(x, dict) and x.get("state") == "open"}
            for p in ps:
                try:
                    cache_instrument_conditions(c, p["symbol"])
                    self._check(c, p, ids, snapshot)
                except Exception as e: print(f"[monitor err] {p['symbol']}: {e}")
            save_positions()
        except Exception as e: print(f"[monitor err] {e}")

    def close_all(self):
        """Close every bot-tracked position at the broker. Returns (closed, failed)."""
        with POS_LOCK: ps = list(BOT_STATE["positions"])
        if not ps: return 0, 0
        c = get_client(); closed = failed = 0
        for p in ps:
            try:
                if not p.get("id"): raise ValueError("no broker id for this position")
                close_result = c.close_position(p["id"])
                close_price = broker_close_price(close_result)
                self._finalize(c, p, close_price, "manual close", pnl_known=close_price is not None); closed += 1
            except Exception as e:
                print(f"[close-all] {p['symbol']}: {e}"); failed += 1
        return closed, failed

class EngineManager:
    def __init__(self):
        self.engines = {k: Engine(k) for k in ("scalp", "day", "swing", "scalp_money")}

    def start_strategy(self, strategy):
        if strategy not in self.engines: raise ValueError("Unknown strategy")
        self.engines[strategy].start()
        BOT_STATE["running"] = any(BOT_STATE.get("strategy_running", {}).values())

    def stop_strategy(self, strategy):
        if strategy not in self.engines: raise ValueError("Unknown strategy")
        self.engines[strategy].stop()
        BOT_STATE["running"] = any(BOT_STATE.get("strategy_running", {}).values())

    def start(self):
        for strategy in ("scalp", "day", "swing", "scalp_money"):
            if (BOT_STATE.get("enabled_strategies") or {}).get(strategy):
                self.start_strategy(strategy)

    def stop(self):
        for engine in self.engines.values(): engine.stop()
        BOT_STATE["running"] = False

    def close_all(self):
        return next(iter(self.engines.values())).close_all()

ENGINE = EngineManager()


# ---------- BACKTEST ----------
# Each strategy is replayed on its native base timeframe using 800 real, closed candles.
# Scalping uses M5 for entries and derives M15 trend confirmation from groups of 3 M5 bars.
BT_BARS = 800
BT_TIMEFRAME_BY_STRATEGY = {"scalp": "M5", "scalp_money": "M5", "day": "M15", "swing": "M15"}
BT_GROUP = {"M5": 1, "M15": 3, "H1": 12, "H4": 48}

class _Replay:
    no_cache = True
    def __init__(self, candles, base_tf):
        self.base_tf = base_tf
        self.base = candles
        self.i = 0
        self.tf = {base_tf: candles}
        self.groups = {tf: BT_GROUP[tf] // BT_GROUP[base_tf] for tf in BT_GROUP}
        for tf, group in self.groups.items():
            if tf == base_tf or group <= 1:
                continue
            self.tf[tf] = [
                {
                    "open": candles[j]["open"],
                    "close": candles[j + group - 1]["close"],
                    "high": max(x["high"] for x in candles[j:j + group]),
                    "low": min(x["low"] for x in candles[j:j + group]),
                }
                for j in range(0, len(candles) - group + 1, group)
            ]

    def get_candles(self, sym, tf, n):
        if tf not in self.tf:
            raise ValueError(f"Backtest timeframe {tf} is unavailable.")
        group = self.groups[tf]
        closed = (self.i + 1) // group
        return self.tf[tf][max(0, closed - n):closed]


def _backtest_scalp_signal(replay, sym):
    """Backtest uses the same live signal function to prevent filter drift."""
    return scalp_sig(replay, sym)

def bt_stats(results, risk_pct):
    """Summarize backtest R-multiples using a fixed percentage risk per trade."""
    values = []
    for value in results:
        try:
            value = float(value)
        except (TypeError, ValueError):
            continue
        if math.isfinite(value):
            values.append(value)

    wins = [value for value in values if value > 0]
    losses = [-value for value in values if value < 0]
    equity = peak = 1.0
    max_drawdown = 0.0
    for value in values:
        equity *= max(0.0, 1.0 + value * risk_pct)
        peak = max(peak, equity)
        if peak > 0:
            max_drawdown = max(max_drawdown, (peak - equity) / peak)

    gross_profit = sum(wins)
    gross_loss = sum(losses)
    return {
        "trades": len(values),
        "wins": len(wins),
        "losses": len(losses),
        "return_pct": round((equity - 1.0) * 100.0, 2),
        "max_drawdown_pct": round(max_drawdown * 100.0, 2),
        "win_rate_pct": round(100.0 * len(wins) / len(values), 2) if values else 0.0,
        "profit_factor": round(gross_profit / gross_loss, 2) if gross_loss > 0 else (999.0 if gross_profit > 0 else 0.0),
        "expectancy_r": round(sum(values) / len(values), 3) if values else 0.0,
    }


def run_backtest(candles, mode, sym, cost_frac=0.0, score_from=0, score_until=None):
    """Replay with warm-up history; score only positions opened within [score_from, score_until)."""
    base_tf = BT_TIMEFRAME_BY_STRATEGY[mode]
    rp = _Replay(candles, base_tf)
    n = min(len(candles), int(score_until)) if score_until is not None else len(candles)
    results = []
    position = pending = None
    loss_streak = 0
    pause_until_index = -1
    # Three consecutive losses pause this strategy for the remainder of a UTC day.
    bars_per_day = max(1, int(86400 / (300 if base_tf == "M5" else 900)))
    h1_group = BT_GROUP["H1"] // BT_GROUP[base_tf]
    h4_group = BT_GROUP["H4"] // BT_GROUP[base_tf]

    for i in range(n):
        bar = candles[i]
        rp.i = i

        if i == max(0, int(score_from)):
            # Reset any pre-test setup at the boundary; prior candles remain indicator warm-up only.
            pending = None
            position = None
        if pending and position is None and pending.get("atr", 0) > 0:
            atr_value, entry = pending["atr"], bar["open"]
            opened_index = i
            is_buy = pending["side"] == "buy"
            stop_atr, target_atr = strategy_atr_levels(mode)
            stop_distance = stop_atr * atr_value
            target_distance = target_atr * atr_value
            position = {
                "buy": is_buy, "entry": entry, "risk": stop_distance,
                "sl": entry - stop_distance if is_buy else entry + stop_distance,
                "tp": entry + target_distance if is_buy else entry - target_distance,
                "opened_index": opened_index,
            }
        pending = None

        if position:
            exit_price = None
            if position["buy"]:
                if bar["open"] <= position["sl"]: exit_price = bar["open"]
                elif bar["low"] <= position["sl"]: exit_price = position["sl"]
                elif bar["open"] >= position["tp"]: exit_price = bar["open"]
                elif bar["high"] >= position["tp"]: exit_price = position["tp"]
            else:
                if bar["open"] >= position["sl"]: exit_price = bar["open"]
                elif bar["high"] >= position["sl"]: exit_price = position["sl"]
                elif bar["open"] <= position["tp"]: exit_price = bar["open"]
                elif bar["low"] <= position["tp"]: exit_price = position["tp"]

            if exit_price is not None:
                move = (exit_price - position["entry"]) if position["buy"] else (position["entry"] - exit_price)
                if position.get("opened_index", 0) >= max(0, int(score_from)):
                    trade_r = (move - cost_frac * position["entry"]) / position["risk"]
                    results.append(trade_r)
                    if trade_r < 0:
                        loss_streak += 1
                        if loss_streak >= 3:
                            pause_until_index = i + bars_per_day
                            loss_streak = 0  # restart the consecutive-loss count after the cooldown
                    elif trade_r > 0:
                        loss_streak = 0
                position = None

        if position is None and i >= pause_until_index:
            if mode == "scalp":
                pending = _backtest_scalp_signal(rp, sym)
            elif mode == "scalp_money":
                pending = scalp_money_sig(rp, sym)
            elif mode == "day" and (i + 1) % h1_group == 0:
                signals = day_sigs(rp, [sym])
                pending = signals[0] if signals else None
            elif mode == "swing" and (i + 1) % h4_group == 0:
                signals = swing_sigs(rp, [sym])
                pending = signals[0] if signals else None

    if position:
        terminal_close = candles[n - 1]["close"]
        move = (terminal_close - position["entry"]) if position["buy"] else (position["entry"] - terminal_close)
        if position.get("opened_index", 0) >= max(0, int(score_from)):
            results.append((move - cost_frac * position["entry"]) / position["risk"])
    return results

# ---------- APP ----------
app = FastAPI(title="ExnessBot", docs_url=None, redoc_url=None, openapi_url=None)   # no unauthenticated route listing

# Multi-user sessions are signed and server-side session data is stored in a
# secure, HTTP-only cookie. Legacy owner-only routes use the same verified
# owner session as the multi-user portal.
app.add_middleware(
    SessionMiddleware,
    secret_key=SESSION_SECRET,
    session_cookie="exnessbot_session",
    path="/",
    same_site="lax",
    https_only=os.getenv("SESSION_COOKIE_SECURE", "true").strip().lower() in ("1", "true", "yes", "on"),
    max_age=30 * 24 * 3600,      # cookie lifetime; each session's real expiry (12 h, or 30 days with Remember me) is enforced server-side
)

# Safe session diagnostics for the login redirect loop. Never log Cookie/Set-Cookie
# values, user IDs, passwords, session contents, signing keys, or broker credentials.
@app.middleware("http")
async def _session_cookie_diagnostics(request: Request, call_next):
    path = request.url.path
    watched = path in ("/api/users/login", "/app", "/api/me", "/api/users/me")
    cookie_present = "exnessbot_session" in request.cookies if watched else False
    scheme = request.url.scheme if watched else ""
    forwarded_proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower() if watched else ""
    response = await call_next(request)
    if watched:
        set_cookie = response.headers.get("set-cookie", "")
        is_session_cookie = "exnessbot_session=" in set_cookie
        attrs = []
        if is_session_cookie:
            lower_cookie = set_cookie.lower()
            attrs.append("Secure" if "; secure" in lower_cookie else "no-Secure")
            attrs.append("HttpOnly" if "; httponly" in lower_cookie else "no-HttpOnly")
            match = re.search(r";\s*samesite=([^;]+)", set_cookie, re.I)
            attrs.append("SameSite=" + match.group(1).strip() if match else "SameSite=unspecified")
            match = re.search(r";\s*path=([^;]+)", set_cookie, re.I)
            attrs.append("Path=" + match.group(1).strip() if match else "Path=unspecified")
            match = re.search(r";\s*domain=([^;]+)", set_cookie, re.I)
            attrs.append("Domain=" + match.group(1).strip() if match else "Domain=host-only")
        print("[session-diagnostic] path=%s status=%s cookie_in=%s session_cookie_out=%s scheme=%s forwarded_proto=%s attrs=%s" % (
            path, response.status_code, cookie_present, is_session_cookie, scheme or "n/a",
            forwarded_proto or "absent", ",".join(attrs) if attrs else "not-set"))
    return response

def _origin_ok(request: Request) -> bool:
    origin = request.headers.get("origin")
    if not origin:
        return True
    try:
        parsed = urlparse(origin)
        allowed = {request.headers.get("host", "").lower(), request.headers.get("x-forwarded-host", "").split(",")[0].strip().lower()}
        if PUBLIC_BASE_URL:
            allowed.add(urlparse(PUBLIC_BASE_URL).netloc.lower())
        allowed.discard("")
        if not allowed or parsed.netloc.lower() not in allowed:
            return False
        forwarded = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
        expected_scheme = forwarded or request.url.scheme
        return parsed.scheme.lower() == expected_scheme.lower()
    except Exception:
        return False

def current_user(request: Request):
    # The legacy singleton dashboard/API is restricted to the configured owner.
    # The dependency resolves after module initialization, when _multi_owner exists.
    return _multi_owner(request)


@app.exception_handler(RequestValidationError)
async def _friendly_validation_error(request, exc):
    """Turn framework 422s into one readable message that the pages can show."""
    try:
        first = exc.errors()[0]; where = ".".join(str(p) for p in first.get("loc", ())[1:]) or "request"
        message = f"Invalid {where}: {first.get('msg', 'please check the value')}"
    except Exception:
        message = "The request was not valid. Please check the form and try again."
    return JSONResponse(status_code=422, content={"detail": {"message": message, "code": "invalid_request"}})


# Installable PWA resources. API responses and personalized account data are
# intentionally excluded from offline caching.
PWA_MANIFEST = {
    "id": "/app", "name": "ExnessBot", "short_name": "ExnessBot",
    "description": "ExnessBot multi-user trading dashboard",
    "start_url": "/app", "scope": "/", "display": "standalone",
    "background_color": "#0D0D0D", "theme_color": "#0D0D0D",
    "icons": [{"src": "/app-icon.svg", "sizes": "any", "type": "image/svg+xml", "purpose": "any"}]
}
PWA_ICON = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><rect width="512" height="512" rx="104" fill="#0D0D0D"/><path d="M104 124h304v58H166v70h218v56H166v80h246v58H104z" fill="#00D4AA"/><path d="M256 212l90 150h-48l-42-72-42 72h-48z" fill="#FFFFFF"/></svg>"""
PWA_SERVICE_WORKER = """// Version 2: pages are account-gated and never cached. This worker only provides an offline message
// and deletes every cache left behind by earlier releases (which stored an old, broken sign-in page).
self.addEventListener('install', event => { event.waitUntil(self.skipWaiting()); });
self.addEventListener('activate', event => {
  event.waitUntil(caches.keys().then(keys => Promise.all(keys.map(key => caches.delete(key)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', event => {
  const request = event.request;
  const url = new URL(request.url);
  if (request.method !== 'GET' || url.origin !== self.location.origin || url.pathname.startsWith('/api/')) return;
  if (request.mode === 'navigate') {
    event.respondWith(fetch(request).catch(() => new Response('ExnessBot is offline. Reconnect to continue.', {
      status: 503, headers: { 'Content-Type': 'text/plain; charset=utf-8' }
    })));
  }
});
"""
def _safe_error(e):
    """Return useful broker diagnostics without exposing account identifiers or credentials."""
    m = f"{type(e).__name__}: {e}"
    a = load_keys().get("account_id", "")
    if a: m = m.replace(a, "****")
    # Never allow a key value to appear in a diagnostic string.
    k = load_keys()
    for secret in (k.get("api_key", ""), k.get("private_key_hex", "")):
        if secret: m = m.replace(secret, "[REDACTED]")
    return m

def _safe_err(e):
    """Compatibility alias used by broker and API error paths."""
    return _safe_error(e)


# ---------- SAFE READ-ONLY DIAGNOSTICS ----------
_DIAG_LOCK = threading.RLock()
_DIAG_EVENTS = deque(maxlen=100)

def _redact_diagnostic_text(value):
    text_value = str(value or "")[:1000]
    text_value = re.sub(r"(?i)(api[_ -]?key|private[_ -]?key|password|token|secret|authorization)(\s*[:=]\s*)[^,;\s]+", r"\1\2[REDACTED]", text_value)
    text_value = re.sub(r"(?i)Bearer\s+[^\s,;]+", "Bearer [REDACTED]", text_value)
    text_value = re.sub(r"https?://[^/@\s]+:[^/@\s]+@", "https://[REDACTED]@", text_value)
    return text_value[:300]

def _record_diagnostic(component, exc, severity="error"):
    # Store exception class and a redacted, bounded message; never store tracebacks,
    # request headers, cookies, environment values, or broker credentials.
    try:
        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "component": str(component)[:48],
            "severity": str(severity)[:16],
            "error_type": type(exc).__name__[:80],
            "message": _redact_diagnostic_text(_safe_err(exc)),
        }
        with _DIAG_LOCK:
            _DIAG_EVENTS.append(event)
    except Exception:
        # Diagnostics must never interrupt the trading application.
        pass

def _bridge_authorize(request):
    expected = os.getenv("EXNESSBOT_BRIDGE_TOKEN", "").strip()
    supplied = request.headers.get("X-EXNESSBOT-READONLY-TOKEN", "")
    if len(expected) < 32:
        raise HTTPException(503, "Read-only diagnostics bridge is not configured.")
    if not supplied or not hmac.compare_digest(supplied, expected):
        raise HTTPException(401, "Unauthorized.")
    if str(BOT_STATE.get("account_mode", "")).upper() != "DEMO":
        raise HTTPException(403, "Read-only diagnostics are DEMO-only.")

@app.get("/api/status")
def status(u: str = Depends(current_user)):
    eq = refresh_equity(max_age=60)
    if eq: day_start(eq)
    with POS_LOCK: ps = [dict(p) for p in BOT_STATE["positions"]]
    ds = BOT_STATE["day_start_equity"]; e = BOT_STATE["equity"]
    open_risk_pct = sum(float(p.get("risk", 0.0) or 0.0) for p in ps) * 100.0
    effective_risk_pct = configured_risk_per_trade() * 100.0
    mode=BOT_STATE.get("account_mode")
    risk_profile=account_risk_profile(mode)
    risk_limits = {"max_per_trade_pct": LIVE_MAX_RISK_PER_TRADE*100.0 if mode=="REAL" else DEMO_RISK_MAX_PCT,
                   "max_positions": LIVE_MAX_POSITIONS if mode=="REAL" else DEMO_MAX_POSITIONS}
    strategy_profiles = {k: strategy_risk_profile(k) for k in STRATEGY_RISK_DEFAULTS}
    return {**BOT_STATE,"risk_profile":risk_profile,"strategy_risk_profiles":strategy_profiles,"risk_limits":risk_limits,"strategy_running":dict(BOT_STATE.get("strategy_running") or {}),"positions":ps,
            "today_pnl": round(e - ds, 2) if ds > 0 and e > 0 else 0.0,
            "open_risk_pct": round(open_risk_pct, 4),
            "effective_risk_pct": round(effective_risk_pct, 4),
            "stats": perf_stats(), "live_authorized": bool(live_authorization_valid())}

def active_strategy_risks():
    enabled = BOT_STATE.get("enabled_strategies") or {}
    risk = configured_risk_per_trade()
    return [risk for k in ("scalp", "day", "swing", "scalp_money") if enabled.get(k) is True]

class StrategyRiskReq(BaseModel):
    risk_per_trade_pct: Optional[float] = None
    max_positions: Optional[int] = None
    basket_tp_rr: Optional[float] = None
    adaptive_mode: Optional[bool] = None
    stop_loss_atr: Optional[float] = None
    take_profit_atr: Optional[float] = None
    cooldown_seconds: Optional[int] = None
    daily_loss_limit_pct: Optional[float] = None

@app.get("/api/strategy-risk/{strategy}")
def get_strategy_risk(strategy: str, u: str = Depends(current_user)):
    if strategy not in STRATEGY_RISK_DEFAULTS:
        raise HTTPException(404, "Unknown strategy.")
    return {"strategy": strategy, **strategy_risk_profile(strategy)}

@app.post("/api/strategy-risk/{strategy}")
def set_strategy_risk(strategy: str, r: StrategyRiskReq, u: str = Depends(current_user)):
    if BOT_STATE.get("account_mode") not in ("DEMO", "REAL"):
        raise HTTPException(403, "Connect and verify an Exness DEMO or REAL account before changing strategy risk settings.")
    if strategy not in STRATEGY_RISK_DEFAULTS:
        raise HTTPException(404, "Unknown strategy.")
    if all(getattr(r, key) is None for key in ("risk_per_trade_pct", "max_positions", "basket_tp_rr", "adaptive_mode", "stop_loss_atr", "take_profit_atr", "cooldown_seconds", "daily_loss_limit_pct")):
        raise HTTPException(400, "Provide at least one strategy setting.")
    with STRATEGY_RISK_LOCK:
        state = _strategy_risk_state()
        item = state[strategy]
        if r.risk_per_trade_pct is not None:
            value = float(r.risk_per_trade_pct)
            if not math.isfinite(value) or not 0.1 <= value <= HARD_MAX_RISK_PER_TRADE * 100.0:
                raise HTTPException(400, "Strategy risk per trade must be between 0.1% and 10% (mandatory ceiling).")
            item["risk_per_trade_pct"] = round(value, 2)
        if r.max_positions is not None:
            if not 1 <= int(r.max_positions) <= 10:
                raise HTTPException(400, "Strategy maximum positions must be between 1 and 10.")
            item["max_positions"] = int(r.max_positions)
        if r.daily_loss_limit_pct is not None:
            daily = float(r.daily_loss_limit_pct)
            if not math.isfinite(daily) or not 0.1 <= daily <= 20.0:
                raise HTTPException(400, "Strategy daily loss limit must be between 0.1% and 20%.")
            item["daily_loss_limit_pct"] = round(daily, 2)
        if r.basket_tp_rr is not None:
            rr=float(r.basket_tp_rr)
            if not math.isfinite(rr) or not 0.5 <= rr <= 3.0:
                raise HTTPException(400, "Scalp Money basket TP R:R must be between 0.5 and 3.0.")
            item["basket_tp_rr"]=round(rr,2)
        if r.adaptive_mode is not None:
            item["adaptive_mode"] = bool(r.adaptive_mode)
        for field, low, high, label in (
            ("stop_loss_atr", 0.5, 8.0, "Stop loss ATR"),
            ("take_profit_atr", 0.5, 12.0, "Take profit ATR"),
        ):
            value = getattr(r, field)
            if value is not None:
                value = float(value)
                if not math.isfinite(value) or not low <= value <= high:
                    raise HTTPException(400, f"{label} must be between {low:g} and {high:g}.")
                item[field] = round(value, 2)
        if r.cooldown_seconds is not None:
            value = int(r.cooldown_seconds)
            if not 0 <= value <= 7200:
                raise HTTPException(400, "Cooldown must be between 0 and 7200 seconds.")
            item["cooldown_seconds"] = value
        _save(STRATEGY_RISK_FILE, state)
    return {"ok": True, "strategy": strategy, **item}

@app.get("/api/execution-settings")
def get_execution_settings(u: str = Depends(current_user)):
    base = load_execution_settings()
    learning = adaptive.get_status(ADAPTIVE_LEARNING_FILE, base)
    with POS_LOCK:
        profiles = {k: dict(v) for k, v in _MARKET_EXECUTION_STATE.items()}
    return {"auto_mode": True, "minimum_trades": learning["minimum_trades"],
            "per_strategy": learning["strategies"], "market_profiles": profiles,
            "hard_safety_caps": {"max_open_positions_per_strategy": 10,
                                 "max_daily_loss_per_strategy_pct": 20.0}}

@app.get("/api/learning-status")
def get_learning_status(u: str = Depends(current_user)):
    return adaptive.get_status(ADAPTIVE_LEARNING_FILE, load_execution_settings())

@app.post("/api/risk/per-trade")
def set_per_trade_risk(r: PerTradeRiskReq, u: str = Depends(current_user)):
    mode=BOT_STATE.get("account_mode")
    if mode not in ("DEMO", "REAL"):raise HTTPException(403,"Connect and verify an Exness DEMO or REAL account before changing trading risk.")
    ceiling=LIVE_MAX_RISK_PER_TRADE*100.0 if mode=="REAL" else DEMO_RISK_MAX_PCT
    value=float(r.risk_pct)
    minimum=0.25
    if not math.isfinite(value) or value<0.1 or value>HARD_MAX_RISK_PER_TRADE*100.0:raise HTTPException(400,"Per-trade risk must be between 0.1% and 10% (mandatory ceiling).")
    value=round(value,2)
    with POS_LOCK:
        save_account_risk_profile(mode,risk_per_trade_pct=value)
        BOT_STATE["risk_per_trade"]=value/100.0
    effective = configured_risk_per_trade() * 100.0
    print(f"[settings] per-trade risk updated: configured={value:.2f}% effective_max={effective:.3f}%")
    return {"ok": True, "risk_per_trade": BOT_STATE["risk_per_trade"],
            "effective_risk_pct": round(effective, 4), "applies": "next_order"}

class ScalpMoneyStageReq(BaseModel):
    stage: str

@app.get("/api/scalp-money/stage")
def get_scalp_money_stage(u: str = Depends(current_user)):
    stage = load_scalp_money_stage()
    return {"stage": stage, "config": SCALP_MONEY_STAGES[stage]}

@app.post("/api/scalp-money/stage")
def set_scalp_money_stage(r: ScalpMoneyStageReq, u: str = Depends(current_user)):
    if BOT_STATE.get("strategy_running", {}).get("scalp_money"):
        raise HTTPException(409, "Stop Scalp Money before changing its stage; restart it to apply the new stage.")
    stage = str(r.stage or "").upper()
    if stage not in SCALP_MONEY_STAGES:
        raise HTTPException(400, "Choose stage A, B or C.")
    save_scalp_money_stage(stage)
    return {"ok": True, "stage": stage, "config": SCALP_MONEY_STAGES[stage], "daily_trade_quota": None}

class StrategyToggleReq(BaseModel):
    strategy: Optional[str] = None
    enabled: Optional[bool] = None
    enabled_strategies: Optional[dict] = None
    max_trades: Optional[int] = None

@app.post("/api/strategies")
async def set_strategies(r: StrategyToggleReq, u: str = Depends(current_user)):
    allowed = {"scalp", "day", "swing", "scalp_money"}
    current = dict(BOT_STATE.get("enabled_strategies") or {})
    if r.enabled_strategies is not None:
        if set(r.enabled_strategies) - allowed or any(type(v) is not bool for v in r.enabled_strategies.values()):
            raise HTTPException(400, "Use scalp, day, swing and scalp_money boolean values.")
        current = {k: r.enabled_strategies.get(k, False) for k in allowed}
    elif r.strategy in allowed and type(r.enabled) is bool:
        current[r.strategy] = r.enabled
    elif r.max_trades is None:
        raise HTTPException(400, "Provide a strategy toggle, enabled_strategies object, or max_trades.")
    if r.max_trades is not None:
        mode=BOT_STATE.get("account_mode")
        if mode not in ("DEMO", "REAL"):raise HTTPException(403,"Connect and verify an Exness DEMO or REAL account before changing position limits.")
        cap=LIVE_MAX_POSITIONS if mode=="REAL" else DEMO_MAX_POSITIONS
        slots=max(1,min(int(r.max_trades),cap))
        save_account_risk_profile(mode,max_positions=slots)
        BOT_STATE["max_trades"]=slots
    BOT_STATE["enabled_strategies"] = current
    for key in allowed:
        if not current.get(key) and BOT_STATE.get("strategy_running", {}).get(key):
            ENGINE.stop_strategy(key)
    if any(current.values()):
        BOT_STATE["mode"] = next(k for k in ("scalp", "day", "swing", "scalp_money") if current[k])
    BOT_STATE["running"] = any(BOT_STATE.get("strategy_running", {}).values())
    return {"ok": True, "enabled_strategies": current, "strategy_running": dict(BOT_STATE.get("strategy_running") or {}), "running": BOT_STATE["running"], "max_trades": BOT_STATE["max_trades"]}

class ModeReq(BaseModel): mode: str; max_trades: Optional[int] = None
@app.post("/api/mode")
async def set_mode(r: ModeReq, u: str = Depends(current_user)):
    if r.mode not in ("scalp","swing","day"): raise HTTPException(400)
    if BOT_STATE["running"]: raise HTTPException(409, "Stop bot first")
    BOT_STATE["mode"] = r.mode
    existing_enabled = BOT_STATE.get("enabled_strategies") or {}
    BOT_STATE["enabled_strategies"] = {
        "scalp": r.mode == "scalp",
        "swing": r.mode == "swing",
        "day": r.mode == "day",
        # Legacy mode selection must not overwrite Scalp Money's independent toggle.
        "scalp_money": bool(existing_enabled.get("scalp_money", False)),
    }
    live_account=BOT_STATE.get("account_mode")=="REAL"
    profile=apply_account_risk_profile(BOT_STATE.get("account_mode"))
    want=r.max_trades or profile["max_positions"]
    cap=LIVE_MAX_POSITIONS if live_account else DEMO_MAX_POSITIONS
    BOT_STATE["max_trades"]=max(1,min(want,cap))
    return {"ok": True, "mode": BOT_STATE["mode"], "max_trades": BOT_STATE["max_trades"]}

def verify_engine_start():
    ks = keys_status()
    if not (ks["api_key_set"] and ks["private_key_set"] and ks["gateway_host_set"]):
        raise HTTPException(400, "Exness API keys and Gateway host are not set")
    try:
        acct = get_client().get_account()
        demo_flag = acct.get("is_demo")
        if not isinstance(demo_flag, bool):
            raise HTTPException(403, "Exness account mode could not be verified; engines remain stopped.")
        mode = "DEMO" if demo_flag else "REAL"
        settings = acct.get("settings") if isinstance(acct.get("settings"), dict) else {}
        if settings.get("trade_mode") != "enabled" or settings.get("account_status") != "active":
            raise HTTPException(403, "Exness account is not active and trading-enabled.")
        BOT_STATE["account_mode"] = mode
        apply_account_risk_profile(mode)
        if mode == "REAL" and (not _live_execution_permitted() or not live_authorization_valid()):
            raise HTTPException(403, "REAL trading is not enabled for this account. Use AUTHORIZE LIVE ACCOUNT first and ensure the owner platform switch permits REAL trading.")
        BOT_STATE["live_authorized"] = bool(mode == "REAL" and live_authorization_valid())
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(400, "Cannot verify Exness account: " + _safe_err(e))

    # Fail closed before starting any worker: reconcile persisted positions
    # and verify current account equity.
    if not reconcile_positions(force=True):
        raise HTTPException(
            409,
            "Trading is blocked until saved positions are reconciled with Exness: "
            + str(POSITION_RECOVERY.get("message", "position recovery failed"))
        )
    current_equity = refresh_equity(max_age=0)
    if current_equity is None or current_equity <= 0:
        raise HTTPException(503, "Cannot verify current Exness equity; engines remain stopped.")

@app.post("/api/strategies/{strategy}/start")
async def start_one_strategy(strategy: str, u: str = Depends(current_user)):
    if strategy not in ("scalp", "day", "swing", "scalp_money"):
        raise HTTPException(404, "Unknown strategy")
    if BOT_STATE.get("strategy_running", {}).get(strategy):
        return {
            "ok": True,
            "running": BOT_STATE["running"],
            "strategy_running": dict(BOT_STATE["strategy_running"]),
            "enabled_strategies": dict(BOT_STATE["enabled_strategies"]),
        }

    # Do not leave a failed strategy selected. The UI can safely retry after
    # the owner resolves the exact preflight error returned by FastAPI.
    enabled = BOT_STATE.setdefault("enabled_strategies", {})
    was_enabled = enabled.get(strategy, False)
    enabled[strategy] = True
    try:
        verify_engine_start()
        BOT_STATE["user_email"] = "OWNER"
        BOT_STATE["halt_reason"] = ""
        BOT_STATE["started_at"] = datetime.now(timezone.utc).isoformat()
        ENGINE.start_strategy(strategy)
    except Exception:
        enabled[strategy] = was_enabled
        raise

    return {
        "ok": True,
        "running": BOT_STATE["running"],
        "strategy_running": dict(BOT_STATE["strategy_running"]),
        "enabled_strategies": dict(BOT_STATE["enabled_strategies"]),
    }

@app.post("/api/strategies/{strategy}/stop")
async def stop_one_strategy(strategy: str, u: str = Depends(current_user)):
    if strategy not in ("scalp", "day", "swing", "scalp_money"): raise HTTPException(404, "Unknown strategy")
    ENGINE.stop_strategy(strategy)
    return {"ok": True, "running": BOT_STATE["running"], "strategy_running": dict(BOT_STATE["strategy_running"]), "enabled_strategies": dict(BOT_STATE["enabled_strategies"])}

@app.post("/api/start")
async def start(bg: BackgroundTasks, u: str = Depends(current_user)):
    if not any((BOT_STATE.get("enabled_strategies") or {}).values()):
        raise HTTPException(400, "Enable at least one strategy before starting.")
    verify_engine_start()
    BOT_STATE["user_email"] = "OWNER"; BOT_STATE["halt_reason"] = ""
    BOT_STATE["started_at"] = datetime.now(timezone.utc).isoformat()
    ENGINE.start()
    bg.add_task(notify_async, "owner@local", "STRATEGY ENGINES STARTED", "—", BOT_STATE["mode"])
    return {"ok": True, "running": BOT_STATE["running"], "strategy_running": dict(BOT_STATE["strategy_running"])}

@app.post("/api/stop")
async def stop(u: str = Depends(current_user)):
    ENGINE.stop()
    notify_async("owner@local", "ALL STRATEGY ENGINES STOPPED", "—", BOT_STATE["mode"])
    return {"ok": True, "running": False, "strategy_running": dict(BOT_STATE["strategy_running"])}

@app.post("/api/positions/{position_id}/close")
def close_one_position_ep(position_id: str, u: str = Depends(current_user)):
    with ORDER_SUBMIT_LOCK:
        with POS_LOCK:
            position = next((p for p in BOT_STATE["positions"] if str(p.get("id")) == str(position_id)), None)
            if position is None:
                raise HTTPException(404, "Position is not tracked as open by this bot.")
            if position.get("manual_closing"):
                raise HTTPException(409, "This position is already being closed.")
            position["manual_closing"] = True
        try:
            client = get_client()
            result = client.close_position(position_id)
            already_closed = isinstance(result, dict) and result.get("status") == "already_closed"
            close_price = broker_close_price(result)
            reason = "manual close (already absent at broker)" if already_closed else "manual close"
            ENGINE.engines["scalp"]._finalize(
                client, position, close_price, reason,
                pnl_known=(close_price is not None and not already_closed))
            message = ("Position was already closed at Exness; local record reconciled."
                       if already_closed else "Exness close confirmed.")
            return {"ok": True, "id": position_id, "symbol": position.get("symbol"), "message": message}
        except Exception as exc:
            with POS_LOCK:
                position.pop("manual_closing", None)
            raise HTTPException(400, _safe_err(exc))

@app.post("/api/close-all")
def close_all_ep(u: str = Depends(current_user)):
    if BOT_STATE["running"]: raise HTTPException(409, "Stop the engine before closing all positions.")
    with ORDER_SUBMIT_LOCK:
        try:
            closed, failed = ENGINE.close_all()
            return {"ok": failed == 0, "closed": closed, "failed": failed}
        except Exception as e:
            raise HTTPException(400, _safe_err(e))

@app.get("/api/instruments")
def instruments(u: str = Depends(current_user)):
    try:
        items = get_client().get_instruments()
        symbols = sorted({x["symbol"] for x in items if isinstance(x, dict) and x.get("symbol")})
        return {"symbols": symbols}
    except Exception as e:
        return {"symbols": [], "error": _safe_err(e)}

_chart_cache = {}
_chart_cache_lock = threading.Lock()

@app.get("/api/candles/{sym}")
def candles(sym: str, timeframe: str = "H4", count: int = 100, u: str = Depends(current_user)):
    if not _sym_ok(sym) or timeframe not in ("M5", "M15", "M30", "H1", "H4", "D1"): raise HTTPException(400, "bad symbol or timeframe")
    count = max(1, min(count, 500))
    key = (sym.upper(), timeframe, count)
    now = time.time()
    with _chart_cache_lock:
        cached_chart = _chart_cache.get(key)
        if cached_chart and now - cached_chart[0] < 30:
            return {"candles": cached_chart[1], "cached": True}
    try:
        data = get_client().get_candles(sym, timeframe, count, closed_only=False)
        with _chart_cache_lock:
            _chart_cache[key] = (time.time(), data)
        return {"candles": data, "cached": False}
    except Exception as e:
        return {"candles": [], "error": _safe_err(e)}

_scan_cache = {"t": 0.0, "d": None, "error": None, "started_at": None,
               "completed_at": None, "running": False}
_scan_offset = [0]
_scan_lock = threading.RLock()


def _run_market_scanner():
    """Refresh scanner results off the request thread so slow broker calls cannot 502 the UI."""
    global _scan_offset
    try:
        print("[market scanner] background refresh started")
        c = get_client()
        instruments = c.get_instruments()
        # One eligibility discovery per refresh; rotate through a bounded batch.
        with _scan_lock:
            start = _scan_offset[0]
        ranked, meta = rank_tradable(c, instruments, scan=10, offset=start, return_meta=True)
        eligible_count = int(meta.get("eligible", 0) or 0)
        next_offset = (start + max(1, int(meta.get("checked", 0) or 0))) % max(1, eligible_count)
        out = [{"symbol": r["symbol"], "net": round(r["net"], 2)} for r in ranked]
        res = {"ranking": out[:10], "scanned_batch": meta.get("checked", 0),
               "eligible_instruments": eligible_count, "next_offset": next_offset,
               "rejected": meta.get("rejected", {}),
               "scanning": False, "updated_at": int(time.time())}
        if not out:
            res["message"] = "No markets passed candle, quote and volatility checks in this batch."
            print("[market scanner] no qualifying markets; eligible=%s checked=%s offset=%s" %
                  (eligible_count, meta.get("checked", 0), start))
        else:
            print("[market scanner] eligible=%s checked=%s returned=%s" %
                  (eligible_count, meta.get("checked", 0), len(out[:10])))
        with _scan_lock:
            _scan_offset[0] = next_offset
            _scan_cache.update(t=time.time(), d=res, error=None,
                               completed_at=int(time.time()), running=False)
    except Exception as e:
        err = _safe_err(e)
        print("[market scanner] background refresh failed: " + err)
        with _scan_lock:
            _scan_cache.update(error=err, completed_at=int(time.time()), running=False)
    finally:
        with _scan_lock:
            _scan_cache["running"] = False


@app.get("/api/scanner")
def scanner(u: str = Depends(current_user)):
    print("[market scanner] request received")
    now = time.time()
    with _scan_lock:
        age = now - _scan_cache["t"] if _scan_cache["t"] else None
        fresh = _scan_cache["d"] is not None and age is not None and age < 60
        if not fresh and not _scan_cache["running"]:
            _scan_cache.update(running=True, started_at=int(now), error=None)
            worker = threading.Thread(target=_run_market_scanner,
                                      name="market-scanner-refresh", daemon=True)
            try:
                worker.start()
            except Exception as exc:
                _scan_cache.update(running=False, error=_safe_err(exc),
                                   completed_at=int(time.time()))
                print("[market scanner] could not start background refresh: " + _scan_cache["error"])
        data = copy.deepcopy(_scan_cache["d"]) if _scan_cache["d"] is not None else {
            "ranking": [], "scanned_batch": 0, "eligible_instruments": 0,
            "rejected": {}}
        data.update(scanning=bool(_scan_cache["running"]),
                    scanner_error=_scan_cache["error"],
                    scan_started_at=_scan_cache["started_at"],
                    scan_completed_at=_scan_cache["completed_at"],
                    cache_age_seconds=round(age, 1) if age is not None else None)
    if data["scanning"]:
        data.setdefault("message", "Scanner refresh is running; showing the latest available results.")
    elif data.get("scanner_error") and not data.get("ranking"):
        data["message"] = "Scanner refresh failed. Check server logs; retrying on the next request."
    return data

@app.get("/api/news-calendar")
def news_calendar(request: Request, u: str = Depends(current_user)):
    cache = _load_news_calendar(force=request.query_params.get("refresh") == "1")
    events = cache.get("events")
    now = datetime.now(timezone.utc)
    before = max(0, int(os.getenv("NEWS_BLOCK_MINUTES_BEFORE", "30")))
    after = max(0, int(os.getenv("NEWS_BLOCK_MINUTES_AFTER", "15")))
    rows = []
    if isinstance(events, list):
        try:
            from zoneinfo import ZoneInfo
            kampala = ZoneInfo("Africa/Kampala")
        except Exception:
            kampala = timezone.utc
        for event in events:
            stamp = _news_event_datetime(event)
            if stamp is None:
                continue
            delta = (stamp - now).total_seconds() / 60.0
            if delta < -180 or delta > 7 * 24 * 60:
                continue
            local = stamp.astimezone(kampala)
            rows.append({**event, "timestamp": int(stamp.timestamp()),
                         "time_kampala": local.strftime("%a %d %b · %H:%M EAT"),
                         "minutes_until": round(delta, 1),
                         "in_block_window": str(event.get("impact", "")).lower() == "high"
                            and -after <= delta <= before})
    rows.sort(key=lambda item: item["timestamp"])
    blocked, reason = _high_impact_news_blocked(str(BOT_STATE.get("scan_symbol", "XAUUSD")))
    enabled = os.getenv("NEWS_FILTER_ENABLED", "1").strip() == "1"
    return {"ok": events is not None, "source": cache.get("source", "Forex Factory free weekly calendar"),
            "updated_at": cache.get("at") or None, "error": cache.get("error") or None,
            "filter_enabled": enabled, "entry_blocked_for_scan_symbol": bool(enabled and blocked),
            "scan_symbol": str(BOT_STATE.get("scan_symbol", "XAUUSD")),
            "block_reason": reason if enabled and blocked else "",
            "block_before_minutes": before, "block_after_minutes": after,
            "timezone": "Africa/Kampala (EAT, UTC+3)", "events": rows[:100]}


@app.get("/api/management-log")
def management_log(u: str = Depends(current_user)):
    data = _load(MANAGEMENT_LOG_FILE, {"events": []})
    events = data.get("events", []) if isinstance(data, dict) else []
    return {"events": events[-100:] if isinstance(events, list) else []}

@app.get("/api/positions")
async def positions(u: str = Depends(current_user)):
    with POS_LOCK: return {"positions": [dict(p) for p in BOT_STATE["positions"]],
                           "recovery": dict(POSITION_RECOVERY)}

class KeysReq(BaseModel):
    api_key: str
    private_key: str
    account_id: str
    gateway_host: str
    account_switch_password: Optional[str] = None      # ignored: switching accounts needs no extra password

@app.get("/api/keys/status")
async def kstatus(u: str = Depends(current_user)): return keys_status()

@app.post("/api/keys")
async def ksave(r: KeysReq, u: str = Depends(current_user)):
    if BOT_STATE.get("positions"):
        raise HTTPException(409, "Cannot switch Exness accounts while saved positions exist. Reconcile or close them on the currently connected account first.")
    if load_keys().get("account_id"):
        try:
            old_positions = get_client().get_positions()
            if old_positions:
                raise HTTPException(409, "Cannot switch Exness accounts while the currently connected broker reports open positions.")
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(409, "Cannot verify that the current Exness account has no open positions: " + _safe_err(exc))
    if BOT_STATE.get("running"):
        raise HTTPException(409, "Stop the engine before switching Exness accounts.")
    if not all(str(getattr(r, k)).strip() for k in ("api_key", "private_key", "account_id", "gateway_host")):
        raise HTTPException(400, "All Exness connection fields are required.")
    try:
        candidate = ExnessClient(credentials={"api_key": r.api_key.strip(), "private_key": r.private_key.strip(),
            "account_id": r.account_id.strip(), "gateway_host": r.gateway_host.strip()})
        account = candidate.get_account()
        if not isinstance(account.get("is_demo"), bool):
            raise HTTPException(403, "Exness account type could not be verified; account connection rejected.")
        settings = account.get("settings") if isinstance(account.get("settings"), dict) else {}
        if settings.get("trade_mode") != "enabled" or settings.get("account_status") != "active":
            raise HTTPException(403, "Exness account must be active and trading-enabled.")
        save_keys(r.api_key.strip(), r.private_key.strip(), r.account_id.strip(), r.gateway_host.strip())
        POSITION_RECOVERY.update(ready=False, message="New Exness account connected; broker positions must be verified before trading.", checked_at=0.0)
        BOT_STATE["account_mode"]="DEMO" if account["is_demo"] else "REAL"
        apply_account_risk_profile(BOT_STATE["account_mode"])
        BOT_STATE["live_authorized"]=False
        _save(LIVE_AUTH_FILE, {})
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(400, "Could not verify the new Exness account: " + _safe_err(exc))
    reset_client()
    BOT_STATE["connection_error"] = ""; BOT_STATE["equity"] = 0; _eq_ts[0] = 0
    _eq_retry_after[0] = 0.0; _eq_failures[0] = 0
    return {"ok": True, "account_mode": BOT_STATE["account_mode"], "live_authorized": False}

class LiveAuthorizationReq(BaseModel):
    confirmed: bool

@app.post("/api/live/authorize")
def authorize_live(r: LiveAuthorizationReq, u: str = Depends(current_user)):
    if r.confirmed is not True:
        raise HTTPException(400, "Explicit REAL trading confirmation is required.")
    if BOT_STATE.get("running"):
        raise HTTPException(409, "Stop the owner engine before changing live authorization.")
    if not _live_execution_permitted():
        raise HTTPException(403, "REAL trading is blocked by the platform owner or server setting.")
    try:
        keys = load_keys()
        if not keys.get("account_id"):
            raise HTTPException(400, "Connect an Exness account first.")
        account = get_client().get_account()
        if not isinstance(account.get("is_demo"), bool) or account.get("is_demo") is not False:
            raise HTTPException(403, "The connected broker account is not verified as REAL.")
        settings = account.get("settings") if isinstance(account.get("settings"), dict) else {}
        if settings.get("trade_mode") != "enabled" or settings.get("account_status") != "active":
            raise HTTPException(403, "The REAL account must be active and trading-enabled.")
        _save(LIVE_AUTH_FILE, {"authorized": True, "account_id": str(keys["account_id"]),
                               "confirmed_at": datetime.now(timezone.utc).isoformat()})
        BOT_STATE["account_mode"] = "REAL"
        BOT_STATE["live_authorized"] = True
        apply_account_risk_profile("REAL")
        return {"ok": True, "account_mode": "REAL", "live_authorized": True}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(502, "Could not verify REAL account: " + _safe_err(exc))

@app.post("/api/live/disable")
def disable_live(u: str = Depends(current_user)):
    if BOT_STATE.get("running"):
        ENGINE.stop()
    _save(LIVE_AUTH_FILE, {})
    BOT_STATE["live_authorized"] = False
    return {"ok": True, "live_authorized": False}

@app.get("/api/whitelist")
async def wl_get(u: str = Depends(current_user)): return {"whitelist": load_whitelist()}
class WLReq(BaseModel): symbol: str
@app.post("/api/whitelist")
async def wl_add(r: WLReq, u: str = Depends(current_user)):
    w = load_whitelist(); s = r.symbol.upper().strip()
    if not s or len(s) < 3 or not _sym_ok(s): raise HTTPException(400, "Invalid symbol")
    c = get_client()
    if not cache_instrument_conditions(c, s):
        raise HTTPException(400, f"{s}: Exness conditions do not permit safe trading on this account")
    if not contract_spec(s): raise HTTPException(400, f"{s}: no verified contract size/quote currency")
    if s not in w: w.append(s); save_whitelist(w)
    return {"ok": True, "whitelist": w}
@app.delete("/api/whitelist/{sym}")
async def wl_del(sym: str, u: str = Depends(current_user)):
    w = load_whitelist(); s = sym.upper().strip()
    if s in w: w.remove(s); save_whitelist(w)
    return {"ok": True, "whitelist": w}

@app.get("/api/equity")
async def eq_get(u: str = Depends(current_user)): return {"curve": load_equity()}

class BTReq(BaseModel):
    strategy: str = "scalp"
    symbol: Optional[str] = None
    commission: float = 0.0002  # round-trip commission fraction of price
    slippage_fraction: float = 0.0  # additional round-trip slippage assumption
    compare_strategies: bool = True
@app.post("/api/backtest")
def backtest(r: BTReq, u: str = Depends(current_user)):
    if r.strategy not in ("scalp", "scalp_money", "swing", "day"): raise HTTPException(400, "strategy must be scalp, scalp_money, swing or day")
    sym = (r.symbol or BOT_STATE["scan_symbol"]).strip()
    if not _sym_ok(sym): raise HTTPException(400, "bad symbol")
    if r.strategy == "scalp_money" and load_scalp_money_stage() == "C":
        raise HTTPException(400, "Scalp Money Stage C uses M1 entries; select Stage A or B for the current M5-based backtester. M1 historical replay is not yet supported.")
    timeframe = BT_TIMEFRAME_BY_STRATEGY[r.strategy]
    try:
        client = get_client()
        if not cache_instrument_conditions(client, sym):
            raise RuntimeError(f"{sym}: Exness conditions do not permit verified contract sizing")
        # Ask for a few extra bars because the broker may include a forming candle
        # which get_candles removes when closed_only=True.
        raw = client.get_candles(sym, timeframe, BT_BARS + 4, closed_only=True)
    except Exception as e:
        raise HTTPException(400, f"Backtest needs Exness {timeframe} history for {sym}: {_safe_err(e)}")
    candles = []
    for item in raw:
        try:
            candle = {key: float(item[key]) for key in ("open", "high", "low", "close")}
        except (KeyError, TypeError, ValueError):
            continue
        if not all(math.isfinite(value) and value > 0 for value in candle.values()):
            continue
        if candle["high"] < max(candle["open"], candle["close"], candle["low"]) or candle["low"] > min(candle["open"], candle["close"], candle["high"]):
            continue
        candles.append(candle)
    # Exness may expose less history for some instruments/timeframes.
    # Keep enough bars for indicator warm-up and multiple H4 signal windows,
    # but do not reject a useful 500-700 bar sample just because 800 was requested.
    minimum_bars = 600 if timeframe == "M5" else 400
    if len(candles) < minimum_bars:
        raise HTTPException(400, f"Exness returned only {len(candles)} valid closed {timeframe} candles for {sym}; at least {minimum_bars} are needed for a meaningful replay (requested {BT_BARS}).")
    candles = candles[-BT_BARS:]
    if not math.isfinite(float(r.commission)) or float(r.commission) < 0 or float(r.commission) > 0.01:
        raise HTTPException(400, "Backtest commission fraction must be between 0 and 0.01.")
    if not math.isfinite(float(r.slippage_fraction)) or float(r.slippage_fraction) < 0 or float(r.slippage_fraction) > 0.01:
        raise HTTPException(400, "Backtest slippage fraction must be between 0 and 0.01.")
    try:
        quote = client.get_tick(sym)
        bid, ask = float(quote.get("bid", 0)), float(quote.get("ask", 0))
        mid = (bid + ask) / 2.0
        if not all(math.isfinite(x) and x > 0 for x in (bid, ask, mid)) or ask <= bid:
            raise ValueError("invalid bid/ask quote")
        spread_fraction = (ask - bid) / mid
    except Exception as cost_error:
        raise HTTPException(400, "Cannot obtain a valid current spread proxy for this backtest: " + _safe_err(cost_error))
    total_cost_fraction = float(r.commission) + spread_fraction + float(r.slippage_fraction)
    split = int(len(candles) * 0.70)
    in_sample = run_backtest(candles[:split], r.strategy, sym, total_cost_fraction)
    out_sample = run_backtest(candles, r.strategy, sym, total_cost_fraction, score_from=split)
    combined = run_backtest(candles, r.strategy, sym, total_cost_fraction)
    # Three chronological, non-overlapping OOS windows with expanding history.
    wf_edges = [int(len(candles) * 0.50), int(len(candles) * 0.65),
                int(len(candles) * 0.80), len(candles)]
    walk_forward = []
    for fold, (start, end) in enumerate(zip(wf_edges[:-1], wf_edges[1:]), 1):
        fold_results = run_backtest(candles, r.strategy, sym, total_cost_fraction,
                                    score_from=start, score_until=end)
        walk_forward.append({"fold": fold, "train_bars": start,
                             "test_bars": end-start,
                             "stats": bt_stats(fold_results, 0.005 if r.strategy in ("scalp", "scalp_money") else 0.01)})
    strategy_comparison = []
    if r.compare_strategies:
        for compare_mode in ("scalp", "scalp_money", "day", "swing"):
            if compare_mode == "scalp_money" and load_scalp_money_stage() == "C":
                strategy_comparison.append({"strategy": compare_mode, "available": False,
                                            "reason": "Stage C uses M1 entries; M1 replay is not supported yet."})
                continue
            if compare_mode == r.strategy:
                compare_candles = candles
            else:
                compare_tf = BT_TIMEFRAME_BY_STRATEGY[compare_mode]
                try:
                    comp_raw = client.get_candles(sym, compare_tf, BT_BARS + 4, closed_only=True)
                    compare_candles = []
                    for item in comp_raw:
                        try: bar = {key: float(item[key]) for key in ("open", "high", "low", "close")}
                        except (KeyError, TypeError, ValueError): continue
                        if not all(math.isfinite(value) and value > 0 for value in bar.values()): continue
                        if bar["high"] < max(bar["open"], bar["close"], bar["low"]) or bar["low"] > min(bar["open"], bar["close"], bar["high"]): continue
                        compare_candles.append(bar)
                    compare_candles = compare_candles[-BT_BARS:]
                    compare_minimum = 600 if compare_tf == "M5" else 400
                    if len(compare_candles) < compare_minimum:
                        raise RuntimeError(f"only {len(compare_candles)} valid {compare_tf} candles")
                except Exception as compare_error:
                    strategy_comparison.append({"strategy": compare_mode, "available": False,
                                                "reason": _safe_err(compare_error)})
                    continue
            comp_split = int(len(compare_candles) * 0.70)
            comp_oos = run_backtest(compare_candles, compare_mode, sym, total_cost_fraction, score_from=comp_split)
            strategy_comparison.append({"strategy": compare_mode, "available": True,
                                        "timeframe": BT_TIMEFRAME_BY_STRATEGY[compare_mode],
                                        "bars": len(compare_candles),
                                        "out_of_sample_stats": bt_stats(comp_oos, 0.005 if compare_mode in ("scalp", "scalp_money") else 0.01)})
    note = (
        "Scalping uses the live M5 EMA/RSI/ADX/DI signal and M15 trend context; replayed on closed M5 candles."
        if r.strategy == "scalp" else
        "Scalp Money replays its selected Stage A/B M5 setup engine with M15 context; Stage C M1 is not supported by this backtester."
        if r.strategy == "scalp_money" else
        "Day signals are evaluated at each completed H1 boundary using H1 candles aggregated from the M15 replay."
        if r.strategy == "day" else
        "Swing signals are evaluated at each completed H4 boundary; H4 breakout and H1 trend candles are aggregated from the M15 replay."
    )
    return {
        "ok": True, "symbol": sym, "timeframe": timeframe,
        "bars": len(candles), "required_bars": minimum_bars, "requested_bars": BT_BARS,
        "strategy_note": note,
        "split": {"in_sample_bars": split, "out_of_sample_bars": len(candles)-split,
                  "method": "chronological 70/30; indicators warm up on prior bars; boundary positions discarded"},
        "cost_assumption": {"commission_fraction": r.commission,
                            "current_spread_fraction": spread_fraction,
                            "slippage_fraction": r.slippage_fraction,
                            "total_round_trip_cost_fraction": total_cost_fraction,
                            "note": "Current quoted spread is used as a proxy for historical spread; commission and slippage are user assumptions, not historical tick-level costs."},
        "walk_forward": {"method": "expanding-history, three chronological non-overlapping test windows; fixed strategy parameters",
                         "folds": walk_forward},
        "strategy_comparison": strategy_comparison,
        "stats": bt_stats(combined, 0.005 if r.strategy == "scalp" else 0.01),
        "in_sample_stats": bt_stats(in_sample, 0.005 if r.strategy == "scalp" else 0.01),
        "out_of_sample_stats": bt_stats(out_sample, 0.005 if r.strategy == "scalp" else 0.01),
    }

_debug_cache = {"at": 0.0, "data": None}
_debug_cache_lock = threading.Lock()

@app.get("/api/debug")
def debug(u: str = Depends(current_user)):
    with _debug_cache_lock:
        if _debug_cache["data"] is not None and time.time() - _debug_cache["at"] < 30:
            return _debug_cache["data"]
    try:
        c = get_client()
        acct = c.get_account()
        inst = c.get_instruments()
        snapshot = c.get_trading_snapshot()
        state = snapshot.get("account_state", {})
        if not isinstance(acct, dict):
            raise RuntimeError("Exness account response is not an object")
        if not isinstance(inst, list):
            raise RuntimeError("Exness instruments response is not a list")
        equity = float(state.get("equity", 0))
        balance = float(state.get("balance", 0))
        margin = float(state.get("used_margin", 0))
        if not math.isfinite(equity) or equity <= 0:
            raise RuntimeError("Exness snapshot returned non-positive or invalid equity")
        first = inst[0] if inst else None
        first_symbol = first.get("symbol") if isinstance(first, dict) else None
        verified_mode = "DEMO" if acct.get("is_demo") is True else "REAL" if acct.get("is_demo") is False else "UNKNOWN"
        BOT_STATE["account_mode"] = verified_mode
        if verified_mode == "REAL":
            BOT_STATE["max_trades"] = max(1, min(int(BOT_STATE.get("max_trades", 1)), 5))
        settings = acct.get("settings") if isinstance(acct.get("settings"), dict) else {}
        currency = (acct.get("currency") or acct.get("account_currency") or
                    state.get("currency") or state.get("account_currency") or
                    settings.get("currency") or settings.get("account_currency"))
        if not currency:
            raise RuntimeError("Exness account currency is missing")
        apply_account_profile_to_client(c, {
            "currency": currency,
            "account_type": acct.get("account_type") or acct.get("type")
        })
        fx_to_usd = account_currency_to_usd(c, currency)
        equity_usd, balance_usd, margin_usd = equity * fx_to_usd, balance * fx_to_usd, margin * fx_to_usd
        BOT_STATE["equity"] = equity_usd
        BOT_STATE["balance"] = balance_usd
        BOT_STATE["used_margin"] = margin_usd
        BOT_STATE["account_currency"] = str(currency).upper()
        BOT_STATE["account_currency_to_usd"] = fx_to_usd
        BOT_STATE["equity_native"] = equity
        _eq_ts[0] = time.time()
        result = {"connected": True, "equity": equity_usd, "balance": balance_usd,
                "equity_native": equity, "currency": str(currency).upper(), "account_currency_to_usd": fx_to_usd,
                "account_type": acct.get("account_type"), "is_demo": acct.get("is_demo"),
                "account_mode": verified_mode,
                "position_recovery": dict(POSITION_RECOVERY),
                "real_trading_authorized": bool(live_authorization_valid()),
                "trade_mode": (acct.get("settings") or {}).get("trade_mode") if isinstance(acct.get("settings"), dict) else None,
                "account_status": (acct.get("settings") or {}).get("account_status") if isinstance(acct.get("settings"), dict) else None,
                "instruments_count": len(inst),
                "first_symbol": first_symbol, "equity_source": "trading_snapshot.account_state"}
        with _debug_cache_lock:
            _debug_cache.update(at=time.time(), data=result)
        return result
    except Exception as e:
        BOT_STATE["connection_error"] = _safe_err(e)
        return {"connected": False, "error": BOT_STATE["connection_error"]}


def _sym_ok(symbol):
    """Instrument symbols are short and use only letters, digits and . _ - (defined here; the
    previous release called this helper without defining it, which broke several routes)."""
    return isinstance(symbol, str) and re.fullmatch(r"[A-Za-z0-9._-]{1,20}", symbol) is not None

def _verify_configured_password(supplied, expected):
    """Constant-time comparison. An unset expected password never matches (fail closed)."""
    if not isinstance(supplied, str) or not isinstance(expected, str) or not expected:
        return False
    return hmac.compare_digest(hashlib.sha256(supplied.encode("utf-8")).digest(),
                               hashlib.sha256(expected.encode("utf-8")).digest())

def _initialize_private_owner():
    """Startup validation (the previous release called this without defining it, which crashed
    the app at boot). Checks configuration and logs warnings; never prints secret values."""
    problems = []
    if not app_database.credential_encryption_ready():
        problems.append("KEYS_PASSPHRASE is missing or shorter than 20 characters: broker credentials cannot be saved or read")
    if not os.getenv("SESSION_SECRET"):
        problems.append("SESSION_SECRET is not set; a generated secret kept in ./secure/ is being used")
    if not GMAIL_USER or not GMAIL_APP_PASSWORD:
        problems.append("GMAIL_USER / GMAIL_APP_PASSWORD are not set: nobody can register, verify their email or reset a password")
    if not PUBLIC_BASE_URL:
        problems.append("PUBLIC_BASE_URL is not set: emails will contain the 6-digit code only (no one-click link)")
    if not os.getenv("SQLITE_DB_PATH"):
        problems.append("SQLITE_DB_PATH is not set: the database lives next to bot.py and is lost if the host wipes that folder on redeploy")
    if os.getenv("SESSION_COOKIE_SECURE", "true").lower() != "true":
        problems.append("SESSION_COOKIE_SECURE is disabled: use this only for local http testing")
    for item in problems:
        print("[startup] WARNING: " + item)
    if _live_execution_permitted():
        print("[startup] NOTICE: REAL trading is available; each user must authorize their own REAL account")
    else:
        print("[startup] NOTICE: REAL trading is disabled (server setting or owner switch)")
    if _execution_disabled():
        print("[startup] NOTICE: EXNESSBOT_DISABLE_EXECUTION is set; no engine can place orders")
    return problems


def _stop_global_engine():
    try:
        if BOT_STATE.get("running"):
            BOT_STATE["running"] = False
            ENGINE.stop()
    except Exception as exc:
        print(f"[shutdown] engine stop warning: {type(exc).__name__}")
    try:
        manager = globals().get("_MULTI_RUNTIMES")
        if manager:
            errors = manager.stop_all()
            if errors:
                print(f"[shutdown] {len(errors)} isolated account engine(s) reported stop errors")
    except Exception as exc:
        print(f"[shutdown] isolated engine stop warning: {type(exc).__name__}")


@asynccontextmanager
async def _app_lifespan(_app):
    _initialize_private_owner()
    # Fail closed: an unavailable database or a failed migration refuses to start the app.
    # This creates/upgrades the tables (after a verified backup) before accepting traffic.
    db_status = app_database.initialize_schema()
    if not db_status.get("ok"):
        raise RuntimeError("Database initialization failed; refusing unsafe startup.")
    print(f"[database] schema v{db_status.get('schema_version')} ready ({db_status.get('tables', 0)} tables, {db_status.get('users', 0)} users) file={db_status.get('database')}"
          + (f"; pre-migration backup {db_status['backup']}" if db_status.get("backup") else ""))
    try:
        yield
    finally:
        _stop_global_engine()


app.router.lifespan_context = _app_lifespan


@app.get("/manifest.webmanifest")
async def pwa_manifest():
    manifest = {"id": "/", "name": "ExnessBot", "short_name": "ExnessBot", "description": "Installable ExnessBot account and DEMO trading dashboard", "start_url": "/", "scope": "/", "display": "standalone", "background_color": "#0D0D0D", "theme_color": "#0D0D0D", "orientation": "portrait", "icons": [{"src": "/app-icon.svg", "sizes": "any", "type": "image/svg+xml", "purpose": "any maskable"}]}
    return Response(content=json.dumps(manifest), media_type="application/manifest+json")

@app.get("/app-icon.svg")
async def pwa_icon():
    svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><rect width="512" height="512" rx="104" fill="#0D0D0D"/><path d="M92 365 206 112h100l114 253H315l-20-49h-78l-20 49Z" fill="#00D4AA"/><path d="M235 260h42l-21-53Z" fill="#0D0D0D"/><path d="M130 398h252" stroke="#fff" stroke-width="18" stroke-linecap="round"/></svg>'
    return Response(content=svg, media_type="image/svg+xml")

@app.get("/sw.js")
async def pwa_service_worker():
    worker = "const CACHE = 'exnessbot-shell-v1';\nself.addEventListener('install', event => { event.waitUntil(caches.open(CACHE).then(cache => cache.add('/')).then(() => self.skipWaiting())); });\nself.addEventListener('activate', event => { event.waitUntil(self.clients.claim()); });\nself.addEventListener('fetch', event => { const request = event.request; if (request.method !== 'GET' || new URL(request.url).origin !== self.location.origin) return; if (new URL(request.url).pathname.startsWith('/api/')) return; if (request.mode === 'navigate') event.respondWith(fetch(request).catch(() => caches.match('/'))); });"
    return Response(content=worker, media_type="application/javascript", headers={"Cache-Control":"no-cache"})

@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    """Owner dashboard. Sessions are checked on the server before any HTML is sent."""
    user, _ = _resolve_session(request)
    if not user:
        return RedirectResponse("/login?next=/", status_code=302)
    if user.get("role") != "owner":
        return RedirectResponse("/app", status_code=302)
    return HTMLResponse(INDEX_HTML.replace("__COPYRIGHT_URL__", COPYRIGHT_URL), headers={"Cache-Control": "no-store, no-cache, must-revalidate", "Pragma": "no-cache"})

# ---------- EXNESSBOT READ-ONLY BRIDGE TEST PAGE ----------
@app.get("/bridge-test", response_class=HTMLResponse)
async def exnessbot_bridge_test_page():
    # The token is entered by the owner in the browser and kept only in page memory.
    # It is never embedded in the HTML, stored, logged, or sent in a URL.
    page = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>ExnessBot Bridge Test</title>
<style>
body{font-family:system-ui,sans-serif;max-width:720px;margin:32px auto;padding:0 16px;background:#101522;color:#edf2ff}
input,button{font:inherit;padding:12px;border-radius:8px;border:1px solid #526078}
input{box-sizing:border-box;width:100%;background:#182235;color:white;margin:8px 0 12px}
button{background:#315fe8;color:white;cursor:pointer;margin:4px 4px 4px 0}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#182235;padding:14px;border-radius:8px;min-height:100px}
.small{color:#aebbd2;font-size:.92rem}
</style>
</head>
<body>
<h1>ExnessBot monitoring test</h1>
<p class="small">Read-only DEMO diagnostics. Your token is sent only in the request header and is not saved by this page.</p>
<label for="token">Bridge token</label>
<input id="token" type="password" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="Paste your bridge token here">
<div>
<button data-path="/api/exnessbot/health">Test health</button>
<button data-path="/api/exnessbot/diagnostics?limit=30">Test diagnostics</button>
<button data-path="/api/exnessbot/overview">Test overview</button>
<button id="clear" type="button">Clear</button>
</div>
<p id="status" class="small" aria-live="polite">Ready.</p>
<pre id="output">Results will appear here.</pre>
<script>
const tokenInput=document.getElementById("token");
const output=document.getElementById("output");
const status=document.getElementById("status");
document.querySelectorAll("button[data-path]").forEach(button=>{
  button.addEventListener("click",async()=>{
    const token=tokenInput.value.trim();
    if(token.length<32){status.textContent="Enter the bridge token (at least 32 characters).";return;}
    status.textContent="Requesting "+button.dataset.path+" ...";
    output.textContent="";
    try{
      const response=await fetch(button.dataset.path,{
        method:"GET",
        headers:{"X-EXNESSBOT-READONLY-TOKEN":token,"Accept":"application/json"},
        credentials:"omit",
        cache:"no-store"
      });
      const body=await response.text();
      let formatted=body;
      try{formatted=JSON.stringify(JSON.parse(body),null,2);}catch(_){}
      output.textContent="HTTP "+response.status+" | "+formatted;
      status.textContent=response.ok?"Request succeeded.":"Request returned HTTP "+response.status+".";
    }catch(error){
      output.textContent="Request failed: "+String(error);
      status.textContent="Could not reach the monitoring endpoint.";
    }
  });
});
document.getElementById("clear").addEventListener("click",()=>{
  tokenInput.value="";
  output.textContent="Results cleared.";
  status.textContent="Token cleared from the input.";
});
</script>
</body>
</html>"""
    return HTMLResponse(
        page,
        headers={
            "Cache-Control": "no-store, no-cache, must-revalidate",
            "Pragma": "no-cache",
            "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff",
        },
    )

# ---------- EXNESSBOT READ-ONLY MONITORING BRIDGE ----------
# These endpoints are read-only, token-protected, and DEMO-only.
# They never start/stop strategies, change settings, or place orders.

@app.get("/api/exnessbot/health")
def exnessbot_readonly_health(request: Request):
    _bridge_authorize(request)
    error_present = bool(BOT_STATE.get("connection_error"))
    snapshot_recent = bool(_eq_ts[0] and time.time() - _eq_ts[0] <= 180)
    with _DIAG_LOCK:
        event_count = len(_DIAG_EVENTS)
    return {
        "service": "ExnessBot",
        "bridge": "read-only",
        "health": "degraded" if error_present else "ok",
        "account_mode": "DEMO",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "running": bool(BOT_STATE.get("running")),
        "broker_connection_status": "error_reported" if error_present else ("recently_verified" if snapshot_recent else "unknown"),
        "recent_diagnostic_events": event_count,
    }

@app.get("/api/exnessbot/diagnostics")
def exnessbot_readonly_diagnostics(request: Request, limit: int = 30):
    _bridge_authorize(request)
    limit = max(1, min(int(limit), 50))
    with _DIAG_LOCK:
        events = list(_DIAG_EVENTS)[-limit:]
    return {
        "service": "ExnessBot",
        "bridge": "read-only",
        "account_mode": "DEMO",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "running": bool(BOT_STATE.get("running")),
        "broker_connection_status": (
            "error_reported" if BOT_STATE.get("connection_error")
            else ("recently_verified" if _eq_ts[0] and time.time() - _eq_ts[0] <= 180 else "unknown")
        ),
        "connection_error": _redact_diagnostic_text(BOT_STATE.get("connection_error", "")),
        "recent_events": events,
        "limitations": [
            "Events are held in memory and are cleared when the process restarts.",
            "Startup failures before the API server starts must still be read from the CoalByte console.",
            "No stack traces, credentials, request headers, or cookies are exposed.",
        ],
    }

@app.get("/api/exnessbot/overview")
def exnessbot_readonly_overview(request: Request):
    _bridge_authorize(request)
    # Reuse the existing status calculation internally after the bridge token check.
    snapshot = status(u="EXNESSBOT-READONLY")
    safe_position_fields = (
        "symbol", "side", "volume", "lots", "entry_price", "current_price",
        "stop_loss", "take_profit", "sl", "tp", "profit", "pnl", "risk",
        "strategy", "ticket", "opened_at"
    )
    positions = []
    for position in snapshot.get("positions", []):
        if isinstance(position, dict):
            positions.append({k: position[k] for k in safe_position_fields if k in position})
    return {
        "service": "ExnessBot",
        "bridge": "read-only",
        "account_mode": "DEMO",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "running": bool(snapshot.get("running")),
        "enabled_strategies": snapshot.get("enabled_strategies", {}),
        "strategy_running": snapshot.get("strategy_running", {}),
        "positions": positions,
        "equity": snapshot.get("equity"),
        "balance": snapshot.get("balance"),
        "today_pnl": snapshot.get("today_pnl"),
        "stats": snapshot.get("stats", {}),
        "halt_reason": snapshot.get("halt_reason"),
    }



# ---------- MULTI-USER ACCOUNT API ----------
# ---------- PER-ACCOUNT TRADING ENGINE (multi-user) ----------
# One AccountEngine per (user, account). Each owns its broker client, state, lock, thread and
# database scope. Nothing here reads or writes the legacy process-global BOT_STATE or JSON files.

def _execution_disabled():
    return os.getenv("EXNESSBOT_DISABLE_EXECUTION", "").strip().lower() in ("1", "true", "yes")

def _real_allowed_by_environment():
    """REAL trading is ON by default (users authorize their own accounts). The operator can switch it off with
    EXNESSBOT_DISABLE_REAL_TRADING=1 (or EXNESSBOT_ALLOW_REAL_TRADING=false)."""
    if os.getenv("EXNESSBOT_DISABLE_REAL_TRADING", "").strip().lower() in ("1", "true", "yes", "on"):
        return False
    return os.getenv("EXNESSBOT_ALLOW_REAL_TRADING", "").strip().lower() not in ("0", "false", "no", "off", "disabled")

def _live_execution_permitted():
    """Whether REAL accounts may be authorized and traded: environment allows it AND the owner's platform switch
    is on. It never authorizes any account; each user still authorizes their own, and every order re-verifies."""
    if not _real_allowed_by_environment():
        return False
    try:
        return app_database.get_platform_control("real_trading_enabled", True) is True
    except Exception:
        return False                                       # fail closed if the setting cannot be read

def demo_execution_ready():
    return not _execution_disabled()

class EngineStartRefused(RuntimeError):
    """A safety check refused to start (or continue) the engine."""
    def __init__(self, message, *, transient=False):
        super().__init__(message)
        self.transient = bool(transient)

@dataclass
class BrokerVerification:
    ok: bool
    reason: str = ""
    mode: Optional[str] = None            # 'demo' | 'live' as stated BY THE BROKER
    account: dict = field(default_factory=dict)
    transient: bool = False

def verify_broker_account(client, saved_meta, *, for_execution=True, fresh=True):
    """Verify the broker-reported account mode and status.

    Execution checks remain fresh by default. Read-only dashboard checks may use the
    short-lived account-details cache to avoid repeatedly hitting Exness during polling."""
    if not saved_meta or saved_meta.get("account_mode") not in ("demo", "live"):
        return BrokerVerification(False, "Account is not saved or has an invalid mode")
    try:
        try:
            account = client.get_account(fresh=fresh)
        except TypeError:
            account = client.get_account()
    except BrokerTransientError as exc:
        return BrokerVerification(False, "Broker account temporarily unavailable: " + _redact_diagnostic_text(exc),
                                  transient=True)
    except Exception as exc:
        return BrokerVerification(False, "Broker account could not be verified: " + _redact_diagnostic_text(exc))
    if not isinstance(account, dict) or not isinstance(account.get("is_demo"), bool):
        return BrokerVerification(False, "Broker did not state whether this is a DEMO or REAL account")
    mode = "demo" if account["is_demo"] else "live"
    if mode != saved_meta["account_mode"]:
        return BrokerVerification(False, f"Broker reports a {mode.upper()} account but this account is saved as "
                                  f"{saved_meta['account_mode'].upper()}", mode, account)
    settings = account.get("settings") if isinstance(account.get("settings"), dict) else {}
    if settings.get("trade_mode") != "enabled" or settings.get("account_status") != "active":
        return BrokerVerification(False, "Broker account is not active and trading-enabled", mode, account)
    if for_execution:
        if _execution_disabled():
            return BrokerVerification(False, "Order execution is disabled by EXNESSBOT_DISABLE_EXECUTION", mode, account)
        if mode == "live":
            if not _live_execution_permitted():
                return BrokerVerification(False, "REAL trading is currently disabled on this platform (owner or server setting)", mode, account)
            if not (saved_meta.get("live_trading_enabled") and saved_meta.get("live_confirmed_at")):
                return BrokerVerification(False, "REAL account has not been explicitly authorized", mode, account)
    return BrokerVerification(True, "", mode, account)


def _with_retry(fn, *, attempts=3, base_delay=0.5, sleep=time.sleep, stop=None):
    """Retry a READ-ONLY broker call on transient failures with exponential backoff.
    Orders are never retried through this helper."""
    last = None
    for attempt in range(max(1, attempts)):
        if stop is not None and stop.is_set():
            break
        try:
            return fn()
        except BrokerTransientError as exc:
            last = exc
            if attempt + 1 < attempts:
                sleep(base_delay * (2 ** attempt))
    raise last if last is not None else BrokerTransientError("operation cancelled")


STRATEGY_TIMEFRAME_SECONDS = {"scalp": 300, "scalp_money": 300, "day": 3600, "swing": 14400, "cash": 900}
ACCOUNT_SETTING_DEFAULTS = {
    "mode": "scalp", "risk_per_trade": 0.005, "max_positions": 1, "daily_loss_limit_pct": 5.0,
    "symbol_cooldown_seconds": 180, "currency_exposure_cap_pct": 2.0,
    "max_spread_atr_pct": 20.0, "max_atr_ratio_pct": 250.0, "max_slippage_atr_pct": 10.0,
    "stop_loss_atr": 2.0, "take_profit_atr": 3.0, "learning_direction_override": True,
    "adaptive_learning": True, "structure_confirmation": False, "whitelist": ["EURUSD", "GBPUSD", "XAUUSD"],
    # Per-strategy open-position caps (1–10 each). Account hard ceiling remains HARD_MAX_OPEN_POSITIONS.
    "strategy_max_positions": {"scalp": 2, "day": 2, "swing": 2, "scalp_money": 2, "cash": 5},
    "strategy_profiles": {},
}

def _clamp_strategy_max_positions(raw):
    """Normalize per-strategy position caps. Each strategy is independent (1–HARD_MAX)."""
    defaults = dict(ACCOUNT_SETTING_DEFAULTS["strategy_max_positions"])
    src = raw if isinstance(raw, dict) else {}
    out = {}
    for name in ("scalp", "day", "swing", "scalp_money", "cash"):
        try:
            n = int(src.get(name, defaults.get(name, 2)))
        except (TypeError, ValueError, OverflowError):
            n = defaults.get(name, 2)
        out[name] = n if 1 <= n <= 10 else defaults.get(name, 2)
    return out

def strategy_max_positions_for(settings, strategy):
    """Return the open-position cap for one strategy from account settings."""
    caps = settings.get("strategy_max_positions") if isinstance(settings, dict) else None
    if not isinstance(caps, dict):
        caps = ACCOUNT_SETTING_DEFAULTS["strategy_max_positions"]
    key = str(strategy or "scalp").lower()
    try:
        n = int(caps.get(key, settings.get("max_positions", 1) if isinstance(settings, dict) else 1))
    except (TypeError, ValueError, OverflowError):
        n = 1
    return max(1, min(n, HARD_MAX_OPEN_POSITIONS))

def normalize_account_settings(raw):
    """Merge saved settings over defaults and clamp every value inside the mandatory limits.
    Values that are invalid or exceed a limit are replaced by the safe default, never accepted."""
    merged = dict(ACCOUNT_SETTING_DEFAULTS)
    if isinstance(raw, dict):
        merged.update({k: v for k, v in raw.items() if k in ACCOUNT_SETTING_DEFAULTS or k.startswith("scalp_money")})
        if "strategy_max_positions" in raw:
            merged["strategy_max_positions"] = raw["strategy_max_positions"]
    # Apply only the selected strategy's saved profile; profiles remain isolated by strategy.
    mode_key = str(merged.get("mode", "scalp")).lower()
    profiles = raw.get("strategy_profiles", {}) if isinstance(raw, dict) else {}
    active_profile = profiles.get(mode_key, {}) if isinstance(profiles, dict) else {}
    if isinstance(active_profile, dict):
        for key in ("risk_per_trade", "max_positions", "symbol_cooldown_seconds",
                    "max_spread_atr_pct", "max_atr_ratio_pct",
                    "max_slippage_atr_pct", "stop_loss_atr", "take_profit_atr",
                    "adaptive_learning", "learning_direction_override", "structure_confirmation", "daily_loss_limit_pct"):
            if key in active_profile:
                merged[key] = active_profile[key]
        if "max_positions" in active_profile:
            strategy_caps = dict(merged.get("strategy_max_positions") or ACCOUNT_SETTING_DEFAULTS["strategy_max_positions"])
            strategy_caps[mode_key] = active_profile["max_positions"]
            merged["strategy_max_positions"] = strategy_caps
    out = dict(merged)
    risk = _fin(merged["risk_per_trade"])
    out["risk_per_trade"] = risk if risk and 0 < risk <= HARD_MAX_RISK_PER_TRADE else ACCOUNT_SETTING_DEFAULTS["risk_per_trade"]
    try:
        count = int(merged["max_positions"])
    except (TypeError, ValueError, OverflowError):
        count = 1
    out["max_positions"] = count if 1 <= count <= 10 else 1
    out["strategy_max_positions"] = _clamp_strategy_max_positions(merged.get("strategy_max_positions"))
    # Keep legacy max_positions aligned with the active mode's per-strategy cap for older callers.
    mode_key = str(merged.get("mode", "scalp")).lower()
    if mode_key in out["strategy_max_positions"]:
        out["max_positions"] = out["strategy_max_positions"][mode_key]
    daily_cap = _fin(merged.get("daily_loss_limit_pct"), 5.0)
    out["daily_loss_limit_pct"] = min(20.0, max(0.1, daily_cap if daily_cap is not None else 5.0))
    if str(merged["mode"]).lower() not in STRATEGY_TIMEFRAME_SECONDS:
        out["mode"] = "scalp"
    out["mode"] = str(out["mode"]).lower()
    # Adaptive learning is ON by default for every strategy unless explicitly disabled.
    out["learning_direction_override"] = merged.get("learning_direction_override") is not False
    out["adaptive_learning"] = merged.get("adaptive_learning") is not False
    out["structure_confirmation"] = merged.get("structure_confirmation") is True
    return out


def account_settings_for_strategy(raw, strategy):
    """Resolve one strategy's saved profile, leaving its siblings independent."""
    name = str(strategy or "scalp").lower()
    base = normalize_account_settings(raw)
    profiles = raw.get("strategy_profiles", {}) if isinstance(raw, dict) else {}
    profile = profiles.get(name, {}) if isinstance(profiles, dict) else {}
    if isinstance(profile, dict):
        base.update(profile)
    caps = base.get("strategy_max_positions") or ACCOUNT_SETTING_DEFAULTS["strategy_max_positions"]
    caps = dict(caps) if isinstance(caps, dict) else dict(ACCOUNT_SETTING_DEFAULTS["strategy_max_positions"])
    try:
        slots = int(profile.get("max_positions", caps.get(name, base.get("max_positions", 1))))
    except (TypeError, ValueError, OverflowError):
        slots = 1
    base["max_positions"] = max(1, min(10, slots))
    caps[name] = base["max_positions"]
    base["strategy_max_positions"] = caps
    try:
        risk = float(profile.get("risk_per_trade", base.get("risk_per_trade", 0.005)))
    except (TypeError, ValueError, OverflowError):
        risk = 0.005
    if not math.isfinite(risk) or risk <= 0:
        risk = 0.005
    base["risk_per_trade"] = min(HARD_MAX_RISK_PER_TRADE, max(0.001, risk))
    daily_cap = _fin(profile.get("daily_loss_limit_pct", base.get("daily_loss_limit_pct", 5.0)), 5.0)
    base["daily_loss_limit_pct"] = min(20.0, max(0.1, daily_cap if daily_cap is not None else 5.0))
    base["mode"] = name
    return base


class AccountEngine:
    """Independent trading engine for exactly one user account.

    Cycle order (every step fails closed): emergency flag -> fresh broker verification ->
    equity and daily-loss tracking -> reconciliation with the broker -> position management ->
    entry scan -> mandatory risk approval -> idempotent order submission -> verified persistence."""

    CYCLE_SECONDS = 30
    PENDING_CLOSE_TIMEOUT = 1800
    INTENT_EXPIRY_SECONDS = 180

    def __init__(self, user_id, client, state, lock, account_label="primary", *, db=None,
                 clock=time.time, sleep=time.sleep):
        self.user_id = int(user_id)
        self.account_label = str(account_label or "primary").strip()
        self.client = client
        self.state = state
        self.lock = lock
        self.db = db or app_database
        self._clock, self._sleep = clock, sleep
        self._stop = threading.Event()
        self._thread = None
        self._cycle_lock = threading.Lock()
        self._order_lock = threading.Lock()       # serializes the final risk check + broker submission
        # All five strategy workers share one verified instrument universe per cycle.
        # This avoids four concurrent Exness instrument-list/conditions sweeps.
        self._discovery_lock = threading.Lock()
        self._cycle_symbols = None
        self._cycle_discovery_error = None
        # Instrument conditions are checked in bounded batches across cycles.
        # This prevents a 100+ symbol account from holding the entire engine
        # cycle for several minutes while respecting Exness GET pacing.
        self._discovery_instruments = None
        self._discovery_index = 0
        self._discovery_eligible = []
        self._discovery_complete = False
        self._discovery_refreshed_at = 0.0
        self._discovery_total = 0
        self._discovery_checked = 0
        self._scan_symbol = None; self._scan_day = None; self._scan_offset = 0
        self._scalp_scan_offset = 0
        self._cash_scan_offset = 0
        self._entries_blocked = ""                 # reason entries are blocked this cycle ('' = open)
        self._gate_state = {}                      # last learning-gate verdict per strategy (log on change)
        self.learning = LearningScope(self.user_id, self.account_label)
        cash_meta = self.db.get_broker_account_meta(self.user_id, self.account_label) or {}
        self.cash_learning = LearningScope(self.user_id, self.account_label, strategy="cash",
                                           environment=cash_meta.get("account_mode", "unknown"))
        self.state.setdefault("positions", []); self.state.setdefault("running", False)
        self.state.setdefault("cycles", 0)
        self.state.setdefault("strategy_running", {name: False for name in STRATEGY_TIMEFRAME_SECONDS})
        self.state.setdefault("strategy_status", {name: {"running": False, "last_scan_at": None, "last_error": ""} for name in STRATEGY_TIMEFRAME_SECONDS})

    # ---------------- lifecycle ----------------
    def start(self, strategy=None):
        """Start the account supervisor and enable one strategy or all five strategy workers."""
        allowed = tuple(STRATEGY_TIMEFRAME_SECONDS)
        if strategy is not None and str(strategy).lower() not in allowed:
            raise EngineStartRefused("Unknown strategy")
        if _execution_disabled():
            raise EngineStartRefused("Order execution is disabled by EXNESSBOT_DISABLE_EXECUTION")
        if self._platform_halted():
            raise EngineStartRefused("Trading is halted platform-wide by the owner")
        if self.db.get_account_control(self.user_id, self.account_label)["emergency_stopped"]:
            raise EngineStartRefused("Emergency stop is active; clear it explicitly before starting")
        meta = self.db.get_broker_account_meta(self.user_id, self.account_label)
        check = verify_broker_account(self.client, meta)
        if not check.ok:
            raise EngineStartRefused(check.reason, transient=check.transient)
        with self.lock:
            active = self.state.setdefault("strategy_running", {name: False for name in allowed})
            if strategy is None:
                for name in allowed: active[name] = True
            else:
                active[str(strategy).lower()] = True
            for name in allowed:
                self.state.setdefault("strategy_status", {}).setdefault(name, {})["running"] = bool(active.get(name))
            self._stop.clear()
            alive = bool(self._thread and self._thread.is_alive())
            self.state.update(running=True, halt_reason="", account_mode=check.mode,
                              live_trading_enabled=bool(check.mode == "live"))
            if not alive:
                self._thread = threading.Thread(target=self._run, name=f"engine-{self.user_id}-{self.account_label}", daemon=True)
                self._thread.start()
        self.db.audit("strategy_engine_started", self.user_id, self.account_label,
                      {"strategy": str(strategy).lower() if strategy else "all", "mode": check.mode})
        return True

    def pause_strategy(self, strategy):
        """Pause entries for one strategy while keeping the account supervisor alive."""
        name = str(strategy or "").lower()
        if name not in STRATEGY_TIMEFRAME_SECONDS:
            raise ValueError("Unknown strategy")
        with self.lock:
            self.state.setdefault("strategy_running", {})[name] = False
            self.state.setdefault("strategy_status", {}).setdefault(name, {}).update(
                running=False, control_state="paused"
            )
        return True

    def stop_strategy(self, strategy, timeout=15):
        name = str(strategy or "").lower()
        if name not in STRATEGY_TIMEFRAME_SECONDS:
            raise ValueError("Unknown strategy")
        with self.lock:
            active = self.state.setdefault("strategy_running", {})
            active[name] = False
            self.state.setdefault("strategy_status", {}).setdefault(name, {})["running"] = False
            if any(bool(active.get(key)) for key in STRATEGY_TIMEFRAME_SECONDS):
                return True
        # Ending the final strategy must not abandon its open positions. Keep the
        # account supervisor alive as a position-only manager until they are closed.
        remaining_positions = self.db.list_positions(self.user_id, self.account_label)
        if remaining_positions:
            return True
        self._stop.set()
        thread = self._thread
        if thread and thread is not threading.current_thread() and thread.is_alive():
            thread.join(timeout=max(0.0, float(timeout)))
        alive = bool(thread and thread.is_alive())
        with self.lock: self.state["running"] = alive
        return not alive

    def stop(self, timeout=15):
        """Stop all strategy workers and the shared account supervisor."""
        self._stop.set()
        with self.lock:
            for name in STRATEGY_TIMEFRAME_SECONDS:
                self.state.setdefault("strategy_running", {})[name] = False
                self.state.setdefault("strategy_status", {}).setdefault(name, {})["running"] = False
        thread = self._thread
        if thread and thread is not threading.current_thread() and thread.is_alive():
            thread.join(timeout=max(0.0, float(timeout)))
        alive = bool(thread and thread.is_alive())
        with self.lock:
            self.state["running"] = alive
        return not alive

    def is_running(self):
        thread = self._thread
        return bool(thread and thread.is_alive())

    def _platform_halted(self):
        try:
            return self.db.get_platform_control("trading_halt", False) not in (False, None)
        except Exception:
            return True                                    # cannot read the owner's switch: fail closed

    def _run(self):
        try:
            while not self._stop.is_set():
                try:
                    self.run_cycle()
                except Exception as exc:                   # a failed cycle must never kill the worker
                    self.state["last_error"] = _redact_diagnostic_text(f"{type(exc).__name__}: {exc}")
                self._stop.wait(self.CYCLE_SECONDS)
        finally:
            with self.lock:
                self.state["running"] = False
                for name in STRATEGY_TIMEFRAME_SECONDS:
                    self.state.setdefault("strategy_running", {})[name] = False
                    self.state.setdefault("strategy_status", {}).setdefault(name, {})["running"] = False

    def _halt(self, reason, *, stop=True):
        self.state["halt_reason"] = reason
        self.db.audit("engine_halted", self.user_id, self.account_label, {"reason": reason[:160]})
        if stop:
            self._stop.set()

    def emergency_stop(self, close_positions=False, reason="manual emergency stop", source="user"):
        """Persist the stop flag FIRST (so it survives a crash), stop the worker, and optionally
        close every open broker position with verification. Returns a result summary."""
        self.db.set_emergency_stop(self.user_id, reason, self.account_label, source=source)
        self._stop.set()
        self.state["emergency_stopped"] = True
        self.state["halt_reason"] = "Emergency stop: " + str(reason)[:120]
        closed, failed = [], []
        if close_positions:
            # Wait for any order already being submitted, so a position cannot appear after the
            # close pass. New orders are impossible: the persisted flag is re-checked under this lock.
            with self._order_lock:
                try:
                    open_positions = _with_retry(self.client.get_positions, sleep=self._sleep)
                except Exception as exc:
                    self.stop()
                    return {"stopped": not self.is_running(), "closed": [], "failed": [{"error": _redact_diagnostic_text(exc)}],
                            "note": "positions could not be listed; close them at the broker"}
                for item in open_positions:
                    pid = str(item.get("position_id", item.get("id", "")))
                    try:
                        self.client.close_position(pid, idempotency_key=f"emerg-{self.user_id}-{pid}")
                        closed.append(pid)
                    except Exception as exc:
                        failed.append({"position_id": pid, "error": _redact_diagnostic_text(exc)})
        stopped = self.stop()
        return {"stopped": stopped, "closed": closed, "failed": failed}

    # ---------------- one cycle ----------------
    def run_cycle(self):
        """One full engine cycle. Public so tests and the worker thread share exactly one code path."""
        with self._cycle_lock:
            # Discovery data is shared only within this cycle. Refresh the universe
            # next cycle while retaining the broker-condition TTL cache.
            with self._discovery_lock:
                self._cycle_symbols = None
                self._cycle_discovery_error = None
            self.state["cycles"] = int(self.state.get("cycles", 0)) + 1
            self.state["last_cycle_at"] = int(self._clock())
            self._entries_blocked = ""
            if self._platform_halted():
                self._halt("Trading is halted platform-wide by the owner")
                return
            if self.db.get_account_control(self.user_id, self.account_label)["emergency_stopped"]:
                self.state["emergency_stopped"] = True
                self._halt("Emergency stop is active")
                return
            meta = self.db.get_broker_account_meta(self.user_id, self.account_label)
            check = verify_broker_account(self.client, meta)
            if not check.ok:
                self._halt(check.reason)
                return
            self.state["account_mode"] = check.mode
            self.state["live_trading_enabled"] = bool(check.mode == "live")
            try:
                equity = self._read_equity(check.account)
            except Exception as exc:
                self.state["last_error"] = "Equity unavailable: " + _redact_diagnostic_text(exc)
                return                                    # skip the whole cycle: nothing is safe without equity
            today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            self.db.set_daily_start_equity(self.user_id, today, equity, self.account_label)
            self.db.update_daily_peak(self.user_id, today, equity, self.account_label)
            self.db.record_equity(self.user_id, equity, self.account_label)
            daily = self.db.get_daily_risk(self.user_id, today, self.account_label) or {}
            start = float(daily.get("starting_equity") or equity)
            loss = RiskManager.daily_loss_fraction(start, equity) or 0.0
            self.state.update(equity=equity, day_start_equity=start, daily_loss_pct=round(loss * 100, 4),
                              daily_halted=False, strategy_daily_loss_limits=True)
            # No account-wide daily halt: each strategy is checked against its own saved
            # daily_loss_limit_pct using that strategy's realised + floating P&L.
            positions = self.db.list_positions(self.user_id, self.account_label)
            try:
                broker_positions = _with_retry(self.client.get_positions, sleep=self._sleep, stop=self._stop)
                if not isinstance(broker_positions, list) or any(not isinstance(x, dict) for x in broker_positions):
                    raise BrokerError("Malformed broker position snapshot")
            except Exception as exc:
                self.state["last_error"] = "Position reconciliation failed: " + _redact_diagnostic_text(exc)
                self._entries_blocked = "broker positions could not be reconciled"
                return                                    # never infer closure from a failed read
            positions = self._reconcile(positions, broker_positions)
            positions = self._manage(positions, broker_positions, equity)
            self.state["positions"] = positions
            open_usd, unknown = RiskManager.open_risk_usd(positions, equity)
            self.state["open_risk_pct"] = round(open_usd / equity * 100, 4) if equity > 0 else None
            if unknown:
                self._entries_blocked = self._entries_blocked or "an open position has unknown stop-loss risk"
            if self._entries_blocked or self._stop.is_set():
                if self._entries_blocked and not daily.get("halted"):
                    self.state["halt_reason"] = self._entries_blocked
                return
            self.state["halt_reason"] = ""
            active = self.state.get("strategy_running") or {}
            active_names = [name for name in STRATEGY_TIMEFRAME_SECONDS if active.get(name)]
            if not active_names:
                # Ended strategies' positions continue to be reconciled and managed.
                if not positions:
                    self._stop.set()
                return
            # Reconciliation and position management remain account-scoped and singular.
            # Entry scans execute concurrently; final order/risk submission is serialized.
            def run_strategy(strategy_name):
                if self._stop.is_set() or not self.state.get("strategy_running", {}).get(strategy_name):
                    return
                status = self.state.setdefault("strategy_status", {}).setdefault(strategy_name, {})
                status.update(running=True, last_scan_at=int(self._clock()), scan_completed_at=None,
                              scan_stage="starting", eligible_symbols=0, candidate_symbols=0,
                              signals_found=0, entry_attempts=0, last_entry_rejection=None, last_error="",
                              entry_fills_confirmed=0, entry_rejections_by_reason={},
                              last_entry_signal=None, last_entry_result=None,
                              discovery_stage="starting", discovery_complete=False,
                              discovery_error="", discovery_last_symbol=None,
                              discovery_checked=0, discovery_cursor=0, discovery_total=0,
                              discovery_eligible_total=0, discovery_progress_pct=0.0,
                              account_eligible_symbols=0, session_open_symbols=0,
                              signal_checks_started=0, signal_checks_completed=0,
                              signal_errors=0, no_signal_count=0, last_signal_error="",
                              last_signal_error_symbol=None, last_signal_check_at=None)
                try:
                    self._scan_and_enter(positions, equity, start, today, check, strategy=strategy_name)
                    status["scan_stage"] = "completed"
                    status["scan_completed_at"] = int(self._clock())
                except Exception as exc:
                    status["last_error"] = _redact_diagnostic_text(f"{type(exc).__name__}: {exc}")
                    status["scan_stage"] = "error"
                    status["scan_completed_at"] = int(self._clock())
                    self.state["last_error"] = status["last_error"]
            with ThreadPoolExecutor(max_workers=min(5, len(active_names)),
                                    thread_name_prefix=f"strategy-{self.user_id}-{self.account_label}") as pool:
                futures = {pool.submit(run_strategy, name): name for name in active_names}
                for future in as_completed(futures):
                    try:
                        future.result()
                    except Exception as exc:
                        name = futures[future]
                        self.state.setdefault("strategy_status", {}).setdefault(name, {})["last_error"] = _redact_diagnostic_text(exc)
            positions = self.db.list_positions(self.user_id, self.account_label)
            self.state["positions"] = positions

    def _read_equity(self, account):
        snap = _with_retry(self.client.get_trading_snapshot, sleep=self._sleep, stop=self._stop)
        state = snap.get("account_state", {}) if isinstance(snap, dict) else {}
        if not isinstance(state, dict):
            raise BrokerError("Exness trading snapshot has no valid account_state object")
        account = account if isinstance(account, dict) else {}
        settings = account.get("settings") if isinstance(account.get("settings"), dict) else {}

        # Exness account configuration can expose currency under settings.currency.
        # The dashboard snapshot endpoint already supports this documented response shape;
        # keep the engine's risk/sizing path consistent with it.
        raw = _fin(state.get("equity"))
        currency = str(account.get("currency") or account.get("account_currency")
                       or settings.get("currency") or settings.get("account_currency")
                       or state.get("currency") or state.get("account_currency") or "").strip().upper()
        if raw is None or raw <= 0:
            raise BrokerError("Exness trading snapshot did not provide a valid positive account_state.equity")
        if not currency:
            raise BrokerError("Exness account currency is missing from account details and settings")
        account_type = (account.get("account_type") or account.get("type")
                        or settings.get("account_type") or settings.get("type"))
        apply_account_profile_to_client(self.client, {
            "currency": currency,
            "account_type": account_type
        })
        fx_to_usd = account_currency_to_usd(self.client, currency)
        equity = raw * fx_to_usd
        if not math.isfinite(equity) or equity <= 0:
            raise BrokerError("Could not safely convert account equity to USD")
        self.state["account_currency"] = currency
        self.state["is_cent_account"] = bool(getattr(self.client, "is_cent_account", False))
        self.state["account_sizing_profile"] = "EXNESS_CENT" if self.state["is_cent_account"] else "STANDARD"
        self.state["equity_native"] = raw
        self.state["equity_usd"] = equity
        self.state["account_currency_to_usd"] = fx_to_usd
        self.state["balance_native"] = _fin(state.get("balance"))
        self.state["used_margin_native"] = _fin(state.get("used_margin"))
        return equity

    # ---------------- reconciliation ----------------
    def _reconcile(self, positions, broker_positions):
        """Make local records match the broker. The broker snapshot is the authority."""
        broker_by_id = {str(p.get("position_id", p.get("id"))): p for p in broker_positions
                        if p.get("position_id", p.get("id")) is not None}
        local = {str(p.get("id")): p for p in positions if p.get("id") is not None}
        adopted = self._adopt_from_intents(local, broker_by_id)
        positions = list(local.values())
        untracked = sorted(set(broker_by_id) - set(local))
        if untracked:
            self.state["untracked_positions"] = untracked
            self._entries_blocked = "untracked broker positions detected; close them or reconcile before new entries"
        else:
            self.state.pop("untracked_positions", None)
        for intent in self.db.list_order_intents(self.user_id, self.account_label, active_only=True):
            if intent["status"] in ("unknown", "submitted", "pending") and intent["intent_key"] not in adopted:
                age = (datetime.now(timezone.utc) - datetime.strptime(intent["updated_at"], "%Y-%m-%d %H:%M:%S")
                       .replace(tzinfo=timezone.utc)).total_seconds()
                if age > self.INTENT_EXPIRY_SECONDS:
                    self.db.update_order_intent(self.user_id, self.account_label, intent["intent_key"], "expired",
                                                detail="no matching broker position found")
                else:
                    self._entries_blocked = self._entries_blocked or "an earlier order is still unresolved"
        remaining, changed = [], bool(adopted)
        for p in positions:
            pid = str(p.get("id"))
            item = broker_by_id.get(pid)
            if item is None:
                changed = True
                if not p.get("pending_close"):
                    p = dict(p, pending_close=True, closed_seen_at=int(self._clock()))
                p = self._finalize_close(p)
                if p is not None:
                    remaining.append(p)
                continue
            try:
                broker_volume, local_volume = float(item.get("volume", p.get("lots", 0))), float(p.get("lots", 0))
            except (TypeError, ValueError, OverflowError):
                broker_volume = local_volume = float("nan")
            if not (math.isfinite(broker_volume) and math.isfinite(local_volume) and broker_volume > 0 and local_volume > 0):
                self._entries_blocked = "a position volume is invalid; manual reconciliation required"
            elif broker_volume > local_volume + 1e-8:
                self._entries_blocked = "broker volume exceeds the recorded volume; manual reconciliation required"
            elif broker_volume < local_volume - 1e-8:
                p = self._apply_partial_close(p, broker_volume, local_volume)
                changed = True
            remaining.append(p)
        if changed:
            self.db.replace_positions(self.user_id, remaining, self.account_label)
        return remaining

    def _adopt_from_intents(self, local, broker_by_id):
        """A submission whose outcome was unknown may appear at the broker later. If an untracked
        broker position matches an unresolved intent (symbol, side, volume), adopt it using the
        plan stored with the intent instead of treating it as a foreign position."""
        adopted = set()
        for intent in self.db.list_order_intents(self.user_id, self.account_label, active_only=True):
            if intent["status"] not in ("unknown", "submitted"):
                continue
            try:
                plan = json.loads(intent.get("detail") or "{}")
            except ValueError:
                plan = {}
            if not isinstance(plan, dict) or not plan.get("sl"):
                continue
            for pid, item in broker_by_id.items():
                if pid in local:
                    continue
                direction = str(item.get("direction", item.get("side", item.get("type", "")))).lower()
                instrument = str(item.get("instrument", item.get("symbol", ""))).upper()
                volume = _fin(item.get("volume"))
                if (instrument == intent["symbol"] and direction == intent["side"] and volume
                        and 0 < volume <= float(intent["volume"]) + 1e-8):
                    position = dict(plan, id=pid, lots=volume, adopted_from_intent=intent["intent_key"],
                                    usd_per_unit=float(plan.get("usd_per_unit", 0)) * volume / float(intent["volume"]))
                    local[pid] = position
                    self.db.update_order_intent(self.user_id, self.account_label, intent["intent_key"],
                                                "confirmed", position_id=pid, detail="adopted after unknown outcome")
                    self._record_management(position, "Adopted broker position matching an unresolved order")
                    adopted.add(intent["intent_key"])
                    break
        return adopted

    def _apply_partial_close(self, p, broker_volume, local_volume):
        p = dict(p)
        closed = local_volume - broker_volume
        scale = broker_volume / local_volume
        p.update(lots=broker_volume, partial_taken=True,
                 usd_per_unit=float(p.get("usd_per_unit", 0) or 0) * scale,
                 risk_usd=float(p.get("risk_usd", 0) or 0) * scale,
                 risk_budget_usd=float(p.get("risk_budget_usd", 0) or 0) * scale,
                 risk=float(p.get("risk", 0) or 0) * scale,
                 partial_closed_volume=float(p.get("partial_closed_volume", 0) or 0) + closed,
                 partial_reconciled_at=int(self._clock()))
        self._record_management(p, "Reconciled broker-confirmed partial close", closed_volume=closed, remaining_volume=broker_volume)
        return p

    def _finalize_close(self, p):
        """A tracked position is gone from the broker. Record the realised result once; keep a
        flagged placeholder (excluded from risk and counts) until deal history is available."""
        pid = str(p.get("id"))
        close_summary, realized = None, None
        try:
            close_summary = self.client.get_position_close_summary(
                pid, opened_at=p.get("opened_at"), account_currency=self.state.get("account_currency"))
            candidate = _fin(close_summary.get("net_pnl_usd")) if isinstance(close_summary, dict) else None
            realized = candidate
        except Exception as exc:
            self.state["last_error"] = "Close details unavailable: " + _redact_diagnostic_text(exc)
        waited = self._clock() - float(p.get("closed_seen_at", self._clock()))
        if realized is None and waited < self.PENDING_CLOSE_TIMEOUT:
            return p                                       # retry next cycle; do not record an estimate yet
        status = VERIFIED_PNL if realized is not None else "estimate_excludes_broker_fees"
        pnl = realized
        if pnl is None:
            pnl = _fin(p.get("pnl"), 0.0)
        trade = {"id": pid, "time": int(self._clock()), "symbol": p.get("symbol"), "side": p.get("side"),
                 "lots": p.get("lots"), "pnl": round(pnl, 2), "strategy": p.get("strategy", "scalp"),
                 "setup_type": p.get("setup_type", "general"), "session": p.get("session", "unknown"),
                 "reason": "broker-confirmed close", "pnl_status": status}
        risk_usd = _fin(p.get("risk_usd"), 0.0)
        if realized is not None and risk_usd and risk_usd > 0:
            trade["r_multiple"] = realized / risk_usd
            trade["broker_close_summary"] = close_summary
        self.db.append_trade(self.user_id, trade, self.account_label)
        if realized is not None:
            try:
                _al_record_closed_trade(self.cash_learning if str(trade.get("strategy", "")).lower() == "cash" else self.learning, trade)
                if str(trade.get("strategy", "")).lower() == "cash":
                    self.db.record_cash_learning(self.user_id, self.account_label, self.state.get("account_mode", "demo"),
                        "verified_trade_close", {"symbol": trade.get("symbol"), "side": trade.get("side"),
                        "pnl": trade.get("pnl"), "r_multiple": trade.get("r_multiple"),
                        "holding_seconds": max(0, int(self._clock()-float(p.get("opened_at",self._clock()) or self._clock()))),
                        "setup_type": trade.get("setup_type"), "reason": trade.get("reason")})
            except Exception as exc:
                self.state["last_learning_error"] = type(exc).__name__
        return None

    # ---------------- position management ----------------
    def _record_management(self, position, reason, **details):
        event = {"symbol": position.get("symbol"), "position_id": str(position.get("id", "")),
                 "reason": reason, "at": int(self._clock()), **details}
        events = self.state.setdefault("management_events", [])
        events.append(event); del events[:-100]
        self.state["last_management_event"] = event
        try:
            self.db.append_management_event(self.user_id, event, self.account_label)
        except Exception as exc:
            self.state["last_management_error"] = "audit persistence failed: " + type(exc).__name__
            self._entries_blocked = self._entries_blocked or "management audit could not be saved"

    def _manage_scalp_money_baskets(self, positions, broker_by_id):
        """Close each Scalp Money symbol/direction basket at its own TP, loss or holding limit."""
        groups = defaultdict(list)
        closing_ids, changed = set(), False
        for position in positions:
            if (str(position.get("strategy", "")).lower() != "scalp_money"
                    or position.get("pending_close")):
                continue
            # Adopt positions opened by the previous account-engine version so
            # the new basket exits also protect trades already running at deploy.
            symbol = str(position.get("symbol", "")).upper()
            side = str(position.get("side", "")).lower()
            if not position.get("basket_id") and symbol and side in ("buy", "sell"):
                stage = str(position.get("stage", "A")).upper()
                stage_cfg = SCALP_MONEY_STAGES.get(stage, SCALP_MONEY_STAGES["A"])
                opened = _fin(position.get("opened_at"), self._clock()) or self._clock()
                position["basket_id"] = f"scalp_money:{symbol}:{side}"
                position["basket_tp_rr"] = _fin(position.get("basket_tp_rr"), 1.0) or 1.0
                position["basket_created_at"] = _fin(position.get("basket_created_at"), opened) or opened
                position["max_hold_seconds"] = int(position.get("max_hold_seconds") or
                                                    int(stage_cfg.get("max_hold_minutes", 60)) * 60)
                changed = True
            if position.get("basket_id"):
                groups[str(position["basket_id"])].append(position)
        fx = _fin(self.state.get("account_currency_to_usd"), 1.0) or 1.0
        for basket_id, members in groups.items():
            live = [p for p in members if str(p.get("id")) in broker_by_id]
            if not live:
                continue
            already_closing = any(p.get("basket_closing") for p in live)
            try:
                starts = [_fin(p.get("basket_created_at") or p.get("opened_at")) for p in live]
                starts = [x for x in starts if x is not None and x > 0]
                limits = [int(p.get("max_hold_seconds") or 0) for p in live]
                limits = [x for x in limits if x > 0]
                hold_expired = bool(starts and limits and self._clock() - min(starts) >= min(limits))
                basket_pnl = 0.0
                for member in live:
                    broker_row = broker_by_id[str(member.get("id"))]
                    if any(broker_row.get(k) is not None for k in ("profit", "swap", "commission")):
                        net = sum(_fin(broker_row.get(k), 0.0) or 0.0 for k in ("profit", "swap", "commission"))
                        basket_pnl += net * fx
                    else:
                        tick = self.client.get_tick(str(member["symbol"]))
                        price = float(tick["bid"] if str(member.get("side")).lower() == "buy" else tick["ask"])
                        basket_pnl += pnl_usd(self.client, member["symbol"], member["side"],
                                              float(member["entry"]), price, float(member["lots"]))
                basket_risk = sum(max(0.0, _fin(p.get("risk_usd"), _fin(p.get("risk_budget_usd"), 0.0)) or 0.0)
                                  for p in live)
                rr = _fin(live[0].get("basket_tp_rr"), 1.0) or 1.0
                pnl_exit = basket_risk > 0 and (basket_pnl >= basket_risk * rr or basket_pnl <= -basket_risk)
                if not (already_closing or hold_expired or pnl_exit):
                    continue
                reason = ("Scalp Money basket maximum holding time" if hold_expired else
                          "Scalp Money basket take-profit" if basket_pnl >= basket_risk * rr and basket_risk > 0 else
                          "Scalp Money basket maximum-loss" if basket_pnl <= -basket_risk and basket_risk > 0 else
                          "Scalp Money basket close retry")
                for member in live:
                    pid = str(member.get("id"))
                    closing_ids.add(pid)
                    if not member.get("basket_closing"):
                        member["basket_closing"] = True
                        changed = True
                    try:
                        self.client.close_position(pid, idempotency_key=f"basket-{hashlib.sha256((basket_id + pid).encode()).hexdigest()[:24]}")
                        self._record_management(member, reason, basket_id=basket_id,
                                                basket_pnl=round(basket_pnl, 4),
                                                basket_risk=round(basket_risk, 4))
                    except Exception as close_error:
                        member["basket_close_error"] = _redact_diagnostic_text(close_error)
                        changed = True
                        self.state["last_management_error"] = member["basket_close_error"]
            except Exception as exc:
                self.state["last_management_error"] = "Scalp Money basket check failed: " + _redact_diagnostic_text(exc)
        return closing_ids, changed


    def _manage_cash_baskets(self, positions, broker_by_id, equity):
        """Manage CASH baskets only; broker position snapshots confirm each close."""
        groups, closing_ids, changed = defaultdict(list), set(), False
        for p in positions:
            if str(p.get("strategy","")).lower() != "cash" or p.get("pending_close"): continue
            if not p.get("basket_id") and str(p.get("side","")).lower() in ("buy","sell"):
                opened = _fin(p.get("opened_at"), self._clock()) or self._clock()
                p["basket_id"] = f"cash:{str(p.get('symbol','')).upper()}:{str(p.get('side')).lower()}"
                p["basket_created_at"] = opened
                p["basket_tp_rr"] = _fin(p.get("basket_tp_rr"),1.5) or 1.5
                p["basket_max_loss_pct"] = _fin(p.get("basket_max_loss_pct"),2.0) or 2.0
                changed = True
            if p.get("basket_id"): groups[str(p["basket_id"])].append(p)
        fx = _fin(self.state.get("account_currency_to_usd"),1.0) or 1.0
        for basket_id,members in groups.items():
            live=[p for p in members if str(p.get("id")) in broker_by_id]
            if not live: continue
            try:
                starts=[_fin(p.get("basket_created_at") or p.get("opened_at")) for p in live]
                starts=[x for x in starts if x and x>0]
                holds=[int(p.get("max_hold_seconds") or 0) for p in live if int(p.get("max_hold_seconds") or 0)>0]
                auto_manage = live[0].get("cash_auto_basket_management") is not False
                expired=bool(auto_manage and starts and holds and self._clock()-min(starts)>=min(holds))
                floating=0.0
                for p in live:
                    row=broker_by_id[str(p.get("id"))]
                    if any(row.get(k) is not None for k in ("profit","swap","commission")):
                        member_pnl = sum(_fin(row.get(k),0.0) or 0.0 for k in ("profit","swap","commission"))*fx
                    else:
                        tick=self.client.get_tick(str(p["symbol"]))
                        price=float(tick["bid"] if str(p.get("side")).lower()=="buy" else tick["ask"])
                        member_pnl = pnl_usd(self.client,p["symbol"],p["side"],float(p["entry"]),price,float(p["lots"]))
                    floating += member_pnl
                    if abs(float(p.get("pnl",0.0) or 0.0)-member_pnl) > 0.0001:
                        p["pnl"] = round(member_pnl,4)
                        changed = True
                risk=sum(max(0.0,_fin(p.get("risk_usd"),0.0) or 0.0) for p in live)
                tp_rr=_fin(live[0].get("basket_tp_rr"),1.5) or 1.5
                max_loss=equity*(_fin(live[0].get("basket_max_loss_pct"),2.0) or 2.0)/100.0
                take=auto_manage and floating>=risk*tp_rr and risk>0
                loss=floating<=-max_loss and max_loss>0
                invalid=False
                try:
                    bars=cached(self.client,str(live[0]["symbol"]),"M15",70); c=[float(x["close"]) for x in bars]
                    if len(c)>=55:
                        ef,es=ema(c,20),ema(c,50); side=str(live[0].get("side","")).lower()
                        invalid=auto_manage and ((side=="buy" and ef<es) or (side=="sell" and ef>es))
                except Exception: pass
                closing=any(p.get("basket_closing") for p in live)
                total_volume = sum(float(p.get("lots",0) or 0) for p in live)
                weighted_entry = (sum(float(p.get("entry",0) or 0)*float(p.get("lots",0) or 0) for p in live)/total_volume) if total_volume>0 else 0.0
                basket_symbol = str(live[0]["symbol"]).upper()
                basket_side = str(live[0]["side"]).lower()
                direction_sign = 1.0 if basket_side == "buy" else -1.0
                currency_exposure = {}
                if len(basket_symbol)==6 and basket_symbol.isalpha() and basket_symbol[:3] in _CASH_FX_CODES and basket_symbol[3:] in _CASH_FX_CODES:
                    currency_exposure[basket_symbol[:3]] = round(total_volume*direction_sign,4)
                    currency_exposure[basket_symbol[3:]] = round(-total_volume*direction_sign,4)
                else:
                    currency_exposure[basket_symbol] = round(total_volume*direction_sign,4)
                summary={"basket_id":basket_id,"symbol":basket_symbol,"instruments":[basket_symbol],"side":basket_side,
                    "positions":len(live),"volume":round(total_volume,4),"average_entry_price":round(weighted_entry,8),
                    "currency_exposure_lots":currency_exposure,
                    "floating_pnl":round(floating,4),"risk_usd":round(risk,4),
                    "age_seconds":int(self._clock()-min(starts)) if starts else 0,"status":"open"}
                if not (closing or expired or take or loss or invalid):
                    with contextlib.suppress(Exception): self.db.upsert_cash_basket(self.user_id,summary,self.account_label)
                    continue
                reason=("CASH basket maximum holding time" if expired else "CASH basket maximum loss" if loss else
                        "CASH basket market invalidation" if invalid else "CASH basket take profit" if take else "CASH basket close retry")
                close_pending = False
                for p in live:
                    pid=str(p.get("id")); closing_ids.add(pid); p["basket_closing"]=True; changed=True
                    try:
                        self.client.close_position(pid,idempotency_key="cash-basket-"+hashlib.sha256((basket_id+pid).encode()).hexdigest()[:24])
                        fresh=self.client.get_positions()
                        if any(str(x.get("position_id",x.get("id"))) == pid for x in fresh if isinstance(x,dict)):
                            p["basket_close_error"]="Broker still reports position open after close request"
                            self.state["last_management_error"]=p["basket_close_error"]
                            close_pending = True
                        else:
                            p["basket_close_confirmed_at"]=int(self._clock())
                            self._record_management(p,reason,basket_id=basket_id,basket_pnl=round(floating,4),basket_risk=round(risk,4))
                    except Exception as exc:
                        close_pending = True
                        p["basket_close_error"]=_redact_diagnostic_text(exc); self.state["last_management_error"]=p["basket_close_error"]
                summary.update(status="closing" if close_pending else "closed",floating_pnl=round(floating,4),close_reason=reason)
                with contextlib.suppress(Exception): self.db.upsert_cash_basket(self.user_id,summary,self.account_label)
                with contextlib.suppress(Exception):
                    self.db.record_cash_learning(self.user_id,self.account_label,self.state.get("account_mode","demo"),
                        "basket_exit_decision",{"basket_id":basket_id,"symbol":live[0]["symbol"],"pnl":round(floating,4),"risk_usd":round(risk,4),"reason":reason})
            except Exception as exc:
                self.state["last_management_error"]="CASH basket management failed: "+_redact_diagnostic_text(exc)
        return closing_ids,changed

    def _manage(self, positions, broker_positions, equity):
        broker_by_id = {str(p.get("position_id", p.get("id"))): p for p in broker_positions}
        closing_ids, basket_changed = self._manage_scalp_money_baskets(positions, broker_by_id)
        cash_closing_ids, cash_changed = self._manage_cash_baskets(positions, broker_by_id, equity)
        closing_ids |= cash_closing_ids
        basket_changed = basket_changed or cash_changed
        out = []
        for p in positions:
            if p.get("pending_close") or self._stop.is_set() or str(p.get("id")) in closing_ids or (str(p.get("strategy", "")).lower() == "cash" and p.get("basket_id")):
                out.append(p); continue
            item = broker_by_id.get(str(p.get("id")))
            if item is None:
                out.append(p); continue
            p = dict(p)
            try:
                held = self._clock() - float(p.get("opened_at", 0) or 0)
                max_hold = int(p.get("max_hold_seconds", 0) or 0)
                if max_hold > 0 and p.get("opened_at") and held >= max_hold:
                    self.client.close_position(str(p["id"]), idempotency_key=f"hold-{self.user_id}-{p['id']}")
                    self._record_management(p, "Maximum holding time exit")
                else:
                    self._manage_one(p, item)
            except Exception as exc:
                self.state["last_management_error"] = _redact_diagnostic_text(f"{type(exc).__name__}: {exc}")
                self._entries_blocked = self._entries_blocked or "position management could not be verified"
            out.append(p)
        if basket_changed or out != positions:
            try:
                self.db.replace_positions(self.user_id, out, self.account_label)
            except Exception as exc:
                self.state["last_management_error"] = "position persistence failed: " + type(exc).__name__
                self._entries_blocked = self._entries_blocked or "positions could not be saved"
        return out

    def _manage_one(self, p, broker_position):
        """Break-even at +1R, 50% partial at +1.5R, ATR trailing from +1.5R. Local state changes only
        after the client has verified the change against the broker snapshot."""
        pid, symbol, side = str(p["id"]), str(p["symbol"]), str(p.get("side", "")).lower()
        tick = self.client.get_tick(symbol)
        current = float(tick["bid"] if side == "buy" else tick["ask"])
        entry, initial = float(p["entry"]), float(p.get("initial_risk") or abs(float(p["entry"]) - float(p.get("sl", 0))))
        atr_value = float(p.get("atr", 0) or 0)
        if not all(math.isfinite(v) for v in (current, entry, initial, atr_value)) or entry <= 0 or initial <= 0 or side not in ("buy", "sell"):
            raise BrokerError("Position management lacks valid price, initial risk or ATR data")
        spread = max(0.0, float(tick["ask"]) - float(tick["bid"]))
        r_mult = ((current - entry) if side == "buy" else (entry - current)) / initial
        p["r_multiple"] = round(r_mult, 4)
        floor = max(2.0 * spread, 0.05 * atr_value)

        def safe_stop(proposed):
            """A stop is valid only if it sits on the protective side of the market by a margin."""
            return proposed < current - floor if side == "buy" else proposed > current + floor

        old_sl = float(p.get("sl", 0) or 0)
        if r_mult >= 1.0:
            proposed = entry + initial * 0.05 if side == "buy" else entry - initial * 0.05
            better = old_sl <= 0 or (proposed > old_sl if side == "buy" else proposed < old_sl)
            if better and safe_stop(proposed):
                self.client.modify_position_sltp(pid, proposed)
                p.update(sl=proposed, break_even_moved=True)
                self._record_management(p, "Broker-confirmed break-even stop", stop_loss=proposed, r_multiple=round(r_mult, 3))
        if r_mult >= 1.5 and not p.get("partial_taken"):
            cond = self.client.get_instrument_conditions(symbol)
            vmin, step = float(cond.get("volume_min", 0) or 0), float(cond.get("volume_step", 0) or 0)
            volume = float(broker_position.get("volume", p.get("lots", 0)) or 0)
            if vmin > 0 and step > 0 and math.isfinite(volume):
                part = math.floor((volume * 0.5 + 1e-12) / step) * step
                if part >= vmin - 1e-9 and volume - part >= vmin - 1e-9:
                    self.client.close_position(pid, volume=part, idempotency_key=f"part-{self.user_id}-{pid}")
                    after = next((x for x in self.client.get_positions() if str(x.get("position_id", x.get("id"))) == pid), None)
                    if not isinstance(after, dict):
                        raise BrokerAmbiguousError("Partial close acknowledged but the remaining position could not be verified")
                    remaining = float(after.get("volume", 0) or 0)
                    if not math.isfinite(remaining) or remaining >= volume - 1e-9 or abs((volume - remaining) - part) > max(step * 1.1, 1e-6):
                        raise BrokerAmbiguousError("Partial close volume did not match the broker snapshot")
                    scale = remaining / volume
                    p.update(lots=remaining, partial_taken=True, usd_per_unit=float(p.get("usd_per_unit", 0) or 0) * scale,
                             partial_closed_volume=float(p.get("partial_closed_volume", 0) or 0) + (volume - remaining))
                    self._record_management(p, "Broker-confirmed 50% partial profit", closed_volume=volume - remaining,
                                            remaining_volume=remaining, r_multiple=round(r_mult, 3))
        if r_mult >= 1.5 and atr_value > 0:
            gap = max(atr_value * 1.25, initial * 0.5)
            proposed = current - gap if side == "buy" else current + gap
            active = float(p.get("sl", 0) or 0)
            improves = (proposed > active + atr_value * 0.05) if side == "buy" else (active <= 0 or proposed < active - atr_value * 0.05)
            if improves and safe_stop(proposed):
                self.client.modify_position_sltp(pid, proposed)
                p.update(sl=proposed, trailing_stop_active=True)
                self._record_management(p, "Broker-confirmed ATR trailing stop", stop_loss=proposed, r_multiple=round(r_mult, 3))

    def _discover_cycle_symbols(self):
        """Return the currently verified account universe, extending it in small batches.

        All strategy workers share one result per cycle. The first worker advances
        the persistent discovery cursor by a bounded number of instruments; later
        workers immediately reuse that partial result. This keeps every strategy
        moving while avoiding duplicate Exness conditions requests and respecting
        the client's global GET rate gate. Unknown/invalid metadata remains excluded.
        """
        with self._discovery_lock:
            if self._cycle_symbols is not None:
                return list(self._cycle_symbols)
            if self._cycle_discovery_error is not None:
                raise RuntimeError(self._cycle_discovery_error)
            try:
                now = self._clock()
                # Publish discovery progress before any potentially slow broker call.
                statuses = self.state.setdefault("strategy_status", {})
                for name in STRATEGY_TIMEFRAME_SECONDS:
                    if self.state.get("strategy_running", {}).get(name):
                        st = statuses.setdefault(name, {})
                        st.update(discovery_stage="checking_cached_universe",
                                  discovery_started_at=int(now), discovery_last_symbol=None,
                                  discovery_error="")
                # Start a fresh account-universe pass only initially or after a
                # completed pass has aged out. Never discard an unfinished cursor.
                refresh_due = (
                    self._discovery_instruments is None
                    or (self._discovery_complete
                        and now - self._discovery_refreshed_at >= 300)
                )
                if refresh_due:
                    for name in STRATEGY_TIMEFRAME_SECONDS:
                        if self.state.get("strategy_running", {}).get(name):
                            statuses.setdefault(name, {})["discovery_stage"] = "fetching_instrument_list"
                    instruments = _with_retry(
                        self.client.get_instruments, sleep=self._sleep, stop=self._stop
                    )
                    if not isinstance(instruments, list):
                        raise BrokerError("Exness instruments response was not a list")
                    normalized = []
                    seen = set()
                    for item in instruments:
                        sym = str((item.get("symbol", "") if isinstance(item, dict) else item) or "").strip().upper()
                        if sym and sym not in seen:
                            seen.add(sym)
                            normalized.append(sym)
                    self._discovery_instruments = normalized
                    self._discovery_index = 0
                    self._discovery_eligible = []
                    self._discovery_complete = False
                    self._discovery_refreshed_at = now
                    self._discovery_total = len(normalized)
                    self._discovery_checked = 0

                for name in STRATEGY_TIMEFRAME_SECONDS:
                    if self.state.get("strategy_running", {}).get(name):
                        statuses.setdefault(name, {}).update(
                            discovery_stage="checking_instrument_conditions",
                            discovery_total=self._discovery_total,
                            discovery_checked=self._discovery_checked,
                            discovery_cursor=self._discovery_index,
                            discovery_eligible_total=len(self._discovery_eligible),
                            discovery_progress_pct=round(100.0 * self._discovery_index / max(1, self._discovery_total), 1))
                instruments = self._discovery_instruments or []
                try:
                    # A moderate batch shortens a full 100+ instrument pass without
                    # flooding Exness; transient failures still preserve the cursor.
                    batch_size = max(1, min(12, int(os.getenv("EXNESS_DISCOVERY_BATCH_SIZE", "12"))))
                except (TypeError, ValueError):
                    batch_size = 12
                stop_at = min(len(instruments), self._discovery_index + batch_size)
                while self._discovery_index < stop_at and not self._stop.is_set():
                    # Advance only after a definitive broker response. A transient
                    # connection/rate-limit failure leaves this symbol at the cursor
                    # so the next cycle retries it instead of silently skipping it.
                    sym = instruments[self._discovery_index]
                    symbol_started = time.monotonic()
                    for name in STRATEGY_TIMEFRAME_SECONDS:
                        if self.state.get("strategy_running", {}).get(name):
                            statuses.setdefault(name, {}).update(
                                discovery_current_symbol=sym,
                                discovery_symbol_started_at=int(self._clock()),
                                discovery_stage="checking_instrument_conditions"
                            )
                    print(f"[instrument discovery] checking {sym} cursor={self._discovery_index + 1}/{self._discovery_total}")
                    try:
                        eligible = cache_instrument_conditions(
                            self.client, sym, sleep=self._sleep, stop=self._stop
                        )
                    except BrokerTransientError as exc:
                        elapsed = round(time.monotonic() - symbol_started, 2)
                        print(f"[instrument discovery] transient failure {sym} after {elapsed}s: {_redact_diagnostic_text(exc)}")
                        raise
                    self._discovery_index += 1
                    if eligible:
                        self._discovery_eligible.append(sym)
                    self._discovery_checked += 1
                    elapsed = round(time.monotonic() - symbol_started, 2)
                    print(f"[instrument discovery] checked {sym} eligible={bool(eligible)} duration={elapsed}s cursor={self._discovery_index}/{self._discovery_total}")
                    # Keep dashboard diagnostics live while the shared batch is
                    # running; otherwise all strategies appear frozen at 0/0.
                    for name in STRATEGY_TIMEFRAME_SECONDS:
                        if self.state.get("strategy_running", {}).get(name):
                            st = statuses.setdefault(name, {})
                            st.update(discovery_stage="checking_instrument_conditions",
                                      discovery_last_symbol=sym,
                                      discovery_current_symbol=None,
                                      discovery_symbol_started_at=None,
                                      discovery_total=self._discovery_total,
                                      discovery_checked=self._discovery_checked,
                                      discovery_cursor=self._discovery_index,
                                      discovery_eligible_total=len(self._discovery_eligible),
                                      discovery_progress_pct=round(100.0 * self._discovery_index / max(1, self._discovery_total), 1))
                self._discovery_complete = self._discovery_index >= len(instruments)
                # Keep closed-session instruments in the verified account universe,
                # but do not waste candle/signal requests on markets Exness says are
                # currently disabled. They are rechecked after the 120s conditions TTL.
                session_open = [
                    sym for sym in self._discovery_eligible
                    if instrument_session_is_open(self.client, sym)
                ]
                self._cycle_symbols = tuple(session_open)
                for name in STRATEGY_TIMEFRAME_SECONDS:
                    if self.state.get("strategy_running", {}).get(name):
                        statuses.setdefault(name, {}).update(
                            account_eligible_symbols=len(self._discovery_eligible),
                            session_open_symbols=len(session_open))
                print(
                    f"[instrument discovery] checked={self._discovery_checked}/"
                    f"{self._discovery_total} eligible={len(self._discovery_eligible)} "
                    f"session_open={len(session_open)} complete={self._discovery_complete}"
                )
                return list(self._cycle_symbols)
            except Exception as exc:
                self._cycle_discovery_error = _redact_diagnostic_text(
                    f"{type(exc).__name__}: {exc}"
                )
                for name in STRATEGY_TIMEFRAME_SECONDS:
                    if self.state.get("strategy_running", {}).get(name):
                        st = self.state.setdefault("strategy_status", {}).setdefault(name, {})
                        st.update(discovery_stage="error",
                                  discovery_error=self._cycle_discovery_error)
                raise

    # ---------------- entry scan ----------------
    def _scan_and_enter(self, positions, equity, start, today, check, strategy=None):
        raw_settings = self.db.get_settings(self.user_id, self.account_label)
        mode = str(strategy or (raw_settings or {}).get("mode", "scalp")).lower()
        if mode not in STRATEGY_TIMEFRAME_SECONDS: return
        strategy_settings = dict(raw_settings or {})
        strategy_settings["mode"] = mode
        settings = account_settings_for_strategy(strategy_settings, mode) if mode == "cash" else normalize_account_settings(strategy_settings)
        mode = settings["mode"]
        if not self.state.get("strategy_running", {}).get(mode, False):
            return
        status = self.state.setdefault("strategy_status", {}).setdefault(mode, {})
        status["scan_stage"] = "discovering_markets"
        symbols = self._discover_cycle_symbols()
        status["eligible_symbols"] = len(symbols)
        status["discovery_checked"] = self._discovery_checked
        status["discovery_total"] = self._discovery_total
        status["discovery_cursor"] = self._discovery_index
        status["discovery_eligible_total"] = len(self._discovery_eligible)
        status["discovery_progress_pct"] = round(
            100.0 * self._discovery_index / max(1, self._discovery_total), 1
        )
        status["discovery_complete"] = self._discovery_complete
        status["scan_stage"] = "checking_strategy_gate"
        held = {str(p.get("symbol", "")).upper() for p in positions
                if not p.get("pending_close")
                and not (mode in ("scalp_money", "cash") and str(p.get("strategy", "scalp")).lower() == mode)}
        gate_started = time.monotonic()
        status["gate_check_started_at"] = int(self._clock())
        learning_scope = self.cash_learning if mode == "cash" else self.learning
        allowed, reason, detail = _al_strategy_gate(learning_scope, mode)
        status["gate_check_completed_at"] = int(self._clock())
        status["gate_check_duration_ms"] = round((time.monotonic() - gate_started) * 1000, 1)
        status["learning_gate_status"] = str((detail or {}).get("status", "UNKNOWN"))
        if self._gate_state.get(mode) != allowed:
            self._gate_state[mode] = allowed
            self.db.record_learning_decision(self.user_id, learning_scope.learning_label, "strategy_gate_allow" if allowed else "strategy_gate_pause",
                                             mode, None, {"reason": reason, **{k: v for k, v in detail.items() if k in ("status", "sample")}})
        if not allowed:
            self.state["last_learning_guard"] = reason
            status["scan_stage"] = "learning_gate_blocked"
            status["scan_block_reason"] = reason
            return
        status.pop("scan_block_reason", None)
        status["scan_stage"] = "evaluating_signals"
        signals = []
        # Per-strategy signal diagnostics. These distinguish "no setup" from
        # broker/data failures without weakening any entry or risk filter.
        status["signal_checks_started"] = 0
        status["signal_checks_completed"] = 0
        status["signal_errors"] = 0
        status["no_signal_count"] = 0
        status["last_signal_error"] = ""
        status["last_signal_error_symbol"] = None
        status["last_signal_check_at"] = None
        def safely(fn, *args):
            symbol_hint = None
            if len(args) > 1 and isinstance(args[1], str):
                symbol_hint = args[1]
            elif len(args) > 1 and isinstance(args[1], (list, tuple)):
                symbol_hint = ",".join(str(x) for x in args[1][:5])
            status["signal_checks_started"] = int(status.get("signal_checks_started", 0) or 0) + 1
            try:
                # Signal generation is read-only, so a short retry is safe when
                # Exness has a transient network failure. Order submissions are
                # never routed through this retry helper.
                result = _with_retry(
                    lambda: fn(*args), attempts=2, base_delay=1.0,
                    sleep=self._sleep, stop=self._stop
                )
                status["signal_checks_completed"] = int(status.get("signal_checks_completed", 0) or 0) + 1
                status["last_signal_check_at"] = int(self._clock())
                if not result:
                    status["no_signal_count"] = int(status.get("no_signal_count", 0) or 0) + 1
                return result
            except BrokerError as exc:
                message = _redact_diagnostic_text(exc)
                self.state["last_error"] = message
                status["signal_errors"] = int(status.get("signal_errors", 0) or 0) + 1
                status["last_signal_error"] = message
                status["last_signal_error_symbol"] = symbol_hint
                return None
            except Exception as exc:
                message = _redact_diagnostic_text(f"{type(exc).__name__}: {exc}")
                self.state["last_error"] = message
                status["signal_errors"] = int(status.get("signal_errors", 0) or 0) + 1
                status["last_signal_error"] = message
                status["last_signal_error_symbol"] = symbol_hint
                return None
        if mode == "scalp":
            # Scalp evaluates the broker-verified tradable universe directly. Ranking is
            # deliberately not an entry prerequisite: every eligible symbol gets its turn,
            # and any symbol producing a valid signal can be considered for entry.
            universe = [symbol for symbol in symbols if symbol not in held]
            if universe:
                try:
                    batch_size = max(1, min(50, int(os.getenv("SCALP_SCAN_BATCH_SIZE", "30"))))
                except (TypeError, ValueError):
                    batch_size = 30
                offset = self._scalp_scan_offset % len(universe)
                batch = (universe[offset:] + universe[:offset])[:batch_size]
                self._scalp_scan_offset = (offset + len(batch)) % len(universe)

                def _scalp_signal_for(symbol):
                    return safely(scalp_sig, self.client, symbol)

                # Bounded concurrency keeps broker/API pressure controlled while allowing
                # the scan to cover the full universe over successive engine cycles.
                with ThreadPoolExecutor(max_workers=min(6, len(batch)),
                                        thread_name_prefix="scalp-signal") as pool:
                    futures = {pool.submit(_scalp_signal_for, symbol): symbol for symbol in batch}
                    for future in as_completed(futures):
                        if self._stop.is_set():
                            break
                        sig = future.result()
                        if sig and str(sig.get("symbol", "")).upper() not in held:
                            signals.append(sig)
                signals.sort(key=lambda item: float(item.get("quality_score", 0) or 0), reverse=True)
                print(f"[scalp engine] scanned={len(batch)}/{len(universe)} "
                      f"offset={offset} signals={len(signals)} "
                      f"symbols={[item.get('symbol') for item in signals]}")
            else:
                print("[scalp engine] no eligible unheld symbols to scan")
        elif mode == "scalp_money":
            stage = str(settings.get("scalp_money_stage", "A")).upper()
            if stage not in SCALP_MONEY_STAGES:
                self.state["last_error"] = "Invalid Scalp Money stage"; return
            pool = sorted(
                (x for x in symbols if x not in held),
                key=lambda x: (
                    0 if str(x).upper().startswith(("XAU", "GOLD")) else
                    1 if _scalp_scan_priority(x) == 0 else
                    2 if _scalp_scan_priority(x) == 1 else 3,
                    _scalp_scan_priority(x), str(x).upper()
                )
            )
            if pool:
                batch_size = max(4, min(12, int(settings.get("scalp_money_scan_batch_size", 8) or 8)))
                offset = self._scan_offset % len(pool)
                batch = (pool[offset:] + pool[:offset])[:batch_size]
                self._scan_offset = (offset + len(batch)) % len(pool)
                for symbol in batch:
                    if self._stop.is_set(): break
                    sig = safely(scalp_money_sig, self.client, symbol, stage)
                    if sig: signals.append(sig)
                signals.sort(key=lambda x: float(x.get("quality_score", 0)), reverse=True)
        elif mode == "cash":
            foreign_held = {str(p.get("symbol", "")).upper() for p in positions
                            if not p.get("pending_close") and str(p.get("strategy", "scalp")).lower() != "cash"}
            pool = [x for x in symbols if x not in foreign_held and cash_category_allowed(self.client, x, settings)]
            if pool:
                batch_size = max(4, min(16, int(settings.get("cash_scan_batch_size", 12) or 12)))
                offset = self._cash_scan_offset % len(pool)
                batch = (pool[offset:] + pool[:offset])[:batch_size]
                self._cash_scan_offset = (offset + len(batch)) % len(pool)
                strength_map = cash_currency_strength(self.client, batch)
                status["currency_strength"] = {k: round(v, 5) for k, v in strength_map.items()}
                status["currency_strength_updated_at"] = int(self._clock())
                cash_positions = [p for p in positions if str(p.get("strategy", "")).lower() == "cash" and not p.get("pending_close")]
                for symbol in batch:
                    if self._stop.is_set(): break
                    sig = safely(cash_sig, self.client, symbol, strength_map, cash_positions, settings, equity)
                    if sig: signals.append(sig)
                signals.sort(key=lambda x: float(x.get("quality_score", 0) or 0), reverse=True)
                status["scanner_batch"] = list(batch)
            else:
                status["scanner_batch"] = []
        elif mode == "swing":
            # Swing trades only symbols explicitly saved in this account's Swing watchlist.
            swing_watchlist = settings.get("swing_watchlist", [])
            swing_symbols = [symbol for symbol in swing_watchlist if symbol in symbols]
            if swing_symbols:
                signals = [x for x in (safely(swing_sigs, self.client, swing_symbols) or [])
                           if x.get("symbol") in swing_symbols and x.get("symbol") not in held]
            else:
                signals = []
        elif mode == "day":
            # Day strategy scans the complete broker-verified tradable universe.
            # Unlike Swing, it does not require a manually maintained whitelist.
            day_symbols = [symbol for symbol in symbols if symbol not in held]
            signals = [item for item in (safely(day_sigs, self.client, day_symbols) or [])
                       if item.get("symbol") in day_symbols]
        status["signals_found"] = len(signals)
        status["scan_stage"] = "evaluating_signals" if signals else "no_signal"
        status["candidate_symbols"] = (len(universe) if mode == "scalp" else
                                       len(pool) if mode in ("scalp_money", "cash") else
                                       len(swing_symbols) if mode == "swing" else len(day_symbols))
        for sig in signals:
            if self._stop.is_set() or not self.state.get("strategy_running", {}).get(mode, False):
                break
            status["entry_attempts"] = int(status.get("entry_attempts", 0) or 0) + 1
            status["last_entry_signal"] = {
                "symbol": str(sig.get("symbol", "")).upper(),
                "side": str(sig.get("side", "")).lower(),
                "setup_type": str(sig.get("setup_type", "general")),
                "quality_score": _fin(sig.get("quality_score")),
                "at": int(self._clock()),
            }
            positions = self.db.list_positions(self.user_id, self.account_label)
            strategy_open = [p for p in positions if not p.get("pending_close")
                              and str(p.get("strategy", "scalp")).lower() == mode]
            if len(strategy_open) >= strategy_max_positions_for(settings, mode):
                break
            status["scan_stage"] = "preparing_entry"
            status["last_entry_result"] = {
                "status": "preflight_started",
                "symbol": str(sig.get("symbol", "")).upper(),
                "side": str(sig.get("side", "")).lower(),
                "at": int(self._clock()),
            }
            outcome = self._try_open(sig, settings, equity, start, today)
            if outcome:
                if mode == "cash":
                    with contextlib.suppress(Exception):
                        self.db.record_cash_learning(self.user_id, self.account_label, check.mode,
                            "entry_rejected", {"symbol": sig.get("symbol"), "side": sig.get("side"),
                            "reason": outcome.get("reason"), "quality_score": sig.get("quality_score"),
                            "grid_level": sig.get("grid_level"), "grid_spacing": sig.get("grid_spacing")})
                self.state["last_entry_rejection"] = outcome
                status["last_entry_rejection"] = outcome
                reason = str(outcome.get("reason") or "unspecified rejection")
                counts = status.setdefault("entry_rejections_by_reason", {})
                counts[reason] = int(counts.get(reason, 0) or 0) + 1
                status["last_entry_result"] = {
                    "status": "rejected",
                    "symbol": str(sig.get("symbol", "")).upper(),
                    "side": str(sig.get("side", "")).lower(),
                    "reason": reason,
                    "at": int(self._clock()),
                }

    # ---------------- entry validation and execution ----------------
    def _validate_signal(self, sig):
        if not isinstance(sig, dict):
            return "signal is not an object"
        symbol, side = str(sig.get("symbol") or "").upper(), str(sig.get("side") or "").lower()
        atr_value = _fin(sig.get("atr"))
        if not _sym_ok(symbol): return "signal has an invalid symbol"
        if side not in ("buy", "sell"): return "signal side must be buy or sell"
        if str(sig.get("strategy", "")).lower() not in STRATEGY_TIMEFRAME_SECONDS: return "signal has an unknown strategy"
        if atr_value is None or atr_value <= 0: return "signal has no valid ATR"
        return ""

    def _intent_key(self, sig):
        strategy = str(sig.get("strategy", "scalp")).lower()
        bucket = sig.get("signal_id") or int(self._clock() // STRATEGY_TIMEFRAME_SECONDS.get(strategy, 300))
        raw = f"{self.user_id}|{self.account_label}|{strategy}|{str(sig['symbol']).upper()}|{sig['side']}|{bucket}"
        return hashlib.sha256(raw.encode()).hexdigest()[:40]

    def _reject(self, sig, reason):
        info = {"symbol": sig.get("symbol") if isinstance(sig, dict) else None, "reason": reason, "at": int(self._clock())}
        self.state["last_entry_rejection"] = info
        return info

    def _try_open(self, sig, settings, equity, start, today):
        """Returns None when an order was placed, otherwise a rejection dict explaining why not."""
        bad = self._validate_signal(sig)
        if bad: return self._reject(sig, bad)
        symbol, strategy = str(sig["symbol"]).upper(), str(sig["strategy"]).lower()
        settings = account_settings_for_strategy(settings, strategy)
        sig = dict(sig, symbol=symbol)
        original_side = str(sig["side"]).lower()
        session = adaptive_session_utc()
        # Adaptive learning is on by default for every strategy (direction + context + gates).
        learning_scope = self.cash_learning if strategy == "cash" else self.learning
        learning_on = settings.get("adaptive_learning") is not False
        if learning_on and settings.get("learning_direction_override") is not False:
            decision = _al_direction_decision(learning_scope, strategy, symbol, session, sig.get("setup_type", "general"), original_side)
            if decision.get("changed"):
                self.db.record_learning_decision(self.user_id, learning_scope.learning_label, "direction_override", strategy, symbol,
                                                 {k: decision.get(k) for k in ("original_side", "side", "status", "reason")})
            sig["side"] = decision.get("side", original_side)
            sig["direction_learning"] = decision
        sig["original_signal_side"] = original_side
        side = sig["side"]
        ok_ctx, ctx_reason = _al_should_allow_context(learning_scope, strategy, symbol, session, side)
        if not ok_ctx:
            self.db.record_learning_decision(self.user_id, learning_scope.learning_label, "context_block", strategy, symbol, {"reason": ctx_reason})
            return self._reject(sig, ctx_reason)
        if not cache_instrument_conditions(self.client, symbol, force=True):
            return self._reject(sig, "instrument metadata is unavailable or unsupported")
        spec = contract_spec(symbol, self.client)
        conditions = self.client._instrument_specs.get(symbol, {}).get("conditions")
        if not spec or not isinstance(conditions, dict) or conditions.get("trade_mode") != "enabled":
            return self._reject(sig, "instrument is not currently tradable")
        blocked, news_reason = _high_impact_news_blocked(symbol)
        if blocked: return self._reject(sig, news_reason or "high-impact news window")
        ok_session, session_reason = _market_session_allowed(trade_mode=conditions.get("trade_mode"))
        if not ok_session: return self._reject(sig, session_reason)
        atr_value = float(sig["atr"])
        if settings["structure_confirmation"]:
            tf = "M15" if strategy in ("scalp", "scalp_money") else "H4"
            veto, why = structure_veto(side, market_structure(cached(self.client, symbol, tf, 120)))
            if veto: return self._reject(sig, why)
        try:
            tick = self.client.get_tick(symbol)
            bid, ask = float(tick["bid"]), float(tick["ask"])
        except Exception:
            return self._reject(sig, "a fresh bid/ask quote is unavailable")
        if not all(math.isfinite(x) and x > 0 for x in (bid, ask)) or ask <= bid:
            return self._reject(sig, "broker returned an invalid bid/ask quote")
        stop_atr, target_atr = float(settings["stop_loss_atr"]), float(settings["take_profit_atr"])
        # Adaptive learning ON by default: tighten execution filters from closed-trade evidence
        # and current volatility regime (never loosens hard risk caps).
        exec_settings = dict(settings)
        if settings.get("adaptive_learning") is not False:
            try:
                base_exec = {
                    "max_spread_atr_pct": float(settings.get("max_spread_atr_pct", 25.0)),
                    "symbol_cooldown_minutes": max(0, int(float(settings.get("symbol_cooldown_seconds", 180)) / 60)),
                                        "max_open_positions": int(strategy_max_positions_for(settings, strategy)),
                    "max_atr_ratio_pct": float(settings.get("max_atr_ratio_pct", 250.0)),
                    "currency_exposure_cap_pct": float(settings.get("currency_exposure_cap_pct", 2.0)),
                    "max_slippage_atr_pct": float(settings.get("max_slippage_atr_pct", 10.0)),
                }
                learned = adaptive_execution_settings(strategy, base_exec)
                try:
                    tf0 = "M5" if strategy in ("scalp", "scalp_money") else "H4"
                    _cur, ratio0 = volatility_atr_baseline(cached(self.client, symbol, tf0, 120), 14, 30, 5)
                except Exception:
                    ratio0 = None
                learned = market_adaptive_execution_settings(strategy, learned, ratio0)
                for k in ("max_spread_atr_pct", "max_atr_ratio_pct", "max_slippage_atr_pct", "currency_exposure_cap_pct"):
                    if k in learned and learned[k] is not None:
                        exec_settings[k] = min(float(exec_settings.get(k, learned[k])), float(learned[k]))
                if "symbol_cooldown_minutes" in learned and learned["symbol_cooldown_minutes"] is not None:
                    exec_settings["symbol_cooldown_seconds"] = max(
                        int(exec_settings.get("symbol_cooldown_seconds", 0) or 0),
                        int(learned["symbol_cooldown_minutes"]) * 60)
            except Exception:
                pass
        spread = spread_cost_metrics(bid, ask, atr_value, target_atr)
        if spread is None: return self._reject(sig, "spread cost could not be calculated")
        # Scalp and Scalp Money do not reject entries solely for a high spread.
        # Spread remains diagnostic for Scalp Money and does not alter its risk
        # or configured position cap. Day and Swing retain their configured cap.
        if strategy not in ("scalp", "scalp_money") and spread["spread_atr_pct"] > float(exec_settings["max_spread_atr_pct"]):
            return self._reject(sig, f"spread {spread['spread_atr_pct']:.1f}% of ATR exceeds the {exec_settings['max_spread_atr_pct']:.1f}% limit")
        try:
            tf = "M5" if strategy in ("scalp", "scalp_money") else "H4"
            current_atr, ratio = volatility_atr_baseline(cached(self.client, symbol, tf, 120), 14, 30, 5)
        except Exception:
            current_atr = ratio = None
        if current_atr is None or ratio is None or ratio > float(exec_settings["max_atr_ratio_pct"]):
            return self._reject(sig, "abnormal or unverified volatility")
        guard = self._frequency_guard(strategy, symbol, settings)
        if guard: return self._reject(sig, guard)
        positions = self.db.list_positions(self.user_id, self.account_label)
        same_symbol = [p for p in positions
                       if str(p.get("symbol", "")).upper() == symbol and not p.get("pending_close")]
        if strategy not in ("scalp_money", "cash") and same_symbol:
            return self._reject(sig, "a position is already open on this symbol")
        if strategy == "cash":
            conflicting = [p for p in same_symbol if str(p.get("strategy", "scalp")).lower() != "cash"
                           or str(p.get("side", "")).lower() != str(side).lower()]
            if conflicting:
                return self._reject(sig, "CASH basket cannot mix strategies or opposite directions")
            signal_id = sig.get("signal_id")
            if signal_id and any(p.get("signal_id") == signal_id for p in same_symbol):
                return self._reject(sig, "this CASH candle signal has already been used")
        if strategy == "scalp_money":
            conflicting = [p for p in same_symbol
                           if str(p.get("strategy", "scalp")).lower() != "scalp_money"
                           or str(p.get("side", "")).lower() != str(side).lower()]
            if conflicting:
                return self._reject(sig, "Scalp Money basket cannot mix strategies or opposite directions")
            signal_id = sig.get("signal_id")
            if signal_id and any(p.get("signal_id") == signal_id for p in same_symbol):
                return self._reject(sig, "this Scalp Money candle signal has already been used")
        base_risk = min(float(settings["risk_per_trade"]), HARD_MAX_RISK_PER_TRADE)
        cash_basket = []
        cash_grid_multiplier = 1.0
        if strategy == "cash":
            cash_basket = [p for p in positions if str(p.get("strategy", "")).lower() == "cash"
                           and str(p.get("basket_id") or "") == str(sig.get("basket_id") or "")]
            basket_floating_pnl = sum(float(p.get("pnl", p.get("unrealized_pnl", 0)) or 0) for p in cash_basket)
            cash_grid_multiplier = cash_grid_risk_multiplier(
                len(cash_basket), basket_floating_pnl, equity,
                settings.get("cash_max_basket_loss_pct", 2.0))
            # Risk-based lot-size reduction, not martingale escalation: each
            # additional grid entry receives no more risk than the prior one.
            base_risk *= cash_grid_multiplier
            sig["grid_level"] = len(cash_basket)
            sig["cash_grid_risk_multiplier"] = round(cash_grid_multiplier, 6)
        if strategy == "scalp_money":
            # Market volatility may reduce configured risk; spread never does.
            if ratio > 300:
                base_risk *= 0.5
            elif ratio > 220:
                base_risk *= 0.75
        factor = 1.0 if strategy == "scalp_money" else spread_cost_risk_multiplier(
            spread["spread_target_pct"], sig.get("strength", 0.0)
        )
        requested = RiskManager.clamp_risk_fraction(base_risk * min(1.0, factor))
        if strategy == "cash":
            used_basket_risk = sum(max(0.0, _fin(p.get("risk_usd"), 0.0) or 0.0) for p in cash_basket)
            max_basket_risk = equity * float(settings.get("cash_max_basket_risk_pct", 3.0)) / 100.0
            if used_basket_risk + requested * equity > max_basket_risk + 1e-8:
                return self._reject(sig, "CASH basket risk cap would be exceeded")
        daily = self.db.get_daily_risk(self.user_id, today, self.account_label) or {}
        control = self.db.get_account_control(self.user_id, self.account_label)
        max_open = strategy_max_positions_for(settings, strategy)
        today_trades = []
        try:
            for t in (self.db.list_trades(self.user_id, account_label=self.account_label) or []):
                ts = t.get("closed_at") if t.get("closed_at") is not None else t.get("time")
                if ts is None:
                    continue
                if isinstance(ts, (int, float)):
                    sec = float(ts) / (1000.0 if float(ts) > 1e12 else 1.0)
                    day = datetime.fromtimestamp(sec, tz=timezone.utc).strftime("%Y-%m-%d")
                else:
                    day = str(ts)[:10]
                if day == today:
                    today_trades.append(t)
        except Exception:
            today_trades = []
        strat_loss = strategy_day_loss_fraction(start, positions, today_trades, strategy)
        daily_limit = float(settings.get("daily_loss_limit_pct", 5.0)) / 100.0
        decision = RiskManager.approve_entry(equity=equity, day_start_equity=start, positions=positions,
                                             requested_risk=requested, max_positions=max_open, daily_limit=daily_limit,
                                             emergency_stopped=control["emergency_stopped"], strategy=strategy,
                                             strategy_daily_loss_fraction=strat_loss)
        if not decision.allowed: return self._reject(sig, "risk limit: " + decision.reason)
        risk = decision.risk_fraction
        entry = ask if side == "buy" else bid
        exposure_cap = float(settings["currency_exposure_cap_pct"]) / 100.0
        ok_exp, why_exp = _currency_exposure_allowed(symbol, side, risk, positions, exposure_cap)
        if not ok_exp: return self._reject(sig, why_exp)
        stop_distance = stop_atr * atr_value
        sl = entry - stop_distance if side == "buy" else entry + stop_distance
        tp = entry + target_atr * atr_value if side == "buy" else entry - target_atr * atr_value
        stop_validation_spread = 0.0 if strategy == "scalp_money" else ask - bid
        ok_stops, why_stops = RiskManager.validate_stops(side, entry, sl, tp, atr=atr_value, spread=stop_validation_spread,
                                                         min_distance=broker_min_stop_distance(conditions), max_sl_atr=8.0)
        if not ok_stops: return self._reject(sig, "stop validation: " + why_stops)
        try:
            usd_q = usd_per_quote(self.client, symbol, spec[1], entry)
            lots, sizing = broker_lot_size(symbol, equity, risk, stop_distance, usd_q, conditions, client=self.client)
        except Exception as exc:
            return self._reject(sig, "sizing failed: " + _redact_diagnostic_text(exc))
        if not math.isfinite(float(lots)) or lots <= 0:
            self.state["last_sizing_rejection"] = {
                "symbol": symbol,
                "required_equity_usd": round(float(sizing.get("required_equity", 0.0) or 0.0), 4),
                "configured_risk_pct": round(float(risk) * 100.0, 4),
                "risk_budget_usd": round(float(sizing.get("risk_budget", 0.0) or 0.0), 4),
                "minimum_volume": float(sizing.get("minimum_volume", 0.0) or 0.0),
                "minimum_trade_risk_usd": round(float(sizing.get("minimum_trade_risk", 0.0) or 0.0), 4),
                "loss_per_lot_usd": round(float(sizing.get("loss_per_lot", 0.0) or 0.0), 4),
                "stop_distance": float(sizing.get("stop_distance", 0.0) or 0.0),
                "reason": "broker minimum volume would exceed this strategy's configured risk budget",
            }
            return self._reject(sig, "broker minimum volume exceeds the allowed risk budget")
        actual_risk_usd = float(sizing.get("estimated_trade_risk", lots * sizing["loss_per_lot"]))
        if actual_risk_usd > HARD_MAX_RISK_PER_TRADE * equity + 1e-9 or actual_risk_usd > risk * equity * (1 + 1e-9):
            return self._reject(sig, "sized stop-loss exposure exceeds the approved risk")   # defence in depth
        per_unit = float(lots) * float(sizing["loss_per_lot"]) / stop_distance
        return self._submit(sig, settings, symbol, strategy, side, lots, entry, sl, tp, atr_value, stop_distance,
                            risk, actual_risk_usd, per_unit, equity, start, today, strat_loss, spec, conditions)

    def _frequency_guard(self, strategy, symbol, settings):
        now = datetime.now(timezone.utc)
        last_close = None
        for trade in self.db.list_trades(self.user_id, limit=1000, account_label=self.account_label):
            if str(trade.get("strategy", "scalp")).lower() != strategy:
                continue
            try:
                stamp = datetime.fromtimestamp(float(trade.get("time", 0)), timezone.utc)
            except (TypeError, ValueError, OverflowError, OSError):
                continue
            if str(trade.get("symbol", "")).upper() == symbol:
                last_close = stamp if last_close is None or stamp > last_close else last_close
        cooldown = int(settings.get("symbol_cooldown_seconds", 0))
        if last_close is not None and cooldown > 0:
            left = cooldown - (now - last_close).total_seconds()
            if left > 0: return f"symbol cooldown active for {int(left)} seconds"
        return ""

    def _submit(self, sig, settings, symbol, strategy, side, lots, entry, sl, tp, atr_value, stop_distance,
                risk, risk_usd, per_unit, equity, start, today, strat_loss, spec, conditions):
        key = self._intent_key(sig)
        with self._order_lock:
            if self._stop.is_set():
                return self._reject(sig, "engine is stopping")
            if not self.state.get("strategy_running", {}).get(strategy, False):
                return self._reject(sig, "strategy was paused or ended before order submission")
            # REAL authorization is checked at engine start and in the account-supervisor
            # cycle; it is deliberately not re-checked for every individual order.
            if self._platform_halted():
                return self._reject(sig, "trading is halted platform-wide by the owner")
            if self.db.get_account_control(self.user_id, self.account_label)["emergency_stopped"]:
                return self._reject(sig, "emergency stop is active")
            active = self.db.list_order_intents(self.user_id, self.account_label, active_only=True)
            if active:
                return self._reject(sig, "an earlier order is still unresolved; waiting for reconciliation")
            try:
                live_ids = {str(x.get("position_id", x.get("id"))) for x in _with_retry(self.client.get_positions, sleep=self._sleep)}
            except Exception:
                return self._reject(sig, "broker positions could not be re-read before ordering")
            stored = self.db.list_positions(self.user_id, self.account_label)
            if live_ids - {str(p.get("id")) for p in stored}:
                return self._reject(sig, "broker has untracked positions; reconcile before ordering")
            final = RiskManager.approve_entry(equity=equity, day_start_equity=start, positions=stored, requested_risk=risk,
                                              max_positions=strategy_max_positions_for(settings, strategy),
                                              daily_limit=float(settings.get("daily_loss_limit_pct", 5.0)) / 100.0,
                                              strategy=strategy, strategy_daily_loss_fraction=strat_loss)
            if not final.allowed or final.risk_fraction + 1e-9 < risk:
                return self._reject(sig, "risk limit at submission: " + (final.reason or "budget changed"))
            created, row = self.db.create_order_intent(self.user_id, self.account_label, key, strategy, symbol, side, lots)
            if not created:
                return self._reject(sig, f"duplicate order prevented (intent {row['status']})")
            stage = str(sig.get("stage", "A")).upper()
            stage_cfg = SCALP_MONEY_STAGES.get(stage, SCALP_MONEY_STAGES["A"])
            basket_id = (f"scalp_money:{symbol}:{side}" if strategy == "scalp_money" else
                         str(sig.get("basket_id") or f"cash:{symbol}:{side}") if strategy == "cash" else None)
            basket_members = [p for p in stored if p.get("basket_id") == basket_id] if basket_id else []
            basket_starts = [_fin(p.get("basket_created_at") or p.get("opened_at")) for p in basket_members]
            basket_starts = [value for value in basket_starts if value is not None and value > 0]
            opened_at = self._clock()
            plan = {"symbol": symbol, "side": side, "lots": lots, "entry": entry, "sl": sl, "tp": tp, "strategy": strategy,
                    "atr": atr_value, "initial_risk": stop_distance, "risk": risk, "risk_usd": risk_usd,
                    "usd_per_unit": per_unit, "setup_type": sig.get("setup_type", "general"),
                    "session": adaptive_session_utc(), "original_signal_side": sig.get("original_signal_side", side),
                    "partial_taken": False, "break_even_moved": False, "trailing_stop_active": False,
                    "opened_at": opened_at, "pnl": 0.0,
                    "basket_id": basket_id,
                    "basket_tp_rr": _fin(settings.get("basket_tp_rr"), 1.0) if strategy == "scalp_money" else _fin(settings.get("cash_basket_tp_rr"), 1.5) if strategy == "cash" else None,
                    "basket_created_at": min(basket_starts) if basket_starts else (opened_at if strategy == "scalp_money" else None),
                    "max_hold_seconds": int(stage_cfg.get("max_hold_minutes", 60)) * 60 if strategy == "scalp_money" else 0,
                    "signal_id": sig.get("signal_id") if strategy == "scalp_money" else None,
                    "stage": stage if strategy == "scalp_money" else None,
                    "cash_grid_level": int(sig.get("grid_level", len(basket_members))) if strategy == "cash" else None,
                    "cash_grid_spacing": _fin(sig.get("grid_spacing")) if strategy == "cash" else None,
                    "cash_grid_risk_multiplier": _fin(sig.get("cash_grid_risk_multiplier"), 1.0) if strategy == "cash" else None,
                    "cash_strength_snapshot": sig.get("currency_strength") if strategy == "cash" else None,
                    "cash_auto_basket_management": bool(settings.get("cash_auto_basket_management", True)) if strategy == "cash" else None,
                    "basket_max_loss_pct": float(settings.get("cash_max_basket_loss_pct", 2.0)) if strategy == "cash" else None,
                    "max_hold_seconds": int(float(settings.get("cash_max_hold_minutes", 240)) * 60) if strategy == "cash" else int(stage_cfg.get("max_hold_minutes", 60)) * 60 if strategy == "scalp_money" else 0}
            self.db.update_order_intent(self.user_id, self.account_label, key, "submitted", detail=json.dumps(plan, default=str))
            try:
                result = self.client.place_order(symbol, side, lots, sl, tp, idempotency_key=key)
            except BrokerRejectedError as exc:
                self.db.update_order_intent(self.user_id, self.account_label, key, "rejected", detail=str(exc)[:250])
                return self._reject(sig, "broker rejected the order: " + _redact_diagnostic_text(exc))
            except Exception as exc:
                # Outcome unknown. Never resubmit: reconciliation decides whether a position exists.
                self.db.update_order_intent(self.user_id, self.account_label, key, "unknown", detail=json.dumps(plan, default=str))
                self.state["unresolved_order"] = key
                return self._reject(sig, "order outcome unknown; waiting for reconciliation: " + _redact_diagnostic_text(exc))
            return self._record_fill(sig, plan, result, key, lots, entry, atr_value, settings, symbol, side, equity)

    def _record_fill(self, sig, plan, result, key, lots, entry, atr_value, settings, symbol, side, equity):
        broker_id = result.get("position_id") if isinstance(result, dict) else None
        if not broker_id:
            self.db.update_order_intent(self.user_id, self.account_label, key, "unknown", detail=json.dumps(plan, default=str))
            return self._reject(sig, "broker did not return a trackable position; waiting for reconciliation")
        item = result.get("position") if isinstance(result.get("position"), dict) else {}
        if str(plan.get("strategy", "")).lower() == "cash":
            # CASH is not marked filled until a fresh broker position snapshot contains the
            # returned position ID. Unknown outcomes remain unresolved and are reconciled later.
            try:
                broker_snapshot = self.client.get_positions()
                confirmed_row = next((x for x in broker_snapshot if isinstance(x, dict)
                    and str(x.get("position_id", x.get("id"))) == str(broker_id)), None)
            except Exception as verify_error:
                self.db.update_order_intent(self.user_id, self.account_label, key, "unknown",
                    position_id=str(broker_id), detail=json.dumps(plan, default=str))
                self.state["unresolved_order"] = key
                return self._reject(sig, "CASH order returned an ID but broker confirmation is unavailable: " + _redact_diagnostic_text(verify_error))
            if not isinstance(confirmed_row, dict):
                self.db.update_order_intent(self.user_id, self.account_label, key, "unknown",
                    position_id=str(broker_id), detail=json.dumps(plan, default=str))
                self.state["unresolved_order"] = key
                return self._reject(sig, "CASH order is awaiting broker position confirmation; reconciliation will retry")
            item = confirmed_row
        filled = _fin(item.get("volume"), lots)
        if filled > lots + 1e-8:                                   # more than ordered: close it and stop
            try: self.client.close_position(str(broker_id), idempotency_key=f"over-{key}")
            finally: self._halt("Broker filled more volume than ordered; position closed and engine stopped")
            self.db.update_order_intent(self.user_id, self.account_label, key, "failed", position_id=str(broker_id), detail="overfill")
            return self._reject(sig, "overfill detected")
        position = dict(plan, id=str(broker_id))
        if filled < lots - 1e-8:                                   # partial fill: size the records to what exists
            scale = filled / lots
            position.update(lots=filled, usd_per_unit=plan["usd_per_unit"] * scale, risk_usd=plan["risk_usd"] * scale,
                            partial_fill=True)
            self._record_management(position, "Partial fill", requested=lots, filled=filled)
        fill_raw = next((v for v in (_fin(item.get(k)) for k in ("open_price", "entry_price", "price_open", "price", "avg_price"))
                         if v and v > 0), None)
        if fill_raw is None:
            # The broker payload did not include a fill price (field names are unconfirmed). Estimate
            # it from the live quote so the slippage and exposure guards still run; if even that is
            # unavailable the position cannot be verified and is closed below.
            try:
                quote = self.client.get_tick(symbol)
                fill_raw = float(quote["ask"] if side == "buy" else quote["bid"])
                position["fill_estimated"] = True
            except Exception:
                fill_raw = None
        slippage_pct = None
        real_risk_usd = None
        if fill_raw and fill_raw > 0:
            adverse = max(0.0, fill_raw - entry) if side == "buy" else max(0.0, entry - fill_raw)
            slippage_pct = adverse / atr_value * 100.0
            position["entry"] = fill_raw
            position["initial_risk"] = abs(fill_raw - float(position["sl"]))
            real_risk_usd = abs(fill_raw - float(position["sl"])) * float(position["usd_per_unit"])
            position["risk_usd"] = real_risk_usd
            position["risk"] = real_risk_usd / equity if equity > 0 else position.get("risk")
        position["slippage_atr_pct"] = slippage_pct
        stored = self.db.list_positions(self.user_id, self.account_label)
        if str(plan.get("strategy", "")).lower() == "cash" and real_risk_usd is not None:
            basket_id = str(plan.get("basket_id") or "")
            existing_basket_risk = sum(max(0.0, _fin(x.get("risk_usd"),0.0) or 0.0) for x in stored
                if str(x.get("strategy","")).lower()=="cash" and str(x.get("basket_id") or "")==basket_id)
            basket_cap = equity * float(settings.get("cash_max_basket_risk_pct",3.0)) / 100.0
            if existing_basket_risk + real_risk_usd > basket_cap + 1e-8:
                try:
                    self.client.close_position(str(broker_id), idempotency_key=f"cash-risk-cap-{key}")
                    fresh = self.client.get_positions()
                    if any(str(x.get("position_id",x.get("id"))) == str(broker_id) for x in fresh if isinstance(x,dict)):
                        raise RuntimeError("broker still reports the over-cap CASH fill open")
                    self.db.update_order_intent(self.user_id,self.account_label,key,"failed",
                        position_id=str(broker_id),detail="CASH basket risk cap exceeded after broker fill")
                    return self._reject(sig,"CASH fill was closed because actual broker fill risk exceeded the basket risk cap")
                except Exception as close_error:
                    self.db.update_order_intent(self.user_id,self.account_label,key,"unknown",
                        position_id=str(broker_id),detail=json.dumps(plan,default=str))
                    self.state["unresolved_order"] = key
                    self.state.setdefault("strategy_status",{}).setdefault("cash",{})["last_error"] = "Over-cap CASH fill close is unresolved: "+_redact_diagnostic_text(close_error)
                    self._entries_blocked = self._entries_blocked or "unresolved CASH over-cap fill; reconcile broker position before new entries"
                    return self._reject(sig,"CASH over-cap fill is unresolved; entries remain blocked until broker reconciliation confirms its state")
        stored.append(position)
        try:
            self.db.replace_positions(self.user_id, stored, self.account_label)
        except Exception as persist_error:
            try:
                self.client.close_position(str(broker_id), idempotency_key=f"persist-{key}")
            except Exception as close_error:
                self.state["critical_untracked_position"] = {"broker_position_id": str(broker_id), "symbol": symbol,
                                                              "persist_error": type(persist_error).__name__,
                                                              "close_error": type(close_error).__name__}
            self._halt("Could not persist the broker-confirmed position; emergency close attempted")
            raise RuntimeError("Could not persist the broker-confirmed position; emergency close attempted") from persist_error
        self.db.update_order_intent(self.user_id, self.account_label, key, "confirmed", position_id=str(broker_id),
                                    operation_id=str((result.get("operation") or {}).get("operation_id", "")) or None)
        self.state.pop("unresolved_order", None)
        self.state["positions"] = stored
        strategy_status = self.state.setdefault("strategy_status", {}).setdefault(str(plan.get("strategy", "")).lower(), {})
        strategy_status["entry_fills_confirmed"] = int(strategy_status.get("entry_fills_confirmed", 0) or 0) + 1
        if str(plan.get("strategy", "")).lower() == "cash":
            with contextlib.suppress(Exception):
                self.db.record_cash_learning(self.user_id, self.account_label, self.state.get("account_mode", "demo"),
                    "entry_fill", {"symbol": symbol, "side": side, "basket_id": plan.get("basket_id"),
                    "lots": float(filled), "risk_usd": float(position.get("risk_usd", 0) or 0),
                    "grid_level": plan.get("cash_grid_level"), "grid_spacing": plan.get("cash_grid_spacing"),
                    "grid_risk_multiplier": plan.get("cash_grid_risk_multiplier"),
                    "currency_strength": plan.get("cash_strength_snapshot"), "quality_score": sig.get("quality_score")})
        strategy_status["last_entry_result"] = {
            "status": "broker_fill_confirmed",
            "symbol": symbol,
            "side": side,
            "position_id": str(broker_id),
            "lots": float(filled),
            "risk_pct": round(float(position.get("risk", 0.0) or 0.0) * 100.0, 4),
            "at": int(self._clock()),
        }
        self._record_management(position, "Position opened", lots=position["lots"], stop_loss=position["sl"],
                                take_profit=position["tp"], risk_pct=round(plan["risk"] * 100, 4))
        max_slip = float(settings["max_slippage_atr_pct"])
        approved_risk = min(HARD_MAX_RISK_PER_TRADE, _fin(plan.get("risk"), HARD_MAX_RISK_PER_TRADE))
        over_risk = real_risk_usd is not None and real_risk_usd > approved_risk * equity * (1 + 1e-9)
        slippage_exceeded = (str(plan.get("strategy", "")).lower() != "scalp_money"
                             and slippage_pct is not None and slippage_pct > max_slip)
        if slippage_pct is None or slippage_exceeded or over_risk:
            try:
                self.client.close_position(str(broker_id), idempotency_key=f"slip-{key}")
                reason = ("actual stop-loss exposure exceeded configured per-trade risk" if over_risk else
                          ("Fill rejected by slippage guard" if slippage_exceeded else "Fill price unavailable; closed"))
                self._record_management(position, "Fill closed: " + reason)
                strategy_status["last_entry_result"] = {
                    "status": "fill_closed_by_safety_guard",
                    "symbol": symbol,
                    "side": side,
                    "position_id": str(broker_id),
                    "reason": reason,
                    "at": int(self._clock()),
                }
            except Exception as close_error:
                self._halt("Fill safety close failed; reconcile before restarting")
                self.state["last_management_error"] = _redact_diagnostic_text(close_error)
        return None


VERIFIED_PNL = app_database.VERIFIED_PNL_STATUS

# ---------- PER-ACCOUNT RUNTIME REGISTRY ----------
@dataclass
class UserRuntime:
    user_id: int
    account_label: str
    client: object
    engine: object
    state: dict = field(default_factory=dict)
    lock: object = field(default_factory=threading.RLock)
    running: bool = False

class UserRuntimeManager:
    """Owns one independent client and engine per authenticated (user, account). Runtimes are
    never shared, and a runtime is only created from credentials decrypted for its own user."""
    def __init__(self, credential_loader, client_factory, engine_factory):
        self._credential_loader, self._client_factory, self._engine_factory = credential_loader, client_factory, engine_factory
        self._runtimes = {}
        self._lock = threading.RLock()

    @staticmethod
    def _key(user_id, account_label):
        uid = int(user_id)
        label = str(account_label or "").strip()
        if uid <= 0: raise ValueError("Authenticated user id is required")
        if not label or len(label) > 48: raise ValueError("A valid account label is required")
        return uid, label

    def get(self, user_id, account_label="primary"):
        key = self._key(user_id, account_label)
        with self._lock:
            runtime = self._runtimes.get(key)
            if runtime is not None:
                return runtime
            account = self._credential_loader(*key)
            if not account or not account.get("credentials"):
                raise RuntimeError("Connect this user's Exness account first")
            client = self._client_factory(dict(account["credentials"]))
            state = {"user_id": key[0], "account_label": key[1], "running": False, "positions": [], "equity": 0.0}
            lock = threading.RLock()
            try:
                engine = self._engine_factory(key[0], client, state, lock, key[1])
            except Exception:
                try: client.close()
                except Exception: pass
                raise
            runtime = UserRuntime(key[0], key[1], client, engine, state, lock, False)
            self._runtimes[key] = runtime
            return runtime

    def peek(self, user_id, account_label="primary"):
        with self._lock:
            return self._runtimes.get(self._key(user_id, account_label))

    def is_running(self, user_id, account_label="primary"):
        runtime = self.peek(user_id, account_label)
        return bool(runtime and (runtime.state.get("running") or runtime.engine.is_running()))

    def evict(self, user_id, account_label="primary"):
        key = self._key(user_id, account_label)
        with self._lock:
            runtime = self._runtimes.get(key)
            if runtime is None:
                return True
            with runtime.lock:
                if runtime.state.get("running") or runtime.engine.is_running():
                    return False
                self._runtimes.pop(key, None)
                try: runtime.client.close()
                except Exception: pass
                return True

    def stop_user(self, user_id):
        uid = int(user_id)
        with self._lock:
            runtimes = [r for (owner, _), r in self._runtimes.items() if owner == uid]
        errors = []
        for runtime in runtimes:
            try:
                stopped = runtime.engine.stop()
                runtime.running = not stopped
                if not stopped: errors.append((uid, runtime.account_label, "still_running"))
            except Exception as exc:
                errors.append((uid, runtime.account_label, type(exc).__name__))
        return errors

    def stop_all(self):
        with self._lock:
            runtimes = list(self._runtimes.values())
        errors = []
        for runtime in runtimes:
            try:
                stopped = runtime.engine.stop()
                runtime.running = not stopped
                if not stopped: errors.append((runtime.user_id, runtime.account_label, "still_running"))
            except Exception as exc:
                errors.append((runtime.user_id, runtime.account_label, type(exc).__name__))
        return errors

    def runtimes(self):
        with self._lock:
            return list(self._runtimes.values())

    def runtime_count(self):
        with self._lock:
            return len(self._runtimes)

    def running_count(self):
        with self._lock:
            return sum(1 for r in self._runtimes.values() if r.engine.is_running())


class _AttemptLimiter:
    """Bounded in-memory sliding-window limiter (per process). Keys are pruned so an attacker
    cannot grow memory by rotating addresses or e-mail strings."""
    def __init__(self, limit, window, max_keys=20000):
        self.limit, self.window, self.max_keys = limit, window, max_keys
        self._hits, self._lock = {}, threading.Lock()
    def _fresh(self, key, now):
        return [t for t in self._hits.get(key, []) if now - t < self.window]
    def blocked(self, key):
        now = time.time()
        with self._lock:
            return len(self._fresh(key, now)) >= self.limit
    def hit(self, key):
        now = time.time()
        with self._lock:
            if len(self._hits) >= self.max_keys:
                for stale in [k for k, v in self._hits.items() if not any(now - t < self.window for t in v)]:
                    self._hits.pop(stale, None)
                if len(self._hits) >= self.max_keys:
                    self._hits.clear()
            self._hits[key] = self._fresh(key, now) + [now]
    def clear(self, key):
        with self._lock:
            self._hits.pop(key, None)
    def retry_after(self, key):
        now = time.time()
        with self._lock:
            fresh = self._fresh(key, now)
            return max(1, int(self.window - (now - fresh[0]))) if len(fresh) >= self.limit else 0

# ---------- AUTHENTICATION: POLICY, TOKENS, SESSIONS ----------
PASSWORD_MIN_LENGTH = 12
_COMMON_PASSWORDS = frozenset((
    "password1234", "password12345", "123456789012", "1234567890123", "qwertyuiop12", "qwertyuiopas", "iloveyou1234",
    "letmein12345", "administrator", "welcome12345", "exnessbot123", "exnessbot1234", "changeme1234", "passwordpassword",
    "abcdefghijkl", "zxcvbnm12345", "trading12345", "forex1234567", "adminadmin123"))
_EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]{2,}$")

def _char_classes(pw):
    return (bool(re.search(r"[a-z]", pw)) + bool(re.search(r"[A-Z]", pw)) + bool(re.search(r"[0-9]", pw))
            + bool(re.search(r"[^A-Za-z0-9]", pw)))

def _longest_run(s):
    best = up = down = 1
    for i in range(1, len(s)):
        d = ord(s[i]) - ord(s[i - 1])
        up = up + 1 if d == 1 else 1
        down = down + 1 if d == -1 else 1
        best = max(best, up, down)
    return best

def password_problems(password, email="", full_name=""):
    """Human-readable reasons a password is rejected (empty list = acceptable). The browser runs the
    same rules (pure.js); tests assert both implementations agree."""
    pw = password if isinstance(password, str) else ""
    out = []
    if len(pw) < PASSWORD_MIN_LENGTH: out.append("Use at least 12 characters.")
    if len(pw) > 256: out.append("Use at most 256 characters.")
    low = pw.lower(); alnum = re.sub(r"[^a-z0-9]", "", low)
    if len(pw) >= PASSWORD_MIN_LENGTH:
        if len(set(pw)) <= 3: out.append("Avoid repeating the same few characters.")
        if alnum in _COMMON_PASSWORDS or re.search(r"password|qwerty|letmein", low):
            out.append('Avoid common words and patterns such as "password" or "qwerty".')
        if _longest_run(alnum) >= 8: out.append("Avoid simple sequences such as 12345678 or abcdefgh.")
        local = re.sub(r"[^a-z0-9]", "", str(email or "").split("@")[0].lower())
        if len(local) >= 4 and local in alnum: out.append("Do not include your email name in the password.")
        for token in str(full_name or "").lower().split():
            t = re.sub(r"[^a-z0-9]", "", token)
            if len(t) >= 4 and t in alnum:
                out.append("Do not include your name in the password."); break
        if _char_classes(pw) < 2: out.append("Mix at least two kinds of characters (letters, numbers, symbols or spaces).")
    return out

def _clean_full_name(value):
    name = " ".join(str(value or "").split())
    return name if 2 <= len(name) <= 80 and any(ch.isalpha() for ch in name) else None

def _valid_email(value):
    v = str(value or "").strip()
    return len(v) <= 254 and _EMAIL_RE.match(v) is not None

def mask_email(email):
    s = str(email or "").strip(); at = s.rfind("@")
    if at < 1: return "••••" if s else ""
    local, domain = s[:at], s[at + 1:]; dot = domain.rfind(".")
    host, tld = (domain[:dot], domain[dot:]) if dot > 0 else (domain, "")
    return (local[0] + "***" if len(local) <= 2 else local[:2] + "***") + "@" + (host if len(host) <= 1 else host[0] + "***") + tld

PUBLIC_BASE_URL = os.getenv("PUBLIC_BASE_URL", "").strip().rstrip("/")
if PUBLIC_BASE_URL and not re.match(r"^https://[A-Za-z0-9.-]+(:\d+)?$|^http://(localhost|127\.0\.0\.1)(:\d+)?$", PUBLIC_BASE_URL):
    print("[startup] WARNING: PUBLIC_BASE_URL ignored (use https://your-domain with no path)")
    PUBLIC_BASE_URL = ""
VERIFICATION_TTL_MINUTES = 30
RESET_TTL_MINUTES = 30
RESEND_COOLDOWN_SECONDS = 45
SESSION_DEFAULT_SECONDS = 12 * 3600
SESSION_REMEMBER_SECONDS = 30 * 86400
TRUST_PROXY_HEADERS = os.getenv("TRUST_PROXY_HEADERS", "true").strip().lower() != "false"
try: TRUSTED_PROXY_HOPS = max(1, min(5, int(os.getenv("TRUSTED_PROXY_HOPS", "1") or 1)))
except ValueError: TRUSTED_PROXY_HOPS = 1

def _secret_hash(value):
    """Keyed hash for codes and link tokens: a stolen database cannot be used to forge them."""
    return hmac.new(SESSION_SECRET.encode("utf-8"), str(value).encode("utf-8"), hashlib.sha256).hexdigest()

def _new_code(): return f"{secrets.randbelow(900000) + 100000}"
def _new_token(): return secrets.token_urlsafe(32)
def _expiry(minutes): return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime("%Y-%m-%d %H:%M:%S")

def _link(path, email, token):
    """Absolute one-click link, only when the operator configured PUBLIC_BASE_URL (never built from
    the Host header, which an attacker controls)."""
    if not PUBLIC_BASE_URL: return None
    from urllib.parse import urlencode
    return f"{PUBLIC_BASE_URL}{path}?{urlencode({'email': email, 'token': token})}"

def _fail(status, message, code=None, fields=None, **extra):
    detail = {"message": message}
    if code: detail["code"] = code
    if fields: detail["fields"] = fields
    detail.update(extra)
    return HTTPException(status, detail)

def _valid_ip(value):
    import ipaddress
    try: ipaddress.ip_address(value); return True
    except ValueError: return False

def _client_ip(request):
    """The caller's address for rate limiting. Behind a reverse proxy (CoalByte) the TCP peer is the
    proxy itself, so every user would share one bucket; the address the nearest trusted proxy appended
    to X-Forwarded-For is used instead. Set TRUST_PROXY_HEADERS=false if the app is exposed directly."""
    peer = request.client.host if getattr(request, "client", None) else "unknown"
    if TRUST_PROXY_HEADERS:
        parts = [p.strip() for p in str(request.headers.get("x-forwarded-for", "")).split(",") if p.strip()]
        if parts:
            candidate = parts[-min(TRUSTED_PROXY_HOPS, len(parts))]
            if _valid_ip(candidate): return candidate
        real = str(request.headers.get("x-real-ip", "")).strip()
        if _valid_ip(real): return real
    return peer

_ALL_LIMITERS = []
def _limiter(limit, window):
    obj = _AttemptLimiter(limit, window); _ALL_LIMITERS.append(obj); return obj
_LIM_REGISTER_IP, _LIM_REGISTER_EMAIL = _limiter(20, 3600), _limiter(5, 3600)
_LIM_VERIFY_IP, _LIM_VERIFY_EMAIL = _limiter(60, 900), _limiter(15, 900)
_LIM_RESEND_IP, _LIM_RESEND_EMAIL, _LIM_RESEND_COOLDOWN = _limiter(25, 3600), _limiter(6, 3600), _limiter(1, RESEND_COOLDOWN_SECONDS)
_LIM_LOGIN_IP, _LIM_LOGIN_EMAIL = _limiter(40, 900), _limiter(10, 900)
_LIM_FORGOT_IP, _LIM_FORGOT_EMAIL = _limiter(20, 3600), _limiter(4, 3600)
_LIM_RESET_IP, _LIM_RESET_EMAIL = _limiter(40, 900), _limiter(10, 900)

def _too_many(limiter, key, what):
    wait = limiter.retry_after(key)
    mins = max(1, (wait + 59) // 60)
    return _fail(429, f"Too many {what}. Please wait about {mins} minute{'s' if mins != 1 else ''} and try again.",
                 "rate_limited", retry_after=wait)

def _hash_password(password):
    if not isinstance(password, str) or len(password) < PASSWORD_MIN_LENGTH or len(password) > 256:
        raise ValueError("Password must be 12-256 characters")
    salt = secrets.token_bytes(16)
    rounds = 310000
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, rounds)
    return "pbkdf2_sha256$" + str(rounds) + "$" + base64.urlsafe_b64encode(salt).decode() + "$" + base64.urlsafe_b64encode(digest).decode()
_multi_hash_password = _hash_password

def _multi_check_password(password, encoded):
    try:
        scheme, rounds, salt_text, digest_text = str(encoded).split("$", 3)
        if scheme != "pbkdf2_sha256": return False
        salt = base64.urlsafe_b64decode(salt_text.encode())
        expected = base64.urlsafe_b64decode(digest_text.encode())
        actual = hashlib.pbkdf2_hmac("sha256", str(password).encode("utf-8"), salt, int(rounds))
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False

_DUMMY_PASSWORD_HASH = _hash_password("not-a-real-password-for-timing-only")

def _require_origin(request):
    if not _origin_ok(request):
        raise _fail(403, "This request came from an unexpected website and was blocked.", "cross_origin")

def _resolve_session(request):
    """(user, None) for a live session, else (None, reason). Re-reads the user on every call so
    suspension, password changes and expiry take effect immediately."""
    session = request.session
    if session.get("account_authenticated") is not True:
        return None, "unauthenticated"
    exp = session.get("exp")
    if not isinstance(exp, (int, float)) or time.time() > exp:
        session.clear(); return None, "session_expired"
    user = app_database.get_user_by_id(session.get("account_user_id"))
    if (not user or user.get("status") != "active"
            or int(user.get("session_version") or 1) != session.get("sv")):
        session.clear(); return None, "session_invalid"
    return {k: user.get(k) for k in ("id", "email", "full_name", "role", "status")}, None

_SESSION_MESSAGES = {"unauthenticated": "Please sign in to continue.", "session_expired": "Your session has expired. Please sign in again.",
                     "session_invalid": "Your session is no longer valid. Please sign in again."}

def _multi_user(request: Request):
    _require_origin(request)
    user, reason = _resolve_session(request)
    if not user:
        raise _fail(401, _SESSION_MESSAGES[reason], reason)
    return user

def _multi_owner(request: Request):
    user = _multi_user(request)
    if user.get("role") != "owner" or str(user.get("email", "")).lower() != app_database.OWNER_EMAIL:
        raise _fail(403, "Only the platform owner can do this.", "owner_only")
    return user

def _multi_label(value):
    try: return app_database._account_label(value)
    except ValueError as exc: raise HTTPException(400, str(exc))

def _start_session(request, user, remember):
    now = int(time.time())
    request.session.clear()                          # a new session on every login (no fixation)
    request.session.update({"account_authenticated": True, "account_user_id": user["id"],
                            "sv": int(user.get("session_version") or 1), "iat": now,
                            "exp": now + (SESSION_REMEMBER_SECONDS if remember else SESSION_DEFAULT_SECONDS),
                            "remember": bool(remember)})

def _home_for(user):
    return "/" if user and user.get("role") == "owner" else "/app"

_MULTI_RUNTIMES = UserRuntimeManager(
    credential_loader=lambda uid, label: app_database.get_broker_credentials(uid, label),
    client_factory=lambda credentials: ExnessClient(credentials=credentials),
    engine_factory=lambda uid, client, state, lock, label: AccountEngine(uid, client, state, lock, label),
)

# ---------- request models (validation happens in the handlers so users get specific messages) ----------
class RegisterRequest(BaseModel):
    full_name: str = Field("", max_length=200)
    email: str = Field("", max_length=320)
    password: str = Field("", max_length=1024)
    confirm_password: Optional[str] = Field(None, max_length=1024)
    accept_terms: bool = False

class LoginRequest(BaseModel):
    email: str = Field("", max_length=320)
    password: str = Field("", max_length=1024)
    remember_me: bool = False

class VerifyRequest(BaseModel):
    email: str = Field("", max_length=320)
    code: Optional[str] = Field(None, max_length=64)
    token: Optional[str] = Field(None, max_length=256)

class ResendRequest(BaseModel):
    email: str = Field("", max_length=320)

class ForgotPasswordRequest(BaseModel):
    email: str = Field("", max_length=320)

class ResetPasswordRequest(BaseModel):
    email: str = Field("", max_length=320)
    code: Optional[str] = Field(None, max_length=64)
    token: Optional[str] = Field(None, max_length=256)
    password: str = Field("", max_length=1024)
    confirm_password: Optional[str] = Field(None, max_length=1024)

MultiAuthRequest, MultiVerifyRequest, MultiResendRequest = LoginRequest, VerifyRequest, ResendRequest

class MultiConnectRequest(BaseModel):
    account_label: str = Field("", max_length=48)
    account_mode: str = Field("demo", max_length=8)
    api_key: str = Field("", max_length=256)
    private_key: str = Field("", max_length=256)
    account_id: str = Field("", max_length=20)
    gateway_host: str = Field("", max_length=512)

class MultiLiveAuthorizationRequest(BaseModel):
    confirmed: bool = False
    confirm_label: str = ""

class MultiEmergencyRequest(BaseModel):
    close_positions: bool = False

class MultiSettingsRequest(BaseModel):
    settings: dict

class AdminSettingsRequest(BaseModel):
    registration_enabled: Optional[bool] = None
    real_trading_enabled: Optional[bool] = None

class AdminHaltRequest(BaseModel):
    close_positions: bool = False

def _norm_email_or_fail(value, field="email"):
    email = str(value or "").strip().lower()
    if not _valid_email(email):
        raise _fail(400, "Enter a valid email address.", "invalid_email", {field: "Enter a valid email address."})
    return email

def _send_verification(email, full_name, code, token):
    link = _link("/verify", email, token)
    text = (f"Hi {full_name or 'there'},\n\nYour ExnessBot verification code is {code}.\n"
            f"It expires in {VERIFICATION_TTL_MINUTES} minutes and can only be used once.\n")
    if link: text += f"\nOr confirm with one click:\n{link}\n"
    text += "\nIf you did not create an ExnessBot account you can ignore this email.\n"
    html = _email_html("Verify your email", f"Hi {_h(full_name or 'there')}, use this code to finish creating your account:", code,
                       link, "Confirm my email", f"The code expires in {VERIFICATION_TTL_MINUTES} minutes and works once.")
    return send_email_detailed(email, "Your ExnessBot verification code", text, html)

def _send_reset(email, full_name, code, token):
    link = _link("/reset-password", email, token)
    text = (f"Hi {full_name or 'there'},\n\nYour ExnessBot password reset code is {code}.\n"
            f"It expires in {RESET_TTL_MINUTES} minutes and can only be used once.\n")
    if link: text += f"\nOr choose a new password here:\n{link}\n"
    text += "\nIf you did not ask to reset your password, ignore this email: your password has not changed.\n"
    html = _email_html("Reset your password", f"Hi {_h(full_name or 'there')}, use this code to choose a new password:", code,
                       link, "Choose a new password", f"The code expires in {RESET_TTL_MINUTES} minutes and works once. If this wasn't you, ignore this email.")
    return send_email_detailed(email, "Reset your ExnessBot password", text, html)

def _h(value):
    return str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")

def _email_html(title, lead, code, link, link_text, foot):
    button = (f'<p style="margin:22px 0"><a href="{_h(link)}" style="background:#19e68c;color:#02140b;padding:12px 22px;'
              f'border-radius:10px;text-decoration:none;font-weight:700">{_h(link_text)}</a></p>') if link else ""
    return ('<div style="background:#06080a;padding:24px;font-family:Arial,Helvetica,sans-serif"><div style="max-width:460px;margin:0 auto;'
            'background:#0e1317;border:1px solid #1b2832;border-radius:16px;padding:28px;color:#e8f2f6">'
            '<div style="font-size:20px;font-weight:800">Exness<span style="color:#19e68c">Bot</span></div>'
            f'<h2 style="margin:20px 0 6px;font-size:20px">{_h(title)}</h2><p style="color:#9fb3bf;margin:0 0 16px">{lead}</p>'
            f'<div style="font-size:34px;letter-spacing:8px;font-weight:800;background:#090e12;border:1px solid #273842;'
            f'border-radius:12px;padding:14px;text-align:center;color:#19e68c">{_h(code)}</div>{button}'
            f'<p style="color:#6f8491;font-size:12px;margin:0">{_h(foot)}</p></div></div>')

async def _deliver(fn, *args):
    return await asyncio.to_thread(fn, *args)

def _email_failure(category):
    if category == "not_configured":
        return _fail(503, "Email verification is temporarily unavailable because the site's mail sender is not configured. "
                     "Please contact the site owner.", "email_not_configured")
    return _fail(503, "We couldn't send the email right now. Please wait a minute and try again.", "email_send_failed")

# ---------- health / status ----------
@app.get("/healthz")
async def healthz():
    """Unauthenticated liveness probe: reveals nothing about users, accounts or configuration."""
    try:
        app_database.check_connection()
        return {"status": "ok"}
    except Exception:
        raise HTTPException(503, "database unavailable")

@app.get("/api/system/status")
async def system_status(request: Request):
    _multi_owner(request)
    try: db = app_database.check_connection()
    except Exception as exc: db = {"ok": False, "error": type(exc).__name__}
    return {"database": db, "fastapi": FASTAPI_AVAILABLE, "engines_loaded": _MULTI_RUNTIMES.runtime_count(),
            "engines_running": _MULTI_RUNTIMES.running_count(), "demo_execution_ready": demo_execution_ready(),
            "real_trading_permitted": _live_execution_permitted(), "real_trading_permitted_by_operator": _live_execution_permitted(),
            "credential_encryption_ready": app_database.credential_encryption_ready(),
            "email": email_status(), "email_configured": bool(GMAIL_USER and GMAIL_APP_PASSWORD),
            "public_base_url_set": bool(PUBLIC_BASE_URL), "controls": app_database.list_platform_controls(),
            "mandatory_limits": {"risk_per_trade_pct": HARD_MAX_RISK_PER_TRADE * 100, "max_positions": HARD_MAX_OPEN_POSITIONS,
                                 "max_daily_loss_per_strategy_pct": HARD_MAX_DAILY_LOSS_LIMIT * 100}}

# ---------- registration & e-mail verification ----------
@app.post("/api/users/register")
async def multi_register(r: RegisterRequest, request: Request):
    _require_origin(request)
    if app_database.get_platform_control("registration_enabled", True) is not True:
        raise _fail(403, "New registrations are currently closed.", "registration_closed")
    errors = {}
    name = _clean_full_name(r.full_name)
    email = str(r.email or "").strip().lower()
    if not name: errors["full_name"] = "Enter your full name (2-80 characters)."
    if not _valid_email(email): errors["email"] = "Enter a valid email address."
    problems = password_problems(r.password, email, name or "")
    if problems: errors["password"] = problems[0]
    if r.confirm_password is not None and r.confirm_password != r.password: errors["confirm_password"] = "Passwords do not match."
    if r.accept_terms is not True: errors["accept_terms"] = "You must accept the terms to create an account."
    if errors:
        raise _fail(400, next(iter(errors.values())), "validation_failed", errors)
    ip = _client_ip(request)
    if _LIM_REGISTER_IP.blocked(ip): raise _too_many(_LIM_REGISTER_IP, ip, "sign-up attempts from this network")
    if _LIM_REGISTER_EMAIL.blocked(email): raise _too_many(_LIM_REGISTER_EMAIL, email, "sign-up attempts for this email")
    existing = app_database.get_user_by_email(email)
    if existing and existing.get("status") != "pending":
        raise _fail(409, "An account with this email already exists. Sign in, or reset your password if you forgot it.", "email_exists")
    if not (GMAIL_USER and GMAIL_APP_PASSWORD):
        raise _email_failure("not_configured")
    _LIM_REGISTER_IP.hit(ip); _LIM_REGISTER_EMAIL.hit(email)
    code, token = _new_code(), _new_token()
    try:
        app_database.save_pending_registration(email, _hash_password(r.password), _secret_hash(code), _expiry(VERIFICATION_TTL_MINUTES),
                                               full_name=name, token_hash=_secret_hash(token), terms_accepted=True)
    except ValueError as exc:
        raise _fail(400, str(exc), "validation_failed")
    ok, category = await _deliver(_send_verification, email, name, code, token)
    if not ok:
        raise _email_failure(category)
    _LIM_RESEND_COOLDOWN.hit(email)
    return {"ok": True, "verification_required": True, "email_masked": mask_email(email),
            "expires_minutes": VERIFICATION_TTL_MINUTES, "resend_after_seconds": RESEND_COOLDOWN_SECONDS,
            "message": "We sent a verification code to your email."}

@app.post("/api/users/verify")
async def multi_verify(r: VerifyRequest, request: Request):
    _require_origin(request)
    email = _norm_email_or_fail(r.email)
    code = re.sub(r"\s+", "", str(r.code or ""))
    token = str(r.token or "").strip()
    if not code and not token:
        raise _fail(400, "Enter the 6-digit code from your email.", "code_required", {"code": "Enter the 6-digit code from your email."})
    if code and not re.fullmatch(r"[0-9]{6}", code):
        raise _fail(400, "The code is 6 digits.", "invalid_code", {"code": "The code is 6 digits."})
    ip = _client_ip(request)
    if _LIM_VERIFY_IP.blocked(ip): raise _too_many(_LIM_VERIFY_IP, ip, "verification attempts from this network")
    if _LIM_VERIFY_EMAIL.blocked(email): raise _too_many(_LIM_VERIFY_EMAIL, email, "verification attempts")
    _LIM_VERIFY_IP.hit(ip); _LIM_VERIFY_EMAIL.hit(email)
    user = app_database.complete_pending_registration(email, _secret_hash(code) if code else None, _secret_hash(token) if token else None)
    if not user:
        existing = app_database.get_user_by_email(email)
        if existing and existing.get("status") == "active":
            raise _fail(400, "This email is already verified. Please sign in.", "already_verified")
        if not app_database.get_pending_registration(email):
            raise _fail(400, "This verification has expired or was already used. Request a new code.", "verification_expired")
        raise _fail(400, "That code isn't correct. Check the latest email we sent, or request a new code.", "invalid_code",
                    {"code": "That code isn't correct."})
    app_database.audit("email_verified", user["id"])
    return {"ok": True, "verified": True, "message": "Email verified. You can now sign in."}

@app.post("/api/users/verification/resend")
async def multi_resend_verification(r: ResendRequest, request: Request):
    _require_origin(request)
    email = _norm_email_or_fail(r.email)
    ip = _client_ip(request)
    if _LIM_RESEND_COOLDOWN.blocked(email): raise _too_many(_LIM_RESEND_COOLDOWN, email, "resend requests")
    if _LIM_RESEND_IP.blocked(ip): raise _too_many(_LIM_RESEND_IP, ip, "resend requests from this network")
    if _LIM_RESEND_EMAIL.blocked(email): raise _too_many(_LIM_RESEND_EMAIL, email, "resend requests for this email")
    _LIM_RESEND_COOLDOWN.hit(email); _LIM_RESEND_IP.hit(ip); _LIM_RESEND_EMAIL.hit(email)
    pending = app_database.get_pending_registration(email)
    if pending:
        if not (GMAIL_USER and GMAIL_APP_PASSWORD): raise _email_failure("not_configured")
        code, token = _new_code(), _new_token()
        app_database.save_pending_registration(email, pending["password_hash"], _secret_hash(code), _expiry(VERIFICATION_TTL_MINUTES),
                                               full_name=pending.get("full_name"), token_hash=_secret_hash(token), terms_accepted=True)
        ok, category = await _deliver(_send_verification, email, pending.get("full_name"), code, token)
        if not ok: raise _email_failure(category)
    return {"ok": True, "message": "If a verification is pending for this address, a new code has been sent.",
            "resend_after_seconds": RESEND_COOLDOWN_SECONDS}

# ---------- sign in / out ----------
@app.post("/api/users/login")
async def multi_login(r: LoginRequest, request: Request):
    _require_origin(request)
    email = str(r.email or "").strip().lower()
    password = r.password if isinstance(r.password, str) else ""
    fields = {}
    if not _valid_email(email): fields["email"] = "Enter a valid email address."
    if not password: fields["password"] = "Enter your password."
    if fields:
        raise _fail(400, next(iter(fields.values())), "validation_failed", fields)
    ip = _client_ip(request)
    if _LIM_LOGIN_IP.blocked(ip) or _LIM_LOGIN_EMAIL.blocked(email):
        raise _too_many(_LIM_LOGIN_EMAIL if _LIM_LOGIN_EMAIL.blocked(email) else _LIM_LOGIN_IP, email if _LIM_LOGIN_EMAIL.blocked(email) else ip,
                        "sign-in attempts")
    user = app_database.get_user_by_email(email)
    # The lock is checked BEFORE the password, so a locked account cannot be guessed at.
    if user and app_database.is_login_locked(user):
        _multi_check_password(password, _DUMMY_PASSWORD_HASH)
        raise _fail(423, "Too many failed attempts. This account is locked for 15 minutes. You can reset your password to unlock it sooner.",
                    "account_locked")
    valid = _multi_check_password(password, user["password_hash"] if user else _DUMMY_PASSWORD_HASH)
    if not user:
        pending = app_database.get_pending_registration(email)
        if pending and _multi_check_password(password, pending["password_hash"]):
            raise _fail(403, "Please verify your email address first. We sent a code to your inbox.", "email_not_verified", email=email)
    if not user or not valid:
        _LIM_LOGIN_IP.hit(ip); _LIM_LOGIN_EMAIL.hit(email)
        if user:
            result = app_database.register_login_failure(user["id"])
            app_database.audit("login_failed", user["id"], detail={"locked": result["locked"]})
        raise _fail(401, "Incorrect email or password.", "invalid_credentials")
    status_value = user.get("status")
    if status_value == "pending":
        raise _fail(403, "Please verify your email address first.", "email_not_verified", email=email)
    if status_value == "suspended":
        raise _fail(403, "This account has been suspended. Contact the platform owner.", "account_suspended")
    if status_value != "active":
        raise _fail(401, "Incorrect email or password.", "invalid_credentials")
    app_database.clear_login_failures(user["id"])
    _LIM_LOGIN_IP.clear(ip); _LIM_LOGIN_EMAIL.clear(email)
    _start_session(request, user, r.remember_me is True)
    app_database.audit("login", user["id"], detail={"remember": r.remember_me is True})
    public = {"id": user["id"], "email": user["email"], "full_name": user.get("full_name"), "role": user["role"]}
    return {"ok": True, "user": public, "redirect": _home_for(public)}

@app.get("/api/users/me")
async def multi_me(request: Request):
    user, reason = _resolve_session(request)
    if not user:
        return {"authenticated": False, "reason": reason}
    return {"authenticated": True, "user": {k: user[k] for k in ("id", "email", "full_name", "role")},
            "session": {"expires_at": request.session.get("exp"), "remember": bool(request.session.get("remember"))}}

@app.get("/api/me")
async def api_me_alias(request: Request):
    """Same answer as /api/users/me. (The previous release's dashboard called this URL, which did not exist.)"""
    return await multi_me(request)

@app.post("/api/users/logout")
async def multi_logout(request: Request):
    _require_origin(request)
    request.session.clear()
    return {"ok": True}

@app.post("/api/logout")
async def api_logout_alias(request: Request):
    return await multi_logout(request)

@app.post("/api/login")
async def api_login_retired():
    raise _fail(410, "The old owner-password sign-in was retired. Sign in with your email and password at /login.", "login_moved")

# ---------- password reset ----------
@app.post("/api/users/password/forgot")
async def multi_forgot_password(r: ForgotPasswordRequest, request: Request):
    _require_origin(request)
    email = _norm_email_or_fail(r.email)
    ip = _client_ip(request)
    if _LIM_FORGOT_IP.blocked(ip): raise _too_many(_LIM_FORGOT_IP, ip, "reset requests from this network")
    if _LIM_FORGOT_EMAIL.blocked(email): raise _too_many(_LIM_FORGOT_EMAIL, email, "reset requests for this email")
    _LIM_FORGOT_IP.hit(ip); _LIM_FORGOT_EMAIL.hit(email)
    if not (GMAIL_USER and GMAIL_APP_PASSWORD): raise _email_failure("not_configured")
    user = app_database.get_user_by_email(email)
    generic = {"ok": True, "email_masked": mask_email(email), "expires_minutes": RESET_TTL_MINUTES,
               "message": "If an account exists for that email, we've sent a reset code."}
    if not user or user.get("status") != "active":
        return generic                                   # never reveal whether the address is registered
    age = app_database.last_password_reset_age_seconds(user["id"])
    if age is not None and age < RESEND_COOLDOWN_SECONDS:
        return generic
    code, token = _new_code(), _new_token()
    app_database.create_password_reset(user["id"], _secret_hash(code), _secret_hash(token), _expiry(RESET_TTL_MINUTES))
    ok, category = await _deliver(_send_reset, email, user.get("full_name"), code, token)
    if not ok: raise _email_failure(category)
    app_database.audit("password_reset_requested", user["id"])
    return generic

@app.post("/api/users/password/reset")
async def multi_reset_password(r: ResetPasswordRequest, request: Request):
    _require_origin(request)
    email = _norm_email_or_fail(r.email)
    code = re.sub(r"\s+", "", str(r.code or "")); token = str(r.token or "").strip()
    errors = {}
    if not code and not token: errors["code"] = "Enter the 6-digit code from your email."
    elif code and not re.fullmatch(r"[0-9]{6}", code): errors["code"] = "The code is 6 digits."
    user = app_database.get_user_by_email(email)
    problems = password_problems(r.password, email, (user or {}).get("full_name") or "")
    if problems: errors["password"] = problems[0]
    if r.confirm_password is not None and r.confirm_password != r.password: errors["confirm_password"] = "Passwords do not match."
    if errors: raise _fail(400, next(iter(errors.values())), "validation_failed", errors)
    ip = _client_ip(request)
    if _LIM_RESET_IP.blocked(ip): raise _too_many(_LIM_RESET_IP, ip, "attempts from this network")
    if _LIM_RESET_EMAIL.blocked(email): raise _too_many(_LIM_RESET_EMAIL, email, "reset attempts")
    _LIM_RESET_IP.hit(ip); _LIM_RESET_EMAIL.hit(email)
    done = app_database.consume_password_reset(email, _hash_password(r.password), _secret_hash(code) if code else None,
                                               _secret_hash(token) if token else None)
    if not done:
        raise _fail(400, "This reset code or link is invalid, expired or has already been used.", "invalid_reset")
    _LIM_LOGIN_EMAIL.clear(email)
    app_database.audit("password_reset_completed", done["id"])
    return {"ok": True, "message": "Password updated. Please sign in with your new password."}

# ---------- owner: users, platform controls, emergency halt ----------
@app.get("/api/users")
async def multi_admin_users(request: Request):
    _multi_owner(request)
    return {"users": app_database.list_users()}

@app.post("/api/users/{user_id}/status")
async def multi_admin_status(user_id: int, request: Request):
    owner = _multi_owner(request)
    data = await request.json()
    status_value = data.get("status") if isinstance(data, dict) else None
    try: changed = app_database.set_user_status(user_id, status_value)
    except ValueError as exc: raise HTTPException(400, str(exc))
    if not changed: raise HTTPException(404, "User not found or owner cannot be changed")
    app_database.audit("user_status_changed", owner["id"], detail={"target": user_id, "status": status_value})
    if status_value in ("suspended", "removed"):
        stop_errors = _MULTI_RUNTIMES.stop_user(user_id)
        if stop_errors:
            raise HTTPException(409, "User access was disabled, but one or more engines are still stopping")
    return {"ok": True}

@app.get("/api/admin/overview")
async def admin_overview(request: Request):
    _multi_owner(request)
    users = app_database.list_users()
    by_status = lambda s: sum(1 for u in users if u["status"] == s)
    try: db = app_database.check_connection()
    except Exception as exc: db = {"ok": False, "error": type(exc).__name__}
    return {"users": {"total": len(users), "active": by_status("active"), "pending": by_status("pending"), "suspended": by_status("suspended")},
            "engines_loaded": _MULTI_RUNTIMES.runtime_count(), "engines_running": _MULTI_RUNTIMES.running_count(),
            "controls": app_database.list_platform_controls(), "real_trading_allowed_by_environment": _real_allowed_by_environment(),
            "real_trading_permitted": _live_execution_permitted(), "demo_execution_ready": demo_execution_ready(),
            "email": email_status(), "database": db, "public_base_url_set": bool(PUBLIC_BASE_URL)}

@app.put("/api/admin/settings")
async def admin_settings(r: AdminSettingsRequest, request: Request):
    owner = _multi_owner(request)
    changed = {}
    for name in ("registration_enabled", "real_trading_enabled"):
        value = getattr(r, name, None)
        if value is None: continue
        if not isinstance(value, bool): raise HTTPException(400, f"{name} must be true or false")
        app_database.set_platform_control(name, value, owner["id"]); changed[name] = value
    if changed.get("real_trading_enabled") is False:      # stop REAL engines now; they would also halt at their next check
        for runtime in _MULTI_RUNTIMES.runtimes():
            if runtime.state.get("account_mode") == "live":
                runtime.engine.stop()
    return {"ok": True, "controls": app_database.list_platform_controls(), "changed": changed}

@app.post("/api/admin/trading-halt")
async def admin_trading_halt(request: Request, r: AdminHaltRequest = None):
    """Platform emergency stop: no engine can start or place orders until the owner resumes."""
    owner = _multi_owner(request)
    close = bool(getattr(r, "close_positions", False)) if r is not None else False
    app_database.set_platform_control("trading_halt", True, owner["id"])
    stopped, closed, failed = 0, [], []
    handled = set()
    if close:
        for acct in app_database.list_all_accounts():
            key = (acct["user_id"], acct["account_label"])
            try:
                runtime = _MULTI_RUNTIMES.get(*key)
                res = runtime.engine.emergency_stop(close_positions=True, reason="platform halt by owner", source="owner")
                handled.add(key); stopped += 1
                closed += [{"user_id": key[0], "account": key[1], "position_id": p} for p in res.get("closed", [])]
                failed += [{"user_id": key[0], "account": key[1], **f} for f in res.get("failed", [])]
            except Exception as exc:
                failed.append({"user_id": key[0], "account": key[1], "error": _redact_diagnostic_text(exc)})
    for runtime in _MULTI_RUNTIMES.runtimes():
        key = (runtime.user_id, runtime.account_label)
        if key in handled: continue
        if runtime.engine.stop(): stopped += 1
    app_database.audit("platform_halt", owner["id"], detail={"close_positions": close, "failed": len(failed)})
    return {"ok": True, "halted": True, "engines_stopped": stopped, "closed": closed, "failed": failed}

@app.post("/api/admin/trading-resume")
async def admin_trading_resume(request: Request):
    owner = _multi_owner(request)
    app_database.set_platform_control("trading_halt", False, owner["id"])
    cleared = app_database.clear_owner_emergency_stops()
    app_database.audit("platform_resume", owner["id"], detail={"accounts_cleared": cleared})
    return {"ok": True, "halted": False, "accounts_cleared": cleared}

# ---- accounts: every handler resolves (user, label) from the SESSION, never from the request body ----
def _owned_account(request, account_label):
    user = _multi_user(request); label = _multi_label(account_label)
    meta = app_database.get_broker_account_meta(user["id"], label)
    if not meta:
        raise HTTPException(404, "Account not found")
    return user, label, meta

@app.get("/api/accounts")
async def multi_accounts(request: Request):
    user = _multi_user(request)
    return {"accounts": app_database.list_broker_accounts(user["id"]),
            "execution_ready": demo_execution_ready(), "demo_execution_ready": demo_execution_ready(),
            "live_execution_ready": demo_execution_ready() and _live_execution_permitted(),
            "live_permitted_by_operator": _live_execution_permitted(), "real_trading_permitted": _live_execution_permitted(),
            "platform_halt": app_database.get_platform_control("trading_halt", False) not in (False, None)}

@app.post("/api/accounts/connect")
async def multi_connect(r: MultiConnectRequest, request: Request):
    user = _multi_user(request)
    label = _multi_label(r.account_label)
    if r.account_mode not in ("demo", "live"):
        raise HTTPException(400, "Account type must be demo or live")
    if _MULTI_RUNTIMES.is_running(user["id"], label):
        raise HTTPException(409, "Stop this account engine before rotating its credentials")
    credentials = {k: str(getattr(r, k) or "").strip() for k in ("api_key", "private_key", "account_id", "gateway_host")}
    if any(not v for v in credentials.values()): raise HTTPException(400, "All Exness fields are required")
    if not re.fullmatch(r"[0-9]{1,20}", credentials["account_id"]):
        raise HTTPException(400, "Exness account ID must contain 1-20 digits")
    if not app_database.credential_encryption_ready():
        raise HTTPException(503, "The server has no KEYS_PASSPHRASE configured; credentials cannot be stored")
    candidate = None
    try:
        candidate = ExnessClient(credentials=credentials)
        check = verify_broker_account(candidate, {"account_mode": r.account_mode}, for_execution=False)
        if not check.ok:
            raise HTTPException(403, check.reason)
        app_database.save_broker_credentials(user["id"], credentials, check.mode, label)
        _MULTI_RUNTIMES.evict(user["id"], label)
    except HTTPException: raise
    except app_database.AccountConflictError as exc: raise HTTPException(409, str(exc))
    except Exception as exc: raise HTTPException(400, "Exness verification failed: " + _redact_diagnostic_text(exc))
    finally:
        if candidate is not None:
            try: candidate.close()
            except Exception: pass
    return {"ok": True, "account": {"account_label": label, "account_mode": check.mode}}

@app.post("/api/accounts/{account_label}/live/authorize")
async def multi_authorize_live(account_label: str, r: MultiLiveAuthorizationRequest, request: Request):
    """Authorize ONE REAL account. Requires: operator permission, a REAL account, the engine
    stopped, no emergency stop, typed confirmation of the account name, and a fresh broker check
    that the account really is REAL, active and trading-enabled."""
    user, label, meta = _owned_account(request, account_label)
    if meta.get("account_mode") != "live":
        raise HTTPException(400, "Only REAL accounts can be authorized for live trading")
    if not _live_execution_permitted():
        raise _fail(403, "REAL trading is currently disabled on this platform by the owner or server settings.", "real_disabled")
    if _MULTI_RUNTIMES.is_running(user["id"], label):
        raise HTTPException(409, "Stop this account engine before changing live authorization")
    if r.confirmed is not True or str(r.confirm_label or "") != label:
        raise HTTPException(400, "Explicit confirmation is required: set confirmed=true and type the account name")
    if app_database.get_account_control(user["id"], label)["emergency_stopped"]:
        raise HTTPException(409, "Clear the emergency stop before authorizing this account")
    try:
        runtime = _MULTI_RUNTIMES.get(user["id"], label)
        check = verify_broker_account(runtime.client, meta, for_execution=False)
        if not check.ok:
            raise HTTPException(403, check.reason)
        if check.mode != "live":
            raise HTTPException(403, "Exness did not verify this as a REAL account")
        if not app_database.authorize_live_trading(user["id"], True, label):
            raise HTTPException(409, "Could not authorize this REAL account")
        return {"ok": True, "account_label": label, "live_trading_enabled": True}
    except HTTPException: raise
    except Exception as exc:
        raise HTTPException(502, "Could not verify REAL account authorization: " + _redact_diagnostic_text(exc))

@app.post("/api/accounts/{account_label}/live/disable")
async def multi_disable_live(account_label: str, request: Request):
    user, label, _meta = _owned_account(request, account_label)
    runtime = _MULTI_RUNTIMES.peek(user["id"], label)
    if runtime and not runtime.engine.stop():        # revoke = stop first, then change authorization
        raise HTTPException(409, "Engine is still completing a broker request; try again in a moment")
    app_database.disable_live_trading(user["id"], label)
    return {"ok": True, "account_label": label, "live_trading_enabled": False}

@app.delete("/api/accounts/{account_label}")
async def multi_delete_account(account_label: str, request: Request):
    user, label, _meta = _owned_account(request, account_label)
    if _MULTI_RUNTIMES.is_running(user["id"], label):
        raise HTTPException(409, "Stop the account engine first")
    try:
        runtime = _MULTI_RUNTIMES.get(user["id"], label)
        broker_positions = runtime.client.get_positions()
        if not isinstance(broker_positions, list):
            raise RuntimeError("Broker returned an invalid positions response")
        if broker_positions:
            raise HTTPException(409, "Close all broker positions before removing this account")
    except HTTPException: raise
    except Exception as exc:
        raise HTTPException(409, "Cannot verify that the account has no open positions: " + _redact_diagnostic_text(exc))
    _MULTI_RUNTIMES.evict(user["id"], label)
    app_database.delete_broker_credentials(user["id"], label)
    return {"ok": True}

# Last-known dashboard snapshots are isolated by authenticated user and account label.
# They are display-only fallbacks; they are never consumed by trading or risk calculations.
_MULTI_SNAPSHOT_CACHE = {}
_MULTI_SNAPSHOT_CACHE_LOCK = threading.Lock()
_MULTI_SNAPSHOT_MAX_STALE_SECONDS = 900

def _multi_snapshot_retry_after(client):
    try:
        return max(1, min(1800, int(math.ceil(float(client._gate.retry_until[0]) - time.time()))))
    except Exception:
        return 30

def _multi_snapshot_stale(user_id, label, retry_after):
    key = (int(user_id), str(label))
    with _MULTI_SNAPSHOT_CACHE_LOCK:
        cached = _MULTI_SNAPSHOT_CACHE.get(key)
        if not cached:
            return None
        age = max(0, int(time.time() - cached["saved_at"]))
        if age > _MULTI_SNAPSHOT_MAX_STALE_SECONDS:
            _MULTI_SNAPSHOT_CACHE.pop(key, None)
            return None
        payload = copy.deepcopy(cached["payload"])
    payload.update({"data_stale": True, "stale_age_seconds": age,
                    "retry_after_seconds": max(1, int(retry_after)),
                    "broker_status": "temporarily_rate_limited"})
    return payload

@app.get("/api/accounts/{account_label}/snapshot")
async def multi_snapshot(account_label: str, request: Request):
    user, label, meta = _owned_account(request, account_label)
    cache_key = (int(user["id"]), str(label))
    runtime = None
    try:
        runtime = _MULTI_RUNTIMES.get(user["id"], label)
        # Dashboard polling is read-only: reuse the 120-second account-details cache.
        # Engine start/supervisor authorization checks continue to request fresh broker data.
        check = verify_broker_account(runtime.client, meta, for_execution=False, fresh=False)
        if not check.ok:
            if check.transient:
                retry_after = _multi_snapshot_retry_after(runtime.client)
                stale = _multi_snapshot_stale(user["id"], label, retry_after)
                if stale is not None:
                    return stale
                raise HTTPException(503, check.reason, headers={"Retry-After": str(retry_after)})
            raise HTTPException(403, check.reason)
        snap = runtime.client.get_trading_snapshot()
        account_state = snap.get("account_state") if isinstance(snap.get("account_state"), dict) else {}
        account_settings = check.account.get("settings") if isinstance(check.account.get("settings"), dict) else {}
        currency = str(check.account.get("currency") or check.account.get("account_currency")
                       or account_state.get("currency") or account_state.get("account_currency")
                       or account_settings.get("currency") or account_settings.get("account_currency") or "").upper()
        if not currency:
            raise RuntimeError("Broker snapshot did not provide the account currency")
        fx_to_usd = account_currency_to_usd(runtime.client, currency)
        equity_native = _fin(account_state.get("equity"))
        balance_native = _fin(account_state.get("balance"))
        margin_native = _fin(account_state.get("used_margin"))
        if equity_native is None or equity_native <= 0:
            raise RuntimeError("Broker snapshot did not provide valid equity")
        cent_account = is_cent_account(currency, check.account.get("account_type") or check.account.get("type"))
        payload = {"account_label": label, "account_mode": check.mode,
                   "live_trading_enabled": bool(meta.get("live_trading_enabled") and meta.get("live_confirmed_at")),
                   "account_type": check.account.get("account_type") or check.account.get("type"),
                   "is_cent_account": cent_account,
                   "account_sizing_profile": "EXNESS_CENT" if cent_account else "STANDARD",
                   "account": account_state, "account_currency": currency,
                   "account_currency_to_usd": fx_to_usd,
                   "equity": equity_native, "equity_native": equity_native,
                   "balance_native": balance_native, "used_margin_native": margin_native,
                   "equity_usd": equity_native * fx_to_usd,
                   "balance_usd": balance_native * fx_to_usd if balance_native is not None else None,
                   "used_margin_usd": margin_native * fx_to_usd if margin_native is not None else None,
                   "equity_source": "Exness trading snapshot account_state",
                   "engine": _public_state(runtime.state), "positions": runtime.state.get("positions", []),
                   "data_stale": False, "stale_age_seconds": 0, "retry_after_seconds": 0,
                   "broker_status": "connected"}
        with _MULTI_SNAPSHOT_CACHE_LOCK:
            _MULTI_SNAPSHOT_CACHE[cache_key] = {"saved_at": time.time(), "payload": copy.deepcopy(payload)}
        return payload
    except HTTPException:
        raise
    except BrokerTransientError as exc:
        retry_after = _multi_snapshot_retry_after(runtime.client) if runtime is not None else 30
        stale = _multi_snapshot_stale(user["id"], label, retry_after)
        if stale is not None:
            return stale
        raise HTTPException(503, "Exness data temporarily unavailable: " + _redact_diagnostic_text(exc),
                            headers={"Retry-After": str(retry_after)})
    except Exception as exc:
        raise HTTPException(502, "Account snapshot failed: " + _redact_diagnostic_text(exc))

def _public_state(state):
    return {k: v for k, v in dict(state).items() if k not in ("critical_untracked_position",) or v}

@app.post("/api/accounts/{account_label}/strategies/{strategy}/start")
async def multi_strategy_start(account_label: str, strategy: str, request: Request):
    user, label, _meta = _owned_account(request, account_label)
    name = str(strategy or "").lower()
    if name not in STRATEGY_TIMEFRAME_SECONDS: raise HTTPException(404, "Unknown strategy")
    if not demo_execution_ready(): raise HTTPException(503, "Account execution is disabled on this server")
    try:
        runtime = _MULTI_RUNTIMES.get(user["id"], label)
        runtime.engine.start(name)
        runtime.running = True
        runtime.state.setdefault("strategy_status", {}).setdefault(name, {})["control_state"] = "running"
        return {"ok": True, "running": True, "strategy": name,
                "strategy_running": dict(runtime.state.get("strategy_running") or {})}
    except EngineStartRefused as exc:
        if exc.transient:
            retry_after = _multi_snapshot_retry_after(runtime.client)
            raise HTTPException(503, str(exc), headers={"Retry-After": str(retry_after)})
        raise HTTPException(403, str(exc))
    except Exception as exc: raise HTTPException(400, "Could not start strategy: " + _redact_diagnostic_text(exc))

@app.post("/api/accounts/{account_label}/strategies/{strategy}/stop")
async def multi_strategy_stop(account_label: str, strategy: str, request: Request):
    user, label, _meta = _owned_account(request, account_label)
    name = str(strategy or "").lower()
    if name not in STRATEGY_TIMEFRAME_SECONDS: raise HTTPException(404, "Unknown strategy")
    runtime = _MULTI_RUNTIMES.peek(user["id"], label)
    if not runtime: return {"ok": True, "strategy": name, "running": False}
    runtime.engine.pause_strategy(name)
    runtime.running = runtime.engine.is_running()
    runtime.state.setdefault("strategy_status", {}).setdefault(name, {})["control_state"] = "paused"
    return {"ok": True, "strategy": name, "running": False,
            "strategy_running": dict(runtime.state.get("strategy_running") or {})}

@app.post("/api/accounts/{account_label}/strategies/{strategy}/end")
async def multi_strategy_end(account_label: str, strategy: str, request: Request):
    """End new entries for one strategy without force-closing its existing positions."""
    user, label, _meta = _owned_account(request, account_label)
    name = str(strategy or "").lower()
    if name not in STRATEGY_TIMEFRAME_SECONDS: raise HTTPException(404, "Unknown strategy")
    runtime = _MULTI_RUNTIMES.peek(user["id"], label)
    if not runtime: return {"ok": True, "strategy": name, "running": False, "control_state": "ended"}
    stopped = runtime.engine.stop_strategy(name)
    runtime.running = runtime.engine.is_running()
    if not stopped: raise HTTPException(409, "Supervisor is still completing a broker request")
    runtime.state.setdefault("strategy_status", {}).setdefault(name, {})["control_state"] = "ended"
    return {"ok": True, "strategy": name, "running": False, "control_state": "ended",
            "strategy_running": dict(runtime.state.get("strategy_running") or {})}

@app.post("/api/accounts/{account_label}/engine/start")
async def multi_engine_start(account_label: str, request: Request):
    user, label, meta = _owned_account(request, account_label)
    if not demo_execution_ready():
        raise HTTPException(503, "Account execution is disabled on this server")
    try:
        runtime = _MULTI_RUNTIMES.get(user["id"], label)
        if not runtime.engine.start():
            raise HTTPException(409, "Engine already running")
        runtime.running = True
        return {"ok": True, "running": True, "account_label": label, "account_mode": meta["account_mode"]}
    except HTTPException: raise
    except EngineStartRefused as exc: raise HTTPException(403, str(exc))
    except Exception as exc: raise HTTPException(400, "Could not start account engine: " + _redact_diagnostic_text(exc))

@app.post("/api/accounts/{account_label}/engine/stop")
async def multi_engine_stop(account_label: str, request: Request):
    user, label, _meta = _owned_account(request, account_label)
    runtime = _MULTI_RUNTIMES.peek(user["id"], label)
    if not runtime: return {"ok": True, "running": False}
    stopped = runtime.engine.stop(); runtime.running = not stopped
    if not stopped: raise HTTPException(409, "Engine is still completing a broker request")
    return {"ok": True, "running": False}

@app.post("/api/accounts/{account_label}/emergency-stop")
async def multi_emergency_stop(account_label: str, request: Request, r: MultiEmergencyRequest = None):
    """Persisted kill switch for one account. Optionally closes every open position (verified)."""
    user, label, _meta = _owned_account(request, account_label)
    close = bool(getattr(r, "close_positions", False)) if r is not None else False
    try:
        runtime = _MULTI_RUNTIMES.get(user["id"], label)
    except Exception:
        app_database.set_emergency_stop(user["id"], "manual emergency stop", label)
        return {"ok": True, "stopped": True, "closed": [], "failed": [],
                "note": "flag set; the broker connection could not be opened to close positions"}
    result = runtime.engine.emergency_stop(close_positions=close)
    return {"ok": True, **result}

@app.post("/api/accounts/{account_label}/emergency-reset")
async def multi_emergency_reset(account_label: str, request: Request):
    """Lifts the emergency flag. Does NOT start the engine; it must be started explicitly."""
    user, label, _meta = _owned_account(request, account_label)
    if _MULTI_RUNTIMES.is_running(user["id"], label):
        raise HTTPException(409, "Engine must be stopped first")
    if app_database.get_account_control(user["id"], label).get("emergency_source") == "owner":
        raise _fail(403, "This emergency stop was applied by the platform owner and only the owner can lift it.", "owner_stop")
    app_database.clear_emergency_stop(user["id"], label)
    runtime = _MULTI_RUNTIMES.peek(user["id"], label)
    if runtime: runtime.state.pop("emergency_stopped", None)
    return {"ok": True, "emergency_stopped": False, "running": False}

@app.get("/api/accounts/{account_label}/data")
async def multi_account_data(account_label: str, request: Request):
    user, label, _meta = _owned_account(request, account_label)
    uid = user["id"]
    return {"settings": app_database.get_settings(uid, label), "positions": app_database.list_positions(uid, label),
            "trades": app_database.list_trades(uid, account_label=label), "equity": app_database.list_equity(uid, account_label=label),
            "management_events": app_database.list_management_events(uid, account_label=label),
            "learning": _al_get_status(LearningScope(uid, label), _al_DEFAULTS),
            "learning_scope": "shared_across_this_users_demo_and_real_accounts"}

@app.get("/api/accounts/{account_label}/status")
async def multi_account_status(account_label: str, request: Request):
    user, label, meta = _owned_account(request, account_label)
    runtime = _MULTI_RUNTIMES.peek(user["id"], label)
    state = _public_state(runtime.state) if runtime else {}
    control = app_database.get_account_control(user["id"], label)
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    return {"account_label": label, "account_mode": meta["account_mode"],
            "live_authorized": bool(meta["live_trading_enabled"] and meta["live_confirmed_at"]),
            "running": bool(runtime and runtime.engine.is_running()),
            "strategy_running": dict(state.get("strategy_running") or {name: False for name in STRATEGY_TIMEFRAME_SECONDS}),
            "strategy_status": dict(state.get("strategy_status") or {}), "engine": state,
            "emergency_stopped": control["emergency_stopped"], "emergency_source": control.get("emergency_source"),
            "platform_halt": app_database.get_platform_control("trading_halt", False) not in (False, None), "daily_risk": app_database.get_daily_risk(user["id"], today, label),
            "unresolved_orders": app_database.list_order_intents(user["id"], label, active_only=True),
            "limits": {"risk_per_trade_pct": HARD_MAX_RISK_PER_TRADE * 100, "max_positions": HARD_MAX_OPEN_POSITIONS,
                       "max_daily_loss_per_strategy_pct": HARD_MAX_DAILY_LOSS_LIMIT * 100}}

@app.get("/api/accounts/{account_label}/performance")
async def multi_account_performance(account_label: str, request: Request):
    user, label, _meta = _owned_account(request, account_label)
    return app_database.account_performance(user["id"], label)

@app.get("/api/accounts/{account_label}/learning")
async def multi_account_learning(account_label: str, request: Request):
    user, label, meta = _owned_account(request, account_label)
    scope = LearningScope(user["id"], label)
    cash_scope = LearningScope(user["id"], label, strategy="cash", environment=meta.get("account_mode"))
    normal = _al_get_status(scope, _al_DEFAULTS)
    cash_status = _al_get_status(cash_scope, _al_DEFAULTS)
    normal.setdefault("strategies", {})["cash"] = (cash_status.get("strategies") or {}).get("cash", {})
    # _al_get_status intentionally returns strategy profiles, not scorecards.
    # Build the standard account scorecard explicitly before adding CASH, whose
    # learning history is isolated to this account and environment.
    normal["scorecard"] = _al_scorecard(scope)
    normal["scorecard"]["cash"] = _al_scorecard(cash_scope).get("cash", {})
    normal["learning_scopes"] = {"existing_strategies": "user_shared_demo_real", "cash": "cash_account_scoped"}
    normal["cash_decisions"] = app_database.list_learning_decisions(user["id"], cash_scope.learning_label)
    return normal


@app.get("/api/accounts/{account_label}/cash")
async def multi_cash_status(account_label: str, request: Request):
    user, label, _meta = _owned_account(request, account_label)
    positions = [p for p in app_database.list_positions(user["id"], label)
                 if str(p.get("strategy", "")).lower() == "cash" and not p.get("pending_close")]
    groups = defaultdict(list)
    for p in positions:
        groups[str(p.get("basket_id") or f"cash:{p.get('symbol')}:{p.get('side')}")].append(p)
    runtime = _MULTI_RUNTIMES.peek(user["id"], label)
    state = _public_state(runtime.state) if runtime else {}
    status = (state.get("strategy_status") or {}).get("cash", {})
    all_cash_trades = [t for t in app_database.list_trades(user["id"], account_label=label)
                       if str(t.get("strategy", "")).lower() == "cash"]
    trades = [t for t in all_cash_trades if t.get("pnl_status") == VERIFIED_PNL]
    wins = [t for t in trades if float(t.get("pnl", 0) or 0) > 0]
    gross_loss = sum(abs(float(t.get("pnl", 0) or 0)) for t in trades if float(t.get("pnl", 0) or 0) < 0)
    realized = sum(float(t.get("pnl", 0) or 0) for t in trades)
    cash_scope = LearningScope(user["id"], label, strategy="cash", environment=_meta.get("account_mode"))
    score = _al_scorecard(cash_scope).get("cash", {})
    baskets = app_database.list_cash_baskets(user["id"], label)
    result = {"strategy": "cash", "running": bool((state.get("strategy_running") or {}).get("cash")),
        "status": status, "positions": positions, "open_baskets": len(groups),
        "floating_pnl": sum(float(p.get("pnl", p.get("unrealized_pnl", 0)) or 0) for p in positions),
        "realized_pnl": round(realized, 4), "win_rate_pct": round(100*len(wins)/len(trades), 2) if trades else None,
        "profit_factor": round(sum(max(0,float(t.get("pnl",0) or 0)) for t in trades)/gross_loss, 3) if gross_loss>0 else None,
        "trades": trades[:20], "learning": score, "baskets": baskets,
        "max_drawdown": (score.get("money") or {}).get("max_drawdown"),
        "errors": status.get("last_error") or status.get("last_signal_error") or ""}
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    with contextlib.suppress(Exception):
        app_database.save_cash_performance(user["id"], label, today, {
            "realized_pnl": result["realized_pnl"], "floating_pnl": result["floating_pnl"],
            "positions": len(positions), "baskets": len(groups), "win_rate_pct": result["win_rate_pct"],
            "profit_factor": result["profit_factor"]})
    result["performance_history"] = app_database.list_cash_performance(user["id"], label, 90)
    return result

@app.post("/api/accounts/{account_label}/cash/baskets/{basket_id}/close")
async def multi_cash_close_basket(account_label: str, basket_id: str, request: Request):
    user, label, _meta = _owned_account(request, account_label)
    wanted = str(basket_id or "").strip()
    if not wanted or len(wanted) > 160:
        raise HTTPException(400, "Invalid CASH basket id")
    runtime = _MULTI_RUNTIMES.get(user["id"], label)
    positions = [p for p in app_database.list_positions(user["id"], label)
                 if str(p.get("strategy", "")).lower() == "cash" and str(p.get("basket_id") or "") == wanted
                 and not p.get("pending_close")]
    if not positions:
        raise HTTPException(404, "No open CASH positions were found in this basket")
    closed, pending = [], []
    with runtime.engine._order_lock:
        for p in positions:
            pid = str(p.get("id") or "")
            if not pid: continue
            try:
                runtime.client.close_position(pid, idempotency_key="cash-manual-"+hashlib.sha256((wanted+pid).encode()).hexdigest()[:24])
                fresh = runtime.client.get_positions()
                if any(str(x.get("position_id", x.get("id"))) == pid for x in fresh if isinstance(x, dict)):
                    pending.append(pid)
                else:
                    closed.append(pid)
            except Exception as exc:
                pending.append({"position_id": pid, "error": _redact_diagnostic_text(exc)})
    app_database.upsert_cash_basket(user["id"], {"basket_id": wanted, "symbol": positions[0].get("symbol"),
        "side": positions[0].get("side"), "status": "closed" if not pending else "closing",
        "close_reason": "manual basket close", "confirmed_closed_ids": closed}, label)
    return {"ok": not pending, "basket_id": wanted, "broker_confirmed_closed": closed, "pending_or_failed": pending}

@app.put("/api/accounts/{account_label}/settings")
async def multi_save_settings(account_label: str, r: MultiSettingsRequest, request: Request):
    user = _multi_user(request); label = _multi_label(account_label)
    saved_account = app_database.get_broker_account_meta(user["id"], label)
    if not saved_account:
        raise HTTPException(404, "Account not found")
    account_mode = saved_account.get("account_mode")
    if account_mode not in ("demo", "live"):
        raise HTTPException(409, "Saved broker account mode is invalid")
    settings = dict(r.settings)
    settings.pop("max_trades_per_day", None)
    previous = app_database.get_settings(user["id"], label) or {}
    allowed_strategies = ("scalp", "day", "swing", "scalp_money", "cash")
    profile_fields = {
        "risk_per_trade": (0.001, 0.10), "max_positions": (1, 10), "daily_loss_limit_pct": (0.1, 20.0),
        "symbol_cooldown_seconds": (0, 7200),
        "max_spread_atr_pct": (1, 100), "max_atr_ratio_pct": (110, 1000),
        "max_slippage_atr_pct": (1, 50), "stop_loss_atr": (0.5, 8),
        "take_profit_atr": (0.5, 12),
        "cash_max_basket_risk_pct": (0.1, 10.0),
        "cash_max_basket_loss_pct": (0.1, 10.0),
        "cash_basket_tp_rr": (0.5, 5.0),
        "cash_grid_sensitivity": (0.5, 3.0),
        "cash_min_entry_quality": (40.0, 95.0),
        "cash_max_hold_minutes": (15, 1440),
        "cash_min_strength_gap": (0.0, 2.0),
        "cash_scan_batch_size": (4, 16),
    }
    profiles = dict(previous.get("strategy_profiles") or {})
    incoming_profiles = settings.get("strategy_profiles", {})
    if incoming_profiles is not None and not isinstance(incoming_profiles, dict):
        raise HTTPException(400, "Strategy profiles must be an object")
    for strategy_name, incoming in (incoming_profiles or {}).items():
        if strategy_name not in allowed_strategies or not isinstance(incoming, dict):
            raise HTTPException(400, "Invalid strategy profile")
        profile = dict(profiles.get(strategy_name) or {})
        profile.pop("max_trades_per_day", None)
        for field, bounds in profile_fields.items():
            if field in incoming:
                try: value = float(incoming[field])
                except (TypeError, ValueError, OverflowError): raise HTTPException(400, f"Invalid {field} for {strategy_name}")
                if not math.isfinite(value) or not bounds[0] <= value <= bounds[1]:
                    raise HTTPException(400, f"{strategy_name} {field} must be between {bounds[0]} and {bounds[1]}")
                profile[field] = int(value) if field in ("max_positions", "symbol_cooldown_seconds") else value
        for field in ("adaptive_learning", "learning_direction_override", "structure_confirmation", "cash_auto_basket_management"):
            if field in incoming:
                if not isinstance(incoming[field], bool):
                    raise HTTPException(400, f"{field} must be true or false")
                profile[field] = incoming[field]
        if "cash_categories" in incoming:
            allowed_categories = {"forex", "metals", "indices", "energies", "crypto", "other"}
            cats = incoming["cash_categories"]
            if not isinstance(cats, list) or not cats or len(cats) > 6 or any(str(x).lower() not in allowed_categories for x in cats):
                raise HTTPException(400, "CASH categories must be a non-empty list of supported categories")
            profile["cash_categories"] = list(dict.fromkeys(str(x).lower() for x in cats))
        profiles[strategy_name] = profile
    if incoming_profiles:
        settings["strategy_profiles"] = profiles
    mode_hint = str(settings.get("mode", previous.get("mode", "scalp"))).lower()
    active_profile = profiles.get(mode_hint, {})
    if isinstance(active_profile, dict):
        for key, value in active_profile.items():
            settings[key] = value
        if "max_positions" in active_profile:
            strategy_caps = dict(settings.get("strategy_max_positions") or ACCOUNT_SETTING_DEFAULTS["strategy_max_positions"])
            strategy_caps[mode_hint] = int(active_profile["max_positions"])
            settings["strategy_max_positions"] = strategy_caps
    try: risk = float(settings.get("risk_per_trade", .005)); count = int(settings.get("max_positions", 1))
    except (TypeError, ValueError): raise HTTPException(400, "Invalid risk settings")
    max_risk = HARD_MAX_RISK_PER_TRADE
    max_count = 10
    if not 0 < risk <= max_risk or not 1 <= count <= max_count:
        raise HTTPException(400, f"Account risk ceiling: {max_risk*100:g}% per trade and {max_count} positions per strategy")
    # Per-strategy max positions (optional dict). Each strategy is independent under the hard ceiling.
    if "strategy_max_positions" in settings:
        settings["strategy_max_positions"] = _clamp_strategy_max_positions(settings.get("strategy_max_positions"))
        # Align legacy max_positions with the selected mode when present
        mode_hint = str(settings.get("mode", "scalp")).lower()
        if mode_hint in settings["strategy_max_positions"]:
            count = settings["strategy_max_positions"][mode_hint]
            settings["max_positions"] = count
    else:
        # Promote a single max_positions into the active mode and keep others at defaults
        mode_hint = str(settings.get("mode", "scalp")).lower()
        caps = dict(ACCOUNT_SETTING_DEFAULTS["strategy_max_positions"])
        if mode_hint in caps:
            caps[mode_hint] = count
        settings["strategy_max_positions"] = _clamp_strategy_max_positions(caps)
    mode = str(settings.get("mode", "scalp")).lower()
    if mode not in ("scalp", "scalp_money", "swing", "day", "cash"):
        raise HTTPException(400, "Choose a supported strategy mode: scalp, scalp_money, swing, day or cash")
    if mode == "scalp_money":
        stage = str(settings.get("scalp_money_stage", "A")).upper()
        if stage not in ("A", "B", "C"):
            raise HTTPException(400, "Scalp Money stage must be A, B or C")
        settings["scalp_money_stage"] = stage
        try:
            batch_size = int(settings.get("scalp_money_scan_batch_size", 8))
        except (TypeError, ValueError, OverflowError):
            raise HTTPException(400, "Scalp Money scan batch size must be an integer from 4 to 12")
        if not 4 <= batch_size <= 12:
            raise HTTPException(400, "Scalp Money scan batch size must be from 4 to 12")
        settings["scalp_money_scan_batch_size"] = batch_size
    try:
        cooldown = int(settings.get("symbol_cooldown_seconds", {
            "scalp": 180, "scalp_money": 180, "day": 600, "swing": 1200
        }.get(mode, 180)))
        daily_loss_cap = float(settings.get("daily_loss_limit_pct", 5.0))
        exposure_cap = float(settings.get("currency_exposure_cap_pct", 2.0))
        spread_cap = float(settings.get("max_spread_atr_pct", 20.0))
        volatility_cap = float(settings.get("max_atr_ratio_pct", 250.0))
        slippage_cap = float(settings.get("max_slippage_atr_pct", 10.0))
        stop_atr = float(settings.get("stop_loss_atr", 2.0))
        target_atr = float(settings.get("take_profit_atr", 3.0))
    except (TypeError, ValueError, OverflowError):
        raise HTTPException(400, "Invalid execution guard settings")
    if not 0 <= cooldown <= 7200:
        raise HTTPException(400, "Symbol cooldown must be 0-7200 seconds")
    if not 0.1 <= daily_loss_cap <= 20.0:
        raise HTTPException(400, "Each strategy daily loss limit must be between 0.1% and 20%.")
    if not 0.05 <= exposure_cap <= 20 or not 1 <= spread_cap <= 100:
        raise HTTPException(400, "Currency exposure or spread ceiling is outside supported bounds")
    if not 110 <= volatility_cap <= 1000:
        raise HTTPException(400, "Volatility ceiling must be between 110% and 1000% of recent ATR")
    if not 1 <= slippage_cap <= 50:
        raise HTTPException(400, "Maximum adverse slippage must be between 1% and 50% of ATR")
    if not 0.5 <= stop_atr <= 8 or not 0.5 <= target_atr <= 12:
        raise HTTPException(400, "Stop loss and take profit must be between 0.5 and 8 / 0.5 and 12 ATR")
    settings.update({
        "symbol_cooldown_seconds": cooldown,
        "daily_loss_limit_pct": daily_loss_cap, "currency_exposure_cap_pct": exposure_cap,
        "max_spread_atr_pct": spread_cap, "max_atr_ratio_pct": volatility_cap,
        "max_slippage_atr_pct": slippage_cap,
        "stop_loss_atr": stop_atr,
        "take_profit_atr": target_atr,
    })
    settings["mode"] = mode
    whitelist = settings.get("whitelist", ["EURUSD", "GBPUSD", "XAUUSD"])
    if (not isinstance(whitelist, list) or len(whitelist) > 30
            or any(not isinstance(symbol, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,20}", symbol)
                   for symbol in whitelist)):
        raise HTTPException(400, "Whitelist must contain up to 30 valid instrument symbols")
    settings["whitelist"] = [symbol.upper() for symbol in whitelist]
    swing_watchlist = settings.get("swing_watchlist", previous.get("swing_watchlist", []))
    if (not isinstance(swing_watchlist, list) or len(swing_watchlist) > 30
            or any(not isinstance(symbol, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,20}", symbol.strip())
                   for symbol in swing_watchlist)):
        raise HTTPException(400, "Swing watchlist must contain up to 30 valid instrument symbols")
    settings["swing_watchlist"] = list(dict.fromkeys(symbol.strip().upper() for symbol in swing_watchlist))
    for flag in ("learning_direction_override", "adaptive_learning", "structure_confirmation"):
        if flag in settings and not isinstance(settings[flag], bool):
            raise HTTPException(400, f"{flag} must be true or false")
        # Adaptive learning flags default ON; structure_confirmation defaults OFF.
        default_on = flag in ("learning_direction_override", "adaptive_learning")
        if flag in settings:
            settings[flag] = bool(settings[flag])
        else:
            prev = previous.get(flag, default_on)
            settings[flag] = (prev is not False) if default_on else bool(prev)
    settings["risk_per_trade"] = risk
    settings["max_positions"] = count
    app_database.save_settings(user["id"], settings, label)
    app_database.save_cash_config(user["id"], dict((settings.get("strategy_profiles") or {}).get("cash") or {}), label)
    return {"ok": True, "settings": settings, "effective": normalize_account_settings(settings)}


# ---- account-scoped trading helpers for the user dashboard (/app) ----
class MultiCloseAllRequest(BaseModel):
    confirm: bool = False

class MultiBacktestRequest(BaseModel):
    strategy: str = "scalp"
    symbol: str = "EURUSD"
    commission: float = 0.0002
    slippage_fraction: float = 0.0
    compare_strategies: bool = False

@app.post("/api/accounts/{account_label}/positions/{position_id}/close")
async def multi_close_position(account_label: str, position_id: str, request: Request):
    """Close one open position on the selected user-owned account only."""
    user, label, meta = _owned_account(request, account_label)
    pid = str(position_id or "").strip()
    if not pid:
        raise HTTPException(400, "Position id is required")
    try:
        runtime = _MULTI_RUNTIMES.get(user["id"], label)
    except Exception as exc:
        raise HTTPException(502, "Could not open account connection: " + _redact_diagnostic_text(exc))
    try:
        open_positions = runtime.client.get_positions()
    except Exception as exc:
        raise HTTPException(502, "Could not list positions: " + _redact_diagnostic_text(exc))
    match = None
    for item in open_positions or []:
        if str(item.get("position_id", item.get("id", ""))) == pid:
            match = item
            break
    if match is None:
        raise HTTPException(404, "Position is not open on this account at the broker")
    try:
        result = runtime.client.close_position(pid, idempotency_key=f"user-close-{user['id']}-{pid}")
        already = isinstance(result, dict) and result.get("status") == "already_closed"
        # Best-effort local bookkeeping
        try:
            app_database.mark_position_closed(user["id"], label, pid)
        except Exception:
            pass
        return {
            "ok": True, "id": pid, "symbol": match.get("symbol") or match.get("instrument"),
            "account_label": label,
            "message": ("Position was already closed at Exness; local record reconciled."
                        if already else "Exness close confirmed."),
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(400, "Close failed: " + _redact_diagnostic_text(exc))

@app.post("/api/accounts/{account_label}/positions/close-all")
async def multi_close_all_positions(account_label: str, request: Request, r: MultiCloseAllRequest = None):
    """Close every open broker position on this account. Does not start or keep the engine running."""
    user, label, meta = _owned_account(request, account_label)
    if r is not None and hasattr(r, "confirm") and r.confirm is False:
        raise HTTPException(400, "Set confirm=true to close all positions")
    try:
        runtime = _MULTI_RUNTIMES.get(user["id"], label)
    except Exception as exc:
        raise HTTPException(502, "Could not open account connection: " + _redact_diagnostic_text(exc))
    # Prefer stop-then-close so the engine cannot open new ones mid-pass
    if runtime.engine.is_running():
        stopped = runtime.engine.stop()
        runtime.running = not stopped
        if not stopped:
            raise HTTPException(409, "Engine is still completing a broker request; try again in a moment")
    closed, failed = [], []
    try:
        open_positions = runtime.client.get_positions()
    except Exception as exc:
        raise HTTPException(502, "Could not list positions: " + _redact_diagnostic_text(exc))
    for item in open_positions or []:
        pid = str(item.get("position_id", item.get("id", "")))
        if not pid:
            failed.append({"position_id": "", "error": "missing id"})
            continue
        try:
            runtime.client.close_position(pid, idempotency_key=f"user-closeall-{user['id']}-{pid}")
            closed.append(pid)
            try:
                app_database.mark_position_closed(user["id"], label, pid)
            except Exception:
                pass
        except Exception as exc:
            failed.append({"position_id": pid, "error": _redact_diagnostic_text(exc)})
    return {"ok": len(failed) == 0, "closed": len(closed), "failed": len(failed),
            "closed_ids": closed, "failures": failed, "account_label": label}

# Per-user/account scanner cache and rotation keep dashboard refreshes quick
_MULTI_SCANNER_CACHE = {}
_MULTI_SCANNER_OFFSETS = {}
_MULTI_SCANNER_CACHE_LOCK = threading.Lock()

def _rank_multi_account_markets(client, offset):
    instruments = client.get_instruments()
    return rank_tradable(client, instruments, scan=20, offset=offset, return_meta=True)

@app.get("/api/accounts/{account_label}/scanner")
async def multi_scanner(account_label: str, request: Request):
    """Fast, account-isolated scanner using bounded parallel market-data requests."""
    user, label, meta = _owned_account(request, account_label)
    cache_key = (str(user["id"]), str(label))
    now = time.time()
    with _MULTI_SCANNER_CACHE_LOCK:
        cached_result = _MULTI_SCANNER_CACHE.get(cache_key)
        if cached_result and now - cached_result[0] < 20:
            result = dict(cached_result[1])
            result["cached"] = True
            return result
        offset = _MULTI_SCANNER_OFFSETS.get(cache_key, 0)
    try:
        runtime = _MULTI_RUNTIMES.get(user["id"], label)
        c = runtime.client
        # Synchronous broker calls run in a worker, not on FastAPI's event loop.
        ranked, scan_meta = await asyncio.to_thread(_rank_multi_account_markets, c, offset)
        eligible = int(scan_meta.get("eligible") or 0)
        checked = int(scan_meta.get("checked") or 0)
        out = [{"symbol": r["symbol"], "net": round(r["net"], 2)} for r in ranked]
        res = {"ranking": out[:10], "scanned_batch": checked,
               "eligible_instruments": eligible,
               "next_offset": (offset + max(1, checked)) % max(1, eligible),
               "rejected": scan_meta.get("rejected"), "account_label": label,
               "cached": False}
        if not out:
            res["message"] = "No markets passed candle, quote and volatility checks in this batch."
        with _MULTI_SCANNER_CACHE_LOCK:
            _MULTI_SCANNER_OFFSETS[cache_key] = res["next_offset"]
            _MULTI_SCANNER_CACHE[cache_key] = (time.time(), dict(res))
        return res
    except HTTPException:
        raise
    except Exception as exc:
        return {"ranking": [], "error": _redact_diagnostic_text(exc), "account_label": label}

@app.get("/api/accounts/{account_label}/instruments")
async def multi_account_instruments(account_label: str, request: Request):
    """List symbols available through this user's selected broker account."""
    user, label, _meta = _owned_account(request, account_label)
    try:
        runtime = _MULTI_RUNTIMES.get(user["id"], label)
        # Instrument discovery can be slow; never block the event loop used by charts.
        items = await asyncio.to_thread(runtime.client.get_instruments)
        symbols = sorted({str(x.get("symbol", "")).strip().upper()
                          for x in (items or [])
                          if isinstance(x, dict) and x.get("symbol") and _sym_ok(str(x.get("symbol", "")).strip())})
        return {"symbols": symbols, "account_label": label}
    except HTTPException:
        raise
    except Exception as exc:
        return {"symbols": [], "error": _redact_diagnostic_text(exc), "account_label": label}

# Short-lived chart cache is isolated by user/account/symbol/timeframe.
_MULTI_CHART_CACHE = {}
_MULTI_CHART_CACHE_LOCK = threading.Lock()

@app.get("/api/accounts/{account_label}/candles/{sym}")
async def multi_candles(account_label: str, sym: str, request: Request, timeframe: str = "H1", count: int = 100):
    """Cached price candles for charts, scoped to the selected account's broker connection."""
    user, label, meta = _owned_account(request, account_label)
    symbol = str(sym or "").strip().upper()
    if not _sym_ok(symbol):
        raise HTTPException(400, "Invalid symbol")
    tf = str(timeframe or "H1").upper()
    if tf not in ("M1", "M5", "M15", "M30", "H1", "H4", "D1"):
        raise HTTPException(400, "Unsupported timeframe")
    try:
        n = max(20, min(int(count or 100), 500))
    except (TypeError, ValueError):
        n = 100
    cache_key = (str(user["id"]), str(label), symbol, tf, n)
    now = time.time()
    with _MULTI_CHART_CACHE_LOCK:
        cached_chart = _MULTI_CHART_CACHE.get(cache_key)
        if cached_chart and now - cached_chart[0] < 15:
            result = dict(cached_chart[1])
            result["cached"] = True
            return result
    try:
        runtime = _MULTI_RUNTIMES.get(user["id"], label)
        # Synchronous broker candle retrieval must not block the ASGI event loop.
        raw = await asyncio.to_thread(runtime.client.get_candles, symbol, tf, n + 2, closed_only=True)
        candles = []
        for item in raw or []:
            try:
                row = {k: float(item[k]) for k in ("open", "high", "low", "close")}
            except (KeyError, TypeError, ValueError):
                continue
            if not all(math.isfinite(v) and v > 0 for v in row.values()):
                continue
            if "time" in item:
                row["time"] = item["time"]
            candles.append(row)
        result = {"candles": candles[-n:], "symbol": symbol, "timeframe": tf,
                  "account_label": label, "cached": False}
        with _MULTI_CHART_CACHE_LOCK:
            _MULTI_CHART_CACHE[cache_key] = (time.time(), dict(result))
        return result
    except HTTPException:
        raise
    except Exception as exc:
        return {"candles": [], "error": _redact_diagnostic_text(exc), "symbol": symbol, "timeframe": tf}

@app.get("/api/accounts/{account_label}/news-calendar")
async def multi_news_calendar(account_label: str, request: Request):
    """Economic calendar (shared data source; ownership check ensures authenticated account context)."""
    _owned_account(request, account_label)
    cache = _load_news_calendar(force=request.query_params.get("refresh") == "1")
    events = cache.get("events") if isinstance(cache, dict) else None
    rows = []
    if isinstance(events, list):
        for event in events[:80]:
            if not isinstance(event, dict):
                continue
            rows.append({
                "title": event.get("title") or event.get("name") or "Event",
                "currency": event.get("currency") or event.get("country") or "",
                "impact": event.get("impact") or event.get("importance") or "",
                "time": event.get("time") or event.get("datetime") or event.get("date") or "",
            })
    return {"events": rows, "account_label": account_label,
            "source": (cache or {}).get("source") if isinstance(cache, dict) else None}

@app.post("/api/accounts/{account_label}/backtest")
async def multi_backtest(account_label: str, r: MultiBacktestRequest, request: Request):
    """Account-scoped backtest using the selected account's broker history."""
    user, label, meta = _owned_account(request, account_label)
    strategy = str(r.strategy or "scalp").lower()
    if strategy not in ("scalp", "scalp_money", "swing", "day"):
        raise HTTPException(400, "strategy must be scalp, scalp_money, swing or day")
    sym = str(r.symbol or "EURUSD").strip().upper()
    if not _sym_ok(sym):
        raise HTTPException(400, "bad symbol")
    settings = app_database.get_settings(user["id"], label) or {}
    if strategy == "scalp_money" and str(settings.get("scalp_money_stage", "A")).upper() == "C":
        raise HTTPException(400, "Scalp Money Stage C uses M1 entries; select Stage A or B for the current M5-based backtester.")
    timeframe = BT_TIMEFRAME_BY_STRATEGY[strategy]
    commission = float(r.commission)
    slip = float(r.slippage_fraction)
    if not math.isfinite(commission) or commission < 0 or commission > 0.01:
        raise HTTPException(400, "Backtest commission fraction must be between 0 and 0.01.")
    if not math.isfinite(slip) or slip < 0 or slip > 0.01:
        raise HTTPException(400, "Slippage fraction must be between 0 and 0.01.")
    try:
        runtime = _MULTI_RUNTIMES.get(user["id"], label)
        client = runtime.client
        if not cache_instrument_conditions(client, sym):
            raise RuntimeError(f"{sym}: Exness conditions do not permit verified contract sizing")
        raw = client.get_candles(sym, timeframe, BT_BARS + 4, closed_only=True)
    except Exception as e:
        raise HTTPException(400, f"Backtest needs Exness {timeframe} history for {sym}: {_redact_diagnostic_text(e)}")
    candles = []
    for item in raw or []:
        try:
            candle = {key: float(item[key]) for key in ("open", "high", "low", "close")}
        except (KeyError, TypeError, ValueError):
            continue
        if not all(math.isfinite(value) and value > 0 for value in candle.values()):
            continue
        if candle["high"] < max(candle["open"], candle["close"], candle["low"]) or candle["low"] > min(candle["open"], candle["close"], candle["high"]):
            continue
        candles.append(candle)
    minimum_bars = 600 if timeframe == "M5" else 400
    if len(candles) < minimum_bars:
        raise HTTPException(400, f"Exness returned only {len(candles)} valid closed {timeframe} candles for {sym}; at least {minimum_bars} are needed.")
    candles = candles[-BT_BARS:]
    try:
        quote = client.get_tick(sym)
        bid, ask = float(quote.get("bid", 0)), float(quote.get("ask", 0))
        mid = (bid + ask) / 2.0
        if not all(math.isfinite(x) and x > 0 for x in (bid, ask, mid)) or ask <= bid:
            raise ValueError("invalid bid/ask quote")
        spread_fraction = (ask - bid) / mid
    except Exception as cost_error:
        raise HTTPException(400, "Cannot obtain a valid current spread proxy for this backtest: " + _redact_diagnostic_text(cost_error))
    total_cost_fraction = commission + spread_fraction + slip
    split = int(len(candles) * 0.70)
    in_sample = run_backtest(candles[:split], strategy, sym, total_cost_fraction)
    out_sample = run_backtest(candles, strategy, sym, total_cost_fraction, score_from=split)
    combined = run_backtest(candles, strategy, sym, total_cost_fraction)
    risk = 0.005 if strategy in ("scalp", "scalp_money") else 0.01
    wf_edges = [int(len(candles) * 0.50), int(len(candles) * 0.65),
                int(len(candles) * 0.80), len(candles)]
    walk_forward = []
    for fold, (start, end) in enumerate(zip(wf_edges[:-1], wf_edges[1:]), 1):
        fold_results = run_backtest(candles, strategy, sym, total_cost_fraction,
                                    score_from=start, score_until=end)
        walk_forward.append({"fold": fold, "train_bars": start,
                             "test_bars": end - start,
                             "stats": bt_stats(fold_results, risk)})
    strategy_comparison = []
    if r.compare_strategies:
        for compare_mode in ("scalp", "scalp_money", "day", "swing"):
            if compare_mode == "scalp_money" and str(settings.get("scalp_money_stage", "A")).upper() == "C":
                strategy_comparison.append({"strategy": compare_mode, "available": False,
                                            "reason": "Stage C uses M1 entries; M1 replay is not supported yet."})
                continue
            if compare_mode == strategy:
                compare_candles = candles
            else:
                compare_tf = BT_TIMEFRAME_BY_STRATEGY[compare_mode]
                try:
                    comp_raw = client.get_candles(sym, compare_tf, BT_BARS + 4, closed_only=True)
                    compare_candles = []
                    for item in comp_raw:
                        try:
                            bar = {key: float(item[key]) for key in ("open", "high", "low", "close")}
                        except (KeyError, TypeError, ValueError):
                            continue
                        if not all(math.isfinite(value) and value > 0 for value in bar.values()):
                            continue
                        if bar["high"] < max(bar["open"], bar["close"], bar["low"]) or bar["low"] > min(bar["open"], bar["close"], bar["high"]):
                            continue
                        compare_candles.append(bar)
                    compare_candles = compare_candles[-BT_BARS:]
                    compare_minimum = 600 if compare_tf == "M5" else 400
                    if len(compare_candles) < compare_minimum:
                        raise RuntimeError(f"only {len(compare_candles)} valid {compare_tf} candles")
                except Exception as compare_error:
                    strategy_comparison.append({"strategy": compare_mode, "available": False,
                                                "reason": _redact_diagnostic_text(compare_error)})
                    continue
            comp_split = int(len(compare_candles) * 0.70)
            comp_oos = run_backtest(compare_candles, compare_mode, sym, total_cost_fraction, score_from=comp_split)
            strategy_comparison.append({"strategy": compare_mode, "available": True,
                                        "timeframe": BT_TIMEFRAME_BY_STRATEGY[compare_mode],
                                        "bars": len(compare_candles),
                                        "out_of_sample_stats": bt_stats(comp_oos, 0.005 if compare_mode in ("scalp", "scalp_money") else 0.01)})
    return {
        "ok": True, "symbol": sym, "timeframe": timeframe, "strategy": strategy,
        "bars": len(candles), "required_bars": minimum_bars, "requested_bars": BT_BARS,
        "account_label": label,
        "cost_assumption": {
            "commission_fraction": commission,
            "current_spread_fraction": spread_fraction,
            "slippage_fraction": slip,
            "total_round_trip_cost_fraction": total_cost_fraction,
        },
        "walk_forward": {"method": "expanding-history, three chronological non-overlapping test windows; fixed strategy parameters",
                         "folds": walk_forward},
        "strategy_comparison": strategy_comparison,
        "stats": bt_stats(combined, risk),
        "in_sample_stats": bt_stats(in_sample, risk),
        "out_of_sample_stats": bt_stats(out_sample, risk),
    }

# ---------- WEB UI: sign-in, registration, verification, password reset, accounts portal ----------
_UI_CSS = r""":root{--bg:#06080a;--bg2:#0b1115;--panel:rgba(15,21,26,.84);--panel2:#0f161b;--line:#1b2832;--line2:#273842;--text:#e8f2f6;--muted:#8ba0ad;--green:#19e68c;--green2:#10b96f;--red:#ff6b6b;--amber:#f5b942;--blue:#5aa9ff;--radius:18px}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%;text-size-adjust:100%}
html,body{margin:0;min-height:100%;background:var(--bg);color:var(--text);font:16px/1.5 Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif}
body{min-height:100vh;min-height:100dvh;overflow-x:hidden;position:relative}
a{color:var(--green);text-decoration:none;font-weight:600}a:hover{text-decoration:underline}
a:focus-visible,button:focus-visible,input:focus-visible,select:focus-visible,summary:focus-visible{outline:2px solid var(--green);outline-offset:2px}
.bg{position:fixed;inset:0;z-index:0;pointer-events:none;overflow:hidden;background:radial-gradient(1200px 700px at 85% -10%,rgba(25,230,140,.10),transparent 60%),radial-gradient(900px 600px at -10% 110%,rgba(25,230,140,.07),transparent 60%),var(--bg)}
.bg .grid{position:absolute;inset:0;background-image:linear-gradient(rgba(255,255,255,.028) 1px,transparent 1px),linear-gradient(90deg,rgba(255,255,255,.028) 1px,transparent 1px);background-size:56px 56px;-webkit-mask-image:radial-gradient(ellipse at 50% 40%,#000 25%,transparent 75%);mask-image:radial-gradient(ellipse at 50% 40%,#000 25%,transparent 75%)}
.bg .orb{position:absolute;border-radius:50%;filter:blur(70px);opacity:.5;animation:float 14s ease-in-out infinite}
.bg .o1{width:340px;height:340px;right:-80px;top:-60px;background:rgba(25,230,140,.16)}
.bg .o2{width:300px;height:300px;left:-90px;bottom:-60px;background:rgba(25,230,140,.10);animation-delay:-6s}
@keyframes float{0%,100%{transform:translateY(0)}50%{transform:translateY(-18px)}}
@keyframes spin{to{transform:rotate(360deg)}}
@keyframes rise{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
.logo{display:flex;align-items:center;gap:12px;font-weight:800;letter-spacing:-.02em;font-size:22px;color:var(--text)}
.logo:hover{text-decoration:none}
.logo svg{width:38px;height:38px;flex:none}
.logo b{color:var(--green)}
.shell{position:relative;z-index:1;min-height:100vh;min-height:100dvh;display:grid;grid-template-columns:minmax(0,1.05fr) minmax(0,.95fr)}
.brand-panel{padding:clamp(32px,5vw,72px);display:flex;flex-direction:column;justify-content:space-between;gap:36px;border-right:1px solid var(--line);background:linear-gradient(180deg,rgba(255,255,255,.015),transparent)}
.brand-panel h2{font-size:clamp(28px,3.2vw,42px);line-height:1.12;letter-spacing:-.03em;margin:0 0 14px;max-width:16ch}
.brand-panel h2 em{font-style:normal;color:var(--green)}
.brand-panel p.lead{color:var(--muted);max-width:44ch;margin:0 0 28px;font-size:17px}
.points{list-style:none;margin:0;padding:0;display:grid;gap:14px}
.points li{display:flex;gap:14px;align-items:flex-start;color:#c8d7df}
.points .pi{flex:none;width:38px;height:38px;border-radius:11px;display:grid;place-items:center;background:rgba(25,230,140,.09);border:1px solid rgba(25,230,140,.22);color:var(--green)}
.points svg{width:19px;height:19px}
.points strong{display:block;color:var(--text);font-size:15px}
.points span{font-size:14px;color:var(--muted)}
.fine{font-size:12px;color:#6f8491;max-width:60ch}
.auth-panel{display:flex;flex-direction:column;justify-content:center;align-items:center;gap:18px;padding:clamp(16px,4vw,48px);min-width:0}
.brand-compact{display:none}
.card{width:100%;max-width:440px;min-width:0;background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);padding:clamp(20px,5vw,34px);-webkit-backdrop-filter:blur(14px);backdrop-filter:blur(14px);box-shadow:0 30px 80px rgba(0,0,0,.55),inset 0 1px 0 rgba(255,255,255,.045);animation:rise .45s ease both}
h1{font-size:clamp(22px,6vw,28px);line-height:1.2;margin:0 0 6px;letter-spacing:-.02em}
.sub{color:var(--muted);margin:0 0 22px;font-size:15px;overflow-wrap:anywhere}
.view{display:none}
body[data-view="login"] .view[data-view="login"],body[data-view="register"] .view[data-view="register"],body[data-view="verify"] .view[data-view="verify"],body[data-view="forgot"] .view[data-view="forgot"],body[data-view="reset"] .view[data-view="reset"]{display:block}
label,.lbl{display:block;font-size:13px;color:var(--muted);margin:0 0 6px;font-weight:600}
.field{margin-bottom:15px;min-width:0}
.input{position:relative;display:flex;align-items:center;min-width:0}
.input input,.input select{width:100%;min-width:0;height:48px;padding:0 46px 0 44px;background:#090e12;border:1px solid var(--line2);border-radius:12px;color:var(--text);font:inherit;font-size:16px;outline:none;transition:border-color .15s,box-shadow .15s}
.input input::placeholder{color:#556872}
.input .ico{position:absolute;left:14px;width:18px;height:18px;color:#5d7381;pointer-events:none}
.input input:focus{border-color:var(--green);box-shadow:0 0 0 3px rgba(25,230,140,.14)}
.input input[aria-invalid="true"]{border-color:var(--red);box-shadow:0 0 0 3px rgba(255,107,107,.12)}
.input.code input{padding-left:14px;text-align:center;letter-spacing:.55em;font-size:24px;font-weight:700;font-variant-numeric:tabular-nums}
.eye{position:absolute;right:5px;width:42px;height:42px;border:0;background:transparent;color:#7e929f;border-radius:10px;cursor:pointer;display:grid;place-items:center}
.eye:hover{color:var(--text);background:rgba(255,255,255,.04)}
.eye svg{width:20px;height:20px}
.ferr{color:var(--red);font-size:13px;margin:6px 2px 0;min-height:0}
.ferr:empty{display:none}
.row{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin:2px 0 18px}
.check{display:flex;align-items:flex-start;gap:10px;font-size:14px;color:#b8c8d1;cursor:pointer;font-weight:500;margin:0}
.check input{width:20px;height:20px;margin:1px 0 0;accent-color:var(--green);flex:none}
.btn{width:100%;min-height:48px;padding:0 18px;border:0;border-radius:12px;font:inherit;font-weight:700;font-size:16px;cursor:pointer;color:#02140b;background:linear-gradient(180deg,#2cf29a,#12c876);box-shadow:0 10px 30px rgba(25,230,140,.2);display:flex;align-items:center;justify-content:center;gap:10px;transition:transform .12s,filter .15s}
.btn:hover{filter:brightness(1.06)}.btn:active{transform:translateY(1px)}
.btn[disabled]{opacity:.55;cursor:not-allowed;filter:none}
.btn.ghost{background:transparent;color:var(--text);border:1px solid var(--line2);box-shadow:none}
.btn.ghost:hover{background:rgba(255,255,255,.04)}
.btn.danger{background:linear-gradient(180deg,#ff7b7b,#e04848);color:#1a0505;box-shadow:0 10px 30px rgba(255,107,107,.18)}
.btn.sm{min-height:38px;font-size:14px;width:auto;padding:0 14px;border-radius:10px}
.spinner{width:18px;height:18px;border-radius:50%;border:2px solid rgba(2,20,11,.25);border-top-color:#02140b;animation:spin .7s linear infinite;flex:none}
.btn.ghost .spinner,.btn.danger .spinner{border-color:rgba(255,255,255,.25);border-top-color:#fff}
.alert{display:none;gap:10px;align-items:flex-start;border-radius:12px;padding:12px 14px;font-size:14px;margin:0 0 16px;border:1px solid;overflow-wrap:anywhere}
.alert.show{display:flex}
.alert svg{width:18px;height:18px;flex:none;margin-top:2px}
.alert.err{background:rgba(255,107,107,.08);border-color:rgba(255,107,107,.35);color:#ffb4b4}
.alert.ok{background:rgba(25,230,140,.08);border-color:rgba(25,230,140,.35);color:#9af2c8}
.alert.info{background:rgba(90,169,255,.08);border-color:rgba(90,169,255,.3);color:#b4d6ff}
.alert a{color:inherit;text-decoration:underline}
.meter{display:grid;grid-template-columns:repeat(4,1fr);gap:6px;margin:8px 0 6px}
.meter i{display:block;height:5px;border-radius:99px;background:#1a2630;transition:background .2s}
.meter[data-score="1"] i:nth-child(-n+1){background:var(--red)}
.meter[data-score="2"] i:nth-child(-n+2){background:var(--amber)}
.meter[data-score="3"] i:nth-child(-n+3){background:#9be15d}
.meter[data-score="4"] i:nth-child(-n+4){background:var(--green)}
.hint{font-size:13px;color:var(--muted);display:flex;justify-content:space-between;gap:10px}
.below{margin:18px 0 0;text-align:center;color:var(--muted);font-size:15px}
.legal{max-width:440px;text-align:center;font-size:12px;color:#697e8b;margin:0}
.legal a{font-weight:500}
.state{text-align:center;padding:6px 0}
.state .big{width:64px;height:64px;border-radius:50%;display:grid;place-items:center;margin:0 auto 16px;background:rgba(25,230,140,.1);border:1px solid rgba(25,230,140,.35);color:var(--green)}
.state .big svg{width:30px;height:30px}
.state.bad .big{background:rgba(255,107,107,.1);border-color:rgba(255,107,107,.35);color:var(--red)}
.state.mail .big{background:rgba(90,169,255,.1);border-color:rgba(90,169,255,.3);color:var(--blue)}
.stack{display:grid;gap:10px;margin-top:16px}
.email-chip{display:inline-flex;max-width:100%;align-items:center;gap:8px;padding:6px 12px;border-radius:99px;background:rgba(255,255,255,.04);border:1px solid var(--line2);color:var(--text);font-weight:600;overflow-wrap:anywhere}
.hidden{display:none!important}
@media(max-width:900px){.shell{grid-template-columns:minmax(0,1fr)}.brand-panel{display:none}.brand-compact{display:flex;justify-content:center}.auth-panel{justify-content:flex-start;padding-top:max(22px,env(safe-area-inset-top))}}
@media(max-width:380px){.card{padding:18px}.input input{padding-left:40px}.input.code input{letter-spacing:.35em;font-size:21px}}
@media(prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important;transition:none!important}}
"""
_PORTAL_CSS = r"""body{background:var(--bg)}
.top{position:sticky;top:0;z-index:30;background:rgba(6,8,10,.88);-webkit-backdrop-filter:blur(14px);backdrop-filter:blur(14px);border-bottom:1px solid var(--line);padding:max(10px,env(safe-area-inset-top)) clamp(12px,3vw,28px) 10px}
.top-in{max-width:1280px;margin:0 auto;display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.top .logo{font-size:18px}.top .logo svg{width:30px;height:30px}
.sp{flex:1}
.sel{min-width:0;height:38px;padding:0 12px;background:#090e12;border:1px solid var(--line2);border-radius:10px;color:var(--text);font:inherit;font-size:14px;max-width:min(100%,280px)}
.chip{display:inline-flex;align-items:center;gap:8px;padding:6px 12px;border-radius:99px;background:rgba(255,255,255,.04);border:1px solid var(--line2);font-size:13px;color:#c8d7df;max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.nav-bar{max-width:1280px;margin:0 auto;padding:8px clamp(12px,3vw,28px) 0;display:flex;gap:6px;flex-wrap:wrap;overflow-x:auto;-webkit-overflow-scrolling:touch;scrollbar-width:thin}
.nav-bar button{flex:none;height:34px;padding:0 12px;border-radius:999px;border:1px solid var(--line2);background:transparent;color:var(--muted);font:600 12px/1 inherit;letter-spacing:.04em;text-transform:uppercase;cursor:pointer;white-space:nowrap}
.nav-bar button:hover{color:var(--text);border-color:var(--green2)}
.nav-bar button.active{color:#04140c;background:var(--green);border-color:var(--green)}
/* User portal navigation follows the owner's five-slot bottom layout.
   The user portal keeps its own colors, typography and component styling. */
.user-bottom-nav{position:fixed;left:0;right:0;bottom:0;z-index:90;display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:0;padding:7px max(6px,env(safe-area-inset-left)) calc(7px + env(safe-area-inset-bottom));background:rgba(8,16,21,.97);border-top:1px solid var(--line);backdrop-filter:blur(16px)}
.user-bottom-nav button{min-width:0;min-height:48px;border:0;border-right:1px solid var(--line);border-radius:0;background:transparent;color:var(--muted);display:flex;flex-direction:column;align-items:center;justify-content:center;gap:3px;font:600 10px/1.15 inherit;cursor:pointer}
.user-bottom-nav button:last-child{border-right:0}
.user-bottom-nav button .nav-icon{font-size:17px;line-height:1.1}
.user-bottom-nav button.active{color:var(--green);background:rgba(36,220,151,.07);box-shadow:inset 0 2px 0 var(--green)}
.user-more-menu{display:none;position:fixed;right:10px;bottom:76px;z-index:95;width:min(240px,calc(100vw - 20px));padding:7px;background:var(--panel);border:1px solid var(--line);border-radius:14px;box-shadow:0 18px 48px rgba(0,0,0,.45)}
.user-more-menu.open{display:grid;grid-template-columns:1fr;gap:4px}
.user-more-menu button{width:100%;padding:12px 13px;text-align:left;border:0;border-radius:9px;background:transparent;color:var(--text);font:600 13px inherit;cursor:pointer}
.user-more-menu button:hover,.user-more-menu button.active{background:rgba(36,220,151,.1);color:var(--green)}
.page{padding-bottom:108px}
@media(min-width:900px){.user-bottom-nav{left:50%;right:auto;transform:translateX(-50%);width:min(720px,calc(100vw - 40px));border:1px solid var(--line);border-bottom:0;border-radius:16px 16px 0 0}.user-more-menu{right:max(20px,calc((100vw - 720px)/2))}}
@media(max-width:420px){.user-bottom-nav button{font-size:9px}.user-bottom-nav button .nav-icon{font-size:16px}}
.home-strategy-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}
.home-strategy-card,.home-strategy-panel .strategy-card{min-width:0}
.home-strategy-panel .strategy-card{display:flex;flex-direction:column;gap:10px}
.home-strategy-panel .strategy-card .row{display:flex;flex-wrap:wrap;gap:7px}
.home-strategy-panel .strategy-card .badge{align-self:flex-start}
.home-scanner-panel{order:3}
.home-scan-row{display:grid;grid-template-columns:34px minmax(0,1fr) auto;align-items:center;gap:10px;padding:11px 4px;border-bottom:1px solid var(--line)}
.home-scan-row:last-child{border-bottom:0}
.home-scan-rank{color:var(--muted);font-size:12px;font-weight:700}
.home-scan-identity{display:flex;align-items:center;gap:9px;min-width:0}
.home-scan-icon{display:inline-flex;align-items:center;justify-content:center;flex:0 0 25px;width:25px;height:25px}
.home-scan-icon .pair-flags{font-size:12px}
.home-scan-icon .asset-icon{width:24px;height:24px;flex-basis:24px}
.home-scan-score{font-variant-numeric:tabular-nums;font-weight:700}
.learning-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}
.learning-card{min-width:0}
.learning-metrics{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;margin-top:12px}
.learning-detail{white-space:pre-line;line-height:1.55;margin:12px 0 0}
.premium-disclosure summary{display:flex;align-items:center;justify-content:space-between;gap:12px;cursor:pointer;list-style:none;font-weight:750}
.premium-disclosure summary::-webkit-details-marker{display:none}
.premium-disclosure summary::after{content:"+";font-size:20px;color:var(--green);line-height:1}
.premium-disclosure[open] summary::after{content:"−"}
.premium-disclosure .dbody{padding-top:14px}
.portal-context{display:flex;align-items:flex-end;justify-content:space-between;gap:14px;padding:4px 2px 2px}
.portal-eyebrow{font-size:10px;letter-spacing:.16em;font-weight:800;color:var(--muted)}
.portal-context-title{font-size:clamp(20px,3vw,27px);font-weight:800;letter-spacing:-.04em;margin-top:3px}
.portal-context-meta{font-size:11px;color:var(--muted);text-align:right}
.table-tools{display:flex;align-items:center;justify-content:space-between;gap:12px;margin:12px 0;flex-wrap:wrap}
.table-search{width:min(100%,360px);min-height:40px;border:1px solid var(--line2);border-radius:10px;background:var(--panel2);color:var(--text);padding:9px 12px;font:inherit;font-size:13px;outline:none}
.table-search:focus{border-color:var(--green);box-shadow:0 0 0 3px rgba(36,220,151,.1)}
table.sortable thead th{cursor:pointer;user-select:none}
#strategy-performance-table{min-width:620px}
table.sortable thead th:hover{color:var(--green)}
table.sortable thead th[data-sort-dir="asc"]::after{content:" ↑";color:var(--green)}
table.sortable thead th[data-sort-dir="desc"]::after{content:" ↓";color:var(--green)}
.data tbody tr{transition:background .16s ease}
.data tbody tr:hover{background:rgba(36,220,151,.045)}
.panel{transition:border-color .18s ease,transform .18s ease}
.panel:focus-within{border-color:var(--line2)}
.user-bottom-nav button{transition:color .16s ease,background .16s ease}
@media(max-width:560px){.portal-context{align-items:flex-start;flex-direction:column;gap:4px}.portal-context-meta{text-align:left}.table-tools{align-items:stretch}.table-search{width:100%}}

#sec-charts .chart-box{min-height:300px}
#sec-positions .scroll,#sec-history .scroll{overflow-x:auto}
#sec-performance #equity-chart-wrap{min-height:240px}
@media(max-width:680px){.home-strategy-grid,.learning-grid{grid-template-columns:1fr}.home-strategy-panel .strategy-card .row .btn{flex:1 1 auto}.learning-metrics{grid-template-columns:repeat(2,minmax(0,1fr))}}

.page{position:relative;z-index:1;max-width:1280px;margin:0 auto;padding:clamp(12px,2.5vw,24px);display:grid;gap:14px}.page{padding-bottom:calc(clamp(12px,2.5vw,24px) + 108px)}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:clamp(14px,3vw,20px);min-width:0;box-shadow:0 18px 50px rgba(0,0,0,.35)}
.panel h2,.panel h3{margin:0 0 4px;letter-spacing:-.01em}.panel h2{font-size:18px}.panel h3{font-size:15px}
.muted{color:var(--muted);font-size:13px}
.banner{display:none;border-radius:12px;padding:12px 14px;border:1px solid;font-size:14px}
.banner.show{display:block}.banner.warn{background:rgba(245,185,66,.08);border-color:rgba(245,185,66,.35);color:#f5d58f}.banner.err{background:rgba(255,107,107,.08);border-color:rgba(255,107,107,.35);color:#ffb4b4}.banner.ok{background:rgba(25,230,140,.08);border-color:rgba(25,230,140,.35);color:#9dffc9}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,240px),1fr));gap:12px}
.grid3{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,140px),1fr));gap:10px}
.grid4{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,130px),1fr));gap:10px}
.stat{background:#0a1014;border:1px solid var(--line);border-radius:12px;padding:12px}
.stat .k{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.06em}.stat .v{font-size:18px;font-weight:700;margin-top:2px;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
.stat .v.gain{color:var(--green)}.stat .v.loss{color:var(--red)}
.badge{display:inline-flex;align-items:center;gap:6px;padding:3px 10px;border-radius:99px;font-size:11px;font-weight:700;letter-spacing:.04em;border:1px solid}
.b-demo{color:var(--green);background:rgba(25,230,140,.08);border-color:rgba(25,230,140,.35)}
.b-live{color:var(--amber);background:rgba(245,185,66,.08);border-color:rgba(245,185,66,.4)}
.b-run{color:var(--green);background:rgba(25,230,140,.08);border-color:rgba(25,230,140,.35)}
.b-stop{color:var(--muted);background:rgba(255,255,255,.04);border-color:var(--line2)}
.b-off{color:var(--red);background:rgba(255,107,107,.08);border-color:rgba(255,107,107,.35)}
.acct-head{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:8px}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.btn{appearance:none;border:1px solid var(--green);background:var(--green);color:#04140c;font:700 13px/1 inherit;padding:10px 14px;border-radius:10px;cursor:pointer;min-height:40px}
.btn:hover{filter:brightness(1.05)}.btn:disabled{opacity:.5;cursor:not-allowed}
.btn.ghost{background:transparent;color:var(--text);border-color:var(--line2)}.btn.ghost:hover{border-color:var(--green);color:var(--green)}
.btn.danger{background:transparent;border-color:rgba(255,107,107,.5);color:#ffb4b4}.btn.danger:hover{background:rgba(255,107,107,.12)}
.btn.sm{min-height:34px;padding:7px 12px;font-size:12px;border-radius:9px}
.btn.block{width:100%}
.toggle{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:12px 0;border-bottom:1px solid var(--line)}
.toggle:last-child{border-bottom:0}
.fgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,200px),1fr));gap:12px}
.f label{display:block;font-size:12px;color:var(--muted);margin-bottom:4px}
.f input,.f select{width:100%;height:40px;padding:0 12px;background:#090e12;border:1px solid var(--line2);border-radius:10px;color:var(--text);font:inherit}
.f input:focus,.f select:focus{border-color:var(--green);outline:none}
table.data{width:100%;border-collapse:collapse;font-size:13px}
table.data th,table.data td{padding:10px 8px;text-align:left;border-bottom:1px solid var(--line);vertical-align:middle}
table.data th{font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);font-weight:600}
table.data .gain{color:var(--green);font-weight:700}table.data .loss{color:var(--red);font-weight:700}
table.data .side-buy{color:var(--green);font-weight:700}table.data .side-sell{color:var(--red);font-weight:700}
.scroll{overflow-x:auto;-webkit-overflow-scrolling:touch}
.empty{padding:28px 12px;text-align:center;color:var(--muted);font-size:14px}
.sec{display:none}.sec.active{display:grid;gap:14px;animation:rise .25s ease}
.strategy-card{background:#0a1014;border:1px solid var(--line);border-radius:12px;padding:14px;display:grid;gap:10px}
.strategy-card.active{border-color:rgba(25,230,140,.45);box-shadow:inset 0 0 0 1px rgba(25,230,140,.12)}
.strategy-card .name{font-weight:700;font-size:15px}
.strategy-card .desc{font-size:13px;color:var(--muted)}
.chart-box{background:#0a1014;border:1px solid var(--line);border-radius:12px;padding:12px;min-height:180px;position:relative}
.chart-box canvas{width:100%!important;height:200px!important}
.log-list{max-height:280px;overflow:auto;font-size:12px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.log-list .entry{padding:6px 0;border-bottom:1px solid var(--line);color:var(--muted)}
.log-list .entry.ok{color:#9dffc9}.log-list .entry.err{color:#ffb4b4}
.foot{position:relative;z-index:1;max-width:1280px;margin:8px auto 0;padding:18px clamp(12px,3vw,28px) max(24px,env(safe-area-inset-bottom));text-align:center;font-size:12px;color:var(--muted)}
.foot a.copyright-link{color:var(--muted);text-decoration:none;font-weight:500;border-bottom:1px solid transparent;transition:color .15s,border-color .15s}
.foot a.copyright-link:hover{color:var(--green);border-bottom-color:var(--green);text-decoration:none}
.modal{position:fixed;inset:0;z-index:100;display:none;place-items:center;background:rgba(0,0,0,.65);padding:16px}
.modal.show{display:grid}.modal .box{width:min(100%,420px);background:var(--panel2);border:1px solid var(--line2);border-radius:16px;padding:20px;box-shadow:0 24px 80px #000a}
.modal .box h3{margin:0 0 8px}.modal .box p{margin:0 0 14px;color:var(--muted);font-size:14px}
.modal .acts{display:flex;gap:8px;justify-content:flex-end;margin-top:14px}
.toasts{position:fixed;right:12px;bottom:12px;z-index:200;display:grid;gap:8px;max-width:min(100vw - 24px,360px)}
.toast{background:#0f161b;border:1px solid var(--line2);border-left:3px solid var(--green);border-radius:10px;padding:12px 14px;font-size:13px;box-shadow:0 12px 28px #0006;animation:rise .2s ease}
.toast.err{border-left-color:var(--red)}.toast.warn{border-left-color:var(--amber)}
details summary{cursor:pointer;font-weight:700;list-style:none}.details summary::-webkit-details-marker{display:none}
.dbody{margin-top:12px}
.loading{opacity:.55;pointer-events:none}
@media (max-width:720px){
  .top-in{gap:8px}
  .sel{max-width:100%;flex:1 1 100%}
  .nav-bar{padding-left:8px;padding-right:8px}
  .stat .v{font-size:16px}
   table.data{font-size:12px}
 }
.chart-head{display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;font-size:12px;color:var(--muted);font-variant-numeric:tabular-nums}
.scan-row{display:grid;grid-template-columns:24px minmax(86px,auto) minmax(40px,1fr) 48px;gap:10px;align-items:center;padding:11px 14px;border-bottom:1px solid var(--line)}
.scan-row:last-child{border-bottom:none}
.scan-row.locked{background:linear-gradient(90deg,rgba(25,230,140,.08),transparent)}
.scan-row .rank{color:var(--muted);font-weight:700;font-size:13px;text-align:center}
.scan-row.locked .rank{color:var(--green)}
.scan-row .sym-wrap{display:flex;flex-direction:column;align-items:flex-start;gap:3px;min-width:0}
.scan-row .sym-line{display:flex;align-items:center;gap:7px;min-width:0}
.scan-row .sym{font-weight:700;font-size:13px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.scan-row.locked .sym{color:var(--green)}
.scan-row .bar{height:5px;border-radius:99px;background:#12202c;position:relative;overflow:hidden}
.scan-row .bar-fill{height:100%;border-radius:99px;background:linear-gradient(90deg,#19e68c,#5aa9ff);box-shadow:0 0 10px rgba(25,230,140,.25)}
.scan-row .score{text-align:right;color:var(--green);font-weight:700;font-variant-numeric:tabular-nums}
.market-tag{display:inline-flex;align-items:center;width:max-content;padding:2px 6px;border-radius:5px;font:700 8px/1.2 system-ui,sans-serif;letter-spacing:.08em;border:1px solid #36516b;background:#14283d;color:#b8cee3}
.market-tag.tag-forex{color:#8ebaff;background:#122844;border-color:#31547c}
.market-tag.tag-metal{color:#ffd27a;background:#382b16;border-color:#77582b}
.market-tag.tag-energy{color:#ffad82;background:#392318;border-color:#78452e}
.market-tag.tag-crypto{color:#c6a6ff;background:#291d40;border-color:#584080}
.market-tag.tag-index{color:#75e7c2;background:#12352f;border-color:#286b59}
.pair-flags{display:inline-flex;letter-spacing:-1px;font-size:12px}
.asset-icon{display:inline-grid;place-items:center;width:18px;height:18px;border-radius:5px;font:700 9px/1 system-ui,sans-serif;flex:none}
.asset-icon.gold{background:#382b16;color:#ffd27a}
.asset-icon.silver{background:#27333d;color:#cfd9e0}
.asset-icon.platinum{background:#26323c;color:#d8e0e6}
.asset-icon.palladium{background:#2a2a2a;color:#e6e6e6}
.asset-icon.crypto{background:#291d40;color:#c6a6ff}
.asset-icon.energy{background:#392318;color:#ffad82}
.asset-icon.index{background:#12352f;color:#75e7c2}
.asset-icon.other{background:#1a2833;color:#8ba0ad}
.bt-compare{margin-top:14px;background:#0a1014;border:1px solid var(--line);border-radius:12px;padding:12px}
.bt-compare h4{margin:0 0 8px;font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}
.bt-compare .cmp-row{display:flex;justify-content:space-between;gap:10px;padding:7px 0;border-bottom:1px solid var(--line);font-size:13px;flex-wrap:wrap}
.bt-compare .cmp-row:last-child{border-bottom:none}
.bt-compare .cmp-row .cmp-sym{font-weight:700}
.bt-compare .cmp-row .cmp-score{font-variant-numeric:tabular-nums}
"""

_PURE_JS = r"""/* Pure helpers shared by the auth pages. Mirrored by password_problems() in bot.py (tests compare both). */
var EXB = (function () {
  'use strict';
  var COMMON = ['password1234', 'password12345', '123456789012', '1234567890123', 'qwertyuiop12', 'qwertyuiopas',
    'iloveyou1234', 'letmein12345', 'administrator', 'welcome12345', 'exnessbot123', 'exnessbot1234', 'changeme1234',
    'passwordpassword', 'abcdefghijkl', 'zxcvbnm12345', 'trading12345', 'forex1234567', 'adminadmin123'];
  function classesOf(pw) {
    return (/[a-z]/.test(pw) ? 1 : 0) + (/[A-Z]/.test(pw) ? 1 : 0) + (/[0-9]/.test(pw) ? 1 : 0) + (/[^A-Za-z0-9]/.test(pw) ? 1 : 0);
  }
  function longestRun(s) {
    var best = 1, up = 1, down = 1, i, d;
    for (i = 1; i < s.length; i++) {
      d = s.charCodeAt(i) - s.charCodeAt(i - 1);
      up = d === 1 ? up + 1 : 1;
      down = d === -1 ? down + 1 : 1;
      best = Math.max(best, up, down);
    }
    return best;
  }
  function isEmail(v) {
    v = String(v || '').trim();
    return v.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(v);
  }
  function validName(v) {
    v = String(v || '').trim().replace(/\s+/g, ' ');
    return v.length >= 2 && v.length <= 80 && /[A-Za-z\u00C0-\uFFFF]/.test(v);
  }
  function passwordProblems(pw, email, name) {
    var out = [], low, alnum, local, tokens, i;
    pw = String(pw == null ? '' : pw);
    if (pw.length < 12) out.push('Use at least 12 characters.');
    if (pw.length > 256) out.push('Use at most 256 characters.');
    low = pw.toLowerCase();
    alnum = low.replace(/[^a-z0-9]/g, '');
    if (pw.length >= 12) {
      var distinct = {}, n = 0;
      for (i = 0; i < pw.length; i++) { if (!distinct[pw[i]]) { distinct[pw[i]] = 1; n++; } }
      if (n <= 3) out.push('Avoid repeating the same few characters.');
      if (COMMON.indexOf(alnum) >= 0 || /password|qwerty|letmein/.test(low)) out.push('Avoid common words and patterns such as "password" or "qwerty".');
      if (longestRun(alnum) >= 8) out.push('Avoid simple sequences such as 12345678 or abcdefgh.');
      local = String(email || '').split('@')[0].toLowerCase().replace(/[^a-z0-9]/g, '');
      if (local.length >= 4 && alnum.indexOf(local) >= 0) out.push('Do not include your email name in the password.');
      tokens = String(name || '').toLowerCase().split(/\s+/);
      for (i = 0; i < tokens.length; i++) {
        var t = tokens[i].replace(/[^a-z0-9]/g, '');
        if (t.length >= 4 && alnum.indexOf(t) >= 0) { out.push('Do not include your name in the password.'); break; }
      }
      if (classesOf(pw) < 2) out.push('Mix at least two kinds of characters (letters, numbers, symbols or spaces).');
    }
    return out;
  }
  function passwordStrength(pw, email, name) {
    pw = String(pw == null ? '' : pw);
    if (!pw) return { score: 0, label: '', ok: false };
    var problems = passwordProblems(pw, email, name);
    var score = 0;
    if (pw.length >= 12) score = 1;
    if (pw.length >= 14 && classesOf(pw) >= 2) score = 2;
    if (pw.length >= 16 && classesOf(pw) >= 3) score = 3;
    if (pw.length >= 20 && classesOf(pw) >= 3) score = 4;
    if (pw.length >= 24 && classesOf(pw) >= 2) score = Math.max(score, 4);
    if (problems.length) score = Math.min(score, pw.length < 12 ? 0 : 1);
    var labels = ['Too weak', 'Weak', 'Fair', 'Good', 'Strong'];
    return { score: score, label: labels[score], ok: problems.length === 0, problems: problems };
  }
  function maskEmail(email) {
    var s = String(email || '').trim(), at = s.lastIndexOf('@');
    if (at < 1) return s ? '\u2022\u2022\u2022\u2022' : '';
    var local = s.slice(0, at), domain = s.slice(at + 1), dot = domain.lastIndexOf('.');
    var host = dot > 0 ? domain.slice(0, dot) : domain, tld = dot > 0 ? domain.slice(dot) : '';
    var l = local.length <= 2 ? local.charAt(0) + '***' : local.slice(0, 2) + '***';
    var h = host.length <= 1 ? host : host.charAt(0) + '***';
    return l + '@' + h + tld;
  }
  var SAFE_NEXT = ['/', '/app', '/multi-user'];
  function safeNext(v) { return SAFE_NEXT.indexOf(v) >= 0 ? v : null; }
  return { passwordProblems: passwordProblems, passwordStrength: passwordStrength, maskEmail: maskEmail, isEmail: isEmail,
           validName: validName, safeNext: safeNext, classesOf: classesOf };
})();
if (typeof module !== 'undefined') module.exports = EXB;
"""
_AUTH_JS = r"""(function () {
  'use strict';
  var view = document.body.getAttribute('data-view');
  var qs = new URLSearchParams(location.search);
  var ICON_EYE = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg>';
  var ICON_EYE_OFF = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 3l18 18"/><path d="M10.6 6.2A10 10 0 0 1 12 6c6 0 10 6 10 6a17 17 0 0 1-3.2 3.9M6.6 6.6C3.7 8.4 2 12 2 12s4 7 10 7c1.6 0 3-.4 4.3-1"/><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"/></svg>';
  var ICON_ALERT = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 8v5M12 16.5v.5"/></svg>';
  var ICON_OK = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m5 12 5 5 9-10"/></svg>';

  function $(id) { return document.getElementById(id); }
  function show(el, on) { if (el) el.classList[on ? 'remove' : 'add']('hidden'); }
  function lower(v) { return String(v || '').trim().toLowerCase(); }
  function store(area, key, value) { try { if (value == null) window[area].removeItem(key); else window[area].setItem(key, value); } catch (e) { /* storage may be blocked */ } }
  function load(area, key) { try { return window[area].getItem(key) || ''; } catch (e) { return ''; } }

  function flash(id, type, text, linkHref, linkText) {
    var box = $(id); if (!box) return;
    box.className = 'alert show ' + type;
    box.textContent = '';
    box.insertAdjacentHTML('beforeend', type === 'ok' ? ICON_OK : ICON_ALERT);
    var span = document.createElement('span'); span.textContent = text; box.appendChild(span);
    if (linkHref) { span.appendChild(document.createTextNode(' ')); var a = document.createElement('a'); a.href = linkHref; a.textContent = linkText; span.appendChild(a); }
  }
  function clearFlash(id) { var box = $(id); if (box) { box.className = 'alert'; box.textContent = ''; } }
  function fieldError(id, msg) {
    var input = $(id), out = $('ferr-' + id);
    if (input) input.setAttribute('aria-invalid', msg ? 'true' : 'false');
    if (out) out.textContent = msg || '';
  }
  function clearErrors(form) {
    Array.prototype.forEach.call(form.querySelectorAll('input'), function (i) { i.removeAttribute('aria-invalid'); });
    Array.prototype.forEach.call(form.querySelectorAll('.ferr'), function (p) { p.textContent = ''; });
  }
  function setBusy(btn, on, label) {
    if (!btn) return;
    if (on) { btn.dataset.label = btn.innerHTML; btn.disabled = true; btn.innerHTML = '<span class="spinner" aria-hidden="true"></span><span>' + label + '</span>'; }
    else { btn.disabled = false; if (btn.dataset.label) btn.innerHTML = btn.dataset.label; }
  }
  async function api(path, method, body) {
    var res, data = {};
    try {
      res = await fetch(path, { method: method, credentials: 'same-origin', cache: 'no-store',
        headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
    } catch (e) {
      var net = new Error('Cannot reach the server. Check your connection and try again.'); net.status = 0; throw net;
    }
    try { data = await res.json(); } catch (e) { data = {}; }
    if (!res.ok) {
      var d = data && data.detail, message;
      if (typeof d === 'string') message = d;
      else if (d && typeof d === 'object' && d.message) message = d.message;
      else message = res.status >= 500 ? 'The server had a problem. Please try again in a moment.' : 'Request failed (' + res.status + ').';
      var err = new Error(message); err.status = res.status; err.code = d && d.code; err.fields = d && d.fields; err.data = d || {};
      throw err;
    }
    return data;
  }
  Array.prototype.forEach.call(document.querySelectorAll('[data-eye]'), function (btn) {
    var input = $(btn.getAttribute('data-eye')); btn.innerHTML = ICON_EYE;
    btn.addEventListener('click', function () {
      var hidden = input.type === 'password'; input.type = hidden ? 'text' : 'password';
      btn.innerHTML = hidden ? ICON_EYE_OFF : ICON_EYE; btn.setAttribute('aria-pressed', hidden ? 'true' : 'false');
      btn.setAttribute('aria-label', hidden ? 'Hide password' : 'Show password'); input.focus();
    });
  });
  function bindStrength(pwId, meterId, labelId, emailId, nameId, confirmId) {
    var pw = $(pwId), meter = $(meterId), label = $(labelId), confirmInput = confirmId ? $(confirmId) : null;
    function update() {
      var s = EXB.passwordStrength(pw.value, emailId ? $(emailId).value : '', nameId ? $(nameId).value : '');
      meter.setAttribute('data-score', String(s.score));
      label.textContent = pw.value ? (s.label + (s.ok ? '' : ' · ' + (s.problems[0] || '')) ) : 'Use 12+ characters. A phrase works well.';
      if (confirmInput && confirmInput.value) fieldError(confirmId, confirmInput.value === pw.value ? '' : 'Passwords do not match.');
    }
    pw.addEventListener('input', update);
    if (emailId) $(emailId).addEventListener('input', update);
    if (nameId) $(nameId).addEventListener('input', update);
    if (confirmInput) confirmInput.addEventListener('input', function () { fieldError(confirmId, confirmInput.value === pw.value || !confirmInput.value ? '' : 'Passwords do not match.'); });
  }
  function applyFieldErrors(err, map) {
    var shown = false;
    if (err.fields) Object.keys(err.fields).forEach(function (k) { if (map[k]) { fieldError(map[k], err.fields[k]); shown = true; } });
    return shown;
  }
  function digitsOnly(input, onFull) {
    input.addEventListener('input', function () {
      var v = input.value.replace(/\D/g, '').slice(0, 6); if (v !== input.value) input.value = v;
      if (v.length === 6 && onFull) onFull();
    });
  }

  /* ------------------------------ login ------------------------------ */
  function initLogin() {
    var form = $('form-login'), btn = $('btn-login');
    var saved = load('localStorage', 'exb_email'), pre = qs.get('email') || saved || load('localStorage', 'exb_prefill_login');
    if (pre) { $('login-email').value = pre; $('login-remember').checked = !!saved; }
    if (qs.get('verified') === '1') flash('alert-login', 'ok', 'Email verified. You can sign in now.');
    else if (qs.get('reset') === '1') flash('alert-login', 'ok', 'Password updated. Sign in with your new password.');
    else if (qs.get('reason') === 'expired') flash('alert-login', 'info', 'Your session expired. Please sign in again.');
    else if (qs.get('reason') === 'signedout') flash('alert-login', 'info', 'You have been signed out.');
    $('link-to-register').addEventListener('click', function () { store('sessionStorage', 'exb_prefill', lower($('login-email').value)); });
    $('link-forgot').addEventListener('click', function (e) { var v = lower($('login-email').value); if (v) { e.preventDefault(); location.assign('/forgot-password?email=' + encodeURIComponent(v)); } });
    form.addEventListener('submit', async function (e) {
      e.preventDefault(); clearErrors(form); clearFlash('alert-login');
      var email = lower($('login-email').value), pw = $('login-password').value, bad = false;
      if (!EXB.isEmail(email)) { fieldError('login-email', 'Enter a valid email address.'); bad = true; }
      if (!pw) { fieldError('login-password', 'Enter your password.'); bad = true; }
      if (bad) return;
      setBusy(btn, true, 'Signing in…');
      try {
        var r = await api('/api/users/login', 'POST', { email: email, password: pw, remember_me: $('login-remember').checked });
        store('localStorage', 'exb_email', $('login-remember').checked ? email : null);
        location.replace(EXB.safeNext(qs.get('next')) || r.redirect || '/app');
      } catch (err) {
        setBusy(btn, false);
        if (err.code === 'email_not_verified') flash('alert-login', 'info', err.message, '/verify?email=' + encodeURIComponent(email), 'Verify your email');
        else flash('alert-login', 'err', err.message);
        if (err.status === 401) $('login-password').focus();
      }
    });
  }

  /* ----------------------------- register ---------------------------- */
  function initRegister() {
    var form = $('form-register'), btn = $('btn-register');
    var pre = qs.get('email') || load('sessionStorage', 'exb_prefill'); if (pre) $('reg-email').value = pre;
    bindStrength('reg-password', 'reg-meter', 'reg-strength', 'reg-email', 'reg-name', 'reg-confirm');
    $('link-to-login').addEventListener('click', function () { var v = lower($('reg-email').value); if (v) store('localStorage', 'exb_prefill_login', v); });
    var map = { full_name: 'reg-name', email: 'reg-email', password: 'reg-password', confirm_password: 'reg-confirm', accept_terms: 'reg-terms' };
    form.addEventListener('submit', async function (e) {
      e.preventDefault(); clearErrors(form); clearFlash('alert-register');
      var name = $('reg-name').value.trim().replace(/\s+/g, ' '), email = lower($('reg-email').value), pw = $('reg-password').value, conf = $('reg-confirm').value, bad = false;
      if (!EXB.validName(name)) { fieldError('reg-name', 'Enter your full name (2–80 characters).'); bad = true; }
      if (!EXB.isEmail(email)) { fieldError('reg-email', 'Enter a valid email address.'); bad = true; }
      var problems = EXB.passwordProblems(pw, email, name);
      if (problems.length) { fieldError('reg-password', problems[0]); bad = true; }
      if (conf !== pw) { fieldError('reg-confirm', 'Passwords do not match.'); bad = true; }
      if (!$('reg-terms').checked) { fieldError('reg-terms', 'You must accept the terms to create an account.'); bad = true; }
      if (bad) { var first = form.querySelector('[aria-invalid="true"]'); if (first) first.focus(); return; }
      setBusy(btn, true, 'Creating account…');
      try {
        var r = await api('/api/users/register', 'POST', { full_name: name, email: email, password: pw, confirm_password: conf, accept_terms: true });
        store('sessionStorage', 'exb_verify_email', email);
        location.assign('/verify?email=' + encodeURIComponent(email) + '&sent=1');
      } catch (err) {
        setBusy(btn, false);
        var shown = applyFieldErrors(err, map);
        if (err.code === 'email_exists') flash('alert-register', 'info', err.message, '/login?email=' + encodeURIComponent(email), 'Sign in');
        else if (err.code === 'email_send_failed' || err.code === 'email_not_configured') flash('alert-register', 'err', err.message);
        else if (!shown) flash('alert-register', 'err', err.message);
      }
    });
  }

  /* ------------------------------ verify ----------------------------- */
  function initVerify() {
    var email = lower(qs.get('email') || load('sessionStorage', 'exb_verify_email'));
    var token = qs.get('token') || '';
    var codeInput = $('verify-code'), btn = $('btn-verify'), resend = $('btn-resend');
    var cooldownTimer = null;
    function render() {
      $('verify-email-chip').textContent = email ? EXB.maskEmail(email) : '';
      show($('verify-email-chip').parentNode, !!email); show($('form-verify'), !!email); show($('form-verify-email'), !email);
      $('verify-lead').textContent = email ? 'We sent a 6-digit code and a confirmation link to' : 'Enter the email address you registered with.';
      $('link-change-email').href = '/register' + (email ? '?email=' + encodeURIComponent(email) : '');
      resend.disabled = !email;
    }
    function cooldown(seconds) {
      clearInterval(cooldownTimer); var left = seconds;
      function tick() { if (left <= 0) { clearInterval(cooldownTimer); resend.disabled = !email; resend.textContent = 'Resend verification email'; return; } resend.disabled = true; resend.textContent = 'Resend available in ' + left + 's'; left--; }
      tick(); cooldownTimer = setInterval(tick, 1000);
    }
    function success() { show($('verify-main'), false); show($('verify-success'), true); store('sessionStorage', 'exb_verify_email', null);
      var href = '/login?verified=1&email=' + encodeURIComponent(email); $('link-verified-login').href = href; setTimeout(function () { location.replace(href); }, 2500); }
    async function submit(payload) {
      clearFlash('alert-verify'); setBusy(btn, true, 'Verifying…');
      try { await api('/api/users/verify', 'POST', Object.assign({ email: email }, payload)); success(); }
      catch (err) {
        setBusy(btn, false); codeInput.value = '';
        if (err.code === 'already_verified') flash('alert-verify', 'info', err.message, '/login?email=' + encodeURIComponent(email), 'Sign in');
        else flash('alert-verify', 'err', err.message);
        if (err.status === 429 && err.data && err.data.retry_after) cooldown(Math.min(err.data.retry_after, 900));
      }
    }
    if (email) store('sessionStorage', 'exb_verify_email', email);
    render();
    if (qs.get('sent') === '1') cooldown(45);
    digitsOnly(codeInput, function () { $('form-verify').requestSubmit ? $('form-verify').requestSubmit() : btn.click(); });
    $('form-verify').addEventListener('submit', function (e) {
      e.preventDefault(); fieldError('verify-code', '');
      var code = codeInput.value.replace(/\D/g, '');
      if (code.length !== 6) { fieldError('verify-code', 'Enter the 6-digit code from your email.'); return; }
      submit({ code: code });
    });
    $('form-verify-email').addEventListener('submit', function (e) {
      e.preventDefault(); var v = lower($('verify-email-input').value);
      if (!EXB.isEmail(v)) { fieldError('verify-email-input', 'Enter a valid email address.'); return; }
      email = v; store('sessionStorage', 'exb_verify_email', v); render(); codeInput.focus();
    });
    resend.addEventListener('click', async function () {
      if (!email) return; clearFlash('alert-verify'); resend.disabled = true;
      try { var r = await api('/api/users/verification/resend', 'POST', { email: email }); flash('alert-verify', 'ok', r.message || 'A new code has been sent.'); cooldown(45); }
      catch (err) { flash('alert-verify', 'err', err.message); if (err.status === 429 && err.data && err.data.retry_after) cooldown(Math.min(err.data.retry_after, 900)); else resend.disabled = false; }
    });
    if (token && email) { history.replaceState(null, '', '/verify?email=' + encodeURIComponent(email)); flash('alert-verify', 'info', 'Confirming your email…'); submit({ token: token }); }
    else if (token) { history.replaceState(null, '', '/verify'); flash('alert-verify', 'info', 'Enter your email address to finish verifying.'); }
  }

  /* ------------------------------ forgot ----------------------------- */
  function initForgot() {
    var form = $('form-forgot'), btn = $('btn-forgot'), last = '';
    var pre = qs.get('email') || load('localStorage', 'exb_email'); if (pre) $('forgot-email').value = pre;
    async function send(email, button) {
      clearFlash('alert-forgot'); setBusy(button, true, 'Sending…');
      try { await api('/api/users/password/forgot', 'POST', { email: email }); last = email; store('sessionStorage', 'exb_reset_email', email);
        $('forgot-chip').textContent = EXB.maskEmail(email); $('link-to-reset').href = '/reset-password?email=' + encodeURIComponent(email); show($('forgot-main'), false); show($('forgot-sent'), true); }
      catch (err) { flash('alert-forgot', 'err', err.message); show($('forgot-main'), true); show($('forgot-sent'), false); }
      finally { setBusy(button, false); }
    }
    form.addEventListener('submit', function (e) {
      e.preventDefault(); clearErrors(form); var email = lower($('forgot-email').value);
      if (!EXB.isEmail(email)) { fieldError('forgot-email', 'Enter a valid email address.'); return; }
      send(email, btn);
    });
    $('btn-forgot-again').addEventListener('click', function () { if (last) send(last, $('btn-forgot-again')); });
  }

  /* ------------------------------ reset ------------------------------ */
  function initReset() {
    var form = $('form-reset'), btn = $('btn-reset');
    var email = lower(qs.get('email') || load('sessionStorage', 'exb_reset_email')), token = qs.get('token') || '';
    if (email) $('reset-email').value = email;
    if (token) { show($('reset-code-field'), false); history.replaceState(null, '', '/reset-password' + (email ? '?email=' + encodeURIComponent(email) : '')); }
    $('link-need-code').href = '/forgot-password' + (email ? '?email=' + encodeURIComponent(email) : '');
    bindStrength('reset-password', 'reset-meter', 'reset-strength', 'reset-email', null, 'reset-confirm');
    digitsOnly($('reset-code'), null);
    var map = { email: 'reset-email', code: 'reset-code', password: 'reset-password', confirm_password: 'reset-confirm' };
    form.addEventListener('submit', async function (e) {
      e.preventDefault(); clearErrors(form); clearFlash('alert-reset');
      var em = lower($('reset-email').value), code = $('reset-code').value.replace(/\D/g, ''), pw = $('reset-password').value, conf = $('reset-confirm').value, bad = false;
      if (!EXB.isEmail(em)) { fieldError('reset-email', 'Enter a valid email address.'); bad = true; }
      if (!token && code.length !== 6) { fieldError('reset-code', 'Enter the 6-digit code from your email.'); bad = true; }
      var problems = EXB.passwordProblems(pw, em, ''); if (problems.length) { fieldError('reset-password', problems[0]); bad = true; }
      if (conf !== pw) { fieldError('reset-confirm', 'Passwords do not match.'); bad = true; }
      if (bad) return;
      setBusy(btn, true, 'Updating…');
      try {
        await api('/api/users/password/reset', 'POST', { email: em, code: token ? null : code, token: token || null, password: pw, confirm_password: conf });
        show($('reset-main'), false); show($('reset-success'), true); store('sessionStorage', 'exb_reset_email', null);
        $('link-reset-done').href = '/login?reset=1&email=' + encodeURIComponent(em);
      } catch (err) {
        setBusy(btn, false);
        if (!applyFieldErrors(err, map)) flash('alert-reset', 'err', err.message, err.code === 'invalid_reset' ? '/forgot-password?email=' + encodeURIComponent(em) : null, 'Request a new code');
      }
    });
  }

  var inits = { login: initLogin, register: initRegister, verify: initVerify, forgot: initForgot, reset: initReset };
  if (inits[view]) inits[view]();
})();
"""
_PORTAL_JS = r"""(function () {
  'use strict';
  function $(id) { return document.getElementById(id); }
  function h(tag, attrs) {
    var el = document.createElement(tag), i, k, c;
    if (attrs) for (k in attrs) {
      if (k === 'class') el.className = attrs[k];
      else if (k === 'text') el.textContent = attrs[k];
      else if (k.slice(0, 2) === 'on') el.addEventListener(k.slice(2), attrs[k]);
      else if (attrs[k] !== false && attrs[k] != null) el.setAttribute(k, attrs[k] === true ? '' : attrs[k]);
    }
    for (i = 2; i < arguments.length; i++) {
      c = arguments[i];
      if (c == null || c === false) continue;
      el.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
    }
    return el;
  }
  function store(key, v) { try { if (v == null) localStorage.removeItem(key); else localStorage.setItem(key, v); } catch (e) {} }
  function load(key) { try { return localStorage.getItem(key) || ''; } catch (e) { return ''; } }
  function toast(msg, type) {
    var t = h('div', { 'class': 'toast' + (type ? ' ' + type : ''), text: msg });
    $('toasts').appendChild(t);
    setTimeout(function () { t.remove(); }, type === 'err' ? 8000 : 4500);
  }
  function fmt(n, d) { var x = Number(n); return isFinite(x) ? x.toFixed(d == null ? 2 : d) : '—'; }
  function fmtPct(n) { var x = Number(n); return isFinite(x) ? (x * 100).toFixed(2) + '%' : '—'; }
  function pnlClass(n) { var x = Number(n); if (!isFinite(x)) return ''; return x > 0 ? 'gain' : (x < 0 ? 'loss' : ''); }

  async function call(path, method, body) {
    var res, data = {};
    try {
      res = await fetch(path, {
        method: method || 'GET', credentials: 'same-origin', cache: 'no-store',
        headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
        body: body ? JSON.stringify(body) : undefined
      });
    } catch (e) { throw new Error('Cannot reach the server. Check your connection.'); }
    try { data = await res.json(); } catch (e) { data = {}; }
    if (res.status === 401) {
      location.replace('/login?reason=expired&next=' + encodeURIComponent('/app'));
      throw new Error('Session expired');
    }
    if (!res.ok) {
      var d = data && data.detail;
      var err = new Error(typeof d === 'string' ? d : (d && d.message) || 'Request failed (' + res.status + ')');
      err.status = res.status; err.data = d;
      err.retryAfter = Number(res.headers.get('Retry-After')) || 0;
      throw err;
    }
    return data;
  }

  function dialog(opts) {
    return new Promise(function (resolve) {
      $('modal-title').textContent = opts.title;
      $('modal-body').textContent = opts.body || '';
      var extra = $('modal-extra'); extra.textContent = '';
      var input = null, check = null;
      if (opts.typed) {
        input = h('input', { type: 'text', autocomplete: 'off', 'aria-label': 'Type confirmation' });
        extra.appendChild(h('div', { 'class': 'f' }, h('label', { text: 'Type ' + opts.typed + ' to confirm' }), input));
      }
      if (opts.checkbox) {
        check = h('input', { type: 'checkbox', id: 'modal-check' });
        extra.appendChild(h('label', { style: 'display:flex;gap:8px;align-items:center;margin-top:8px;font-size:13px' }, check, document.createTextNode(' ' + opts.checkbox)));
      }
      var ok = $('modal-ok'), cancel = $('modal-cancel'), root = $('modal');
      ok.textContent = opts.confirmText || 'Confirm';
      ok.className = 'btn' + (opts.danger ? ' danger' : '');
      function close(v) {
        root.classList.remove('show');
        ok.onclick = cancel.onclick = null;
        document.removeEventListener('keydown', onKey);
        resolve(v);
      }
      function onKey(e) { if (e.key === 'Escape') close(null); }
      cancel.onclick = function () { close(null); };
      ok.onclick = function () {
        if (opts.typed && input && input.value.trim() !== opts.typed) { toast('Confirmation text does not match', 'err'); return; }
        close({ checked: !!(check && check.checked) });
      };
      document.addEventListener('keydown', onKey);
      root.classList.add('show');
      (input || ok).focus();
    });
  }

  var S = {
    me: null,
    accounts: [],
    flags: {},
    selected: load('exb_active_account') || '',
    snap: null,
    snapshotPromise: null,
    snapshotAccount: '',
    snapshotRetryAt: 0,
    data: null,
    settings: null,
    profileMode: "scalp",
    swingWatchlist: [],
    polling: null,
    scannerInFlight: false,
    scannerAccount: '',
    chartInFlight: false,
    chartRequest: 0,
    section: load('exb_section') || 'overview'
  };

  function banner(text, type) {
    var b = $('banner');
    if (!text) { b.className = 'banner'; b.textContent = ''; return; }
    b.className = 'banner show ' + (type || 'warn');
    b.textContent = text;
  }

  function selectedLabel() {
    if (!S.selected || S.selected === '__all__') return '';
    return S.selected;
  }

  function showSection(name) {
    S.section = name;
    store('exb_section', name);
    var pageNames={overview:'Home',charts:'Charts',positions:'Open positions',performance:'Performance',settings:'Settings',accounts:'Accounts',strategies:'Strategy centre',history:'Trade history',scanner:'Market scanner',backtest:'Backtesting',news:'News & calendar',risk:'Risk management',activity:'Activity log',learning:'Strategy Learning'};
    if($('portal-page-title'))$('portal-page-title').textContent=pageNames[name]||'Trading workspace';
    if($('portal-context-meta'))$('portal-context-meta').textContent=selectedLabel()?'Selected account · '+selectedLabel():'Select an account to begin';
    document.querySelectorAll('.sec').forEach(function (el) {
      el.classList.toggle('active', el.id === 'sec-' + name);
    });
    document.querySelectorAll('#nav-bar button[data-sec]').forEach(function (btn) {
      btn.classList.toggle('active', btn.getAttribute('data-sec') === name);
    });
    var moreMenu = $('user-more-menu');
    var moreButton = $('btn-more-nav');
    if (moreMenu) moreMenu.classList.remove('open');
    if (moreButton) {
      moreButton.classList.toggle('active', !['overview','charts','positions','performance','settings'].includes(name));
      moreButton.setAttribute('aria-expanded', 'false');
    }
    document.querySelectorAll('[data-more-sec]').forEach(function (btn) {
      btn.classList.toggle('active', btn.getAttribute('data-more-sec') === name);
    });
    if (name !== 'accounts' && selectedLabel()) refreshAccountData();
    if (name === 'charts' && selectedLabel()) {
      if (!$('ch-sym').value) $('ch-sym').value = 'EURUSD';
      loadChart();
      loadChartSymbols().then(function () { loadChart(); });
    }
    if (name === 'backtest' && selectedLabel()) loadBacktestSymbols();
    if (name === 'overview' && selectedLabel()) renderUserScanner();
  }

  function setBadge(el, text, cls) {
    if (!el) return;
    el.textContent = text;
    el.className = 'badge ' + (cls || 'b-stop');
  }

  function renderNavAccountHint() {
    var sub = $('ov-subtitle');
    var st = $('st-acct-label');
    var label = selectedLabel();
    if (!label) {
      if (sub) sub.textContent = 'Select an account to load live data.';
      if (st) st.textContent = 'Select an account first.';
    } else {
      if (sub) sub.textContent = 'Live data for ' + label;
      if (st) st.textContent = 'Account: ' + label;
    }
  }

  async function loadMe() {
    try {
      var j = await call('/api/users/me');
      if (!j.authenticated) { location.replace('/login?next=/app'); return false; }
      S.me = j.user || j;
      var who = $('who');
      if (who) {
        who.textContent = (S.me.email || S.me.full_name || 'User');
        who.title = S.me.email || '';
      }
      var isOwner = (S.me.role === 'owner');
      $('link-owner').classList.toggle('hidden', !isOwner);
      $('admin').classList.toggle('hidden', !isOwner);
      if (isOwner) loadAdmin();
      return true;
    } catch (e) {
      banner(e.message, 'err');
      return false;
    }
  }

  function fillAccountSelect() {
    var sel = $('acct-select');
    if (!sel) return;
    var prev = selectedLabel();
    sel.innerHTML = '';
    if (!S.accounts.length) {
      sel.appendChild(h('option', { value: '', text: 'No accounts connected' }));
      S.selected = '';
      store('exb_active_account', null);
      return;
    }
    S.accounts.forEach(function (a) {
      var label = a.account_label || a.label;
      var mode = (a.account_mode || a.mode || '').toUpperCase();
      var opt = h('option', { value: label, text: label + (mode ? ' · ' + mode : '') });
      sel.appendChild(opt);
    });
    if (prev && S.accounts.some(function (a) { return (a.account_label || a.label) === prev; })) {
      sel.value = prev;
      S.selected = prev;
    } else {
      S.selected = S.accounts[0].account_label || S.accounts[0].label;
      sel.value = S.selected;
      store('exb_active_account', S.selected);
    }
  }

  async function loadAccounts() {
    try {
      var j = await call('/api/accounts');
      S.accounts = j.accounts || j || [];
      if (!Array.isArray(S.accounts)) S.accounts = [];
      fillAccountSelect();
      renderAccountCards();
      renderNavAccountHint();
      if (selectedLabel()) await refreshAccountData();
      else clearAccountUI();
    } catch (e) {
      toast(e.message, 'err');
    }
  }

  function renderAccountCards() {
    var root = $('accounts');
    if (!root) return;
    root.innerHTML = '';
    if (!S.accounts.length) {
      root.appendChild(h('div', { 'class': 'panel' }, h('div', { 'class': 'empty', text: 'No Exness accounts connected yet. Use the form above to add one.' })));
      return;
    }
    S.accounts.forEach(function (a) {
      var label = a.account_label || a.label;
      var mode = (a.account_mode || a.mode || 'demo').toLowerCase();
      var live = !!(a.live_trading_enabled || a.live_confirmed_at);
      var running = !!(a.engine_running || a.running);
      var card = h('div', { 'class': 'panel' },
        h('div', { 'class': 'acct-head' },
          h('div', null,
            h('h3', { text: label, style: 'margin:0' }),
            h('div', { 'class': 'muted', text: (a.account_id ? 'ID ' + a.account_id : '') })
          ),
          h('div', { 'class': 'row' },
            h('span', { 'class': 'badge ' + (mode === 'live' ? 'b-live' : 'b-demo'), text: mode.toUpperCase() }),
            h('span', { 'class': 'badge ' + (running ? 'b-run' : 'b-stop'), text: running ? 'ENGINE ON' : 'ENGINE OFF' }),
            live ? h('span', { 'class': 'badge b-live', text: 'REAL AUTH' }) : null
          )
        ),
        h('div', { 'class': 'row', style: 'margin-top:10px' },
          h('button', { 'class': 'btn sm', type: 'button', text: 'Select', onclick: function () {
            S.selected = label; store('exb_active_account', label); $('acct-select').value = label;
            renderNavAccountHint(); showSection('overview'); refreshAccountData();
          }}),
          h('button', { 'class': 'btn sm ghost', type: 'button', text: running ? 'Stop' : 'Start', onclick: function () {
            engineAction(label, running ? 'stop' : 'start');
          }}),
          h('button', { 'class': 'btn sm danger', type: 'button', text: 'Remove', onclick: function () { removeAccount(label); }})
        )
      );
      root.appendChild(card);
    });
  }

  function clearAccountUI() {
    S.snap = null; S.data = null; S.settings = null;
    ['st-balance','st-equity','st-floating','st-poscount','pf-realized','pf-winrate','pf-trades','pf-factor','rk-per','rk-maxpos','rk-combined'].forEach(function (id) {
      var el = $(id); if (el) el.textContent = '—';
    });
    setBadge($('ov-mode'), '—', 'b-stop');
    setBadge($('ov-engine'), '—', 'b-stop');
    $('ov-strategy').textContent = 'No account selected.';
    $('live-status').textContent = '—';
    fillPositionsTable([], 'ov-positions', 'ov-positions-empty');
    fillPositionsTable([], 'pos-table', 'pos-empty');
    fillHistoryTable([]);
    $('activity-log').innerHTML = '<div class="empty">Select an account to load activity.</div>';
  }

  async function refreshAccountData() {
    var label = selectedLabel();
    if (!label) { clearAccountUI(); return; }
    renderNavAccountHint();
    // Start market-data refresh independently from account statistics and learning.
    if (S.section === 'overview') renderUserScanner();
    var base = '/api/accounts/' + encodeURIComponent(label);
    var snapshotJob = Promise.resolve();
    if (S.snapshotAccount === label && S.snapshotPromise) {
      // Share the in-flight request across navigation, manual refresh and polling.
      snapshotJob = S.snapshotPromise;
    } else if (S.snapshotAccount === label && Date.now() < S.snapshotRetryAt) {
      // Respect Exness Retry-After instead of asking again on every 15-second poll.
      snapshotJob = Promise.resolve();
    } else {
      S.snapshotAccount = label;
      S.snapshotPromise = call(base + '/snapshot').then(function (snap) {
        if (selectedLabel() !== label) return;
        S.snap = snap;
        applySnapshot(snap);
        if (snap.data_stale) {
          var wait = Math.max(1, Number(snap.retry_after_seconds) || 30);
          S.snapshotRetryAt = Date.now() + wait * 1000;
          banner('Exness is temporarily rate-limiting account data. Showing the last successful snapshot (' +
            Math.max(0, Number(snap.stale_age_seconds) || 0) + 's old); retrying in ' + wait + 's.', 'warn');
        } else {
          S.snapshotRetryAt = 0;
          if ($('banner').textContent.indexOf('Exness is temporarily rate-limiting account data.') === 0) banner('');
        }
      }).catch(function (e) {
        if (selectedLabel() !== label) return;
        if (e.status === 503) {
          var wait = Math.max(15, Number(e.retryAfter) || 30);
          S.snapshotRetryAt = Date.now() + wait * 1000;
          banner('Exness account data is temporarily unavailable. Retrying in ' + wait + 's; other dashboard data can still refresh.', 'warn');
        } else {
          banner(e.message, 'err');
        }
      }).finally(function () {
        if (S.snapshotAccount === label) S.snapshotPromise = null;
      });
      snapshotJob = S.snapshotPromise;
    }
    var jobs = [
      snapshotJob,
      call(base + '/data').then(function (data) { if (selectedLabel() === label) { S.data = data; applyAccountData(data); } }).catch(function () {}),
      call(base + '/performance').then(function (perf) { if (selectedLabel() === label) applyPerformance(perf); }).catch(function () {}),
      call(base + '/learning').then(function (learn) { if (selectedLabel() === label) { applyLearning(learn); renderLearningCentre(learn); } }).catch(function () {}),
      call(base + '/status').then(function (st) { if (selectedLabel() === label) applyStatus(st); }).catch(function () {}),
      call(base + '/cash').then(function (cash) { if (selectedLabel() === label) renderCashPanel(cash, label); }).catch(function () {})
    ];
    await Promise.allSettled(jobs);
  }

  function applySnapshot(snap) {
    if (!snap) return;
    var acct = snap.account || {};
    var currency = String(snap.account_currency || acct.currency || acct.account_currency || '').toUpperCase();
    var bal = snap.balance_native != null ? snap.balance_native : (acct.balance != null ? acct.balance : acct.Balance);
    var eq = snap.equity_native != null ? snap.equity_native : (snap.equity != null ? snap.equity : (acct.equity != null ? acct.equity : acct.Equity));
    var balUsd = snap.balance_usd, eqUsd = snap.equity_usd;
    var currencySuffix = currency ? ' ' + currency : '';
    var approxUsd = function (value) { return value != null && isFinite(Number(value)) ? ' (≈ ' + fmt(value) + ' USD)' : ''; };
    var balLabel = $('st-balance-label'); if (balLabel) balLabel.textContent = 'Balance' + currencySuffix;
    var eqLabel = $('st-equity-label'); if (eqLabel) eqLabel.textContent = 'Equity' + currencySuffix;
    var flLabel = $('st-floating-label'); if (flLabel) flLabel.textContent = 'Floating P/L' + currencySuffix;
    var positions = snap.positions || [];
    var floating = 0;
    positions.forEach(function (p) {
      var pnl = Number(p.pnl != null ? p.pnl : p.unrealized_pnl);
      if (isFinite(pnl)) floating += pnl;
    });
    $('st-balance').textContent = fmt(bal) + approxUsd(balUsd);
    $('st-equity').textContent = fmt(eq) + approxUsd(eqUsd);
    var fl = $('st-floating');
    fl.textContent = fmt(floating);
    fl.className = 'v ' + pnlClass(floating);
    $('st-poscount').textContent = String(positions.length);
    var mode = (snap.account_mode || '').toUpperCase() || '—';
    setBadge($('ov-mode'), mode, mode === 'LIVE' || mode === 'REAL' ? 'b-live' : 'b-demo');
    var eng = snap.engine || {};
    var running = !!(eng.running || eng.engine_running);
    setBadge($('ov-engine'), running ? 'ENGINE ON' : 'ENGINE OFF', running ? 'b-run' : 'b-stop');
    var modeName = eng.mode || eng.strategy || (S.settings && S.settings.mode) || '—';
    $('ov-strategy').textContent = 'Mode: ' + String(modeName).toUpperCase() + (running ? ' (running)' : ' (stopped)');
    fillPositionsTable(positions, 'ov-positions', 'ov-positions-empty');
    fillPositionsTable(positions, 'pos-table', 'pos-empty');
    var liveOn = !!(snap.live_trading_enabled);
    $('live-status').textContent = liveOn
      ? 'REAL trading is authorized for this account.'
      : 'REAL trading is not authorized (DEMO or disabled).';
  }

  function applyAccountData(data) {
    if (!data) return;
    var settings = data.settings || data.config || {};
    S.settings = settings;
    if (settings.risk_per_trade != null) {
      $('rk-per').textContent = fmtPct(settings.risk_per_trade);
      $('r-risk').value = settings.risk_per_trade;
    }
    var caps = settings.strategy_max_positions || {};
    if ($('r-max-scalp')) $('r-max-scalp').value = caps.scalp != null ? caps.scalp : (settings.max_positions || 2);
    if ($('r-max-day')) $('r-max-day').value = caps.day != null ? caps.day : 2;
    if ($('r-max-swing')) $('r-max-swing').value = caps.swing != null ? caps.swing : 2;
    if ($('r-max-sm')) $('r-max-sm').value = caps.scalp_money != null ? caps.scalp_money : 2;
    if (settings.mode) $('s-mode').value = settings.mode;
    if (settings.scalp_money_stage) $('s-sm-stage').value = settings.scalp_money_stage;
    if (settings.symbol_cooldown_seconds != null) $('s-cooldown').value = settings.symbol_cooldown_seconds;
    if (settings.max_spread_atr_pct != null) $('s-spread').value = settings.max_spread_atr_pct;
    highlightStrategy(settings.mode);
    showStrategyProfile(S.profileMode || settings.mode || "scalp");
    var trades = data.trades || data.history || [];
    if (Array.isArray(trades)) fillHistoryTable(trades);
    var logs = data.logs || data.activity || [];
    if (Array.isArray(logs) && logs.length) renderLogs(logs);
  }

  function applyPerformance(perf) {
    if (!perf) return;
    // Accept both the current nested verified-statistics shape and the flat API fields.
    var verified = perf.verified || {};
    var realized = perf.realized_pnl != null ? perf.realized_pnl :
      (perf.total_pnl != null ? perf.total_pnl : verified.net_pnl);
    var winRate = perf.win_rate != null ? perf.win_rate :
      (perf.win_rate_pct != null ? perf.win_rate_pct : verified.win_rate_pct);
    var trades = perf.trades != null ? perf.trades :
      (perf.trade_count != null ? perf.trade_count : verified.trades);
    var factor = perf.profit_factor != null ? perf.profit_factor : verified.profit_factor;
    var el = $('pf-realized');
    if (el) { el.textContent = realized != null ? fmt(realized) : '—'; el.className = 'v ' + pnlClass(realized); }
    if ($('pf-winrate')) $('pf-winrate').textContent = winRate != null ?
      (Number(winRate) <= 1 ? (Number(winRate) * 100).toFixed(1) : Number(winRate).toFixed(1)) + '%' : '—';
    if ($('pf-trades')) $('pf-trades').textContent = trades != null ? String(trades) : '—';
    if ($('pf-factor')) $('pf-factor').textContent = factor != null ? fmt(factor, 2) : '—';
    var curve = Array.isArray(perf.equity_curve) ? perf.equity_curve :
      (Array.isArray(perf.equity) ? perf.equity : []);
    drawEquity(curve);
  }

  function applyLearning(learn) {
    var el = $('sm-learning');
    if (!el) return;
    if (!learn) { el.textContent = 'Learning status unavailable.'; return; }
    var parts = [];
    if (learn.stage) parts.push('Stage ' + learn.stage);
    if (learn.decisions != null) parts.push(learn.decisions + ' decisions');
    if (learn.summary) parts.push(String(learn.summary));
    el.textContent = parts.length ? parts.join(' · ') : 'Learning data loaded.';
  }

  function renderStrategyPerformance(learn) {
    var table=$('strategy-performance-table'),body=table&&table.querySelector('tbody');if(!body)return;
    body.innerHTML='';
    var score=learn&&learn.scorecard||{},names=['scalp','day','swing','scalp_money','cash'];
    names.forEach(function(name){
      var c=score[name]||{},m=c.r_metrics||{},label=name==='scalp_money'?'Scalp Money':name.charAt(0).toUpperCase()+name.slice(1);
      var evidence=c.weak?'Needs review':(m.sample?'Evidence available':'Collecting data');
      body.appendChild(h('tr',null,
        h('td',{text:label}),
        h('td',{text:String(m.sample==null?'—':m.sample)}),
        h('td',{text:m.win_rate_pct==null?'—':fmt(m.win_rate_pct,1)+'%'}),
        h('td',{text:m.expectancy_r==null?'—':fmt(m.expectancy_r,3)+'R'}),
        h('td',{text:m.profit_factor_r==null?'—':fmt(m.profit_factor_r,2)}),
        h('td',{text:evidence})
      ));
    });
  }

  function renderLearningCentre(learn) {
    var root = $('learning-overview'), log = $('learning-decisions');
    if (!root || !log) return;
    renderStrategyPerformance(learn);
    var status = learn && learn.status || {}, strategies = status.strategies || {};
    var score = learn && learn.scorecard || {}, names = ['scalp','day','swing','scalp_money','cash'];
    root.innerHTML = '';
    names.forEach(function (name) {
      var st = strategies[name] || {}, card = score[name] || {}, m = card.r_metrics || {};
      var val = st.validation || {}, direction = st.direction_learning || {};
      var title = name === 'scalp_money' ? 'Scalp Money' : name.charAt(0).toUpperCase() + name.slice(1);
      var metrics = h('div', {'class':'learning-metrics'},
        h('div', {'class':'stat'},h('div',{'class':'k',text:'Verified closes'}),h('div',{'class':'v',text:String(m.sample != null ? m.sample : st.stored_trades || 0)})),
        h('div', {'class':'stat'},h('div',{'class':'k',text:'Win rate'}),h('div',{'class':'v',text:m.win_rate_pct != null ? fmt(m.win_rate_pct,1)+'%' : '—'})),
        h('div', {'class':'stat'},h('div',{'class':'k',text:'Expectancy'}),h('div',{'class':'v',text:m.expectancy_r != null ? fmt(m.expectancy_r,3)+'R' : 'Collecting data'})),
        h('div', {'class':'stat'},h('div',{'class':'k',text:'Profit factor'}),h('div',{'class':'v',text:m.profit_factor_r != null ? fmt(m.profit_factor_r,2) : '—'}))
      );
      var detail = [];
      if (val.status) detail.push('Validation: ' + String(val.status));
      if (val.reason) detail.push(String(val.reason));
      if (direction.summary) detail.push(String(direction.summary));
      if (direction.buy_samples != null || direction.sell_samples != null) detail.push('Directional evidence: '+(direction.buy_samples||0)+' BUY · '+(direction.sell_samples||0)+' SELL · '+(direction.ready_contexts||0)+' validated contexts (24 per side required).');
      if (Array.isArray(st.context_warnings) && st.context_warnings.length) detail.push('Context warnings: ' + st.context_warnings.slice(0,3).join(' · '));
      if (card.weak) detail.push('Evidence warning: this strategy currently meets the system weak-performance criteria.');
      var setup = st.setup_performance || {};
      if (name === 'scalp_money') ['trend_pullback','range_breakout','liquidity_sweep'].forEach(function(k){
        var x=setup[k]||{}; detail.push(k.replace(/_/g,' ')+': '+(x.sample||0)+' closes · expectancy '+(x.expectancy_r == null ? '—' : fmt(x.expectancy_r,3)+'R'));
      });
      root.appendChild(h('div', {'class':'panel learning-card'},
        h('div', {'class':'acct-head'},h('h3',{text:title}),h('span',{'class':'badge '+(card.weak?'b-stop':'b-demo'),text:card.weak?'Needs review':(st.mode||'Learning')})),
        metrics,
        h('p', {'class':'muted learning-detail',text:detail.length?detail.join('\n'):'No validated learning conclusions yet. The strategy is collecting verified outcomes.'})
      ));
    });
    log.innerHTML = '';
    var decisions = Array.isArray(learn && learn.decisions) ? learn.decisions.slice(0,20) : [];
    if (!decisions.length) log.appendChild(h('div',{'class':'empty',text:'No learning decisions recorded yet.'}));
    decisions.forEach(function(d){
      var name=String(d.strategy||'strategy').replace(/_/g,' ');
      var detail=d.detail||{};
      var msg=detail.reason||detail.summary||detail.message||d.decision||'Learning decision recorded';
      if(d.symbol)msg=String(d.symbol)+' · '+msg;
      log.appendChild(h('div',{'class':'log-item'},h('strong',{text:name}),h('span',{text:String(msg).slice(0,260)})));
    });
  }

  async function renderUserScanner() {
    var root=$('home-scan-list'), meta=$('home-scan-meta'), label=selectedLabel();
    if(!root)return;
    if(!label){root.innerHTML='<div class="empty">Select an account to load scanner results.</div>';if(meta)meta.textContent='';S.scannerAccount='';return;}
    if(S.scannerInFlight && S.scannerAccount===label)return;
    if(S.scannerAccount!==label){root.innerHTML='<div class="empty">Loading scanner results for '+escapeHtml(label)+'…</div>';S.scannerAccount=label;}
    S.scannerInFlight=true;
    if(meta)meta.textContent='Refreshing market scan…';
    try {
      var d=await call('/api/accounts/'+encodeURIComponent(label)+'/scanner');
      if(selectedLabel()!==label)return;
      var rows=Array.isArray(d.ranking)?d.ranking:[];
      if(rows.length){
        root.innerHTML='';
        rows.slice(0,8).forEach(function(r,i){root.appendChild(h('div',{'class':'home-scan-row'},
          h('span',{'class':'home-scan-rank',text:String(i+1)}),
          homeSymbolIdentity(r.symbol),
          h('span',{'class':'home-scan-score',text:fmt(r.net,2)})));});
      } else if(!root.querySelector('.home-scan-row')) {
        root.innerHTML='';root.appendChild(h('div',{'class':'empty',text:d.message||'No qualifying markets returned by the scanner.'}));
      }
      if(meta)meta.textContent='Checked '+(d.scanned_batch==null?'—':d.scanned_batch)+' instruments · '+(d.cached?'cached':'updated now')+(d.refreshing?' · refresh in progress':'');
    } catch(e) {
      if(selectedLabel()===label&&!root.querySelector('.home-scan-row')){root.innerHTML='';root.appendChild(h('div',{'class':'empty',text:'Scanner unavailable: '+e.message}));}
      if(meta)meta.textContent='Last available results retained';
    } finally {S.scannerInFlight=false;}
  }


  function renderCashPanel(data, label) {
    if (!data) return;
    var set=function(id,value){var el=$(id);if(el)el.textContent=value;};
    set("cash-open-count",String((data.positions||[]).length));
    set("cash-basket-count",String(data.open_baskets||0));
    set("cash-floating",fmt(data.floating_pnl,2));
    set("cash-realized",fmt(data.realized_pnl,2));
    set("cash-win-rate",data.win_rate_pct==null?"—":fmt(data.win_rate_pct,1)+"%");
    set("cash-pf",data.profit_factor==null?"—":fmt(data.profit_factor,2));
    set("cash-max-dd",data.max_drawdown==null?"—":fmt(data.max_drawdown,2));
    var st=data.status||{};
    set("cash-scanner-status","Scanner: "+String(st.scan_stage||"waiting")+" · "+String(st.candidate_symbols||0)+" candidates · "+String(st.signals_found||0)+" signals · "+String(st.entry_attempts||0)+" attempts · "+String(st.entry_fills_confirmed||0)+" broker-confirmed fills");
    var strength=st.currency_strength||{};
    var keys=Object.keys(strength).sort(function(a,b){return Number(strength[b])-Number(strength[a]);}).slice(0,8);
    set("cash-strength-status",keys.length?"Currency strength: "+keys.map(function(k){return k+" "+Number(strength[k]).toFixed(3);}).join(" · "):"Currency strength: collecting FX candle data.");
    set("cash-learning-status","LEARNING · "+String((data.learning||{}).stored_trades||0)+" verified CASH closes");
    set("cash-diagnostics",data.errors||st.last_error||st.last_signal_error||"No CASH strategy errors reported.");
    var root=$("cash-basket-list");if(!root)return;root.innerHTML="";
    var groups={};(data.positions||[]).forEach(function(p){var id=String(p.basket_id||("cash:"+p.symbol+":"+p.side));(groups[id]||(groups[id]=[])).push(p);});
    var ids=Object.keys(groups);
    if(!ids.length){root.appendChild(h("div",{"class":"empty",text:"No active CASH baskets."}));}
    ids.forEach(function(id){
      var members=groups[id],pnl=members.reduce(function(a,p){return a+Number(p.pnl||p.unrealized_pnl||0);},0);
      var card=h("div",{"class":"panel",style:"margin-top:8px"},
        h("div",{"class":"acct-head"},h("strong",{text:members[0].symbol+" · "+String(members[0].side||"").toUpperCase()}),
          h("span",{"class":"muted",text:members.length+" positions · "+fmt(members.reduce(function(a,p){return a+Number(p.lots||0);},0),2)+" lots"})),
        h("p",{"class":"muted",text:"Basket "+id+" · Floating P/L "+fmt(pnl,2)}),
        h("button",{"class":"btn sm danger",type:"button",text:"Close CASH basket",onclick:async function(){
          if(!confirm("Close only this CASH basket?"))return;
          try{var result=await call("/api/accounts/"+encodeURIComponent(label)+"/cash/baskets/"+encodeURIComponent(id)+"/close","POST",{});
            toast(result.ok?"CASH basket closed and broker-confirmed":"Close requested; broker still reports pending positions","warn");refreshAccountData();}
          catch(e){toast(e.message,"err");}
        }})
      );root.appendChild(card);
    });
    var history=$("cash-trade-history");
    if(history){history.innerHTML="";var trades=(data.trades||[]).slice(0,10);
      if(!trades.length)history.appendChild(h("div",{"class":"empty",text:"No CASH trades recorded."}));
      trades.forEach(function(t){history.appendChild(h("div",{"class":"log-item"},
        h("strong",{text:String(t.symbol||"—")+" · "+String(t.side||"").toUpperCase()}),
        h("span",{text:fmt(t.pnl,2)+" · "+String(t.reason||"Closed")})
      ));});
    }
  }

  function applyStatus(st) {
    if (!st) return;
    if (st.settings) applyAccountData({ settings: st.settings });
    var active = st.strategy_running || (st.engine && st.engine.strategy_running) || {};
    var details = st.strategy_status || (st.engine && st.engine.strategy_status) || {};
    ['scalp', 'day', 'swing', 'scalp_money', 'cash'].forEach(function (name) {
      var running = !!active[name];
      var detail = details[name] || {};
      var controlState = String(detail.control_state || (running ? 'running' : 'paused')).toLowerCase();
      document.querySelectorAll('[data-strategy-status="' + name + '"]').forEach(function (el) {
        el.textContent = running ? 'Running' : (controlState === 'ended' ? 'Ended' : 'Paused');
        if (detail.last_error) el.textContent += ' · ' + String(detail.last_error).slice(0, 90);
        el.className = running ? 'badge b-run' : (controlState === 'ended' ? 'badge b-stop' : 'muted');
      });
    });
    var labels = ['Scalp', 'Day', 'Swing', 'Scalp Money', 'CASH'];
    $('ov-strategy').textContent = labels.map(function (label, i) {
      var key = ['scalp', 'day', 'swing', 'scalp_money', 'cash'][i];
      return label + ': ' + (active[key] ? 'RUNNING' : 'PAUSED');
    }).join(' · ');
  }

  function filterPortalRows(inputId, tableId, countId) {
    var input=$(inputId), table=$(tableId), count=$(countId);
    if(!input||!table)return;
    var q=String(input.value||'').trim().toLowerCase(), rows=Array.from(table.querySelectorAll('tbody tr')), shown=0;
    rows.forEach(function(row){var match=!q||row.textContent.toLowerCase().indexOf(q)>=0;row.style.display=match?'':'none';if(match)shown++;});
    if(count)count.textContent=q?(shown+' of '+rows.length+' shown'):(rows.length+' records');
  }
  function sortPortalTable(table, column, direction) {
    var body=table&&table.querySelector('tbody');if(!body)return;
    var rows=Array.from(body.querySelectorAll('tr'));
    rows.sort(function(a,b){
      var x=(a.children[column]&&a.children[column].textContent||'').trim();
      var y=(b.children[column]&&b.children[column].textContent||'').trim();
      var nx=Number(x.replace(/[^0-9.-]/g,'')),ny=Number(y.replace(/[^0-9.-]/g,''));
      var cmp=x!==''&&y!==''&&isFinite(nx)&&isFinite(ny)?nx-ny:x.localeCompare(y,undefined,{numeric:true,sensitivity:'base'});
      return direction==='desc'?-cmp:cmp;
    });
    rows.forEach(function(row){body.appendChild(row);});
  }
  function bindPremiumTables() {
    [['pos-search','pos-table','pos-count-label'],['hist-search','hist-table','hist-count-label'],['activity-search','activity-log',null]].forEach(function(item){
      var input=$(item[0]);if(input)input.addEventListener('input',function(){
        if(item[1]==='activity-log'){
          var q=input.value.toLowerCase();
          Array.from($(item[1]).children).forEach(function(row){row.style.display=!q||row.textContent.toLowerCase().includes(q)?'':'none';});
        } else filterPortalRows(item[0],item[1],item[2]);
      });
    });
    document.querySelectorAll('table.sortable thead th').forEach(function(th,index){
      th.setAttribute('tabindex','0');th.setAttribute('aria-label',(th.textContent.trim()||'Column')+'; activate to sort');
      var activate=function(){var table=th.closest('table'),next=th.getAttribute('data-sort-dir')==='asc'?'desc':'asc';table.querySelectorAll('thead th').forEach(function(x){x.removeAttribute('data-sort-dir');});th.setAttribute('data-sort-dir',next);sortPortalTable(table,index,next);};
      th.addEventListener('click',activate);th.addEventListener('keydown',function(e){if(e.key==='Enter'||e.key===' '){e.preventDefault();activate();}});
    });
  }

  function fillPositionsTable(positions, tableId, emptyId) {
    var tb = $(tableId) && $(tableId).querySelector('tbody');
    var empty = $(emptyId);
    if (!tb) return;
    tb.innerHTML = '';
    if (!positions || !positions.length) {
      if (empty) empty.classList.remove('hidden');
      return;
    }
    if (empty) empty.classList.add('hidden');
    positions.forEach(function (p) {
      var sym = p.symbol || p.sym || '—';
      var side = (p.side || p.type || '').toLowerCase();
      var lots = p.volume != null ? p.volume : (p.lots != null ? p.lots : p.quantity);
      var entry = p.entry != null ? p.entry : (p.open_price != null ? p.open_price : p.price);
      var cur = p.current != null ? p.current : (p.current_price != null ? p.current_price : p.mark);
      var pnl = p.pnl != null ? p.pnl : p.unrealized_pnl;
      var id = p.id || p.position_id || p.ticket || '';
      var tr = h('tr', null,
        h('td', { text: sym }),
        h('td', { 'class': side.indexOf('buy') >= 0 || side === 'long' ? 'side-buy' : 'side-sell', text: (side || '—').toUpperCase() }),
        h('td', { text: fmt(lots, 2) }),
        h('td', { text: fmt(entry, 5) }),
        tableId === 'pos-table' ? h('td', { text: fmt(cur, 5) }) : null,
        h('td', { 'class': pnlClass(pnl), text: fmt(pnl) }),
        h('td', null, h('button', {
          'class': 'btn sm ghost', type: 'button', text: 'Close',
          onclick: function () { closePosition(id, sym); }
        }))
      );
      tb.appendChild(tr);
    });
    if(tableId==='pos-table')filterPortalRows('pos-search','pos-table','pos-count-label');
  }

  function fillHistoryTable(trades) {
    var tb = $('hist-table') && $('hist-table').querySelector('tbody');
    var empty = $('hist-empty');
    if (!tb) return;
    tb.innerHTML = '';
    if (!trades || !trades.length) {
      if (empty) empty.classList.remove('hidden');
      return;
    }
    if (empty) empty.classList.add('hidden');
    trades.slice(0, 100).forEach(function (t) {
      var pnl = t.pnl != null ? t.pnl : t.realized_pnl;
      var when = t.closed_at || t.time || t.ts || t.created_at || '';
      if (typeof when === 'number') when = new Date(when * (when < 1e12 ? 1000 : 1)).toLocaleString();
      tb.appendChild(h('tr', null,
        h('td', { text: String(when).slice(0, 19) }),
        h('td', { text: t.symbol || t.sym || '—' }),
        h('td', { text: String(t.side || t.type || '—').toUpperCase() }),
        h('td', { text: fmt(t.volume != null ? t.volume : t.lots, 2) }),
        h('td', { 'class': pnlClass(pnl), text: fmt(pnl) }),
        h('td', { text: t.strategy || t.mode || '—' })
      ));
    });
    filterPortalRows('hist-search','hist-table','hist-count-label');
  }

  function renderLogs(logs) {
    var root = $('activity-log');
    if (!root) return;
    root.innerHTML = '';
    if (!logs.length) {
      root.appendChild(h('div', { 'class': 'empty', text: 'No activity recorded.' }));
      return;
    }
    logs.slice(0, 80).forEach(function (L) {
      var msg = typeof L === 'string' ? L : (L.message || L.event || JSON.stringify(L));
      var cls = 'entry';
      if (/error|fail|reject/i.test(msg)) cls += ' err';
      else if (/ok|filled|success|started/i.test(msg)) cls += ' ok';
      root.appendChild(h('div', { 'class': cls, text: msg }));
    });
    var activitySearch=$('activity-search');
    if(activitySearch){var q=activitySearch.value.toLowerCase();Array.from(root.children).forEach(function(row){row.style.display=!q||row.textContent.toLowerCase().includes(q)?'':'none';});}
  }

  function drawEquity(curve) {
    var canvas = $('equity-chart');
    var empty = $('equity-empty');
    if (!canvas) return;
    var ctx = canvas.getContext('2d');
    if (!ctx) return;
    var vals = (Array.isArray(curve) ? curve : []).map(function (p) {
      return typeof p === 'number' ? p : Number(p && (p.equity != null ? p.equity : p.v != null ? p.v : p));
    }).filter(function (v) { return isFinite(v) && v > 0; });
    var w = canvas.width || 800, h = canvas.height || 200;
    ctx.clearRect(0, 0, w, h);
    if (!vals.length) {
      if (empty) { empty.textContent = 'No recorded account equity history yet. The curve will appear after the account supervisor records equity.'; empty.classList.remove('hidden'); }
      return;
    }
    if (empty) empty.classList.add('hidden');
    var min = Math.min.apply(null, vals), max = Math.max.apply(null, vals);
    if (min === max) { var pad = Math.max(Math.abs(min) * 0.001, 0.01); min -= pad; max += pad; }
    ctx.strokeStyle = 'rgba(25,230,140,.85)';
    ctx.lineWidth = 2;
    ctx.beginPath();
    vals.forEach(function (v, i) {
      var x = vals.length === 1 ? w / 2 : (i / (vals.length - 1)) * (w - 16) + 8;
      var y = h - 8 - ((v - min) / (max - min)) * (h - 16);
      if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    });
    if (vals.length === 1) {
      var onlyY = h - 8 - ((vals[0] - min) / (max - min)) * (h - 16);
      ctx.lineTo(w / 2 + 1, onlyY);
    }
    ctx.stroke();
  }

  function highlightStrategy(mode) {
    document.querySelectorAll('.strategy-card').forEach(function (card) {
      card.classList.toggle('active', card.getAttribute('data-mode') === mode);
    });
  }

  async function engineAction(label, action) {
    label = label || selectedLabel();
    if (!label) { toast('Select an account first', 'warn'); return; }
    try {
      if (action === 'start') {
        await call('/api/accounts/' + encodeURIComponent(label) + '/engine/start', 'POST', {});
        toast('Engine started for ' + label);
      } else {
        await call('/api/accounts/' + encodeURIComponent(label) + '/engine/stop', 'POST', {});
        toast('Engine stopped for ' + label);
      }
      await loadAccounts();
      await refreshAccountData();
    } catch (e) { toast(e.message, 'err'); }
  }

  async function strategyEngineAction(strategy, action) {
    var label = selectedLabel();
    if (!label) { toast('Select an account first', 'warn'); return; }
    if (!['scalp', 'day', 'swing', 'scalp_money'].includes(strategy) || !['start','stop','end'].includes(action)) return;
    if (action === 'end') {
      var confirmed = await dialog({title:'End '+strategy.replace('_',' ')+'?',body:'This stops new entries for this strategy. Existing positions will not be force-closed. If this was the last active strategy, the account supervisor may stop managing them until another strategy is started.',confirmText:'End strategy',danger:true});
      if (!confirmed) return;
    }
    try {
      await call('/api/accounts/' + encodeURIComponent(label) + '/strategies/' + strategy + '/' + action, 'POST', {});
      toast(strategy.replace('_', ' ') + (action === 'start' ? ' started' : action === 'end' ? ' ended; positions were not force-closed' : ' paused'));
      await refreshAccountData();
    } catch (e) { toast(e.message, 'err'); }
  }

  async function emergencyStop() {
    var label = selectedLabel();
    if (!label) { toast('Select an account first', 'warn'); return; }
    var r = await dialog({
      title: 'Emergency stop?',
      body: 'Stop the engine for ' + label + ' and block further entries until reset.',
      confirmText: 'Emergency stop',
      danger: true
    });
    if (!r) return;
    try {
      await call('/api/accounts/' + encodeURIComponent(label) + '/emergency-stop', 'POST', {});
      toast('Emergency stop applied to ' + label);
      await refreshAccountData();
      await loadAccounts();
    } catch (e) { toast(e.message, 'err'); }
  }

  async function closePosition(id, sym) {
    var label = selectedLabel();
    if (!label) return;
    if (!id) { toast('Position id missing', 'err'); return; }
    var r = await dialog({
      title: 'Close position?',
      body: 'Close ' + (sym || id) + ' on ' + label + ' at market?',
      confirmText: 'Close position',
      danger: true
    });
    if (!r) return;
    try {
      var j = await call('/api/accounts/' + encodeURIComponent(label) + '/positions/' + encodeURIComponent(id) + '/close', 'POST', {});
      toast(j.message || ('Closed ' + (j.symbol || id)));
      await refreshAccountData();
    } catch (e) { toast(e.message, 'err'); }
  }

  async function closeAllPositions() {
    var label = selectedLabel();
    if (!label) { toast('Select an account first', 'warn'); return; }
    var r = await dialog({
      title: 'Close all positions?',
      body: 'Close every open position on ' + label + ' at market. The engine will be stopped first.',
      confirmText: 'Close all',
      danger: true,
      typed: label
    });
    if (!r) return;
    try {
      var j = await call('/api/accounts/' + encodeURIComponent(label) + '/positions/close-all', 'POST', { confirm: true });
      toast('Closed ' + (j.closed != null ? j.closed : 0) + ' position(s)' + (j.failed ? (', ' + j.failed + ' failed') : ''));
      await refreshAccountData();
      await loadAccounts();
    } catch (e) { toast(e.message, 'err'); }
  }

  async function removeAccount(label) {
    var r = await dialog({
      title: 'Remove account?',
      body: 'Remove ' + label + ' from your profile? Credentials are deleted. Open positions are not closed by this action.',
      confirmText: 'Remove account',
      danger: true,
      typed: label
    });
    if (!r) return;
    try {
      await call('/api/accounts/' + encodeURIComponent(label), 'DELETE');
      toast('Account removed');
      if (S.selected === label) { S.selected = ''; store('exb_active_account', null); }
      await loadAccounts();
    } catch (e) { toast(e.message, 'err'); }
  }

  function profileDefaults(mode) {
    var all = (S.settings && S.settings.strategy_profiles) || {};
    var p = all[mode] || {};
    var defaults = { risk_per_trade: (S.settings && S.settings.risk_per_trade) || 0.005, max_positions: mode === "cash" ? 5 : 2, daily_loss_limit_pct: 5,
      symbol_cooldown_seconds: mode === "swing" ? 1200 : mode === "day" ? 600 : 180,
      stop_loss_atr: 2, take_profit_atr: 3, max_spread_atr_pct: 20,
      max_atr_ratio_pct: 250, max_slippage_atr_pct: 10, adaptive_learning: true,
      learning_direction_override: true, structure_confirmation: false,
      cash_max_basket_risk_pct: 3, cash_max_basket_loss_pct: 2, cash_basket_tp_rr: 1.5,
      cash_grid_sensitivity: 1.2, cash_min_entry_quality: 55, cash_max_hold_minutes: 240,
      cash_min_strength_gap: 0.02, cash_scan_batch_size: 12,
      cash_categories: ["forex","metals","indices","energies","crypto","other"] };
    Object.keys(p).forEach(function (k) { defaults[k] = p[k]; });
    var caps = (S.settings && S.settings.strategy_max_positions) || {};
    defaults.max_positions = p.max_positions != null ? p.max_positions : (caps[mode] || defaults.max_positions);
    return defaults;
  }

  function renderSwingWatchlist() {
    var root = $("sp-swing-watchlist");
    if (!root) return;
    root.innerHTML = "";
    if (!S.swingWatchlist.length) {
      root.appendChild(h("span", { "class": "muted", text: "No symbols added yet." }));
      return;
    }
    S.swingWatchlist.forEach(function (symbol) {
      var chip = h("span", { "class": "badge", text: symbol });
      var remove = h("button", { "class": "btn sm ghost", type: "button", text: "×" });
      remove.setAttribute("aria-label", "Remove " + symbol);
      remove.addEventListener("click", function () {
        S.swingWatchlist = S.swingWatchlist.filter(function (x) { return x !== symbol; });
        renderSwingWatchlist();
      });
      chip.appendChild(remove);
      root.appendChild(chip);
    });
  }

  function addSwingWatchlistSymbol() {
    var input = $("sp-swing-symbol");
    var symbol = String(input && input.value || "").trim().toUpperCase();
    if (!/^[A-Z0-9._-]{1,20}$/.test(symbol)) {
      toast("Enter a valid broker symbol, such as EURUSD.", "warn");
      return;
    }
    if (S.swingWatchlist.indexOf(symbol) >= 0) {
      toast(symbol + " is already in the Swing watchlist.", "warn");
      return;
    }
    if (S.swingWatchlist.length >= 30) {
      toast("Swing watchlist is limited to 30 symbols.", "warn");
      return;
    }
    S.swingWatchlist.push(symbol);
    S.swingWatchlist.sort();
    if (input) input.value = "";
    renderSwingWatchlist();
  }

  function homeSymbolIdentity(symbol) {
    var identity = h("span", { "class": "home-scan-identity" });
    var icon = h("span", { "class": "home-scan-icon" });
    icon.innerHTML = marketSymbolIcon(String(symbol || ""));
    identity.appendChild(icon);
    identity.appendChild(h("strong", { text: String(symbol || "—") }));
    return identity;
  }

  function showStrategyProfile(mode) {
    S.profileMode = mode;
    var p = profileDefaults(mode);
    var map = { "sp-risk": p.risk_per_trade * 100, "sp-positions": p.max_positions, "sp-daily-loss": p.daily_loss_limit_pct,
      "sp-cooldown": p.symbol_cooldown_seconds,
      "sp-stop": p.stop_loss_atr, "sp-target": p.take_profit_atr, "sp-spread": p.max_spread_atr_pct,
      "sp-volatility": p.max_atr_ratio_pct, "sp-slippage": p.max_slippage_atr_pct };
    Object.keys(map).forEach(function (id) { if ($(id)) $(id).value = map[id]; });
    $("sp-adaptive").checked = p.adaptive_learning !== false;
    $("sp-direction").checked = p.learning_direction_override !== false;
    $("sp-structure").checked = p.structure_confirmation === true;
    var cashFields = $("sp-cash-settings"); if (cashFields) cashFields.style.display = mode === "cash" ? "grid" : "none";
    var cashMap = {"sp-cash-basket-risk":p.cash_max_basket_risk_pct || 3,"sp-cash-basket-loss":p.cash_max_basket_loss_pct || 2,
      "sp-cash-tp":p.cash_basket_tp_rr || 1.5,"sp-cash-grid":p.cash_grid_sensitivity || 1.2,
      "sp-cash-quality":p.cash_min_entry_quality || 55,"sp-cash-hold":p.cash_max_hold_minutes || 240,
      "sp-cash-strength":p.cash_min_strength_gap == null ? 0.02 : p.cash_min_strength_gap};
    Object.keys(cashMap).forEach(function(id){if($(id))$(id).value=cashMap[id];});
    if ($("sp-cash-categories")) $("sp-cash-categories").value = (p.cash_categories || ["forex","metals","indices","energies","crypto","other"]).join(",");
    if ($("sp-cash-auto")) $("sp-cash-auto").checked = p.cash_auto_basket_management !== false;
    var watchField = $("sp-swing-watchlist-field");
    if (watchField) watchField.style.display = mode === "swing" ? "block" : "none";
    S.swingWatchlist = Array.isArray(S.settings && S.settings.swing_watchlist) ?
      S.settings.swing_watchlist.map(function (x) { return String(x).toUpperCase(); }) : [];
    renderSwingWatchlist();
    document.querySelectorAll("[data-profile-mode]").forEach(function (btn) {
      var active = btn.getAttribute("data-profile-mode") === mode;
      btn.classList.toggle("ghost", !active);
    });
    $("sp-help").textContent = mode.replace("_", " ").toUpperCase() + " settings · saved separately for this account.";
  }

  async function saveStrategyProfile() {
    var label = selectedLabel();
    if (!label) { toast("Select an account first", "warn"); return; }
    var mode = S.profileMode || "scalp";
    var p = {
      risk_per_trade: Number($("sp-risk").value) / 100,
      max_positions: Number($("sp-positions").value),
      daily_loss_limit_pct: Number($("sp-daily-loss").value),
      symbol_cooldown_seconds: Number($("sp-cooldown").value),
      stop_loss_atr: Number($("sp-stop").value),
      take_profit_atr: Number($("sp-target").value),
      max_spread_atr_pct: Number($("sp-spread").value),
      max_atr_ratio_pct: Number($("sp-volatility").value),
      max_slippage_atr_pct: Number($("sp-slippage").value),
      adaptive_learning: $("sp-adaptive").checked,
      learning_direction_override: $("sp-direction").checked,
      structure_confirmation: $("sp-structure").checked
    };
    if (mode === "cash") Object.assign(p, {
      cash_max_basket_risk_pct:Number($("sp-cash-basket-risk").value),
      cash_max_basket_loss_pct:Number($("sp-cash-basket-loss").value),
      cash_basket_tp_rr:Number($("sp-cash-tp").value),
      cash_grid_sensitivity:Number($("sp-cash-grid").value),
      cash_min_entry_quality:Number($("sp-cash-quality").value),
      cash_max_hold_minutes:Number($("sp-cash-hold").value),
      cash_min_strength_gap:Number($("sp-cash-strength").value),
      cash_scan_batch_size:12,
      cash_categories:String($("sp-cash-categories").value||"").split(",").map(function(x){return x.trim().toLowerCase();}).filter(Boolean),
      cash_auto_basket_management:$("sp-cash-auto").checked
    });
    if (!isFinite(p.risk_per_trade) || p.risk_per_trade < 0.001 || p.risk_per_trade > 0.10 ||
        !Number.isInteger(p.max_positions) || p.max_positions < 1 || p.max_positions > 10 ||
        !isFinite(p.daily_loss_limit_pct) || p.daily_loss_limit_pct < 0.1 || p.daily_loss_limit_pct > 20 ||
        !Number.isInteger(p.symbol_cooldown_seconds) || p.symbol_cooldown_seconds < 0 || p.symbol_cooldown_seconds > 7200 ||
        p.stop_loss_atr < 0.5 || p.stop_loss_atr > 8 || p.take_profit_atr < 0.5 || p.take_profit_atr > 12 ||
        p.max_spread_atr_pct < 1 || p.max_spread_atr_pct > 100 ||
        p.max_atr_ratio_pct < 110 || p.max_atr_ratio_pct > 1000 ||
        p.max_slippage_atr_pct < 1 || p.max_slippage_atr_pct > 50 ||
        (mode === "cash" && (p.cash_max_basket_risk_pct < 0.1 || p.cash_max_basket_risk_pct > 10 ||
         p.cash_max_basket_loss_pct < 0.1 || p.cash_max_basket_loss_pct > 10 || p.cash_basket_tp_rr < 0.5 || p.cash_basket_tp_rr > 5 ||
         p.cash_grid_sensitivity < 0.5 || p.cash_grid_sensitivity > 3 || p.cash_min_entry_quality < 40 || p.cash_min_entry_quality > 95 ||
         p.cash_max_hold_minutes < 15 || p.cash_max_hold_minutes > 1440 || p.cash_min_strength_gap < 0 || p.cash_min_strength_gap > 2 ||
         !p.cash_categories.length || p.cash_categories.some(function(x){return ["forex","metals","indices","energies","crypto","other"].indexOf(x)<0;})))) {
      toast("Check the values. Per-trade risk is capped at 10% and positions at 10 per strategy.", "err"); return;
    }
    var profiles = Object.assign({}, (S.settings && S.settings.strategy_profiles) || {});
    profiles[mode] = p;
    var caps = Object.assign({}, (S.settings && S.settings.strategy_max_positions) || {});
    caps[mode] = p.max_positions;
    var settings = Object.assign({}, S.settings || {}, { mode: mode, strategy_profiles: profiles,
      swing_watchlist: S.swingWatchlist.slice(),
      strategy_max_positions: caps,
      risk_per_trade: p.risk_per_trade, max_positions: p.max_positions,
      symbol_cooldown_seconds: p.symbol_cooldown_seconds,
      stop_loss_atr: p.stop_loss_atr, take_profit_atr: p.take_profit_atr,
      max_spread_atr_pct: p.max_spread_atr_pct, max_atr_ratio_pct: p.max_atr_ratio_pct,
      max_slippage_atr_pct: p.max_slippage_atr_pct });
    try {
      var result = await call("/api/accounts/" + encodeURIComponent(label) + "/settings", "PUT", { settings: settings });
      S.settings = result.settings || settings;
      toast(mode.replace("_", " ").toUpperCase() + " settings saved for " + label);
      showStrategyProfile(mode);
      await refreshAccountData();
    } catch (e) { toast(e.message, "err"); }
  }

  async function saveSettings(extra) {
    var label = selectedLabel();
    if (!label) { toast('Select an account first', 'warn'); return; }
    var strategyMax = {
      scalp: Number($('r-max-scalp') && $('r-max-scalp').value) || 2,
      day: Number($('r-max-day') && $('r-max-day').value) || 2,
      swing: Number($('r-max-swing') && $('r-max-swing').value) || 2,
      scalp_money: Number($('r-max-sm') && $('r-max-sm').value) || 2
    };
    var activeMode = $('s-mode').value;
    var settings = Object.assign({}, S.settings || {}, extra || {}, {
      mode: activeMode,
      scalp_money_stage: $('s-sm-stage').value,
      symbol_cooldown_seconds: Number($('s-cooldown').value) || undefined,
      max_spread_atr_pct: Number($('s-spread').value) || undefined,
      risk_per_trade: Number($('r-risk').value) || undefined,
      max_positions: strategyMax[activeMode] || strategyMax.scalp,
      strategy_max_positions: strategyMax,
      strategy_profiles: (function () { var profiles = Object.assign({}, (S.settings && S.settings.strategy_profiles) || {}); Object.keys(strategyMax).forEach(function (name) { profiles[name] = Object.assign({}, profiles[name] || {}, { max_positions: strategyMax[name] }); }); var selectedRisk = Number($('r-risk').value); if (isFinite(selectedRisk) && selectedRisk > 0) profiles[activeMode] = Object.assign({}, profiles[activeMode] || {}, { risk_per_trade: selectedRisk }); return profiles; })(),
    });
    Object.keys(settings).forEach(function (k) { if (settings[k] === undefined || settings[k] === '' || (typeof settings[k] === 'number' && !isFinite(settings[k]))) delete settings[k]; });
    try {
      await call('/api/accounts/' + encodeURIComponent(label) + '/settings', 'PUT', { settings: settings });
      toast('Settings saved for ' + label);
      S.settings = settings;
      highlightStrategy(settings.mode);
      await refreshAccountData();
    } catch (e) { toast(e.message, 'err'); }
  }

  async function setMode(mode) {
    $('s-mode').value = mode;
    highlightStrategy(mode);
    await saveSettings({ mode: mode });
  }

  async function setScalpMoneyStage(stage) {
    $('s-sm-stage').value = stage;
    await saveSettings({ mode: 'scalp_money', scalp_money_stage: stage });
  }

  async function liveAuth(enable) {
    var label = selectedLabel();
    if (!label) { toast('Select an account first', 'warn'); return; }
    try {
      if (enable) {
        var r = await dialog({
          title: 'Authorize REAL trading?',
          body: 'You are authorizing live-money order placement for ' + label + '. Built-in risk limits still apply. You are solely responsible for this account.',
          confirmText: 'Authorize REAL',
          danger: true,
          typed: 'REAL'
        });
        if (!r) return;
        await call('/api/accounts/' + encodeURIComponent(label) + '/live/authorize', 'POST', {});
        toast('REAL trading authorized for ' + label);
      } else {
        await call('/api/accounts/' + encodeURIComponent(label) + '/live/disable', 'POST', {});
        toast('REAL trading disabled for ' + label);
      }
      await loadAccounts();
      await refreshAccountData();
    } catch (e) { toast(e.message, 'err'); }
  }

  /* ---------- owner admin ---------- */
  async function loadAdmin() {
    try {
      var ov = await call('/api/admin/overview');
      var root = $('admin-stats');
      if (root) {
        root.innerHTML = '';
        var stats = [
          ['Users', ov.users != null ? ov.users : ov.user_count],
          ['Accounts', ov.accounts != null ? ov.accounts : ov.account_count],
          ['Engines', ov.engines_running != null ? ov.engines_running : '—']
        ];
        stats.forEach(function (s) {
          root.appendChild(h('div', { 'class': 'stat' }, h('div', { 'class': 'k', text: s[0] }), h('div', { 'class': 'v', text: String(s[1] != null ? s[1] : '—') })));
        });
      }
      S.flags = ov.settings || ov.flags || {};
      var reg = $('tg-registration');
      if (reg) reg.textContent = S.flags.registrations_open === false ? 'Closed' : 'Open';
      var real = $('tg-real');
      if (real) real.textContent = S.flags.real_trading_enabled === false ? 'Blocked' : 'Allowed';
    } catch (e) { /* non-owner or unavailable */ }
    try {
      var users = await call('/api/users');
      var list = users.users || users || [];
      var tb = $('admin-users') && $('admin-users').querySelector('tbody');
      if (!tb) return;
      tb.innerHTML = '';
      (Array.isArray(list) ? list : []).forEach(function (u) {
        var id = u.id || u.user_id;
        var status = u.status || (u.active === false ? 'suspended' : 'active');
        tb.appendChild(h('tr', null,
          h('td', { text: u.email || '—' }),
          h('td', { text: status }),
          h('td', { text: String(u.account_count != null ? u.account_count : '—') }),
          h('td', null, h('button', {
            'class': 'btn sm ghost', type: 'button',
            text: status === 'suspended' ? 'Activate' : 'Suspend',
            onclick: function () { toggleUser(id, status !== 'suspended'); }
          }))
        ));
      });
    } catch (e) {}
  }

  async function setControl(key, value) {
    try {
      await call('/api/admin/settings', 'PUT', { settings: { [key]: value } });
      toast('Setting updated');
      loadAdmin();
    } catch (e) { toast(e.message, 'err'); }
  }

  async function toggleUser(id, suspend) {
    try {
      await call('/api/users/' + encodeURIComponent(id) + '/status', 'POST', { status: suspend ? 'suspended' : 'active' });
      toast(suspend ? 'User suspended' : 'User activated');
      loadAdmin();
    } catch (e) { toast(e.message, 'err'); }
  }

  /* ---------- events ---------- */
  document.querySelectorAll('#nav-bar button[data-sec]').forEach(function (btn) {
    btn.addEventListener('click', function () { showSection(btn.getAttribute('data-sec')); });
  });
  $('btn-more-nav').addEventListener('click', function () {
    var menu = $('user-more-menu');
    var open = menu.classList.toggle('open');
    $('btn-more-nav').setAttribute('aria-expanded', open ? 'true' : 'false');
  });
  document.querySelectorAll('[data-more-sec]').forEach(function (btn) {
    btn.addEventListener('click', function () { showSection(btn.getAttribute('data-more-sec')); });
  });
  document.querySelectorAll('[data-open-sec]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var target = btn.getAttribute('data-open-sec');
      if (target) showSection(target);
    });
  });

  $('acct-select').addEventListener('change', function () {
    S.selected = $('acct-select').value;
    store('exb_active_account', S.selected || null);
    renderNavAccountHint();
    if($('portal-context-meta'))$('portal-context-meta').textContent='Selected account · '+S.selected;
    refreshAccountData();
    if (S.section === 'charts') loadChartSymbols().then(loadChart);
    if (S.section === 'backtest') loadBacktestSymbols();
  });

  $('btn-signout').addEventListener('click', async function () {
    try { await call('/api/users/logout', 'POST', {}); } catch (e) {}
    location.replace('/login');
  });

  bindPremiumTables();
  $('btn-refresh-all').addEventListener('click', function () { refreshAccountData(); loadAccounts(); });
  $('btn-refresh-pos').addEventListener('click', function () { refreshAccountData(); });
  $('btn-refresh-hist').addEventListener('click', function () { refreshAccountData(); });
  $('btn-refresh-perf').addEventListener('click', function () { refreshAccountData(); });
  $('btn-refresh-log').addEventListener('click', function () { refreshAccountData(); });

  $('btn-engine-start').addEventListener('click', function () { engineAction(null, 'start'); });
  $('btn-engine-stop').addEventListener('click', function () { engineAction(null, 'stop'); });
  $('btn-emergency').addEventListener('click', emergencyStop);
  $('btn-close-all').addEventListener('click', closeAllPositions);
  $('btn-close-all-ov').addEventListener('click', closeAllPositions);

  document.querySelectorAll("[data-profile-mode]").forEach(function (btn) {
    btn.addEventListener("click", function () { showStrategyProfile(btn.getAttribute("data-profile-mode")); });
  });
  if ($("sp-swing-add")) $("sp-swing-add").addEventListener("click", addSwingWatchlistSymbol);
  if ($("sp-swing-symbol")) $("sp-swing-symbol").addEventListener("keydown", function (e) {
    if (e.key === "Enter") { e.preventDefault(); addSwingWatchlistSymbol(); }
  });
  $("form-strategy-profile").addEventListener("submit", function (e) { e.preventDefault(); saveStrategyProfile(); });

  document.querySelectorAll('[data-set-mode]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      showStrategyProfile(btn.getAttribute('data-set-mode'));
      showSection('strategies');
    });
  });
  document.querySelectorAll('[data-strategy-action]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      strategyEngineAction(btn.getAttribute('data-strategy'), btn.getAttribute('data-strategy-action'));
    });
  });
  if ($('btn-home-scan')) $('btn-home-scan').addEventListener('click', renderUserScanner);
  if ($('btn-refresh-learning')) $('btn-refresh-learning').addEventListener('click', async function () {
    var label=selectedLabel(); if(!label){toast('Select an account first','warn');return;}
    try { var learn=await call('/api/accounts/'+encodeURIComponent(label)+'/learning'); applyLearning(learn); renderLearningCentre(learn); toast('Strategy learning refreshed'); }
    catch(e){toast(e.message,'err');}
  });
  document.querySelectorAll('[data-sm-stage]').forEach(function (btn) {
    btn.addEventListener('click', function () { setScalpMoneyStage(btn.getAttribute('data-sm-stage')); });
  });

  $('form-risk').addEventListener('submit', function (e) { e.preventDefault(); saveSettings(); });
  $('form-settings').addEventListener('submit', function (e) { e.preventDefault(); saveSettings(); });
  $('btn-live-auth').addEventListener('click', function () { liveAuth(true); });
  $('btn-live-disable').addEventListener('click', function () { liveAuth(false); });

  $('tg-registration').addEventListener('click', function () {
    var open = !($('tg-registration').textContent === 'Open');
    setControl('registrations_open', open);
  });
  $('tg-real').addEventListener('click', async function () {
    var turningOn = $('tg-real').textContent === 'Blocked';
    if (!turningOn) {
      var r = await dialog({ title: 'Block REAL trading?', body: 'No user will be able to place REAL orders until you allow it again.', confirmText: 'Block REAL', danger: true });
      if (!r) return;
    }
    setControl('real_trading_enabled', turningOn);
  });
  $('btn-halt').addEventListener('click', async function () {
    var r = await dialog({ title: 'Halt ALL trading?', body: 'Every engine on the platform stops now and none can start until you resume.', checkbox: 'Also close every open position on every account', confirmText: 'Halt all trading', danger: true });
    if (!r) return;
    try {
      var j = await call('/api/admin/trading-halt', 'POST', { close_positions: r.checked });
      toast('Platform halted. Engines stopped: ' + (j.engines_stopped != null ? j.engines_stopped : 'ok'));
      loadAdmin(); loadAccounts();
    } catch (e) { toast(e.message, 'err'); }
  });
  $('btn-resume').addEventListener('click', async function () {
    try {
      await call('/api/admin/trading-resume', 'POST', {});
      toast('Trading resumed. Users must start their engines again.');
      loadAdmin(); loadAccounts();
    } catch (e) { toast(e.message, 'err'); }
  });

  $('form-connect').addEventListener('submit', async function (e) {
    e.preventDefault();
    var btn = $('btn-connect');
    btn.disabled = true; btn.textContent = 'Verifying with Exness…';
    try {
      var j = await call('/api/accounts/connect', 'POST', {
        account_label: $('c-label').value.trim(),
        account_mode: $('c-mode').value,
        api_key: $('c-api').value,
        private_key: $('c-private').value,
        account_id: $('c-account').value.trim(),
        gateway_host: $('c-gateway').value.trim()
      });
      $('c-api').value = ''; $('c-private').value = '';
      toast('Account saved and verified as ' + ((j.account && j.account.account_mode) || '').toUpperCase());
      S.selected = (j.account && j.account.account_label) || $('c-label').value.trim();
      store('exb_active_account', S.selected);
      $('connect').open = false;
      await loadAccounts();
      showSection('overview');
    } catch (err) { toast(err.message, 'err'); }
    finally { btn.disabled = false; btn.textContent = 'Verify & save account'; }
  });

  var deferred = null;
  window.addEventListener('beforeinstallprompt', function (e) { e.preventDefault(); deferred = e; });
  $('btn-install').addEventListener('click', async function () {
    if (deferred) { deferred.prompt(); await deferred.userChoice; deferred = null; }
    else toast('In Chrome open the ⋮ menu and choose Install app or Add to Home screen.');
  });

  if ('serviceWorker' in navigator) window.addEventListener('load', function () {
    navigator.serviceWorker.register('/sw.js').catch(function () {});
  });

  // Restore section
  showSection(['overview','accounts','strategies','positions','history','performance','scanner','charts','backtest','news','risk','settings','activity'].indexOf(S.section) >= 0 ? S.section : 'overview');


  async function runScanner() {
    var label = selectedLabel();
    if (!label) { toast('Select an account first', 'warn'); return; }
    var btn = $('btn-scan'); if (btn) { btn.disabled = true; btn.textContent = 'Scanning…'; }
    try {
      var j = await call('/api/accounts/' + encodeURIComponent(label) + '/scanner');
      var list = $('scan-list');
      var empty = $('scan-empty');
      if (!list) return;
      list.innerHTML = '';
      var ranking = j.ranking || [];
      if (!ranking.length) {
        if (empty) { empty.classList.remove('hidden'); empty.textContent = j.message || j.error || 'No results.'; }
      } else {
        if (empty) empty.classList.add('hidden');
        var mx = 0;
        ranking.forEach(function (r) { var n = Number(r.net); if (isFinite(n) && n > mx) mx = n; });
        list.innerHTML = ranking.map(function (r, i) {
          var net = Number(r.net); if (!isFinite(net)) net = 0;
          var asset = marketAssetLabel(r.symbol);
          var width = mx > 0 ? Math.max(0, Math.min(100, (net / mx) * 100)) : 0;
          return '<div class="scan-row' + (i === 0 ? ' locked' : '') + '">' +
            '<div class="rank">' + (i === 0 ? '★' : (i + 1)) + '</div>' +
            '<div class="sym-wrap"><div class="sym-line">' + marketSymbolIcon(r.symbol) + '<div class="sym">' + escapeHtml(r.symbol || '—') + '</div></div>' +
            '<span class="market-tag tag-' + asset.toLowerCase() + '">' + asset + '</span></div>' +
            '<div class="bar"><div class="bar-fill" style="width:' + width.toFixed(1) + '%"></div></div>' +
            '<div class="score">' + net.toFixed(2) + '</div>' +
            '</div>';
        }).join('');
      }
      var meta = $('scan-meta');
      if (meta) meta.textContent = 'Eligible: ' + (j.eligible_instruments != null ? j.eligible_instruments : '—') +
        ' · Batch: ' + (j.scanned_batch != null ? j.scanned_batch : '—');
    } catch (e) { toast(e.message, 'err'); }
    finally { if (btn) { btn.disabled = false; btn.textContent = 'Run scan'; } }
  }

  function escapeHtml(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  function marketSymbolIcon(symbol) {
    var s = String(symbol || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
    var flags = { USD:'🇺🇸', EUR:'🇪🇺', GBP:'🇬🇧', JPY:'🇯🇵', CHF:'🇨🇭', CAD:'🇨🇦', AUD:'🇦🇺', NZD:'🇳🇿', CNY:'🇨🇳', HKD:'🇭🇰', SGD:'🇸🇬', SEK:'🇸🇪', NOK:'🇳🇴', MXN:'🇲🇽', ZAR:'🇿🇦', TRY:'🇹🇷', PLN:'🇵🇱', DKK:'🇩🇰' };
    if (s.length >= 6 && flags[s.slice(0, 3)] && flags[s.slice(3, 6)]) return '<span class="pair-flags"><span>' + flags[s.slice(0, 3)] + '</span><span>' + flags[s.slice(3, 6)] + '</span></span>';
    if (/^(XAU|GOLD)/.test(s)) return '<span class="asset-icon gold">Au</span>';
    if (/^(XAG|SILVER)/.test(s)) return '<span class="asset-icon silver">Ag</span>';
    if (/^(XPT|PLATINUM)/.test(s)) return '<span class="asset-icon platinum">Pt</span>';
    if (/^(XPD|PALLADIUM)/.test(s)) return '<span class="asset-icon palladium">Pd</span>';
    var coins = { BTC:'₿', ETH:'◆', XRP:'✕', LTC:'Ł', BCH:'Ƀ', ADA:'₳', SOL:'◎', DOGE:'Ð', DOT:'●', AVAX:'▲', LINK:'⬡', BNB:'◆' };
    for (var code in coins) { if (coins.hasOwnProperty(code) && s.indexOf(code) === 0) return '<span class="asset-icon crypto">' + coins[code] + '</span>'; }
    if (/(USOIL|UKOIL|XTI|XBR|WTI|BRENT|NGAS|NATGAS)/.test(s)) return '<span class="asset-icon energy">⚡</span>';
    if (/(US30|US500|NAS100|USTEC|UK100|GER40|DE40|JP225|AUS200|FRA40|EU50)/.test(s)) return '<span class="asset-icon index">▥</span>';
    return '<span class="asset-icon other">◆</span>';
  }

  function marketAssetLabel(symbol) {
    var s = String(symbol || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
    if (/^(XAU|XAG|XPT|XPD)/.test(s) || /(GOLD|SILVER|PLATINUM|PALLADIUM)/.test(s)) return 'METAL';
    if (/(BTC|ETH|XRP|LTC|BCH|ADA|SOL|DOGE|DOT|AVAX|LINK|BNB)/.test(s)) return 'CRYPTO';
    if (/(USOIL|UKOIL|XTI|XBR|WTI|BRENT|NGAS|NATGAS)/.test(s)) return 'ENERGY';
    if (/(US30|US500|NAS100|USTEC|UK100|GER40|DE40|JP225|AUS200|FRA40|EU50)/.test(s)) return 'INDEX';
    if (/^[A-Z]{6}$/.test(s)) return 'FOREX';
    return 'MARKET';
  }

  function noData(message) {
    var empty = $('chart-empty');
    if (empty) {
      empty.classList.remove('hidden');
      if (message) empty.textContent = message;
    }
  }

  function drawPriceChart(candles) {
    var cv = $('price-chart');
    var empty = $('chart-empty');
    if (!cv || !candles || !candles.length) { if (empty) empty.classList.remove('hidden'); return; }
    if (empty) empty.classList.add('hidden');
    var dpr = window.devicePixelRatio || 1;
    var rc = cv.getBoundingClientRect();
    if (!rc.width) return;
    cv.width = rc.width * dpr; cv.height = rc.height * dpr;
    var ctx = cv.getContext('2d'); ctx.scale(dpr, dpr);
    var W = rc.width, H = rc.height, pad = { t: 12, r: 60, b: 20, l: 8 };
    var cw = W - pad.l - pad.r, ch = H - pad.t - pad.b;
    var mn = Math.min.apply(null, candles.map(function (c) { return Number(c.low != null ? c.low : c.l); }));
    var mx = Math.max.apply(null, candles.map(function (c) { return Number(c.high != null ? c.high : c.h); }));
    var rng = mx - mn || 0.0001;
    var yMin = mn - rng * 0.05, yMax = mx + rng * 0.05, yR = yMax - yMin;
    var yF = function (p) { return pad.t + ch - ((p - yMin) / yR) * ch; };
    var st = cw / candles.length;
    var xF = function (i) { return pad.l + st * i + st / 2; };
    var bw = Math.max(1.5, st * 0.62);
    ctx.font = '10px ui-monospace,monospace'; ctx.textAlign = 'left'; ctx.textBaseline = 'middle';
    for (var i = 0; i <= 5; i++) {
      var y = pad.t + (i / 5) * ch, p = yMax - (i / 5) * yR;
      ctx.strokeStyle = '#1b2832'; ctx.beginPath(); ctx.moveTo(pad.l, y); ctx.lineTo(W - pad.r, y); ctx.stroke();
      ctx.fillStyle = '#8ba0ad'; ctx.fillText(p.toFixed(p > 100 ? 2 : 5), W - pad.r + 6, y);
    }
    candles.forEach(function (c, idx) {
      var o = Number(c.open != null ? c.open : c.o), h = Number(c.high != null ? c.high : c.h);
      var l = Number(c.low != null ? c.low : c.l), cl = Number(c.close != null ? c.close : c.c);
      var col = cl >= o ? '#19e68c' : '#ff6b6b', x = xF(idx);
      var tp = yF(Math.max(o, cl)), bt = yF(Math.min(o, cl));
      ctx.strokeStyle = col; ctx.lineWidth = 1;
      ctx.beginPath(); ctx.moveTo(x, yF(h)); ctx.lineTo(x, yF(l)); ctx.stroke();
      ctx.fillStyle = col; ctx.fillRect(x - bw / 2, tp, bw, Math.max(1, bt - tp));
    });
    var last = candles[candles.length - 1];
    var lc = Number(last.close != null ? last.close : last.c);
    var lo = Number(last.open != null ? last.open : last.o);
    var ly = yF(lc);
    ctx.setLineDash([3, 3]); ctx.strokeStyle = lc >= lo ? '#19e68c' : '#ff6b6b'; ctx.lineWidth = 1;
    ctx.beginPath(); ctx.moveTo(pad.l, ly); ctx.lineTo(W - pad.r, ly); ctx.stroke(); ctx.setLineDash([]);
    var lbl = $('chart-price-label');
    if (lbl) lbl.textContent = 'LAST ' + lc.toFixed(lc > 100 ? 2 : 5);
  }

  async function loadChartSymbols() {
    var label=selectedLabel(),sel=$('ch-sym');
    if(!sel)return;
    if(!label){sel.innerHTML='<option value="">Select an account first</option>';return;}
    var previous=sel.getAttribute('data-selected-symbol')||sel.value||'EURUSD';
    sel.disabled=true;
    try{
      var data=await call('/api/accounts/'+encodeURIComponent(label)+'/instruments');
      if(selectedLabel()!==label)return;
      var symbols=Array.isArray(data.symbols)?data.symbols:[];
      if(!symbols.length)return;
      if(symbols.indexOf(previous)<0)previous=symbols.indexOf('EURUSD')>=0?'EURUSD':symbols[0];
      sel.innerHTML='';
      symbols.forEach(function(symbol){sel.appendChild(h('option',{value:symbol,text:symbol}));});
      sel.value=previous;sel.setAttribute('data-selected-symbol',sel.value);
    }catch(e){/* Keep the default/current symbol available while broker discovery retries. */}
    finally{sel.disabled=false;}
  }

  async function loadChart() {
    var label=selectedLabel();
    if(!label){toast('Select an account first','warn');return;}
    var sym=$('ch-sym').value||'EURUSD',tf=$('ch-tf').value||'H1';
    var requestId=++S.chartRequest;
    $('chart-price-label').textContent=sym+' · '+tf+' · '+(S.chartInFlight?'refreshing':'loading');
    S.chartInFlight=true;
    try{
      var j=await call('/api/accounts/'+encodeURIComponent(label)+'/candles/'+encodeURIComponent(sym)+'?timeframe='+encodeURIComponent(tf)+'&count=200');
      if(requestId!==S.chartRequest||selectedLabel()!==label)return;
      if(j.error){$('chart-price-label').textContent=sym+' · '+tf+' · data unavailable';return;}
      drawPriceChart(j.candles||[]);
      $('chart-price-label').textContent=sym+' · '+tf+(j.cached?' · cached':' · updated');
    }catch(e){
      if(requestId===S.chartRequest)$('chart-price-label').textContent=sym+' · '+tf+' · refresh failed; previous chart retained';
    }finally{if(requestId===S.chartRequest)S.chartInFlight=false;}
  }

  async function loadBacktestSymbols() {
    var label = selectedLabel(), sel = $('bt-sym');
    if (!sel) return;
    if (!label) { sel.innerHTML = '<option value="">Select an account first</option>'; return; }
    sel.disabled = true;
    sel.innerHTML = '<option value="">Loading available symbols…</option>';
    try {
      var data = await call('/api/accounts/' + encodeURIComponent(label) + '/instruments');
      var symbols = Array.isArray(data.symbols) ? data.symbols : [];
      var previous = sel.getAttribute('data-selected-symbol') || sel.value || 'EURUSD';
      sel.innerHTML = '';
      if (!symbols.length) {
        sel.appendChild(h('option', { value: '', text: data.error ? 'Could not load symbols' : 'No symbols available' }));
        if (data.error) toast('Could not load backtest symbols: ' + data.error, 'err');
        return;
      }
      symbols.forEach(function (symbol) { sel.appendChild(h('option', { value: symbol, text: symbol })); });
      sel.value = symbols.indexOf(previous) >= 0 ? previous : (symbols.indexOf('EURUSD') >= 0 ? 'EURUSD' : symbols[0]);
      sel.setAttribute('data-selected-symbol', sel.value);
    } catch (e) {
      sel.innerHTML = '<option value="">Could not load symbols</option>';
      toast('Could not load backtest symbols: ' + e.message, 'err');
    } finally { sel.disabled = false; }
  }

  async function runBacktest(e) {
    if (e) e.preventDefault();
    var label = selectedLabel();
    if (!label) { toast('Select an account first', 'warn'); return; }
    var btn = $('btn-backtest'); if (btn) { btn.disabled = true; btn.textContent = 'Running…'; }
    try {
      var commission = Number($('bt-commission').value);
      var slip = Number($('bt-slippage').value);
      if (!isFinite(commission) || commission < 0 || commission > 0.01 || !isFinite(slip) || slip < 0 || slip > 0.01) {
        toast('Commission and slippage must be 0–0.01.', 'err'); return;
      }
      var j = await call('/api/accounts/' + encodeURIComponent(label) + '/backtest', 'POST', {
        symbol: $('bt-sym').value,
        strategy: $('bt-strategy').value || 'scalp',
        commission: commission,
        slippage_fraction: slip,
        compare_strategies: !!($('bt-compare') && $('bt-compare').checked)
      });
      var st = j.out_of_sample_stats || j.stats || {};
      $('bt-trades').textContent = st.trades != null ? String(st.trades) : '—';
      $('bt-winrate').textContent = st.win_rate_pct != null ? (st.win_rate_pct + '%') : '—';
      var ret = $('bt-return');
      ret.textContent = st.return_pct != null ? String(st.return_pct) : '—';
      ret.className = 'v ' + pnlClass(st.return_pct);
      $('bt-pf').textContent = st.profit_factor != null ? String(st.profit_factor) : '—';
      var note = 'OOS bars · ' + (j.symbol || '') + ' ' + (j.timeframe || '') + ' · hypothetical results only';
      var wf = j.walk_forward && j.walk_forward.folds;
      if (wf && wf.length) note += ' · Walk-forward: ' + wf.map(function (f) { return fmt(f.stats.expectancy_r, 2) + 'R'; }).join(' / ');
      $('bt-note').textContent = note;
      var cmpBox = $('bt-compare-box');
      if (cmpBox) {
        var cmp = (j.strategy_comparison || []).filter(function (x) { return x.available; });
        if (cmp.length) {
          cmpBox.classList.remove('hidden');
          cmpBox.innerHTML = '<h4>Strategy comparison (out-of-sample)</h4>' + cmp.map(function (c) {
            var cs = c.out_of_sample_stats || {};
            var color = cs.expectancy_r >= 0 ? 'var(--green)' : 'var(--red)';
            return '<div class="cmp-row"><span class="cmp-sym">' + escapeHtml(String(c.strategy).toUpperCase()) + ' · ' + escapeHtml(c.timeframe || '') + '</span>' +
              '<span class="cmp-score" style="color:' + color + '">' + fmt(cs.expectancy_r, 2) + 'R · ' + (cs.trades != null ? cs.trades : 0) + ' trades</span></div>';
          }).join('');
        } else {
          cmpBox.classList.add('hidden');
        }
      }
      toast('Backtest complete');
    } catch (err) { toast(err.message, 'err'); }
    finally { if (btn) { btn.disabled = false; btn.textContent = 'Run backtest'; } }
  }

  async function loadNews() {
    var label = selectedLabel();
    if (!label) { toast('Select an account first', 'warn'); return; }
    try {
      var j = await call('/api/accounts/' + encodeURIComponent(label) + '/news-calendar');
      var tb = $('news-table') && $('news-table').querySelector('tbody');
      var empty = $('news-empty');
      if (!tb) return;
      tb.innerHTML = '';
      var events = j.events || [];
      if (!events.length) {
        if (empty) { empty.classList.remove('hidden'); empty.textContent = 'No events available.'; }
      } else {
        if (empty) empty.classList.add('hidden');
        events.forEach(function (ev) {
          tb.appendChild(h('tr', null,
            h('td', { text: String(ev.time || '—').slice(0, 19) }),
            h('td', { text: ev.currency || '—' }),
            h('td', { text: String(ev.impact || '—') }),
            h('td', { text: ev.title || '—' })
          ));
        });
      }
    } catch (e) { toast(e.message, 'err'); }
  }

  $('btn-scan') && $('btn-scan').addEventListener('click', runScanner);
  $('ch-sym') && $('ch-sym').addEventListener('change', function () {
    $('ch-sym').setAttribute('data-selected-symbol', $('ch-sym').value);
    loadChart();
  });
  $('ch-tf') && $('ch-tf').addEventListener('change', loadChart);
  $('bt-sym') && $('bt-sym').addEventListener('change', function () {
    $('bt-sym').setAttribute('data-selected-symbol', $('bt-sym').value);
  });
  $('form-backtest') && $('form-backtest').addEventListener('submit', runBacktest);
  $('btn-news') && $('btn-news').addEventListener('click', loadNews);


  loadMe().then(function (ok) {
    if (ok) {
      loadAccounts();
      S.polling = setInterval(function () {
        if (document.visibilityState !== 'visible' || !selectedLabel()) return;
        refreshAccountData();
        if (S.section === 'charts' && !S.chartInFlight) loadChart();
      }, 15000);
    }
  });
})();
"""

_AUTH_TEMPLATE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>__TITLE__ · ExnessBot</title>
<meta name="theme-color" content="#06080a"><meta name="color-scheme" content="dark">
<link rel="icon" href="/app-icon.svg" type="image/svg+xml">
<style>/*CSS*/</style></head>
<body data-view="__VIEW__">
<div class="bg" aria-hidden="true"><span class="orb o1"></span><span class="orb o2"></span><span class="grid"></span></div>
<div class="shell">
<aside class="brand-panel">
  <a class="logo" href="/login" aria-label="ExnessBot home"><svg viewBox="0 0 48 48" aria-hidden="true"><defs><linearGradient id="lg1" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#2cf29a"/><stop offset="1" stop-color="#0f9d5f"/></linearGradient></defs><rect width="48" height="48" rx="12" fill="#0b1115" stroke="#223540"/><path d="M12 34 21 12h6l9 22h-6l-1.6-4.2H19.6L18 34z" fill="url(#lg1)"/></svg><span>Exness<b>Bot</b></span></a>
  <div>
    <h2>Automated trading, <em>built around your risk.</em></h2>
    <p class="lead">Connect your own Exness account, choose a strategy, and let the engine trade inside hard safety limits.</p>
    <ul class="points">
      <li><span class="pi"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6z"/><path d="m9 12 2 2 4-4"/></svg></span><div><strong>Private by design</strong><span>Your credentials are encrypted and your account is isolated from every other user.</span></div></li>
      <li><span class="pi"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 19V5M4 19h16M8 15l3-4 3 3 5-7"/></svg></span><div><strong>Hard risk limits</strong><span>Max 2% per trade, 5 open positions, 5% combined risk and a 5% daily loss stop.</span></div></li>
      <li><span class="pi"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="15" r="4"/><path d="m11 12 9-9M16 7l3 3"/></svg></span><div><strong>DEMO and REAL, verified</strong><span>The broker confirms the account type before any order is placed.</span></div></li>
    </ul>
  </div>
  <p class="fine">Trading leveraged products carries a high risk of loss. ExnessBot is software, not financial advice, and is not affiliated with Exness.</p>
</aside>
<main class="auth-panel">
  <a class="logo brand-compact" href="/login" aria-label="ExnessBot home"><svg viewBox="0 0 48 48" aria-hidden="true"><defs><linearGradient id="lg2" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#2cf29a"/><stop offset="1" stop-color="#0f9d5f"/></linearGradient></defs><rect width="48" height="48" rx="12" fill="#0b1115" stroke="#223540"/><path d="M12 34 21 12h6l9 22h-6l-1.6-4.2H19.6L18 34z" fill="url(#lg2)"/></svg><span>Exness<b>Bot</b></span></a>
  <div class="card">

  <section class="view" data-view="login">
    <h1>Welcome back</h1><p class="sub">Sign in to manage your trading accounts.</p>
    <div class="alert" id="alert-login" role="alert" aria-live="polite"></div>
    <form id="form-login" novalidate autocomplete="on">
      <div class="field"><label for="login-email">Email</label><div class="input"><svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 6h16v12H4z"/><path d="m4 7 8 6 8-6"/></svg><input id="login-email" name="email" type="email" inputmode="email" autocomplete="username" autocapitalize="none" spellcheck="false" placeholder="you@example.com" required maxlength="254"></div><p class="ferr" id="ferr-login-email"></p></div>
      <div class="field"><label for="login-password">Password</label><div class="input"><svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg><input id="login-password" name="password" type="password" autocomplete="current-password" placeholder="Your password" required maxlength="256"><button class="eye" type="button" data-eye="login-password" aria-label="Show password" aria-pressed="false"></button></div><p class="ferr" id="ferr-login-password"></p></div>
      <div class="row"><label class="check" for="login-remember"><input id="login-remember" type="checkbox"><span>Remember me</span></label><a href="/forgot-password" id="link-forgot">Forgot password?</a></div>
      <button class="btn" id="btn-login" type="submit">Sign In</button>
    </form>
    <p class="below">Don't have an account? <a href="/register" id="link-to-register">Create Account</a></p>
  </section>

  <section class="view" data-view="register">
    <h1>Create Account</h1><p class="sub">Start trading with your own Exness account in minutes.</p>
    <div class="alert" id="alert-register" role="alert" aria-live="polite"></div>
    <form id="form-register" novalidate autocomplete="on">
      <div class="field"><label for="reg-name">Full name</label><div class="input"><svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/></svg><input id="reg-name" name="name" type="text" autocomplete="name" placeholder="Your full name" required maxlength="80"></div><p class="ferr" id="ferr-reg-name"></p></div>
      <div class="field"><label for="reg-email">Email</label><div class="input"><svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 6h16v12H4z"/><path d="m4 7 8 6 8-6"/></svg><input id="reg-email" name="email" type="email" inputmode="email" autocomplete="email" autocapitalize="none" spellcheck="false" placeholder="you@example.com" required maxlength="254"></div><p class="ferr" id="ferr-reg-email"></p></div>
      <div class="field"><label for="reg-password">Password</label><div class="input"><svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg><input id="reg-password" name="new-password" type="password" autocomplete="new-password" placeholder="At least 12 characters" required maxlength="256"><button class="eye" type="button" data-eye="reg-password" aria-label="Show password" aria-pressed="false"></button></div>
        <div class="meter" id="reg-meter" data-score="0" aria-hidden="true"><i></i><i></i><i></i><i></i></div><div class="hint"><span id="reg-strength">Use 12+ characters. A phrase works well.</span></div><p class="ferr" id="ferr-reg-password"></p></div>
      <div class="field"><label for="reg-confirm">Confirm password</label><div class="input"><svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg><input id="reg-confirm" name="confirm-password" type="password" autocomplete="new-password" placeholder="Repeat your password" required maxlength="256"><button class="eye" type="button" data-eye="reg-confirm" aria-label="Show password" aria-pressed="false"></button></div><p class="ferr" id="ferr-reg-confirm"></p></div>
      <div class="field"><label class="check" for="reg-terms"><input id="reg-terms" type="checkbox"><span>I agree to the <a href="/terms" target="_blank" rel="noopener">Terms &amp; Risk Disclosure</a> and understand that trading can result in loss.</span></label><p class="ferr" id="ferr-reg-terms"></p></div>
      <button class="btn" id="btn-register" type="submit">Create Account</button>
    </form>
    <p class="below">Already have an account? <a href="/login" id="link-to-login">Sign In</a></p>
  </section>

  <section class="view" data-view="verify">
    <div id="verify-main">
      <div class="state mail"><div class="big"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 6h16v12H4z"/><path d="m4 7 8 6 8-6"/></svg></div>
      <h1>Verify your email</h1>
      <p class="sub" id="verify-lead">We sent a 6-digit code and a confirmation link to</p>
      <p><span class="email-chip" id="verify-email-chip"></span></p></div>
      <div class="alert" id="alert-verify" role="alert" aria-live="polite"></div>
      <form id="form-verify-email" class="hidden" novalidate>
        <div class="field"><label for="verify-email-input">Email address</label><div class="input"><svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 6h16v12H4z"/><path d="m4 7 8 6 8-6"/></svg><input id="verify-email-input" type="email" inputmode="email" autocomplete="email" autocapitalize="none" spellcheck="false" placeholder="you@example.com" maxlength="254"></div><p class="ferr" id="ferr-verify-email-input"></p></div>
        <button class="btn ghost" type="submit">Continue</button>
      </form>
      <form id="form-verify" novalidate>
        <div class="field"><label for="verify-code">Verification code</label><div class="input code"><input id="verify-code" name="code" type="text" inputmode="numeric" pattern="[0-9]*" autocomplete="one-time-code" maxlength="6" placeholder="••••••" aria-describedby="ferr-verify-code"></div><p class="ferr" id="ferr-verify-code"></p></div>
        <button class="btn" id="btn-verify" type="submit">Verify Email</button>
      </form>
      <div class="stack">
        <button class="btn ghost" id="btn-resend" type="button">Resend verification email</button>
        <p class="below" style="margin:6px 0 0">Wrong address? <a href="/register" id="link-change-email">Use a different email</a></p>
        <p class="below" style="margin:0"><a href="/login" id="link-verify-login">Return to login</a></p>
      </div>
    </div>
    <div id="verify-success" class="state hidden"><div class="big"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m5 12 5 5 9-10"/></svg></div><h1>Email verified</h1><p class="sub">Your account is ready. Taking you to sign in…</p><a class="btn" id="link-verified-login" href="/login?verified=1" style="text-decoration:none">Continue to Sign In</a></div>
  </section>

  <section class="view" data-view="forgot">
    <div id="forgot-main">
      <h1>Forgot password?</h1><p class="sub">Enter your email and we'll send you a code to reset your password.</p>
      <div class="alert" id="alert-forgot" role="alert" aria-live="polite"></div>
      <form id="form-forgot" novalidate>
        <div class="field"><label for="forgot-email">Email</label><div class="input"><svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 6h16v12H4z"/><path d="m4 7 8 6 8-6"/></svg><input id="forgot-email" name="email" type="email" inputmode="email" autocomplete="email" autocapitalize="none" spellcheck="false" placeholder="you@example.com" required maxlength="254"></div><p class="ferr" id="ferr-forgot-email"></p></div>
        <button class="btn" id="btn-forgot" type="submit">Send Reset Code</button>
      </form>
      <p class="below"><a href="/login" id="link-forgot-login">Return to login</a></p>
    </div>
    <div id="forgot-sent" class="state mail hidden"><div class="big"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 6h16v12H4z"/><path d="m4 7 8 6 8-6"/></svg></div><h1>Check your email</h1><p class="sub">If an account exists for <span class="email-chip" id="forgot-chip"></span>, a reset code is on its way. It expires in 30 minutes.</p>
      <div class="stack"><a class="btn" id="link-to-reset" href="/reset-password" style="text-decoration:none">Enter reset code</a><button class="btn ghost" id="btn-forgot-again" type="button">Send another code</button><a href="/login" id="link-sent-login">Return to login</a></div></div>
  </section>

  <section class="view" data-view="reset">
    <div id="reset-main">
      <h1>Reset password</h1><p class="sub">Choose a new password for your account.</p>
      <div class="alert" id="alert-reset" role="alert" aria-live="polite"></div>
      <form id="form-reset" novalidate autocomplete="on">
        <div class="field" id="reset-email-field"><label for="reset-email">Email</label><div class="input"><svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 6h16v12H4z"/><path d="m4 7 8 6 8-6"/></svg><input id="reset-email" name="email" type="email" inputmode="email" autocomplete="username" autocapitalize="none" spellcheck="false" placeholder="you@example.com" required maxlength="254"></div><p class="ferr" id="ferr-reset-email"></p></div>
        <div class="field" id="reset-code-field"><label for="reset-code">Reset code</label><div class="input code"><input id="reset-code" name="code" type="text" inputmode="numeric" pattern="[0-9]*" autocomplete="one-time-code" maxlength="6" placeholder="••••••"></div><p class="ferr" id="ferr-reset-code"></p></div>
        <div class="field"><label for="reset-password">New password</label><div class="input"><svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg><input id="reset-password" name="new-password" type="password" autocomplete="new-password" placeholder="At least 12 characters" required maxlength="256"><button class="eye" type="button" data-eye="reset-password" aria-label="Show password" aria-pressed="false"></button></div>
          <div class="meter" id="reset-meter" data-score="0" aria-hidden="true"><i></i><i></i><i></i><i></i></div><div class="hint"><span id="reset-strength">Use 12+ characters. A phrase works well.</span></div><p class="ferr" id="ferr-reset-password"></p></div>
        <div class="field"><label for="reset-confirm">Confirm new password</label><div class="input"><svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg><input id="reset-confirm" name="confirm-password" type="password" autocomplete="new-password" placeholder="Repeat your new password" required maxlength="256"><button class="eye" type="button" data-eye="reset-confirm" aria-label="Show password" aria-pressed="false"></button></div><p class="ferr" id="ferr-reset-confirm"></p></div>
        <button class="btn" id="btn-reset" type="submit">Reset Password</button>
      </form>
      <p class="below"><a href="/forgot-password" id="link-need-code">Need a new code?</a> · <a href="/login" id="link-reset-login">Return to login</a></p>
    </div>
    <div id="reset-success" class="state hidden"><div class="big"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m5 12 5 5 9-10"/></svg></div><h1>Password updated</h1><p class="sub">All other sessions were signed out. Sign in with your new password.</p><a class="btn" id="link-reset-done" href="/login?reset=1" style="text-decoration:none">Sign In</a></div>
  </section>

  </div>
  <p class="legal">By using ExnessBot you accept the <a href="/terms">Terms &amp; Risk Disclosure</a>. Forex and CFD trading carries substantial risk.</p>
</main>
</div>
<script>/*PURE*/</script>
<script>/*MAIN*/</script>
</body></html>
"""
_PORTAL_TEMPLATE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>Trading · ExnessBot</title>
<meta name="theme-color" content="#06080a"><meta name="color-scheme" content="dark">
<link rel="manifest" href="/manifest.webmanifest"><link rel="icon" href="/app-icon.svg" type="image/svg+xml">
<style>/*CSS*/</style></head>
<body>
<div class="bg" aria-hidden="true"><span class="orb o1"></span><span class="orb o2"></span><span class="grid"></span></div>
<header class="top"><div class="top-in">
  <a class="logo" href="/app" aria-label="ExnessBot trading"><svg viewBox="0 0 48 48" aria-hidden="true"><defs><linearGradient id="lgp" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#2cf29a"/><stop offset="1" stop-color="#0f9d5f"/></linearGradient></defs><rect width="48" height="48" rx="12" fill="#0b1115" stroke="#223540"/><path d="M12 34 21 12h6l9 22h-6l-1.6-4.2H19.6L18 34z" fill="url(#lgp)"/></svg><span>Exness<b>Bot</b></span></a>
  <label class="lbl" for="acct-select" style="margin:0;font-size:12px;color:var(--muted)" id="acct-select-label">Account</label>
  <select class="sel" id="acct-select" aria-label="Choose which Exness account to view and control"></select>
  <span class="sp"></span>
  <span class="chip" id="who" title=""></span>
  <a class="btn ghost sm hidden" id="link-owner" href="/">Owner dashboard</a>
  <button class="btn ghost sm" id="btn-install" type="button">Install</button>
  <button class="btn ghost sm" id="btn-signout" type="button">Sign out</button>
</div></header>
<nav class="user-bottom-nav" id="nav-bar" aria-label="Dashboard navigation">
  <button type="button" data-sec="overview" class="active"><span class="nav-icon">⌂</span><span>Home</span></button>
  <button type="button" data-sec="charts"><span class="nav-icon">⌁</span><span>Charts</span></button>
  <button type="button" data-sec="positions"><span class="nav-icon">▤</span><span>Positions</span></button>
  <button type="button" data-sec="performance"><span class="nav-icon">▥</span><span>Performance</span></button>
  <button type="button" data-sec="settings"><span class="nav-icon">⚙</span><span>Settings</span></button>
  <button type="button" id="btn-more-nav" aria-expanded="false"><span class="nav-icon">•••</span><span>More</span></button>
</nav>
<div class="user-more-menu" id="user-more-menu" aria-label="More dashboard pages">
  <button type="button" data-more-sec="accounts">Accounts</button>
  <button type="button" data-more-sec="strategies">Strategies</button>
  <button type="button" data-more-sec="history">Trade history</button>
  <button type="button" data-more-sec="scanner">Market scanner</button>
  <button type="button" data-more-sec="backtest">Backtesting</button>
  <button type="button" data-more-sec="news">News &amp; calendar</button>
  <button type="button" data-more-sec="risk">Risk management</button>
  <button type="button" data-more-sec="activity">Activity log</button>
  <button type="button" data-more-sec="learning">Strategy Learning</button>
</div>
<main class="page">
  <div class="banner" id="banner" role="status"></div>
  <div class="portal-context"><div><span class="portal-eyebrow">TRADING WORKSPACE</span><div class="portal-context-title" id="portal-page-title">Home</div></div><div class="portal-context-meta" id="portal-context-meta">Select an account to begin</div></div>

  <!-- OVERVIEW -->
  <section class="sec active" id="sec-overview">
    <div class="panel">
      <div class="acct-head">
        <div><h2>Account overview</h2><p class="muted" id="ov-subtitle">Select an account to load live data.</p></div>
        <div class="row">
          <span class="badge b-stop" id="ov-mode">—</span>
          <span class="badge b-stop" id="ov-engine">—</span>
          <button class="btn sm ghost" id="btn-refresh-all" type="button">Refresh</button>
        </div>
      </div>
      <div class="grid4" id="ov-stats">
        <div class="stat"><div class="k" id="st-balance-label">Balance</div><div class="v" id="st-balance">—</div></div>
        <div class="stat"><div class="k" id="st-equity-label">Equity</div><div class="v" id="st-equity">—</div></div>
        <div class="stat"><div class="k" id="st-floating-label">Floating P&amp;L</div><div class="v" id="st-floating">—</div></div>
        <div class="stat"><div class="k">Open positions</div><div class="v" id="st-poscount">—</div></div>
      </div>
    </div>
    <div class="panel home-strategy-panel">
      <div class="acct-head"><div><h3>Strategy control centre</h3><p class="muted">Start, pause or end each strategy independently on the selected account.</p></div><span class="badge b-demo">INDEPENDENT ENGINES</span></div>
      <div class="home-strategy-grid">
        <div class="strategy-card"><div class="name">Scalp</div><div class="desc">Short-horizon entries and ATR-based risk controls.</div><div class="row"><button class="btn sm" data-set-mode="scalp" data-open-sec="strategies" type="button">Settings</button><button class="btn sm" data-strategy-action="start" data-strategy="scalp" type="button">Start</button><button class="btn sm ghost" data-strategy-action="stop" data-strategy="scalp" type="button">Pause</button><button class="btn sm danger" data-strategy-action="end" data-strategy="scalp" type="button">End</button></div><span class="badge b-stop" data-strategy-status="scalp">Stopped</span></div>
        <div class="strategy-card"><div class="name">Day Trading</div><div class="desc">Intraday entries with session-aware filters.</div><div class="row"><button class="btn sm" data-set-mode="day" data-open-sec="strategies" type="button">Settings</button><button class="btn sm" data-strategy-action="start" data-strategy="day" type="button">Start</button><button class="btn sm ghost" data-strategy-action="stop" data-strategy="day" type="button">Pause</button><button class="btn sm danger" data-strategy-action="end" data-strategy="day" type="button">End</button></div><span class="badge b-stop" data-strategy-status="day">Stopped</span></div>
        <div class="strategy-card"><div class="name">Swing Trading</div><div class="desc">Higher-timeframe trend and structure analysis.</div><div class="row"><button class="btn sm" data-set-mode="swing" data-open-sec="strategies" type="button">Settings</button><button class="btn sm" data-strategy-action="start" data-strategy="swing" type="button">Start</button><button class="btn sm ghost" data-strategy-action="stop" data-strategy="swing" type="button">Pause</button><button class="btn sm danger" data-strategy-action="end" data-strategy="swing" type="button">End</button></div><span class="badge b-stop" data-strategy-status="swing">Stopped</span></div>
        <div class="strategy-card"><div class="name">Scalp Money</div><div class="desc">Independent fast-scalping engine with its own learning and basket logic.</div><div class="row"><button class="btn sm" data-set-mode="scalp_money" data-open-sec="strategies" type="button">Settings</button><button class="btn sm" data-strategy-action="start" data-strategy="scalp_money" type="button">Start</button><button class="btn sm ghost" data-strategy-action="stop" data-strategy="scalp_money" type="button">Pause</button><button class="btn sm danger" data-strategy-action="end" data-strategy="scalp_money" type="button">End</button></div><span class="badge b-stop" data-strategy-status="scalp_money">Stopped</span></div>
      </div>
      <p class="muted" style="margin:10px 0 0">Pause stops new entries but keeps the account supervisor running to reconcile and manage open positions. End stops that strategy; if it was the last active strategy, the supervisor may stop too. Neither action force-closes positions.</p>
    </div>
    <div class="panel home-scanner-panel">
      <div class="acct-head"><div><h3>Market Scanner</h3><p class="muted">Top-ranked instruments from this account's broker connection.</p></div><div class="row"><button class="btn sm ghost" id="btn-home-scan" type="button">Refresh scan</button><button class="btn sm" type="button" data-open-sec="scanner">Full scanner</button></div></div>
      <div id="home-scan-list"><div class="empty">Select an account to load scanner results.</div></div>
      <p class="muted" id="home-scan-meta" style="margin:8px 0 0"></p>
    </div>
    <details class="panel premium-disclosure">
      <summary><span>Workspace shortcuts</span><span class="muted">Open tools and settings</span></summary>
      <div class="dbody">
        <div class="row" style="flex-wrap:wrap">
          <button class="btn sm" type="button" data-open-sec="strategies">Strategy engines</button>
          <button class="btn sm" type="button" data-open-sec="charts">Charts</button>
          <button class="btn sm" type="button" data-open-sec="backtest">Backtesting</button>
          <button class="btn sm" type="button" data-open-sec="risk">Risk settings</button>
          <button class="btn sm" type="button" data-open-sec="settings">Account settings</button>
          <button class="btn sm" type="button" data-open-sec="performance">Performance</button>
        </div>
      </div>
    </details>
    <div class="grid2">
      <div class="panel">
        <h3>Quick actions</h3>
        <p class="muted" style="margin:0 0 12px">Controls apply only to the selected account.</p>
        <div class="row">
          <button class="btn sm" id="btn-engine-start" type="button">Start engine</button>
          <button class="btn sm ghost" id="btn-engine-stop" type="button">Stop engine</button>
          <button class="btn sm danger" id="btn-emergency" type="button">Emergency stop</button>
        </div>
      </div>
      <div class="panel">
        <h3>Strategy status</h3>
        <div id="ov-strategy" class="muted">No account selected.</div>
      </div>
    </div>
    <div class="panel">
      <div class="acct-head"><h3>Open positions</h3><button class="btn sm ghost" id="btn-close-all-ov" type="button">Close all</button></div>
      <div class="scroll"><table class="data" id="ov-positions"><thead><tr><th>Symbol</th><th>Side</th><th>Lots</th><th>Entry</th><th>P&amp;L</th><th></th></tr></thead><tbody></tbody></table></div>
      <div class="empty hidden" id="ov-positions-empty">No open positions.</div>
    </div>
  </section>

  <!-- ACCOUNTS -->
  <section class="sec" id="sec-accounts">
    <section class="panel hidden" id="admin">
      <div class="acct-head"><h2>Owner controls</h2><span class="badge b-live">OWNER ONLY</span></div>
      <p class="muted">Platform-wide controls. Ordinary users authorize their own accounts; you never need to approve them.</p>
      <div class="grid3" id="admin-stats" style="margin:12px 0"></div>
      <div class="toggle"><div><strong>Open registrations</strong><div class="muted">Allow new people to create accounts.</div></div><button class="btn sm ghost" id="tg-registration" type="button" style="min-width:96px"></button></div>
      <div class="toggle"><div><strong>REAL-money trading</strong><div class="muted">Master switch. Turning it off blocks REAL orders for every user.</div></div><button class="btn sm ghost" id="tg-real" type="button" style="min-width:96px"></button></div>
      <div class="row" style="margin-top:12px">
        <button class="btn sm danger" id="btn-halt" type="button">Halt all trading</button>
        <button class="btn sm ghost" id="btn-resume" type="button">Resume trading</button>
      </div>
      <details style="margin-top:14px"><summary>Registered users</summary><div class="dbody scroll"><table class="data" id="admin-users"><thead><tr><th>Email</th><th>Status</th><th>Accounts</th><th></th></tr></thead><tbody></tbody></table></div></details>
    </section>
    <section class="panel">
      <details id="connect"><summary>Connect an Exness account</summary><div class="dbody">
        <p class="muted">Your keys are encrypted before they are stored and are only ever used for your own account. The broker confirms whether the account is DEMO or REAL; you cannot mislabel it.</p>
        <form id="form-connect" novalidate class="fgrid" autocomplete="off">
          <div class="f"><label for="c-label">Account name</label><input id="c-label" maxlength="48" placeholder="e.g. Main demo" autocomplete="off"></div>
          <div class="f"><label for="c-mode">Account type</label><select id="c-mode"><option value="demo">DEMO account</option><option value="live">REAL account</option></select></div>
          <div class="f"><label for="c-api">API key</label><input id="c-api" type="password" autocomplete="off" placeholder="API key"></div>
          <div class="f"><label for="c-private">Private key</label><input id="c-private" type="password" autocomplete="off" placeholder="Private key (hex)"></div>
          <div class="f"><label for="c-account">Account ID</label><input id="c-account" inputmode="numeric" autocomplete="off" placeholder="Digits only"></div>
          <div class="f"><label for="c-gateway">HTTPS gateway host</label><input id="c-gateway" autocomplete="off" placeholder="https://…exness.com"></div>
          <div class="f" style="align-self:end"><button class="btn" id="btn-connect" type="submit">Verify &amp; save account</button></div>
        </form>
      </div></details>
    </section>
    <div id="accounts"></div>
  </section>

  <!-- STRATEGIES -->
  <section class="sec" id="sec-strategies">
    <div class="panel">
      <div class="acct-head"><h2>Strategy centre</h2><p class="muted" id="st-acct-label">Select an account first.</p></div>
      <div class="grid2" id="strategy-cards">
        <div class="strategy-card" data-mode="scalp"><div class="name">Scalp</div><div class="desc">Short-horizon entries with tight risk. Uses scalp signal quality and ATR-based stops.</div><div class="row"><button class="btn sm" data-set-mode="scalp" type="button">Settings</button><button class="btn sm" data-strategy-action="start" data-strategy="scalp" type="button">Start</button><button class="btn sm ghost" data-strategy-action="stop" data-strategy="scalp" type="button">Pause</button><button class="btn sm danger" data-strategy-action="end" data-strategy="scalp" type="button">End</button><span class="muted" data-strategy-status="scalp">Stopped</span></div></div>
        <div class="strategy-card" data-mode="day"><div class="name">Day Trading</div><div class="desc">Intraday holds with session-aware filters and wider cooldowns.</div><div class="row"><button class="btn sm" data-set-mode="day" type="button">Settings</button><button class="btn sm" data-strategy-action="start" data-strategy="day" type="button">Start</button><button class="btn sm ghost" data-strategy-action="stop" data-strategy="day" type="button">Pause</button><button class="btn sm danger" data-strategy-action="end" data-strategy="day" type="button">End</button><span class="muted" data-strategy-status="day">Stopped</span></div></div>
        <div class="strategy-card" data-mode="swing"><div class="name">Swing Trading</div><div class="desc">Multi-bar trend following with ADX and higher timeframe context.</div><div class="row"><button class="btn sm" data-set-mode="swing" type="button">Settings</button><button class="btn sm" data-strategy-action="start" data-strategy="swing" type="button">Start</button><button class="btn sm ghost" data-strategy-action="stop" data-strategy="swing" type="button">Pause</button><button class="btn sm danger" data-strategy-action="end" data-strategy="swing" type="button">End</button><span class="muted" data-strategy-status="swing">Stopped</span></div></div>
        <div class="strategy-card" data-mode="scalp_money"><div class="name">Scalp Money</div><div class="desc">Independent multi-stage strategy (A / B / C) with its own learning and basket logic.</div><div class="row"><button class="btn sm" data-set-mode="scalp_money" type="button">Settings</button><button class="btn sm" data-strategy-action="start" data-strategy="scalp_money" type="button">Start</button><button class="btn sm ghost" data-strategy-action="stop" data-strategy="scalp_money" type="button">Pause</button><button class="btn sm danger" data-strategy-action="end" data-strategy="scalp_money" type="button">End</button><span class="muted" data-strategy-status="scalp_money">Stopped</span></div></div>
        <div class="strategy-card" data-mode="cash"><div class="name">CASH</div><div class="desc">Independent multi-market strength and adaptive-grid basket strategy with separate risk and learning.</div><div class="row"><button class="btn sm" data-set-mode="cash" type="button">Settings</button><button class="btn sm" data-strategy-action="start" data-strategy="cash" type="button">Start</button><button class="btn sm ghost" data-strategy-action="stop" data-strategy="cash" type="button">Pause</button><button class="btn sm danger" data-strategy-action="end" data-strategy="cash" type="button">End</button><span class="muted" data-strategy-status="cash">Stopped</span></div></div>
      </div>
      <div class="panel" style="margin-top:14px">
        <div class="acct-head"><div><h3>Individual strategy settings</h3><p class="muted">Each strategy saves its own configuration to this account.</p></div><span class="badge b-demo">ACCOUNT-SCOPED</span></div>
        <div class="row" id="strategy-profile-tabs" style="margin:10px 0;flex-wrap:wrap">
          <button class="btn sm" type="button" data-profile-mode="scalp">Scalp</button>
          <button class="btn sm ghost" type="button" data-profile-mode="day">Day</button>
          <button class="btn sm ghost" type="button" data-profile-mode="swing">Swing</button>
          <button class="btn sm ghost" type="button" data-profile-mode="scalp_money">Scalp Money</button>
          <button class="btn sm ghost" type="button" data-profile-mode="cash">CASH</button>
        </div>
        <form id="form-strategy-profile" class="fgrid" novalidate>
          <div class="f"><label for="sp-risk">Risk per trade (%)</label><input id="sp-risk" type="number" min="0.1" max="10" step="0.1" value="1"></div>
          <div class="f"><label for="sp-positions">Maximum open positions</label><input id="sp-positions" type="number" min="1" max="10" step="1" value="2"></div>
          <div class="f"><label for="sp-cooldown">Symbol cooldown (seconds)</label><input id="sp-cooldown" type="number" min="0" max="7200" step="30" value="180"></div>
          <div class="f" id="sp-swing-watchlist-field" style="grid-column:1/-1;display:none">
            <label for="sp-swing-symbol">Swing watchlist · symbols Swing is allowed to trade</label>
            <div class="row" style="gap:8px;align-items:center">
              <input id="sp-swing-symbol" type="text" maxlength="20" placeholder="e.g. EURUSD or XAUUSD" autocomplete="off" style="flex:1;min-width:140px">
              <button class="btn sm" id="sp-swing-add" type="button">Add symbol</button>
            </div>
            <div id="sp-swing-watchlist" class="row" style="gap:7px;flex-wrap:wrap;margin-top:9px"></div>
            <p class="muted">Swing will only scan and open new trades on symbols listed here. Add at least one symbol to enable Swing entries.</p>
          </div>
            <div class="f"><label for="sp-daily-loss">Daily loss limit (0.1–20%)</label><input id="sp-daily-loss" type="number" min="0.1" max="20" step="0.1" value="5"></div>
          <div class="f"><label for="sp-stop">Stop loss (ATR)</label><input id="sp-stop" type="number" min="0.5" max="8" step="0.1" value="2"></div>
          <div class="f"><label for="sp-target">Take profit (ATR)</label><input id="sp-target" type="number" min="0.5" max="12" step="0.1" value="3"></div>
          <div class="f"><label for="sp-spread">Maximum spread (% ATR)</label><input id="sp-spread" type="number" min="1" max="100" step="1" value="20"></div>
          <div class="f"><label for="sp-volatility">Volatility ceiling (% ATR)</label><input id="sp-volatility" type="number" min="110" max="1000" step="10" value="250"></div>
          <div class="f"><label for="sp-slippage">Maximum slippage (% ATR)</label><input id="sp-slippage" type="number" min="1" max="50" step="1" value="10"></div>
          <div class="f"><label class="toggle"><span>Adaptive learning</span><input id="sp-adaptive" type="checkbox" checked></label></div>
          <div class="f"><label class="toggle"><span>Learning direction override</span><input id="sp-direction" type="checkbox" checked></label></div>
          <div class="f"><label class="toggle"><span>Structure confirmation</span><input id="sp-structure" type="checkbox"></label></div>
          <div id="sp-cash-settings" class="fgrid" style="grid-column:1/-1;display:none">
            <div class="f"><label for="sp-cash-basket-risk">Maximum basket risk (% equity)</label><input id="sp-cash-basket-risk" type="number" min="0.1" max="10" step="0.1" value="3"></div>
            <div class="f"><label for="sp-cash-basket-loss">Maximum basket loss (% equity)</label><input id="sp-cash-basket-loss" type="number" min="0.1" max="10" step="0.1" value="2"></div>
            <div class="f"><label for="sp-cash-tp">Basket take-profit (R)</label><input id="sp-cash-tp" type="number" min="0.5" max="5" step="0.1" value="1.5"></div>
            <div class="f"><label for="sp-cash-grid">Grid sensitivity (ATR multiplier)</label><input id="sp-cash-grid" type="number" min="0.5" max="3" step="0.1" value="1.2"></div>
            <div class="f"><label for="sp-cash-quality">Minimum entry quality</label><input id="sp-cash-quality" type="number" min="40" max="95" step="1" value="55"></div>
            <div class="f"><label for="sp-cash-hold">Maximum basket holding (minutes)</label><input id="sp-cash-hold" type="number" min="15" max="1440" step="15" value="240"></div>
            <div class="f"><label for="sp-cash-strength">Minimum currency-strength gap (%)</label><input id="sp-cash-strength" type="number" min="0" max="2" step="0.01" value="0.02"></div>
            <div class="f"><label for="sp-cash-categories">Instrument categories (comma-separated)</label><input id="sp-cash-categories" type="text" value="forex,metals,indices,energies,crypto,other"></div>
            <div class="f"><label class="toggle"><span>Automatic basket management</span><input id="sp-cash-auto" type="checkbox" checked></label></div>
            <p class="muted" style="grid-column:1/-1">Grid additions require adverse ATR spacing and a fresh directional confirmation. CASH uses currency strength for FX and trend/structure analysis for other broker-supported instruments. The maximum basket-loss guard remains active even if automatic profit/time exits are disabled.</p>
          </div>
          <div class="f" style="align-self:end"><button class="btn" type="submit">Save this strategy's settings</button></div>
        </form>
        <p class="muted" id="sp-help" style="margin-top:10px">Risk controls remain subject to the server's hard safety limits.</p>
      </div>
    </div>
    <div class="panel" id="cash-strategy-panel" style="margin-top:14px">
      <div class="acct-head"><div><h3>CASH baskets &amp; scanner</h3><p class="muted">Live diagnostics and basket controls for CASH only.</p></div><span class="badge b-demo" id="cash-learning-status">LEARNING · COLLECTING</span></div>
      <div class="grid4" id="cash-stats"><div class="stat"><div class="k">Open positions</div><div class="v" id="cash-open-count">0</div></div><div class="stat"><div class="k">Active baskets</div><div class="v" id="cash-basket-count">0</div></div><div class="stat"><div class="k">Floating P/L</div><div class="v" id="cash-floating">0</div></div><div class="stat"><div class="k">Realized P/L</div><div class="v" id="cash-realized">0</div></div><div class="stat"><div class="k">Win rate</div><div class="v" id="cash-win-rate">—</div></div><div class="stat"><div class="k">Profit factor</div><div class="v" id="cash-pf">—</div></div><div class="stat"><div class="k">Maximum drawdown</div><div class="v" id="cash-max-dd">—</div></div></div>
      <p class="muted" id="cash-scanner-status" style="margin-top:10px">Select an account to load CASH scanner status.</p>
      <p class="muted" id="cash-strength-status">Currency strength will appear when CASH scans FX markets.</p>
      <div id="cash-basket-list" class="stack-list"><div class="empty">No active CASH baskets.</div></div>
      <h4 style="margin:14px 0 6px">Recent CASH trades</h4><div id="cash-trade-history" class="stack-list"><div class="empty">No CASH trades recorded.</div></div>
      <p class="muted" id="cash-diagnostics" style="margin-top:10px">CASH diagnostics unavailable.</p>
    </div>
    <div class="panel" id="scalp-money-panel">
      <h3>Scalp Money stage</h3>
      <p class="muted">Stages A, B and C change scanning and entry behaviour. This does not alter the underlying execution safeguards.</p>
      <div class="row" style="margin-top:10px">
        <button class="btn sm ghost" data-sm-stage="A" type="button">Stage A</button>
        <button class="btn sm ghost" data-sm-stage="B" type="button">Stage B</button>
        <button class="btn sm ghost" data-sm-stage="C" type="button">Stage C</button>
      </div>
      <div id="sm-learning" class="muted" style="margin-top:12px">Learning status loads with the selected account.</div>
    </div>
  </section>

  <!-- POSITIONS -->
  <section class="sec" id="sec-positions">
    <div class="panel">
      <div class="acct-head">
        <div><h2>Open positions</h2><p class="muted">Positions for the selected account only.</p></div>
        <div class="row">
          <button class="btn sm ghost" id="btn-refresh-pos" type="button">Refresh</button>
          <button class="btn sm danger" id="btn-close-all" type="button">Close all</button>
        </div>
      </div>
      <div class="table-tools"><input id="pos-search" class="table-search" type="search" placeholder="Search symbol or side…" aria-label="Search open positions"><span class="muted" id="pos-count-label">All open positions</span></div>
      <div class="scroll"><table class="data sortable" id="pos-table"><thead><tr><th>Symbol</th><th>Side</th><th>Lots</th><th>Entry</th><th>Current</th><th>P&amp;L</th><th></th></tr></thead><tbody></tbody></table></div>
      <div class="empty hidden" id="pos-empty">No open positions on this account.</div>
    </div>
  </section>

  <!-- HISTORY -->
  <section class="sec" id="sec-history">
    <div class="panel">
      <div class="acct-head"><h2>Trade history</h2><button class="btn sm ghost" id="btn-refresh-hist" type="button">Refresh</button></div>
      <div class="table-tools"><input id="hist-search" class="table-search" type="search" placeholder="Search symbol, side or strategy…" aria-label="Search trade history"><span class="muted" id="hist-count-label">Recent closed trades</span></div>
      <div class="scroll"><table class="data sortable" id="hist-table"><thead><tr><th>Time</th><th>Symbol</th><th>Side</th><th>Lots</th><th>P&amp;L</th><th>Strategy</th></tr></thead><tbody></tbody></table></div>
      <div class="empty hidden" id="hist-empty">No closed trades recorded for this account yet.</div>
    </div>
  </section>

  <!-- PERFORMANCE -->
  <section class="sec" id="sec-performance">
    <div class="panel">
      <div class="acct-head"><h2>Performance</h2><button class="btn sm ghost" id="btn-refresh-perf" type="button">Refresh</button></div>
      <div class="grid4" id="perf-stats">
        <div class="stat"><div class="k">Realized P&amp;L</div><div class="v" id="pf-realized">—</div></div>
        <div class="stat"><div class="k">Win rate</div><div class="v" id="pf-winrate">—</div></div>
        <div class="stat"><div class="k">Trades</div><div class="v" id="pf-trades">—</div></div>
        <div class="stat"><div class="k">Profit factor</div><div class="v" id="pf-factor">—</div></div>
      </div>
      <p class="muted" id="perf-note" style="margin-top:12px">Statistics use only verified account data. Unavailable metrics stay blank.</p>
    </div>
    <div class="panel">
      <h3>Equity</h3>
      <div class="chart-box" id="equity-chart-wrap"><canvas id="equity-chart" width="800" height="200"></canvas></div>
      <div class="empty hidden" id="equity-empty">No equity history for this account yet.</div>
    </div>
    <div class="panel">
      <div class="acct-head"><div><h3>Performance by strategy</h3><p class="muted">Verified closed-trade evidence, separated by engine.</p></div><button class="btn sm ghost" type="button" data-open-sec="learning">View learning</button></div>
      <div class="scroll"><table class="data sortable" id="strategy-performance-table"><thead><tr><th>Strategy</th><th>Verified closes</th><th>Win rate</th><th>Expectancy</th><th>Profit factor</th><th>Evidence</th></tr></thead><tbody><tr><td colspan="6">Select an account to load strategy performance.</td></tr></tbody></table></div>
    </div>
  </section>

  <!-- RISK -->
  <section class="sec" id="sec-risk">
    <div class="panel">
      <div class="acct-head"><h2>Risk management</h2><p class="muted">Each strategy has its own daily-loss limit, adjustable from 0.1% to 20%. Risk per trade is capped at 10%, and each strategy can hold 1–10 positions. There is no combined open-risk ceiling.</p></div>
      <div class="grid3" id="risk-stats">
        <div class="stat"><div class="k">Risk per trade</div><div class="v" id="rk-per">—</div></div>
        <div class="stat"><div class="k">Per-strategy position cap</div><div class="v">1–10</div></div>
      </div>
      <h3 style="margin-top:16px">Max positions per strategy</h3>
      <p class="muted">Each strategy can hold up to this many open positions independently (1–10).</p>
      <form id="form-risk" class="fgrid" style="margin-top:12px" novalidate>
        <div class="f"><label for="r-risk">Risk per trade (0.1–10%)</label><input id="r-risk" type="number" step="0.001" min="0.001" max="0.10" placeholder="0.01"></div>
        <div class="f"><label for="r-max-scalp">Scalp max positions</label><input id="r-max-scalp" type="number" step="1" min="1" max="10" value="2"></div>
        <div class="f"><label for="r-max-day">Day max positions</label><input id="r-max-day" type="number" step="1" min="1" max="10" value="2"></div>
        <div class="f"><label for="r-max-swing">Swing max positions</label><input id="r-max-swing" type="number" step="1" min="1" max="10" value="2"></div>
        <div class="f"><label for="r-max-sm">Scalp Money max positions</label><input id="r-max-sm" type="number" step="1" min="1" max="10" value="2"></div>
        <div class="f" style="align-self:end"><button class="btn" id="btn-save-risk" type="submit">Save risk settings</button></div>
      </form>
    </div>
  </section>

  <!-- SETTINGS -->
  <section class="sec" id="sec-settings">
    <div class="panel">
      <h2>Trading settings</h2>
      <p class="muted">Settings are stored per account and applied only to the selected account.</p>
      <form id="form-settings" class="fgrid" style="margin-top:12px" novalidate>
        <div class="f"><label for="s-mode">Active strategy</label>
          <select id="s-mode"><option value="scalp">Scalp</option><option value="day">Day</option><option value="swing">Swing</option><option value="scalp_money">Scalp Money</option></select>
        </div>
        <div class="f"><label for="s-sm-stage">Scalp Money stage</label>
          <select id="s-sm-stage"><option value="A">A</option><option value="B">B</option><option value="C">C</option></select>
        </div>
        <div class="f"><label for="s-cooldown">Symbol cooldown (seconds)</label><input id="s-cooldown" type="number" min="30" max="7200" step="30"></div>
        <div class="f"><label for="s-spread">Max spread ATR %</label><input id="s-spread" type="number" min="1" max="100" step="1"></div>
        <div class="f" style="align-self:end"><button class="btn" id="btn-save-settings" type="submit">Save settings</button></div>
      </form>
    </div>
    <div class="panel">
      <h3>Live trading authorization</h3>
      <p class="muted">REAL accounts require explicit authorization before the engine can place live orders. DEMO accounts do not need this step.</p>
      <div class="row" style="margin-top:10px">
        <button class="btn sm" id="btn-live-auth" type="button">Authorize REAL trading</button>
        <button class="btn sm ghost" id="btn-live-disable" type="button">Disable REAL trading</button>
      </div>
      <div id="live-status" class="muted" style="margin-top:10px">—</div>
    </div>
  </section>

  <!-- SCANNER -->
  <section class="sec" id="sec-scanner">
    <div class="panel">
      <div class="acct-head">
        <div><h2>Market scanner</h2><p class="muted">Ranks instruments via the selected account&apos;s Exness connection.</p></div>
        <button class="btn sm" id="btn-scan" type="button">Run scan</button>
      </div>
      <div id="scan-list"></div>
      <div class="empty" id="scan-empty">Select an account and run a scan.</div>
      <p class="muted" id="scan-meta" style="margin-top:10px"></p>
    </div>
  </section>

  <!-- STRATEGY LEARNING -->
  <section class="sec" id="sec-learning">
    <div class="panel">
      <div class="acct-head"><div><h2>Strategy Learning</h2><p class="muted">Evidence gathered independently by each strategy on the selected account.</p></div><button class="btn sm ghost" id="btn-refresh-learning" type="button">Refresh learning</button></div>
      <p class="muted">Learning is based on recorded, verified closed-trade outcomes. It does not increase risk, bypass safety limits or guarantee future performance.</p>
      <div id="learning-overview" class="learning-grid"><div class="empty">Select an account to load learning evidence.</div></div>
      <div class="panel" style="margin-top:14px"><h3>Recent learning decisions</h3><div id="learning-decisions" class="log-list"><div class="empty">No learning decisions loaded.</div></div></div>
    </div>
  </section>

  <!-- CHARTS -->
  <section class="sec" id="sec-charts">
    <div class="panel">
      <div class="acct-head"><h2>Price chart</h2><p class="muted">Closed candles from the selected account.</p></div>
      <div class="chart-head"><span id="chart-price-label">—</span></div>
      <div class="chart-box"><canvas id="price-chart" width="800" height="240"></canvas></div>
      <div class="empty hidden" id="chart-empty">No candles loaded.</div>
      <div class="fgrid" style="margin-top:14px">
        <div class="f"><label for="ch-sym">Select symbol</label><select id="ch-sym" aria-label="Select a trading symbol"><option value="">Select an account first</option></select></div>
        <div class="f"><label for="ch-tf">Timeframe</label>
          <select id="ch-tf"><option>M5</option><option>M15</option><option>M30</option><option selected>H1</option><option>H4</option><option>D1</option></select>
        </div>
      </div>
    </div>
  </section>

  <!-- BACKTEST -->
  <section class="sec" id="sec-backtest">
    <div class="panel">
      <div class="acct-head"><div><h2>Backtesting</h2><p class="muted">Historical replay using the selected account&apos;s broker data.</p></div><button class="btn sm ghost" type="button" data-open-sec="settings">Backtest &amp; strategy settings</button></div>
      <form id="form-backtest" class="fgrid" novalidate>
        <div class="f"><label for="bt-sym">Select symbol</label><select id="bt-sym" aria-label="Select a trading symbol for backtesting"><option value="">Select an account first</option></select></div>
        <div class="f"><label for="bt-strategy">Strategy</label>
          <select id="bt-strategy"><option value="scalp">Scalp (M5)</option><option value="scalp_money">Scalp Money (M5)</option><option value="day">Day (H1)</option><option value="swing">Swing (H4)</option></select>
        </div>
        <div class="f"><label for="bt-commission">Commission fraction</label><input id="bt-commission" type="number" min="0" max="0.01" step="0.00001" value="0.0002"></div>
        <div class="f"><label for="bt-slippage">Slippage fraction</label><input id="bt-slippage" type="number" min="0" max="0.01" step="0.00001" value="0"></div>
        <div class="f" style="align-self:end;display:flex;gap:12px;align-items:center;flex-wrap:wrap">
          <label style="margin:0;display:flex;gap:8px;align-items:center;font-size:13px;color:var(--muted);font-weight:600"><input type="checkbox" id="bt-compare" checked style="accent-color:var(--green);width:16px;height:16px"> Compare all strategies</label>
          <button class="btn" id="btn-backtest" type="submit">Run backtest</button>
        </div>
      </form>
      <div class="grid4" style="margin-top:14px" id="bt-stats">
        <div class="stat"><div class="k">Trades</div><div class="v" id="bt-trades">—</div></div>
        <div class="stat"><div class="k">Win rate</div><div class="v" id="bt-winrate">—</div></div>
        <div class="stat"><div class="k">Return %</div><div class="v" id="bt-return">—</div></div>
        <div class="stat"><div class="k">Profit factor</div><div class="v" id="bt-pf">—</div></div>
      </div>
      <div class="bt-compare hidden" id="bt-compare-box"></div>
      <p class="muted" id="bt-note" style="margin-top:10px">Results are hypothetical and do not guarantee future performance.</p>
    </div>
  </section>

  <!-- NEWS -->
  <section class="sec" id="sec-news">
    <div class="panel">
      <div class="acct-head">
        <div><h2>News &amp; economic calendar</h2><p class="muted">Upcoming events (shared calendar source).</p></div>
        <button class="btn sm ghost" id="btn-news" type="button">Refresh</button>
      </div>
      <div class="scroll"><table class="data" id="news-table"><thead><tr><th>Time</th><th>Currency</th><th>Impact</th><th>Event</th></tr></thead><tbody></tbody></table></div>
      <div class="empty" id="news-empty">Select an account and refresh.</div>
    </div>
  </section>

  <!-- ACTIVITY -->
  <section class="sec" id="sec-activity">
    <div class="panel">
      <div class="acct-head"><h2>Activity log</h2><button class="btn sm ghost" id="btn-refresh-log" type="button">Refresh</button></div>
      <div class="table-tools"><input id="activity-search" class="table-search" type="search" placeholder="Search account activity…" aria-label="Search activity log"></div>
      <div class="log-list" id="activity-log"><div class="empty">Select an account to load activity.</div></div>
    </div>
  </section>
</main>
<div class="foot"><a class="copyright-link" id="copyright-link" href="__COPYRIGHT_URL__" target="_blank" rel="noopener noreferrer">© 2026 ExnessBot | Created by Conrad</a></div>
<div class="toasts" id="toasts" aria-live="polite"></div>
<div class="modal" id="modal" role="dialog" aria-modal="true" aria-labelledby="modal-title"><div class="box"><h3 id="modal-title"></h3><p id="modal-body"></p><div id="modal-extra"></div><div class="acts"><button class="btn ghost" id="modal-cancel" type="button">Cancel</button><button class="btn" id="modal-ok" type="button">Confirm</button></div></div></div>
<script>/*PURE*/</script>
<script>/*MAIN*/</script>
</body></html>
"""

_TERMS_TEMPLATE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Terms &amp; Risk Disclosure · ExnessBot</title><meta name="color-scheme" content="dark"><link rel="icon" href="/app-icon.svg" type="image/svg+xml">
<style>/*CSS*/ .doc{position:relative;z-index:1;max-width:760px;margin:0 auto;padding:clamp(18px,4vw,48px)} .doc h1{margin-bottom:4px} .doc h2{font-size:18px;margin:26px 0 6px} .doc p,.doc li{color:#b8c8d1;font-size:15px} .doc .back{display:inline-block;margin-bottom:18px}</style></head><body>
<div class="bg" aria-hidden="true"><span class="orb o1"></span><span class="orb o2"></span><span class="grid"></span></div>
<main class="doc"><a class="back" href="/login">&larr; Back to sign in</a>
<h1>Terms &amp; Risk Disclosure</h1><p class="muted" style="color:var(--muted)">Plain-language summary. Last updated 2026.</p>
<h2>1. What ExnessBot is</h2><p>ExnessBot is software that connects to <em>your own</em> Exness account using API keys you provide and can place trades automatically according to settings you choose. It is not a broker, a financial adviser, or an investment service, and it is not affiliated with or endorsed by Exness.</p>
<h2>2. Risk of loss</h2><p>Forex and CFD trading is leveraged and carries a substantial risk of losing some or all of your capital, including money you cannot afford to lose. Signals, automation, statistics, backtests and adaptive learning do not guarantee future results. Past performance does not predict future performance. Software can fail, brokers can reject or delay orders, and markets can gap through stop-losses.</p>
<h2>3. Built-in limits are not a guarantee</h2><p>ExnessBot enforces a maximum configured risk of 10% per trade, up to 10 open positions per strategy, and an independently configured daily-loss stop of up to 20% per strategy on both DEMO and REAL accounts. There is no combined open-risk ceiling. These settings do not prevent losses from exceeding planned amounts, and slippage or gaps can make actual losses larger than planned.</p>
<h2>4. DEMO and REAL accounts</h2><p>Start with a DEMO account. REAL trading is enabled only when you authorize it for a specific account. You are solely responsible for that decision and for every order placed from your account. You can disable REAL trading at any time and use the emergency stop.</p>
<h2>5. Your data and keys</h2><p>Your broker credentials are encrypted before storage and are used only for your own account. Other users cannot see them. The platform owner can manage user access (suspend or activate accounts) but does not need, and does not get, access to your keys or trading data through the app.</p>
<h2>6. Your account</h2><p>You are responsible for keeping your password confidential and for activity under your account. Use a strong, unique password.</p>
<h2>7. No warranty</h2><p>The software is provided "as is", without warranty of any kind. To the extent permitted by law, the author is not liable for trading losses or other damages arising from its use.</p>
<p style="margin-top:28px"><a class="btn" href="/register" style="text-decoration:none;max-width:260px">Create Account</a></p>
</main></body></html>
"""

_AUTH_TITLES = {"login": "Sign in", "register": "Create account", "verify": "Verify email", "forgot": "Forgot password", "reset": "Reset password"}
def _build_page(template, **parts):
    out = template
    for key, value in parts.items():
        out = out.replace(key, value)
    return out
_AUTH_PAGES = {view: _build_page(_AUTH_TEMPLATE.replace("__VIEW__", view).replace("__TITLE__", title),
                                 **{"/*CSS*/": _UI_CSS, "/*PURE*/": _PURE_JS, "/*MAIN*/": _AUTH_JS}) for view, title in _AUTH_TITLES.items()}
_PORTAL_PAGE = _build_page(_PORTAL_TEMPLATE, **{"/*CSS*/": _UI_CSS + _PORTAL_CSS, "/*PURE*/": _PURE_JS, "/*MAIN*/": _PORTAL_JS}).replace("__COPYRIGHT_URL__", COPYRIGHT_URL)
_TERMS_PAGE = _build_page(_TERMS_TEMPLATE, **{"/*CSS*/": _UI_CSS})
_PAGE_HEADERS = {
    "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "same-origin",
    "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                               "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
}
_SAFE_NEXT = ("/", "/app", "/multi-user")

def _safe_next(value):
    return value if value in _SAFE_NEXT else None

def _query(request, name):
    params = getattr(request, "query_params", None)
    return params.get(name) if params is not None else None

def _auth_page(request, view, redirect_if_signed_in):
    user, _ = _resolve_session(request)
    if user and redirect_if_signed_in:
        return RedirectResponse(_safe_next(_query(request, "next")) or _home_for(user), status_code=302)
    return HTMLResponse(_AUTH_PAGES[view], headers=_PAGE_HEADERS)

@app.get("/login", response_class=HTMLResponse)
async def page_login(request: Request): return _auth_page(request, "login", True)

@app.get("/register", response_class=HTMLResponse)
async def page_register(request: Request): return _auth_page(request, "register", True)

@app.get("/verify", response_class=HTMLResponse)
async def page_verify(request: Request): return _auth_page(request, "verify", False)

@app.get("/forgot-password", response_class=HTMLResponse)
async def page_forgot(request: Request): return _auth_page(request, "forgot", False)

@app.get("/reset-password", response_class=HTMLResponse)
async def page_reset(request: Request): return _auth_page(request, "reset", False)

@app.get("/terms", response_class=HTMLResponse)
async def page_terms(): return HTMLResponse(_TERMS_PAGE, headers=_PAGE_HEADERS)

def _portal_response(request, target):
    user, _ = _resolve_session(request)
    if not user:
        return RedirectResponse("/login?next=" + target, status_code=302)
    return HTMLResponse(_PORTAL_PAGE, headers=_PAGE_HEADERS)

@app.get("/app", response_class=HTMLResponse)
async def page_app(request: Request): return _portal_response(request, "/app")

@app.get("/multi-user", response_class=HTMLResponse)
async def page_multi_user(request: Request): return _portal_response(request, "/app")


if __name__ == "__main__":
    if not FASTAPI_AVAILABLE:
        sys.exit("FastAPI, pydantic and starlette are required to serve ExnessBot: pip install -r requirements.txt")
    import uvicorn

    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", "27043"))

    print("=" * 50)
    print("ExnessBot")
    print("=" * 50)
    print("Owner dashboard: /  | Accounts portal: /app | Sign in: /login")
    print("Per-account engines: DEMO " + ("READY" if demo_execution_ready() else "DISABLED")
          + " | REAL " + ("AVAILABLE (each user authorizes their own account)" if _live_execution_permitted() else "DISABLED"))
    print("Listening on:", host, port)
    print("=" * 50)

    uvicorn.run(app, host=host, port=port)
