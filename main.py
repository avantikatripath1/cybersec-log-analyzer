# main.py
"""
Core log-analyzer module.
Functions:
 - parse_logs(text) -> DataFrame of parsed log lines (detects Apache/Nginx combined, common variants, SSH)
 - analyze(parsed_df, cfg) -> summary dataframe with risk_score, reasons, final_flag
 - get_unusual(summary_df) -> filters unusual / invalid IP rows
 - save_report(df, path)
Notes:
 - GeoIP and remote blacklist checks are optional; provide GeoIP2 DB path or blacklist file path via cfg.
 - AI anomaly detection uses IsolationForest on simple numeric features.
"""

import re
from datetime import datetime, timedelta
from dateutil import parser as dateparser
import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
from collections import Counter
import ipaddress
import os

# -----------------------
# Configuration defaults
# -----------------------
DEFAULT_CFG = {
    "ddos_req_per_min_threshold": 100,    # requests/min per IP -> DDoS/flood
    "bruteforce_failed_threshold": 5,     # failed ssh/web auth attempts in short window
    "bruteforce_window_minutes": 2,
    "credential_stuffing_user_threshold": 3,  # many different usernames tried from one IP
    "unusual_hours": list(range(2,6)),    # 2AM-5AM
    "large_payload_bytes": 5 * 1024 * 1024,  # 5 MB
    "sqli_signatures": [
        r"(?i)\bUNION\b", r"(?i)\bSELECT\b.*\bFROM\b", r"(?i)OR\s+1=1", r"(?i)--\s",
        r"(?i)'\s*or\s*'", r"(?i)exec\(", r"(?i)sleep\(", r"(?i)benchmark\("
    ],
    "xss_signatures": [r"<script\b", r"(?i)onerror\s*=", r"(?i)javascript:"],
    "path_traversal_signatures": [r"\.\./", r"%2e%2e%2f", r"\.\.\\\\"],
    "cmd_injection_signatures": [r";\s*", r"\|\s*", r"&&\s*", r"`", r"\$\(.*\)"],
    "suspicious_endpoints": ["/admin", "/phpmyadmin", "/.env", "/wp-admin", "/xmlrpc.php", "/.git/config", "/backup", "/backup.zip"],
    "bot_user_agents": ["curl", "python-requests", "wget", "scrapy", "bot", "spider", "httpclient", "java/"],
    "private_ip_allowed": False,  # whether private IPs hitting public web should be ignored
    "blacklist_file": None,   # path to newline-separated blacklist IPs (optional)
    "geoip_db_path": None     # path to MaxMind GeoLite2-City.mmdb if available (optional)
}

# -----------------------
# Regex patterns
# -----------------------

# Common Apache/Nginx combined log pattern (flexible)
APACHE_REGEX = re.compile(
    r'(?P<ip>\S+) '                      # IP
    r'(?P<ident>\S+) '                   # ident
    r'(?P<authuser>\S+) '                # authuser
    r'\[(?P<ts>[^\]]+)\] '               # timestamp
    r'"(?P<req>[^"]+)" '                 # request
    r'(?P<status>\d{3}) '                # status
    r'(?P<size>\S+)'                     # size
)

# Shorter Nginx / other variants may be matched by above, but we'll attempt flexible parsing.

# SSH detection regex
SSH_FAILED_REGEX = re.compile(r'(?i)(Failed password|Invalid user|authentication failure|authentication error|Failed publickey|Failed keyboard-interactive)')
SSH_FROM_REGEX = re.compile(r'from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})')
SSH_ACCEPTED_REGEX = re.compile(r'(?i)(Accepted password|Accepted publickey) for (?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})')

# Generic IP extractor for fallback
IP_EXTRACT_RE = re.compile(r'(?P<ip>\d{1,3}(?:\.\d{1,3}){3})')

# -----------------------
# Helpers
# -----------------------
def is_valid_ipv4(ip: str) -> bool:
    try:
        ipaddress.IPv4Address(ip)
        return True
    except Exception:
        return False

def is_private_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except Exception:
        return False

def try_parse_timestamp(ts_str):
    # Accept many formats via dateutil
    try:
        return dateparser.parse(ts_str)
    except Exception:
        return None

# -----------------------
# Parsing function
# -----------------------
def parse_logs(text: str):
    """
    Parse mixed logs (Apache/Nginx + SSH) into a DataFrame with columns:
    raw_line, ip, timestamp (datetime or None), service (apache/ssh/unknown), method, url, status, size, user_agent, username, parse_error
    """
    rows = []
    for i, line in enumerate(text.splitlines()):
        raw = line.strip()
        if not raw:
            continue
        parsed = {
            "raw_line": raw,
            "ip": None,
            "timestamp": None,
            "service": None,
            "method": None,
            "url": None,
            "status": None,
            "size": None,
            "user_agent": None,
            "username": None,
            "parse_error": False
        }

        # Try Apache-style
        m = APACHE_REGEX.search(raw)
        if m:
            ip = m.group("ip")
            ts = m.group("ts")
            req = m.group("req")
            status = m.group("status")
            size = m.group("size")
            parsed["ip"] = ip
            parsed["timestamp"] = try_parse_timestamp(ts.split()[0]) or try_parse_timestamp(ts)
            parsed["service"] = "web"
            # split request
            try:
                method, url, proto = req.split()
                parsed["method"] = method
                parsed["url"] = url
            except Exception:
                parsed["method"] = None
                parsed["url"] = req
            parsed["status"] = int(status) if status.isdigit() else None
            parsed["size"] = int(size) if size.isdigit() else None

            # crude user-agent capture if present after request in custom logs
            ua_match = re.search(r'\" \"(?P<ua>[^"]+)\"$', raw)
            if ua_match:
                parsed["user_agent"] = ua_match.group("ua")
            rows.append(parsed)
            continue

        # Try SSH failed
        if SSH_FAILED_REGEX.search(raw):
            # attempt to find IP
            ip_m = SSH_FROM_REGEX.search(raw)
            if ip_m:
                ip = ip_m.group("ip")
                parsed["ip"] = ip
            ts = None
            # Many syslog lines start with "Dec 03 04:..."
            parts = raw.split()
            if len(parts) >= 3:
                maybe_ts = " ".join(parts[:3])
                ts_obj = try_parse_timestamp(maybe_ts)
                if ts_obj:
                    parsed["timestamp"] = ts_obj
            parsed["service"] = "ssh"
            # try username
            user_m = re.search(r'for (\S+) from', raw)
            if user_m:
                parsed["username"] = user_m.group(1)
            rows.append(parsed)
            continue

        # Try SSH accepted
        ssh_acc = SSH_ACCEPTED_REGEX.search(raw)
        if ssh_acc:
            parsed["service"] = "ssh"
            parsed["ip"] = ssh_acc.group("ip")
            parsed["username"] = ssh_acc.group("user")
            parts = raw.split()
            if len(parts) >= 3:
                maybe_ts = " ".join(parts[:3])
                parsed["timestamp"] = try_parse_timestamp(maybe_ts)
            rows.append(parsed)
            continue

        # Fallback: try generic IP extract
        ip_m = IP_EXTRACT_RE.search(raw)
        if ip_m:
            parsed["ip"] = ip_m.group("ip")
            parsed["service"] = "unknown"
            # try to find a timestamp substring
            ts_m = re.search(r'\[(?P<ts>[^\]]+)\]', raw)
            if ts_m:
                parsed["timestamp"] = try_parse_timestamp(ts_m.group("ts").split()[0]) or try_parse_timestamp(ts_m.group("ts"))
            rows.append(parsed)
            continue

        # If all failed
        parsed["parse_error"] = True
        parsed["raw_line"] = raw
        rows.append(parsed)

    df = pd.DataFrame(rows)
    # canonicalize timestamp column to datetime
    if "timestamp" in df.columns:
        df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    return df

# -----------------------
# Feature extraction & rule checks
# -----------------------
def extract_features(df: pd.DataFrame, cfg: dict):
    """
    Given parsed DataFrame, compute features and detection flags per row.
    Returns df_features (per-row) and agg_summary (per-IP)
    """
    cfg = {**DEFAULT_CFG, **(cfg or {})}

    # Per-row flags
    df = df.copy()
    df["ip_valid"] = df["ip"].apply(lambda x: is_valid_ipv4(x) if pd.notnull(x) else False)
    df["ip_private"] = df["ip"].apply(lambda x: is_private_ip(x) if pd.notnull(x) and is_valid_ipv4(x) else False)
    df["is_bad_ip_token"] = df["ip"].apply(lambda x: not is_valid_ipv4(x) if pd.notnull(x) else False)

    # Row-level pattern detections (web signatures)
    df["sqli"] = df["raw_line"].apply(lambda r: any(re.search(p, r) for p in cfg["sqli_signatures"]))
    df["xss"] = df["raw_line"].apply(lambda r: any(re.search(p, r) for p in cfg["xss_signatures"]))
    df["path_traversal"] = df["raw_line"].apply(lambda r: any(re.search(p, r) for p in cfg["path_traversal_signatures"]))
    df["cmd_injection"] = df["raw_line"].apply(lambda r: any(re.search(p, r) for p in cfg["cmd_injection_signatures"]))
    df["suspicious_endpoint"] = df["raw_line"].apply(lambda r: any(ep in r for ep in cfg["suspicious_endpoints"]))
    df["user_agent_bot"] = df["raw_line"].str.contains("|".join(cfg["bot_user_agents"]), case=False, na=False)

    # large payload heuristic (if size present)
    df["large_payload"] = df["size"].apply(lambda s: (s is not None and s >= cfg["large_payload_bytes"]) if "size" in df.columns else False)

    # SSH specific: failed/accepted flags
    df["ssh_failed"] = df["raw_line"].str.contains(SSH_FAILED_REGEX)
    df["ssh_accepted"] = df["raw_line"].str.contains(SSH_ACCEPTED_REGEX)

    # Time features
    df["hour"] = df["timestamp"].dt.hour
    df["is_unusual_hour"] = df["hour"].apply(lambda h: h in cfg["unusual_hours"] if pd.notnull(h) else False)

    # userid enumeration detection: count distinct usernames per IP (in SSH)
    df["username"] = df.get("username").fillna(df["raw_line"].str.extract(r'for (\S+) from', expand=False))

    # extract URL path from web rows if available
    df["url"] = df["url"].fillna(df["raw_line"].str.extract(r'\"(?:GET|POST|PUT|DELETE|HEAD|OPTIONS)\s+([^ \"]+)', expand=False))

    # return per-row df and aggregated per-ip features
    agg = df.groupby("ip").agg(
        first_seen=("timestamp", lambda s: s.dropna().min() if s.notnull().any() else pd.NaT),
        last_seen=("timestamp", lambda s: s.dropna().max() if s.notnull().any() else pd.NaT),
        requests=("raw_line", "count"),
        failed_requests=("ssh_failed", "sum"),
        accepted_logins=("ssh_accepted", "sum"),
        sqli_count=("sqli", "sum"),
        xss_count=("xss", "sum"),
        path_traversal_count=("path_traversal", "sum"),
        cmd_injection_count=("cmd_injection", "sum"),
        suspicious_endpoint_count=("suspicious_endpoint", "sum"),
        bot_ua_count=("user_agent_bot", "sum"),
        large_payload_count=("large_payload", "sum"),
        invalid_token_count=("is_bad_ip_token", "sum"),
        private_count=("ip_private", "sum"),
        unique_usernames=("username", lambda s: len(set([x for x in s.dropna() if isinstance(x, str)]))),
        unique_urls=("url", lambda s: len(set([x for x in s.dropna() if isinstance(x, str)]))),
        hours_list=("hour", lambda s: sorted(list(set([int(x) for x in s.dropna()]))))
    ).reset_index()

    # fill NaNs
    for c in ["requests", "failed_requests"]:
        if c in agg.columns:
            agg[c] = agg[c].fillna(0).astype(int)

    return df, agg, cfg

# -----------------------
# Aggregated rule-based scoring
# -----------------------
def compute_scores(agg: pd.DataFrame, cfg: dict):
    cfg = {**DEFAULT_CFG, **(cfg or {})}
    df = agg.copy()

    # base score from requests
    df["score_requests"] = (df["requests"] / max(1, df["requests"].max())) * 30  # normalized up to 30
    df["score_failed"] = np.minimum(df["failed_requests"] * 8, 30)  # each failed attempt adds up to cap
    df["score_ssh_failed"] = np.minimum(df.get("ssh_failed", 0) * 10, 30) if "ssh_failed" in df.columns else 0

    # signature hits
    df["score_sqli"] = np.minimum(df["sqli_count"] * 20, 40)
    df["score_xss"] = np.minimum(df["xss_count"] * 20, 30)
    df["score_path_traversal"] = np.minimum(df["path_traversal_count"] * 25, 30)
    df["score_cmd_inj"] = np.minimum(df["cmd_injection_count"] * 25, 30)
    df["score_susp_ep"] = np.minimum(df["suspicious_endpoint_count"] * 15, 30)
    df["score_botua"] = np.minimum(df["bot_ua_count"] * 10, 20)
    df["score_largepayload"] = np.minimum(df["large_payload_count"] * 20, 40)
    df["score_invalid_token"] = np.where(df["invalid_token_count"] > 0, 80, 0)
    df["score_private_ip"] = np.where((df["private_count"] > 0) & (not cfg["private_ip_allowed"]), 20, 0)
    df["score_username_enum"] = np.where(df["unique_usernames"] >= cfg["credential_stuffing_user_threshold"], 30, 0)
    df["score_unusual_hours"] = df["hours_list"].apply(lambda L: 15 if any(h in cfg["unusual_hours"] for h in L) else 0)

    # DDoS detection (very simple): flag extremely high request counts per minute — best-effort without per-minute timestamps:
    # We'll use requests relative to median
    median_reqs = max(1, int(df["requests"].median()) if not df["requests"].empty else 1)
    df["score_ddos"] = df["requests"].apply(lambda r: 40 if r >= max(cfg["ddos_req_per_min_threshold"], median_reqs * 5) else 0)

    # sum up
    score_cols = [c for c in df.columns if c.startswith("score_")]
    df["risk_score"] = df[score_cols].sum(axis=1)
    df["risk_score"] = df["risk_score"].clip(0, 100).round(0).astype(int)

    # assemble reasons
    reasons = []
    for _, row in df.iterrows():
        r = []
        if row["invalid_token_count"] > 0:
            r.append("invalid_ip_token")
        if row["sqli_count"] > 0:
            r.append("sql_injection_signatures")
        if row["xss_count"] > 0:
            r.append("xss_signatures")
        if row["path_traversal_count"] > 0:
            r.append("path_traversal")
        if row["cmd_injection_count"] > 0:
            r.append("command_injection")
        if row["suspicious_endpoint_count"] > 0:
            r.append("suspicious_endpoint_access")
        if row["bot_ua_count"] > 0:
            r.append("bot_user_agent")
        if row["large_payload_count"] > 0:
            r.append("large_payload")
        if row["failed_requests"] > 0:
            r.append(f"failed_requests={row['failed_requests']}")
        if row["unique_usernames"] >= cfg["credential_stuffing_user_threshold"]:
            r.append("credential_stuffing_username_variation")
        if row["score_ddos"] > 0:
            r.append("possible_ddos_flood")
        if row["score_unusual_hours"] > 0:
            r.append("activity_unusual_hours")
        if row["private_count"] > 0 and (not cfg["private_ip_allowed"]):
            r.append("private_ip_to_public_server")
        reasons.append(",".join(r) if r else "none")
    df["reasons"] = reasons

    return df

# -----------------------
# AI anomaly detection
# -----------------------
def add_ai_flags(df_scores: pd.DataFrame):
    # Choose numeric features
    features = df_scores[["requests", "failed_requests", "sqli_count", "xss_count", "suspicious_endpoint_count", "bot_ua_count", "large_payload_count", "risk_score"]].fillna(0)
    # If few rows, skip AI
    if len(features) < 3:
        df_scores["ai_anomaly"] = 0
        return df_scores
    try:
        model = IsolationForest(contamination=0.2, random_state=42)
        labels = model.fit_predict(features)
        # -1 => anomaly, 1 => normal
        df_scores["ai_anomaly"] = labels
    except Exception:
        df_scores["ai_anomaly"] = 0
    return df_scores

# -----------------------
# Blacklist & GeoIP helpers (optional)
# -----------------------
def load_blacklist(path):
    if path and os.path.exists(path):
        with open(path, "r") as f:
            return set([l.strip() for l in f if l.strip()])
    return set()

# Note: geoip2 optional; module not required
def get_geoip_country(ip, geoip_db_path=None):
    if not geoip_db_path:
        return None
    try:
        import geoip2.database
        reader = geoip2.database.Reader(geoip_db_path)
        rec = reader.city(ip)
        country = rec.country.iso_code
        reader.close()
        return country
    except Exception:
        return None

# -----------------------
# High-level analyze function
# -----------------------
def analyze_log_text(text: str, cfg: dict = None):
    """
    Main convenience function:
      - parse logs
      - extract features
      - compute scores
      - add AI flag
      - add blacklist/geo checks if provided
    Returns:
      parsed_df, agg_scores_df
    """
    cfg = {**DEFAULT_CFG, **(cfg or {})}
    parsed = parse_logs(text)
    per_row, agg, cfg = extract_features(parsed, cfg)
    scored = compute_scores(agg, cfg)
    # attach blacklist
    blacklist = load_blacklist(cfg.get("blacklist_file"))
    scored["blacklist_flag"] = scored["ip"].apply(lambda ip: (ip in blacklist) if pd.notnull(ip) else False)
    # geoip country detection (optional)
    if cfg.get("geoip_db_path"):
        scored["country"] = scored["ip"].apply(lambda ip: get_geoip_country(ip, cfg["geoip_db_path"]) if is_valid_ipv4(ip) else None)
    else:
        scored["country"] = None
    scored = add_ai_flags(scored)
    # final flag
    def final_flag(r):
        if r["invalid_token_count"] > 0:
            return "invalid_token"
        if r["blacklist_flag"]:
            return "blacklisted"
        if r["ai_anomaly"] == -1 or r["risk_score"] >= 60:
            return "unusual"
        if r["risk_score"] >= 30:
            return "suspicious"
        return "normal"
    scored["final_flag"] = scored.apply(final_flag, axis=1)
    # expose a human-friendly reasons column already computed
    return per_row, scored

def get_unusual_rows(scored_df: pd.DataFrame):
    return scored_df[scored_df["final_flag"].isin(["invalid_token","blacklisted","unusual","suspicious"])].copy()

def save_report(df: pd.DataFrame, path: str = "final_report.csv"):
    df.to_csv(path, index=False)
    return path

# -----------------------
# If run as script (quick demo)
# -----------------------
if __name__ == "__main__":
    demo_text = ""
    try:
        with open("sample_apache.log") as f:
            demo_text += "\n".join([l.rstrip("\n") for l in f])
    except Exception:
        pass
    try:
        with open("sample_ssh.log") as f:
            demo_text += "\n".join([l.rstrip("\n") for l in f])
    except Exception:
        pass

    if demo_text.strip():
        rows, scored = analyze_log_text(demo_text, cfg={})
        unusual = get_unusual_rows(scored)
        print("Unusual IPs found:")
        print(unusual[["ip","requests","risk_score","reasons","final_flag"]])
    else:
        print("Place sample_apache.log and/or sample_ssh.log in this folder and run main.py to demo.")
