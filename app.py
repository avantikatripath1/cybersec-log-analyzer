# app.py
"""
Streamlit app for uploading logs and running the analyzer.
Run:
    streamlit run app.py
"""

import streamlit as st
import pandas as pd
from io import StringIO
from main import analyze_log_text, get_unusual_rows, save_report, parse_logs
import base64

st.set_page_config(page_title="Log Analyzer (SSH + Web)", layout="wide")

st.title("🔎 Log Analyzer — SSH & Web (Rule + AI)")

st.markdown("""
Upload a `.log` or `.txt` file (Apache/Nginx combined web logs, SSH auth logs, or mixed).  
The analyzer will parse logs, run exhaustive pattern checks (SQLi, XSS, path traversal, command injection, brute-force, DDoS, invalid IPs, bot UA, unusual hours, credential stuffing, private IP anomalies, blacklists), and returns the list of unusual/invalid IPs with reasons and a downloadable CSV.
""")

# Sidebar config
st.sidebar.header("Options & Config")
ddos_threshold = st.sidebar.number_input("DDoS requests threshold (requests)", value=100, step=10)
bf_threshold = st.sidebar.number_input("Brute-force failed threshold", value=5, step=1)
bf_window = st.sidebar.number_input("Brute-force time window (minutes)", value=2, step=1)
private_allowed = st.sidebar.checkbox("Allow private IPs (ignore private -> public alerts)", value=False)
blacklist_file = st.sidebar.file_uploader("(Optional) Upload blacklist (.txt, one IP per line)", type=["txt"])
geoip_db = st.sidebar.text_input("Optional path to GeoIP2 DB (local)", value="")

cfg = {
    "ddos_req_per_min_threshold": ddos_threshold,
    "bruteforce_failed_threshold": bf_threshold,
    "bruteforce_window_minutes": bf_window,
    "private_ip_allowed": private_allowed,
    "blacklist_file": None,
    "geoip_db_path": geoip_db if geoip_db.strip() else None
}

# handle blacklist upload
if blacklist_file is not None:
    try:
        s = StringIO(blacklist_file.getvalue().decode("utf-8"))
        bl = [l.strip() for l in s if l.strip()]
        # save temp file
        with open("tmp_blacklist.txt", "w") as f:
            f.write("\n".join(bl))
        cfg["blacklist_file"] = "tmp_blacklist.txt"
    except Exception:
        st.sidebar.error("Couldn't read blacklist file; ensure it's UTF-8 plain text.")

uploaded = st.file_uploader("Upload log file (.log, .txt)", type=["log","txt"], accept_multiple_files=False)

if uploaded is not None:
    raw = uploaded.getvalue().decode("utf-8", errors="ignore")
    st.subheader("Preview (first 2000 characters)")
    st.code(raw[:2000])

    # Quick parse stats
    parsed = parse_logs(raw)
    st.write("Detected lines:", len(parsed))
    st.write("Sample parsed rows:")
    st.dataframe(parsed.head(10))

    st.info("Analyzing logs now — this may take a few seconds for large logs.")

    # Run analysis
    per_row, scored = analyze_log_text(raw, cfg=cfg)

    # Get unusual
    unusual = get_unusual_rows(scored)
    if unusual.empty:
        st.success("No unusual or invalid IPs detected with current rules.")
    else:
        st.warning(f"Found {len(unusual)} IP(s) flagged as unusual/invalid.")
        # show table
        st.subheader("🔺 Unusual / Invalid IPs")
        display_cols = ["ip","requests","risk_score","reasons","final_flag","blacklist_flag","country"]
        st.dataframe(unusual[display_cols].sort_values("risk_score", ascending=False).reset_index(drop=True))

        # show details per IP (expandable)
        st.subheader("Details (per-IP)")
        for _, r in unusual.sort_values("risk_score", ascending=False).iterrows():
            with st.expander(f"{r['ip']} — {r['final_flag']} — score {r['risk_score']}"):
                st.write("Reasons:", r["reasons"])
                st.write("First seen:", r["first_seen"], "Last seen:", r["last_seen"])
                # filter per-row logs from parse
                ip_rows = per_row[per_row["ip"] == r["ip"]]
                st.write("Sample log lines (up to 10):")
                st.write(ip_rows["raw_line"].head(10).tolist())

    # Save csv and provide download
    csv_path = save_report(unusual, "final_report.csv")
    with open(csv_path, "rb") as f:
        data = f.read()
        b64 = base64.b64encode(data).decode()
        href = f'<a href="data:file/csv;base64,{b64}" download="final_report.csv">Download final_report.csv</a>'
        st.markdown(href, unsafe_allow_html=True)
else:
    st.info("Upload a log file on the left to start analysis.")
