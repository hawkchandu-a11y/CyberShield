
import streamlit as st
import pandas as pd

from scanner import scan_url
from database import save_scan, get_scan_history, get_scan_by_id
from report_generator import generate_pdf_report
from virustotal import check_virustotal


# ---------------- PAGE CONFIG ----------------

st.set_page_config(
    page_title="CyberShield | Threat Detection",
    page_icon="🛡️",
    layout="wide"
)


# ---------------- CUSTOM CSS ----------------

st.markdown("""
<style>

.stApp {
    background-color: #0b1120;
    color: #e5e7eb;
}

h1, h2, h3 {
    color: #60a5fa !important;
}

[data-testid="stMetric"] {
    background-color: #172338;
    padding: 18px;
    border-radius: 12px;
    border: 1px solid #263b59;
}

.stButton button {
    background-color: #2563eb;
    color: white;
    border-radius: 8px;
    border: none;
    font-weight: bold;
}

/* Hide Streamlit automatic multipage navigation */
section[data-testid="stSidebarNav"] {
    display: none;
}

</style>
""", unsafe_allow_html=True)


# ---------------- HEADER ----------------

st.title("🛡️ CyberShield")
st.subheader("Phishing & Threat Detection System")

st.caption(
    "Security analysis dashboard | URL Risk | DNS Intelligence | SSL/TLS"
)

st.divider()


# ---------------- SIDEBAR ----------------

st.sidebar.title("🛡️ CyberShield")
st.sidebar.write("Security Operations Dashboard")

page = st.sidebar.radio(
    "Navigation",
    [
        "URL Scanner",
        "Analytics Dashboard",
        "Scan History",
        "About Project"
    ]
)


# ==================================================
# URL SCANNER
# ==================================================

if page == "URL Scanner":

    st.header("🔍 Website Security Scanner")

    url = st.text_input(
        "Enter website URL",
        placeholder="https://example.com"
    )

    if st.button("🚀 Scan Website", use_container_width=True):

        if not url.strip():

            st.warning("Please enter a website URL.")

        else:

            result = None

            with st.spinner("Analyzing URL, DNS, SSL/TLS and VirusTotal..."):

                try:

                    result = scan_url(url.strip())

                    url_data = result.get("url_analysis", {})

                    # VIRUSTOTAL ANALYSIS

                    if url_data.get("valid"):

                        try:
                            result["virustotal"] = check_virustotal(
                                url_data["url"]
                            )

                        except Exception as vt_error:

                            result["virustotal"] = {
                                "success": False,
                                "message": str(vt_error)
                            }

                    else:

                        result["virustotal"] = {
                            "success": False,
                            "message": "Invalid URL. VirusTotal check skipped."
                        }

                    # SAVE COMPLETE SCAN RESULT

                    save_scan(result)

                    st.session_state["last_result"] = result

                except Exception as error:

                    st.error(f"Scan failed: {error}")

            if result:

                url_data = result.get("url_analysis", {})
                domain_data = result.get("domain_analysis") or {}
                vt_data = result.get("virustotal") or {}

                # SCAN RESULTS

                st.divider()
                st.subheader("📊 Scan Results")

                col1, col2, col3 = st.columns(3)

                col1.metric(
                    "Risk Score",
                    f"{url_data.get('risk_score', 0)}/100"
                )

                col2.metric(
                    "Risk Level",
                    url_data.get("risk_level", "N/A")
                )

                col3.metric(
                    "Hostname",
                    url_data.get("hostname", "N/A")
                )

                score = url_data.get("risk_score", 0)

                st.progress(
                    max(0, min(score, 100)) / 100
                )

                if url_data.get("risk_level") == "High Risk":

                    st.error(
                        "⚠️ High Risk: Suspicious indicators detected."
                    )

                elif url_data.get("risk_level") == "Medium Risk":

                    st.warning(
                        "⚠️ Medium Risk: Review the findings carefully."
                    )

                else:

                    st.success(
                        "No major suspicious URL indicators detected."
                    )

                # THREAT INDICATORS

                st.divider()
                st.subheader("🔎 Threat Indicators")

                findings = url_data.get("findings", [])

                if findings:

                    for finding in findings:
                        st.write("⚠️", finding)

                else:

                    st.info("No suspicious URL indicators detected.")

                # DNS ANALYSIS

                st.divider()
                st.subheader("🌐 DNS Intelligence")

                dns = domain_data.get("dns", {})

                d1, d2, d3 = st.columns(3)

                d1.write("**A Records**")
                d1.write(dns.get("a_records", []))

                d2.write("**MX Records**")
                d2.write(dns.get("mx_records", []))

                d3.write("**NS Records**")
                d3.write(dns.get("ns_records", []))

                # SSL ANALYSIS

                st.divider()
                st.subheader("🔐 SSL/TLS Certificate")

                ssl_data = domain_data.get("ssl", {})

                s1, s2, s3 = st.columns(3)

                s1.metric(
                    "Certificate Verified",
                    str(ssl_data.get("valid", "N/A"))
                )

                s2.metric(
                    "Days Remaining",
                    str(ssl_data.get("days_remaining", "N/A"))
                )

                s3.write("**Expiry Date**")
                s3.write(ssl_data.get("expiry", "N/A"))

                st.caption(
                    ssl_data.get("message", "TLS not checked")
                )

                # VIRUSTOTAL RESULTS

                st.divider()
                st.subheader("🦠 VirusTotal Threat Intelligence")

                if vt_data.get("success"):

                    v1, v2, v3, v4 = st.columns(4)

                    v1.metric(
                        "Malicious",
                        vt_data.get("malicious", 0)
                    )

                    v2.metric(
                        "Suspicious",
                        vt_data.get("suspicious", 0)
                    )

                    v3.metric(
                        "Harmless",
                        vt_data.get("harmless", 0)
                    )

                    v4.metric(
                        "Total Engines",
                        vt_data.get("total_engines", 0)
                    )

                    st.write(
                        "**Community Reputation:**",
                        vt_data.get("reputation", "N/A")
                    )

                    st.success(
                        vt_data.get(
                            "message",
                            "VirusTotal report retrieved."
                        )
                    )

                else:

                    st.info(
                        vt_data.get(
                            "message",
                            "VirusTotal report is not available."
                        )
                    )

                # ANALYSIS ERRORS

                errors = domain_data.get("errors", [])

                if errors:

                    with st.expander("DNS / Analysis Messages"):

                        for error in errors:
                            st.write(error)

                # PDF REPORT

                st.divider()
                st.subheader("📄 Security Report")

                try:

                    pdf_path = generate_pdf_report(result)

                    with open(pdf_path, "rb") as pdf_file:

                        st.download_button(
                            "⬇️ Download PDF Report",
                            data=pdf_file,
                            file_name="CyberShield_Report.pdf",
                            mime="application/pdf"
                        )

                except Exception as error:

                    st.error(
                        f"Report generation failed: {error}"
                    )


# ==================================================
# ANALYTICS DASHBOARD
# ==================================================

elif page == "Analytics Dashboard":

    st.header("📊 CyberShield Analytics Dashboard")

    st.caption(
        "Overview of historical URL scans and threat indicators"
    )

    history = get_scan_history(limit=100000)

    if history:

        df = pd.DataFrame(
            history,
            columns=[
                "ID",
                "URL",
                "Risk Score",
                "Risk Level",
                "Scan Time"
            ]
        )

        total_scans = len(df)

        high_count = int(
            (df["Risk Level"] == "High Risk").sum()
        )

        medium_count = int(
            (df["Risk Level"] == "Medium Risk").sum()
        )

        low_count = int(
            (df["Risk Level"] == "Low Risk").sum()
        )

        # SECURITY OVERVIEW

        st.subheader("📌 Security Overview")

        c1, c2, c3, c4 = st.columns(4)

        c1.metric("Total Scans", total_scans)
        c2.metric("High Risk", high_count)
        c3.metric("Medium Risk", medium_count)
        c4.metric("Low Risk", low_count)

        # RISK DISTRIBUTION

        st.divider()
        st.subheader("⚠️ Risk Distribution")

        risk_df = pd.DataFrame({
            "Risk Level": [
                "High Risk",
                "Medium Risk",
                "Low Risk"
            ],
            "Number of URLs": [
                high_count,
                medium_count,
                low_count
            ]
        })

        st.bar_chart(
            risk_df.set_index("Risk Level")
        )

        # RECENT ACTIVITY

        st.divider()
        st.subheader("🕒 Recent Scan Activity")

        st.dataframe(
            df.head(10),
            use_container_width=True,
            hide_index=True
        )

        # VIRUSTOTAL HISTORICAL ANALYSIS

        st.divider()
        st.subheader("🦠 VirusTotal Threat Intelligence")

        vt_records = []

        for scan_id in df["ID"]:

            saved_result = get_scan_by_id(int(scan_id))

            if saved_result:

                vt_data = saved_result.get("virustotal")

                if vt_data and vt_data.get("success"):
                    vt_records.append(vt_data)

        if vt_records:

            malicious_total = sum(
                item.get("malicious", 0) or 0
                for item in vt_records
            )

            suspicious_total = sum(
                item.get("suspicious", 0) or 0
                for item in vt_records
            )

            v1, v2, v3 = st.columns(3)

            v1.metric(
                "VT Reports Available",
                len(vt_records)
            )

            v2.metric(
                "Malicious Detections",
                malicious_total
            )

            v3.metric(
                "Suspicious Detections",
                suspicious_total
            )

        else:

            st.info(
                "No successful VirusTotal results found in saved records."
            )

        st.caption(
            "VirusTotal counts represent engine detections across saved "
            "reports, not unique malicious URLs."
        )

    else:

        st.info(
            "No scan records available. Scan a URL to generate analytics."
        )


# ==================================================
# SCAN HISTORY
# ==================================================

elif page == "Scan History":

    st.header("📁 Scan History")

    st.caption(
        "Search, filter, sort and inspect previous scans"
    )

    history = get_scan_history(limit=100000)

    if history:

        df = pd.DataFrame(
            history,
            columns=[
                "ID",
                "URL",
                "Risk Score",
                "Risk Level",
                "Scan Time"
            ]
        )

        df["Scan Time"] = pd.to_datetime(
            df["Scan Time"],
            errors="coerce"
        )

        st.metric(
            "Total Saved Scans",
            len(df)
        )

        # FILTERS

        st.divider()
        st.subheader("🔎 Filter Scan Records")

        f1, f2 = st.columns(2)

        with f1:

            risk_filter = st.selectbox(
                "Filter by Risk Level",
                [
                    "All",
                    "High Risk",
                    "Medium Risk",
                    "Low Risk"
                ]
            )

        with f2:

            search_url = st.text_input(
                "Search URL or Hostname",
                placeholder="example.com"
            )

        # DATE FILTER

        valid_dates = df["Scan Time"].dropna()

        if not valid_dates.empty:

            min_date = valid_dates.min().date()
            max_date = valid_dates.max().date()

            d1, d2 = st.columns(2)

            with d1:

                start_date = st.date_input(
                    "Start Date",
                    value=min_date,
                    min_value=min_date,
                    max_value=max_date
                )

            with d2:

                end_date = st.date_input(
                    "End Date",
                    value=max_date,
                    min_value=min_date,
                    max_value=max_date
                )

        else:

            start_date = None
            end_date = None

        # SORTING

        sort_option = st.selectbox(
            "Sort Records",
            [
                "Newest First",
                "Oldest First",
                "Highest Risk Score",
                "Lowest Risk Score"
            ]
        )

        # APPLY FILTERS

        filtered_df = df.copy()

        if risk_filter != "All":

            filtered_df = filtered_df[
                filtered_df["Risk Level"] == risk_filter
            ]

        if search_url.strip():

            filtered_df = filtered_df[
                filtered_df["URL"].str.contains(
                    search_url.strip(),
                    case=False,
                    na=False
                )
            ]

        if start_date and end_date:

            if start_date > end_date:

                st.warning(
                    "Start Date cannot be after End Date."
                )

                filtered_df = filtered_df.iloc[0:0]

            else:

                filtered_df = filtered_df[
                    (filtered_df["Scan Time"].dt.date >= start_date)
                    &
                    (filtered_df["Scan Time"].dt.date <= end_date)
                ]

        # APPLY SORTING

        if sort_option == "Newest First":

            filtered_df = filtered_df.sort_values(
                "Scan Time",
                ascending=False
            )

        elif sort_option == "Oldest First":

            filtered_df = filtered_df.sort_values(
                "Scan Time",
                ascending=True
            )

        elif sort_option == "Highest Risk Score":

            filtered_df = filtered_df.sort_values(
                "Risk Score",
                ascending=False
            )

        else:

            filtered_df = filtered_df.sort_values(
                "Risk Score",
                ascending=True
            )

        # FILTER RESULTS

        st.divider()
        st.subheader("📊 Filter Results")

        st.metric(
            "Matching Records",
            len(filtered_df)
        )

        if not filtered_df.empty:

            # CSV EXPORT

            csv_data = filtered_df.to_csv(
                index=False
            ).encode("utf-8")

            st.download_button(
                "⬇️ Download Filtered CSV",
                data=csv_data,
                file_name="CyberShield_Filtered_History.csv",
                mime="text/csv"
            )

            # TABLE

            st.dataframe(
                filtered_df,
                use_container_width=True,
                hide_index=True
            )

            # INDIVIDUAL SCAN DETAILS

            st.divider()
            st.subheader("🔍 Inspect Individual Scan")

            selected_id = st.selectbox(
                "Select Scan ID",
                options=filtered_df["ID"].tolist()
            )

            if st.button(
                "View Scan Details",
                use_container_width=True
            ):

                saved_result = get_scan_by_id(
                    int(selected_id)
                )

                if saved_result:

                    url_data = saved_result.get(
                        "url_analysis", {}
                    )

                    domain_data = saved_result.get(
                        "domain_analysis"
                    ) or {}

                    st.success(
                        f"Scan ID {selected_id} loaded."
                    )

                    # URL DETAILS

                    st.markdown("### 🌐 URL Analysis")

                    st.write(
                        "**URL:**",
                        url_data.get("url", "N/A")
                    )

                    st.write(
                        "**Hostname:**",
                        url_data.get("hostname", "N/A")
                    )

                    c1, c2 = st.columns(2)

                    c1.metric(
                        "Risk Score",
                        f"{url_data.get('risk_score', 'N/A')}/100"
                    )

                    c2.metric(
                        "Risk Level",
                        url_data.get("risk_level", "N/A")
                    )

                    # FINDINGS

                    st.write("**Threat Findings:**")

                    findings = url_data.get("findings", [])

                    if findings:

                        for finding in findings:
                            st.write("⚠️", finding)

                    else:

                        st.info(
                            "No suspicious URL indicators found."
                        )

                    # DNS DETAILS

                    st.markdown("### 🌐 DNS Intelligence")

                    dns = domain_data.get("dns", {})

                    st.write(
                        "**A Records:**",
                        dns.get("a_records", [])
                    )

                    st.write(
                        "**MX Records:**",
                        dns.get("mx_records", [])
                    )

                    st.write(
                        "**NS Records:**",
                        dns.get("ns_records", [])
                    )

                    # SSL DETAILS

                    st.markdown("### 🔐 SSL/TLS Analysis")

                    ssl_data = domain_data.get("ssl", {})

                    st.write(
                        "**Certificate Valid:**",
                        ssl_data.get("valid", "N/A")
                    )

                    st.write(
                        "**Expiry:**",
                        ssl_data.get("expiry", "N/A")
                    )

                    st.write(
                        "**Days Remaining:**",
                        ssl_data.get("days_remaining", "N/A")
                    )

                    # VIRUSTOTAL DETAILS

                    st.markdown("### 🦠 VirusTotal Analysis")

                    vt_data = saved_result.get("virustotal")

                    if vt_data and vt_data.get("success"):

                        v1, v2, v3, v4 = st.columns(4)

                        v1.metric(
                            "Malicious",
                            vt_data.get("malicious", 0)
                        )

                        v2.metric(
                            "Suspicious",
                            vt_data.get("suspicious", 0)
                        )

                        v3.metric(
                            "Harmless",
                            vt_data.get("harmless", 0)
                        )

                        v4.metric(
                            "Total Engines",
                            vt_data.get("total_engines", 0)
                        )

                    else:

                        st.info(
                            "VirusTotal report is not available for this scan."
                        )

                else:

                    st.error(
                        "Could not load the selected scan."
                    )

        else:

            st.info(
                "No records match the selected filters."
            )

    else:

        st.info(
            "No scan history available yet."
        )


# ==================================================
# ABOUT PROJECT
# ==================================================

elif page == "About Project":

    st.header("About CyberShield")

    st.write("""
    CyberShield is a Python-based cybersecurity project designed
    to analyze URLs and identify potentially suspicious indicators.

    **Core Features**

    - Heuristic phishing URL detection
    - URL risk scoring
    - DNS record analysis
    - SSL/TLS certificate verification
    - VirusTotal threat intelligence
    - SQLite scan history
    - Downloadable PDF security reports
    - Analytics dashboard
    - CSV export
    - Advanced scan history filters

    **Technology Stack**

    Python, Streamlit, SQLite, dnspython, ReportLab,
    VirusTotal API and Pandas.
    """)

    st.warning(
        "This project provides heuristic security analysis and "
        "external threat intelligence. It is not a replacement "
        "for professional threat intelligence or endpoint security solutions."
    )


# ---------------- FOOTER ----------------

st.divider()

st.caption(
    "CyberShield | Educational Cybersecurity Project | 2026"
)
