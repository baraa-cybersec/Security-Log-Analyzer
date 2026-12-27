
import streamlit as st
import pandas as pd

from log_parser import parse_linux_auth_logs
from threat_detector import detect_threats

st.set_page_config(
    page_title="Security Log Analyzer",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ Security Log Analyzer")
st.subheader("Security Log Monitoring & Threat Detection System")

st.write("Upload your security log files to analyze suspicious activities.")

st.header("Upload Security Logs")

uploaded_file = st.file_uploader(
    "Choose a log file",
    type=["log", "txt"]
)

if uploaded_file is not None:

    st.success("File uploaded successfully!")

    st.write("File Name:", uploaded_file.name)
    st.write("File Size:", uploaded_file.size, "bytes")

    if st.button("Analyze Logs"):

        try:
            file_content = uploaded_file.getvalue().decode(
                "utf-8",
                errors="replace"
            )

            results = parse_linux_auth_logs(file_content)

            alerts = detect_threats(results)

            st.success("Analysis Completed!")

            # Analysis Summary
            st.header("📊 Analysis Summary")

            col1, col2, col3 = st.columns(3)

            with col1:
                st.metric("Total Events", len(results))

            with col2:
                st.metric(
                    "Failed Events",
                    len(results[results["status"] == "Failed"])
                )

            with col3:
                st.metric(
                    "Unique IP Addresses",
                    results["ip_address"].nunique()
                )

            # Security Analytics
            st.header("📈 Security Analytics")

            col1, col2 = st.columns(2)

            with col1:
                st.subheader("Event Distribution")

                event_counts = results["event_type"].value_counts()

                st.bar_chart(event_counts)

            with col2:
                st.subheader("Top 10 IP Addresses")

                ip_counts = (
                    results["ip_address"]
                    .dropna()
                    .value_counts()
                    .head(10)
                )

                st.bar_chart(ip_counts)

            col3, col4 = st.columns(2)

            with col3:
                st.subheader("Login Statistics")

                login_events = results[
                    results["event_type"].isin(
                        ["login_failure", "login_success"]
                    )
                ]

                login_counts = login_events["status"].value_counts()

                st.bar_chart(login_counts)

            with col4:
                st.subheader("Activity Over Time")

                time_data = results.copy()

                time_data["timestamp"] = pd.to_datetime(
                    time_data["timestamp"],
                    format="%b %d %H:%M:%S",
                    errors="coerce"
                )

                time_data = time_data.dropna(subset=["timestamp"])

                if not time_data.empty:

                    time_data = (
                        time_data
                        .set_index("timestamp")
                        .resample("1min")
                        .size()
                    )

                    st.line_chart(time_data)

                else:
                    st.info("No valid timestamps available.")

            # Extracted Data
            st.header("📋 Extracted Log Data")

            st.dataframe(
                results,
                use_container_width=True
            )

            # Security Alerts
            st.header("🚨 Security Alerts")

            if not alerts.empty:

                st.warning(
                    f"{len(alerts)} suspicious activities detected!"
                )

                st.dataframe(
                    alerts,
                    use_container_width=True
                )

            else:
                st.success("No suspicious activities detected.")

        except Exception as e:
            st.error(f"Analysis Error: {e}")

else:
    st.info("Please upload a security log file to get started.")

