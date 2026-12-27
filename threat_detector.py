import pandas as pd


def detect_threats(log_data, threshold=5, window_minutes=5):

    alerts = []

    if log_data.empty:
        return pd.DataFrame()

    # Select failed login attempts
    failed_logins = log_data[
        (log_data["event_type"] == "login_failure") &
        (log_data["ip_address"].notna())
    ].copy()

    # Convert timestamps
    failed_logins["parsed_time"] = pd.to_datetime(
        failed_logins["timestamp"],
        format="%b %d %H:%M:%S",
        errors="coerce"
    )

    # Remove records with invalid timestamps
    failed_logins = failed_logins.dropna(
        subset=["parsed_time"]
    )

    # Analyze each IP address
    for ip_address, group in failed_logins.groupby("ip_address"):

        group = group.sort_values("parsed_time")

        best_window = None
        max_attempts = 0

        times = group["parsed_time"]

        # Find the highest number of attempts
        # within the selected time window
        for start_time in times:

            end_time = start_time + pd.Timedelta(
                minutes=window_minutes
            )

            current_window = group[
                (group["parsed_time"] >= start_time) &
                (group["parsed_time"] <= end_time)
            ]

            attempts = len(current_window)

            if attempts > max_attempts:
                max_attempts = attempts
                best_window = current_window

        if max_attempts >= threshold:

            first_attempt = best_window["parsed_time"].min()
            last_attempt = best_window["parsed_time"].max()

            duration = (
                last_attempt - first_attempt
            ).total_seconds()

            severity = (
                "High" if max_attempts >= 10
                else "Medium"
            )

            alerts.append({

                "IP Address": ip_address,

                "Failed Attempts": max_attempts,

                "First Attempt": first_attempt.strftime(
                    "%b %d %H:%M:%S"
                ),

                "Last Attempt": last_attempt.strftime(
                    "%b %d %H:%M:%S"
                ),

                "Duration (Seconds)": round(duration, 1),

                "Targeted Users": best_window[
                    "username"
                ].nunique(),

                "Threat": "Possible Brute Force Attack",

                "Severity": severity
            })

    return pd.DataFrame(alerts)