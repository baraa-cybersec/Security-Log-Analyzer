import re
import pandas as pd


def parse_linux_auth_logs(file_content):

    results = []

    for line in file_content.splitlines():

        if not line.strip():
            continue

        # Extract the main log information
        pattern = (
            r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+"
            r"\d{2}:\d{2}:\d{2})\s+"
            r"(?P<hostname>\S+)\s+"
            r"(?P<service>[\w/-]+)"
            r"(?:\[(?P<pid>\d+)\])?:\s*"
            r"(?P<message>.*)$"
        )

        match = re.match(pattern, line)

        if match:
            data = match.groupdict()
        else:
            data = {
                "timestamp": None,
                "hostname": None,
                "service": None,
                "pid": None,
                "message": line
            }

        message = data["message"]

        # Extract IP address
        ip_match = re.search(
            r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
            message
        )

        ip_address = ip_match.group() if ip_match else None

        # Extract username
        username = None

        user_match = re.search(
            r"(?:Failed password|Accepted password|"
            r"Accepted publickey) for "
            r"(?:invalid user )?(\S+) from",
            message
        )

        if not user_match:
            user_match = re.search(
                r"Invalid user (\S+)",
                message
            )

        if not user_match:
            user_match = re.search(
                r"input_userauth_request: invalid user (\S+)",
                message
            )

        if user_match:
            username = user_match.group(1)

        # Classify the event
                 

        if "Accepted password" in message or "Accepted publickey" in message:
            event_type = "login_success"
            status = "Success"

        elif "Failed password" in message:
            event_type = "login_failure"
            status = "Failed"

        elif "input_userauth_request" in message:
            event_type = "user_auth_request"
            status = "Info"

        elif "Invalid user" in message or "invalid user" in message:
            event_type = "invalid_user"
            status = "Failed"

        elif "authentication failure" in message:
            event_type = "authentication_failure"
            status = "Failed"

        elif "pam_unix" in message and "check pass" in message:
            event_type = "pam_auth_check"
            status = "Info"

        elif "Received disconnect" in message:
            event_type = "disconnect"
            status = "Info"

        elif "Did not receive identification string" in message:
            event_type = "connection_issue"
            status = "Info"

        else:
            event_type = "other"
            status = "Info"     


        results.append({
            "timestamp": data["timestamp"],
            "hostname": data["hostname"],
            "service": data["service"],
            "pid": data["pid"],
            "username": username,
            "ip_address": ip_address,
            "event_type": event_type,
            "status": status,
            "message": message
        })

    return pd.DataFrame(results)