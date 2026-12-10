from datetime import datetime, timedelta

# ENTER LOG FILE PATH BELOW:
logfile_entry = ("logs/all_alerts_demo.log")


log_info = {
    "login success": 0,
    "login failed": 0,
}

failed_by_ip = {}
failed_users_by_ip = {}

malformed_logs = 0
malformed_entries = []

successful_logins = []

alerts = []

def parse_logs(log_file_path):

    global log_info, failed_by_ip, failed_users_by_ip, malformed_logs, malformed_entries, successful_logins

    with open(log_file_path) as logfile:
        for line_number, line in enumerate(logfile, start=1):
            try:
                date, time, event, ip, username = line.split()
            except ValueError:
                malformed_logs += 1
                malformed_entries.append({
                    "line": line_number,
                    "content": line.strip()
                })
                continue

            if event == "LOGIN_SUCCESS":
                log_info["login success"] += 1
                login_time = datetime.strptime(time, "%H:%M:%S")
                successful_logins.append({
                    "ip": ip,
                    "username": username,
                    "time": login_time
                })

            elif event == "LOGIN_FAILED":
                log_info["login failed"] += 1

                login_time = datetime.strptime(time, "%H:%M:%S")

                if ip in failed_by_ip:
                    failed_by_ip[ip].append(login_time)
                    failed_users_by_ip[ip].append({
                        "username": username,
                        "time": login_time
                    })
                else:
                    failed_by_ip[ip] = [login_time]
                    failed_users_by_ip[ip] = [{
                        "username": username,
                        "time": login_time
                    }]

def detect_brute_force():
    for ip, times in failed_by_ip.items():

        if len(times) < 5:
            continue

        for i in range(len(times)):
            window_start = times[i]
            window_end = window_start + timedelta(seconds=60)

            attempts_in_window = []

            for time in times[i:]:
                if time <= window_end:
                    attempts_in_window.append(time)
                else:
                    break

            if len(attempts_in_window) >= 5:

                if len(attempts_in_window) >= 10:
                    severity = "CRITICAL"
                else:
                    severity = "HIGH"

                alerts.append({
                    "type": "Brute Force",
                    "severity": severity,
                    "source_ip": ip,
                    "attempts": len(attempts_in_window),
                    "time_window": (
                            attempts_in_window[-1] - attempts_in_window[0]
                    ).total_seconds(),
                    "first_attempt": attempts_in_window[0],
                    "last_attempt": attempts_in_window[-1]
                })

                break


def detect_password_spraying():
    for ip, attempts in failed_users_by_ip.items():

        if len(attempts) < 5:
            continue

        for i in range(len(attempts)):
            window_start = attempts[i]["time"]
            window_end = window_start + timedelta(seconds=60)

            users_in_window = []

            for attempt in attempts[i:]:
                if attempt["time"] <= window_end:
                    users_in_window.append(attempt["username"])
                else:
                    break

            unique_users = set(users_in_window)

            if len(unique_users) >= 5:

                if len(unique_users) >= 10:
                    severity = "CRITICAL"
                else:
                    severity = "HIGH"

                alerts.append({
                    "type": "Password Spraying",
                    "severity": severity,
                    "source_ip": ip,
                    "accounts_targeted": len(unique_users),
                    "accounts": sorted(unique_users)
                })

                break



def detect_account_compromise():
    for success in successful_logins:
        ip = success["ip"]
        success_time = success["time"]

        if ip not in failed_by_ip:
            continue

        window_start = success_time - timedelta(seconds=300)

        prior_fails = [
            fail_time for fail_time in failed_by_ip[ip]
            if window_start <= fail_time <= success_time
        ]

    if len(prior_fails) >= 5:
        alerts.append({
            "type": "Potential Account Compromise",
            "severity": "CRITICAL",
            "source_ip": ip,
            "username": success["username"],
            "prior_failures": len(prior_fails),
            "success_time": success_time
        })

def detect_off_hours_logins():
    for success in successful_logins:
        if 0 <= success["time"].hour < 5:
            alerts.append({
                "type": "Off-Hours Login",
                "severity": "MEDIUM",
                "source_ip": success["ip"],
                "username": success["username"],
                "login_time": success["time"]
            })


def generate_report():
    report = ""

    severity_order = {
        "CRITICAL": 1,
        "HIGH": 2,
        "MEDIUM": 3,
        "LOW": 4,
    }

    severity_counts = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0
    }

    for alert in alerts:
        severity_counts[alert["severity"]] += 1

    sorted_alerts = sorted(
        alerts,
        key=lambda alert: severity_order[alert["severity"]]
    )

    total_events = log_info["login success"] + log_info["login failed"]

    if total_events > 0:
        failure_rate = (log_info["login failed"] / total_events) * 100
    else:
        failure_rate = 0
    timestamp = datetime.now().strftime("%d-%m-%y %H-%M-%S")
    report += "--- SECURITY LOG ANALYSIS REPORT ---\n"
    report += f"--- {timestamp} ---\n\n"

    report += f"File Path: {logfile_entry}\n\n"

    report += "SUMMARY\n"
    report += "-------\n"
    report += f"Successful Logins: {log_info['login success']}\n"
    report += f"Failed Logins: {log_info['login failed']}\n"
    report += f"Total Events: {total_events}\n"
    report += f"Malformed Log Entries: {malformed_logs}\n"
    report += f"Login Failure Rate: {failure_rate:.1f}%\n"
    report += f"Security Alerts: {len(alerts)}\n"

    if malformed_entries:
        report += "\nMALFORMED ENTRIES\n"
        report += "-----------------\n"

        for entry in malformed_entries:
            report += f"Line {entry['line']}: {entry['content']}\n"

    report += "\n"

    report += "ALERT SEVERITY\n"
    report += "--------------\n"
    report += f"Critical: {severity_counts['CRITICAL']}\n"
    report += f"High: {severity_counts['HIGH']}\n"
    report += f"Medium: {severity_counts['MEDIUM']}\n"
    report += f"Low: {severity_counts['LOW']}\n\n"

    report += "SECURITY ALERTS\n"
    report += "---------------\n\n"

    if not alerts:
        report += "No security alerts detected.\n"
        return report

    for alert in sorted_alerts:
        report += f"[{alert['severity']}] {alert['type'].upper()} DETECTED\n"
        report += f"Source IP: {alert['source_ip']}\n"

        if alert["type"] == "Brute Force":
            report += f"Failed Attempts: {alert['attempts']}\n"
            report += f"Time Window: {alert['time_window']:.0f} seconds\n"
            report += f"First Attempt: {alert['first_attempt'].strftime('%H:%M:%S')}\n"
            report += f"Last Attempt: {alert['last_attempt'].strftime('%H:%M:%S')}\n"

        elif alert["type"] == "Password Spraying":
            report += f"Accounts Targeted: {alert['accounts_targeted']}\n"
            report += f"Accounts: {', '.join(alert['accounts'])}\n"

        elif alert["type"] == "Potential Account Compromise":
            report += f"Compromised Account: {alert['username']}\n"
            report += f"Prior Failed Attempts: {alert['prior_failures']}\n"
            report += f"Successful Login Time: {alert['success_time'].strftime('%H:%M:%S')}\n"

        elif alert["type"] == "Off-Hours Login":
            report += f"Account: {alert['username']}\n"
            report += f"Login Time: {alert['login_time'].strftime('%H:%M:%S')}\n"

        report += "\n"

    return report

def main():
    parse_logs(logfile_entry)

    detect_brute_force()
    detect_password_spraying()
    detect_account_compromise()
    detect_off_hours_logins()

    report = generate_report()

    timestamp = datetime.now().strftime("%d-%m-%y %H-%M-%S")
    report_file_path = f"reports/{timestamp} - REPORT.txt"

    with open(report_file_path, "w") as report_file:
        report_file.write(report)


if __name__ == "__main__":
    main()