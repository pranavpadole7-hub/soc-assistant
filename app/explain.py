def compute_severity(event_type, rep_score, anomaly_score):
    base = 10
    if event_type in ("fim_change","malware","priv_esc"):
        base = 60
    if anomaly_score:
        base += int(anomaly_score * 30)
    if rep_score:
        base += int(rep_score * 30)
    return max(0, min(100, base))

def reason(event_type, rep_score, anomaly_score):
    reasons = []
    if event_type == "fim_change":
        reasons.append("Critical file change detected")
    if event_type == "auth_failure":
        reasons.append("Multiple auth failures")
    if anomaly_score and anomaly_score > 0.5:
        reasons.append("High anomaly vs baseline")
    if rep_score and rep_score > 0.3:
        reasons.append("Threat intelligence indicates suspicious reputation")
    return "; ".join(reasons) or "Rule match"
