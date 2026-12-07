"""Motorul de detecție: fereastră de timp, whitelist, severitate, conturi compromise."""
import time

THRESHOLD = 5        # eșecuri necesare
WINDOW_MINUTES = 5   # în cât timp


def parse_line(line):
    """Transformă o linie în dicționar; returnează None dacă linia e stricată."""
    parts = line.strip().split(" - ")
    if len(parts) != 3:
        return None
    try:
        date_text, ip = parts[0].split("] IP: ")
        timestamp = time.mktime(time.strptime(date_text[1:], "%Y-%m-%d %H:%M:%S"))
        status = parts[1].split("STATUS: ")[1]
        user = parts[2].split("USER: ")[1]
    except (ValueError, IndexError):
        return None
    return {"time": timestamp, "ip": ip, "status": status, "user": user}


def read_events(filename):
    """Citește toate liniile valide, ordonate după timp."""
    events = []
    with open(filename, "r", encoding="utf-8") as file:
        for line in file:
            event = parse_line(line)
            if event:
                events.append(event)
    return sorted(events, key=lambda event: event["time"])


def load_whitelist(filename="whitelist.txt"):
    """Returnează un set cu IP-urile de încredere."""
    try:
        with open(filename, "r", encoding="utf-8") as file:
            return {line.strip() for line in file
                    if line.strip() and not line.startswith("#")}
    except FileNotFoundError:
        return set()


def max_in_window(times, window_seconds):
    """Numărul maxim de momente care încap într-o fereastră (lista e sortată)."""
    best = 0
    start = 0
    for end in range(len(times)):
        while times[end] - times[start] > window_seconds:
            start += 1
        best = max(best, end - start + 1)
    return best


def get_severity(burst, compromised):
    if compromised:
        return "CRITIC"
    if burst >= 15:
        return "RIDICAT"
    return "MEDIU"


def analyze(events, whitelist, threshold=THRESHOLD, window_minutes=WINDOW_MINUTES):
    """Returnează o listă de atacatori (dicționare), cei mai activi primii."""
    failed = {}          # ip -> lista momentelor eșuate
    users = {}           # ip -> set de utilizatori vizați
    compromised = set()  # IP-uri cu SUCCESS imediat după un atac

    for event in events:
        ip = event["ip"]
        if ip in whitelist:
            continue
        if event["status"] == "FAILED_LOGIN":
            failed.setdefault(ip, []).append(event["time"])
            users.setdefault(ip, set()).add(event["user"])
        elif event["status"] == "SUCCESS":
            limit = event["time"] - window_minutes * 60
            recent = [t for t in failed.get(ip, []) if t >= limit]
            if len(recent) >= threshold:
                compromised.add(ip)

    attackers = []
    for ip, times in failed.items():
        burst = max_in_window(times, window_minutes * 60)
        if burst >= threshold:
            attackers.append({
                "ip": ip,
                "failed_attempts": len(times),
                "max_in_window": burst,
                "users": sorted(users[ip]),
                "severity": get_severity(burst, ip in compromised),
            })
    return sorted(attackers, key=lambda a: a["failed_attempts"], reverse=True)


def save_blacklist(attackers, filename="blacklist.txt"):
    with open(filename, "w", encoding="utf-8") as file:
        for attacker in attackers:
            file.write(attacker["ip"] + "\n")
