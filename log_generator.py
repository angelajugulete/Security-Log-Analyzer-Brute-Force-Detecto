"""Generează log-uri simulate: trafic normal și mai multe scenarii de atac."""
import random
import time

NORMAL_IPS = ["192.168.1.10", "192.168.1.23", "192.168.1.45", "192.168.1.77", "10.0.0.5"]
# Adrese rezervate pentru documentație: nu aparțin nimănui.
ATTACKER_IPS = ["203.0.113.50", "198.51.100.23", "192.0.2.99"]
SLOW_IP = "192.168.1.200"   # greșește des, dar rar în timp (nu e atac rapid)
TRUSTED_IP = "10.0.0.100"   # scanerul intern, trecut în whitelist.txt
NORMAL_USERS = ["ana", "mihai", "elena", "andrei"]
TARGET_USERS = ["admin", "root", "test"]


def random_start():
    """Un moment aleator din ultimele 24 de ore."""
    return time.time() - random.randint(600, 86000)


def normal_traffic(count):
    events = []
    for _ in range(count):
        status = random.choices(["SUCCESS", "FAILED_LOGIN"], weights=[97, 3])[0]
        events.append((random_start(), random.choice(NORMAL_IPS),
                       status, random.choice(NORMAL_USERS)))
    return events


def burst_attack(ip, attempts, users):
    """Multe încercări eșuate în cel mult 4 minute."""
    start = random_start()
    return [(start + random.randint(0, 240), ip, "FAILED_LOGIN", random.choice(users))
            for _ in range(attempts)]


def slow_user(ip, attempts=8):
    """O greșeală la fiecare 2 ore."""
    now = time.time()
    return [(now - i * 7200 - 60, ip, "FAILED_LOGIN", "elena") for i in range(attempts)]


def generate_logs(filename="server_logs.txt", normal_count=100):
    """Scrie log-urile în fișier și returnează numărul de linii."""
    events = normal_traffic(normal_count)

    for ip in ATTACKER_IPS:
        events += burst_attack(ip, random.randint(15, 20), TARGET_USERS)

    # Primul atacator ghicește parola: SUCCESS după ultimul eșec
    first_ip = ATTACKER_IPS[0]
    last_fail = max(event[0] for event in events if event[1] == first_ip)
    events.append((last_fail + 5, first_ip, "SUCCESS", "admin"))

    events += slow_user(SLOW_IP)
    events += burst_attack(TRUSTED_IP, 10, ["test"])
    events.sort()  # ordine cronologică

    with open(filename, "w", encoding="utf-8") as file:
        for timestamp, ip, status, user in events:
            date_text = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(timestamp))
            file.write(f"[{date_text}] IP: {ip} - STATUS: {status} - USER: {user}\n")

    return len(events)


if __name__ == "__main__":
    count = generate_logs()
    print(f"Test generator: {count} linii create.")
