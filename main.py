import sys

import analyzer
import log_generator

LOG_FILE = "server_logs.txt"
USAGE = """Utilizare:
  python main.py                              meniu interactiv
  python main.py --generate                   generează log-uri
  python main.py --scan [prag] [minute]       scanează (implicit: 5 eșecuri în 5 minute)
  python main.py --check IP                   istoricul unui IP
  python main.py --help                       acest mesaj"""


def load_events():
    """Returnează evenimentele sau None dacă fișierul lipsește."""
    try:
        return analyzer.read_events(LOG_FILE)
    except FileNotFoundError:
        print(f"[!] Nu există {LOG_FILE}. Generează întâi log-urile.")
        return None


def run_generate():
    total = log_generator.generate_logs(LOG_FILE)
    print(f"[+] Am generat {total} linii în {LOG_FILE}")


def run_scan(threshold=analyzer.THRESHOLD, minutes=analyzer.WINDOW_MINUTES):
    events = load_events()
    if events is None:
        return
    attackers = analyzer.analyze(events, analyzer.load_whitelist(), threshold, minutes)
    analyzer.save_blacklist(attackers)

    import reporter  # aici, ca restul comenzilor să meargă și fără matplotlib
    reporter.save_all(attackers, events)

    print(f"[*] {len(events)} evenimente, prag: {threshold} eșecuri în {minutes} minute")
    if not attackers:
        print("[+] Nu au fost detectate atacuri.")
    for a in attackers:
        print(f"    {a['severity']:<8} {a['ip']:<16} {a['failed_attempts']} eșecuri, "
              f"vizați: {', '.join(a['users'])}")
    print("[+] Rapoartele au fost salvate.")


def run_check(ip):
    events = load_events()
    if events is None:
        return
    found = [e for e in events if e["ip"] == ip]
    failed = len([e for e in found if e["status"] == "FAILED_LOGIN"])
    print(f"[*] {ip}: {len(found)} evenimente, {failed} eșuate")
    if ip in analyzer.load_whitelist():
        print("[*] IP-ul este în whitelist.")


def menu():
    while True:
        print("\n=== LogSentinel ===\n1. Generează log-uri\n2. Scanează\n"
              "3. Verifică un IP\n0. Ieșire")
        choice = input("Alege: ").strip()
        if choice == "1":
            run_generate()
        elif choice == "2":
            run_scan()
        elif choice == "3":
            run_check(input("IP: ").strip())
        elif choice == "0":
            break
        else:
            print("[!] Opțiune invalidă.")


def is_positive(text):
    return text.isdecimal() and int(text) > 0


def main():
    args = sys.argv[1:]
    if not args:
        menu()
    elif args == ["--generate"]:
        run_generate()
    elif args[0] == "--scan" and len(args) <= 3:
        if not all(is_positive(value) for value in args[1:]):
            print("[!] Pragul și minutele trebuie să fie numere întregi pozitive.")
        else:
            run_scan(*[int(value) for value in args[1:]])
    elif args[0] == "--check" and len(args) == 2:
        run_check(args[1])
    else:
        print(USAGE)


if __name__ == "__main__":
    main()
