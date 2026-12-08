
import random
from datetime import datetime, timedelta

random.seed(42)

ATTACKERS = [
    "203.0.113.45",
    "198.51.100.23",
    "192.0.2.77"
]

USERS_TRIED = [
    "root", "admin", "test", "oracle",
    "ubuntu", "user", "postgres"
]

NORMAL_IPS = ["192.168.1.10", "192.168.1.22"]
REAL_USERS = ["sansr", "deploy"]

lines = []
t = datetime(2026, 12, 8, 2, 0, 0)


def stamp(ts):
    return ts.strftime("%b %d %H:%M:%S")


# Simulated brute-force attempts
for ip in ATTACKERS:
    for _ in range(random.randint(25, 40)):
        t += timedelta(seconds=random.randint(1, 4))

        user = random.choice(USERS_TRIED)
        port = random.randint(40000, 60000)
        pid = random.randint(1000, 9999)

        if user in ("root", "ubuntu"):
            message = f"Failed password for {user}"
        else:
            message = f"Failed password for invalid user {user}"

        lines.append(
            f"{stamp(t)} server sshd[{pid}]: "
            f"{message} from {ip} port {port} ssh2"
        )

    t += timedelta(minutes=random.randint(10, 30))


# Simulated normal login activity
for _ in range(12):
    t += timedelta(minutes=random.randint(5, 20))

    ip = random.choice(NORMAL_IPS)
    user = random.choice(REAL_USERS)
    port = random.randint(40000, 60000)
    pid = random.randint(1000, 9999)

    if random.random() < 0.2:
        lines.append(
            f"{stamp(t)} server sshd[{pid}]: "
            f"Failed password for {user} from {ip} "
            f"port {port} ssh2"
        )
        t += timedelta(seconds=5)

    lines.append(
        f"{stamp(t)} server sshd[{pid}]: "
        f"Accepted password for {user} from {ip} "
        f"port {port} ssh2"
    )


# Suspicious successful login after attack attempts
t += timedelta(minutes=3)

lines.append(
    f"{stamp(t)} server sshd[4321]: "
    "Accepted password for admin from "
    "203.0.113.45 port 55555 ssh2"
)


# Write sample log file
with open("samples/auth.log", "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")

print(f"Created samples/auth.log with {len(lines)} lines")
