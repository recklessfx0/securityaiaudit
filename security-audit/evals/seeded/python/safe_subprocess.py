import re
import subprocess


def ping(host: str):
    if not re.fullmatch(r"[a-z0-9.-]{1,253}", host):
        raise ValueError("bad host")
    return subprocess.run(
        ["ping", "-c", "1", host],
        shell=False,
        check=False,
        timeout=5,
        capture_output=True,
    )
