import subprocess

ALLOWED_HOSTS = frozenset({"status.internal", "db-replica.internal"})


def run_host_check(target_host: str) -> str:
    if target_host not in ALLOWED_HOSTS:
        raise ValueError("Host not in diagnostics allowlist")
    result = subprocess.run(
        ["ping", "-c", "1", target_host],
        shell=False,
        capture_output=True,
        text=True,
        check=False,
    )
    return result.stdout
