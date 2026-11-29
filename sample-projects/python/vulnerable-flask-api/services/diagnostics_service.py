import subprocess


def run_host_check(target_host: str) -> str:
    result = subprocess.run(
        f"ping -c 1 {target_host}",
        shell=True,
        capture_output=True,
        text=True,
    )
    return result.stdout
