import subprocess


def run_cmd(name):
    subprocess.run(["echo", name], check=False)
