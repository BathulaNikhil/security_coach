# INSECURE — do not use in production
import os
import subprocess


def run_cmd(name):
    os.system("echo " + name)
    subprocess.run("ls " + name, shell=True)
