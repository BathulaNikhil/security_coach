# INSECURE — do not use in production
import os
from flask import request


def handle():
    name = request.args.get("name")
    os.system("echo " + name)
