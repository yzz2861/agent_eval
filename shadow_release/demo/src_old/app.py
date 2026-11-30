import pickle
import subprocess

TEMPLATE = "rotate --db main"


def rotate(blob):
    exec("cmd = '%s'" % TEMPLATE)
    data = pickle.loads(blob)
    return subprocess.call("ls -l /tmp", shell=True)

