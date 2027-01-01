# Deliberately unsafe, never run: Bandit must report B602.
import subprocess

subprocess.call(input(), shell=True)
