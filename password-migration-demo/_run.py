"""
_run.py -- tiny launcher used by the .bat files with the bundled runtime.

The bundled (embeddable) Python does not auto-add the script's folder to
sys.path, so we add the project directory explicitly, then run the requested
script as __main__.  Usage:  python-runtime\\python.exe _run.py app.py
"""
import os
import sys
import runpy

here = os.path.dirname(os.path.abspath(__file__))
os.chdir(here)
sys.path.insert(0, here)

target = sys.argv[1] if len(sys.argv) > 1 else "app.py"
# Rebuild argv so the target script sees itself as argv[0] and its own flags after.
sys.argv = [target] + sys.argv[2:]
runpy.run_path(target, run_name="__main__")
