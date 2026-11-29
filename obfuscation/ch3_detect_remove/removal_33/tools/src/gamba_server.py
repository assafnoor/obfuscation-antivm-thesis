#!/usr/bin/env python3
"""Persistent GAMBA worker for ea_simplify.py: reads JSON lines {"expr":..., "w":...} on stdin and writes
JSON lines {"out": <simplified string>} or {"error": ...}.  usage: gamba_server.py <gamba_src_dir>

GAMBA runs every simplification in a multiprocessing.Process (its own 30 s timeout).  The start method is
fixed to 'fork' (the Linux default up to Python 3.13, used in development): with Python 3.14's new default
'forkserver' the worker never answered when driven through a pipe (Kali, 21-22 Nov 2026; dev log §14)."""
import io, json, multiprocessing, sys, warnings, contextlib


def main():
    warnings.filterwarnings("ignore")
    multiprocessing.set_start_method("fork", force=True)
    sys.path.insert(0, sys.argv[1])
    from simplify_general import simplify_mba
    for line in sys.stdin:
        q = json.loads(line)
        try:
            with contextlib.redirect_stdout(io.StringIO()):     # GAMBA prints progress messages
                r = simplify_mba(q["expr"], int(q["w"]))
            sys.stdout.write(json.dumps({"out": str(r)}) + "\n")
        except Exception as e:
            sys.stdout.write(json.dumps({"error": repr(e)[:200]}) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
