import os
import sys
import argparse

from pathlib import Path

from alerts import acknowledge
from collector import acquire_lock, load_state, save_state, EXIT_OK, EXIT_FAILED, EXIT_SKIPPED


DEFAULT_HOME = Path(__file__).resolve().parents[2] / "data"


def main(argv=None, home=DEFAULT_HOME):
    p = argparse.ArgumentParser(prog="alerts_cli.py")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("ack").add_argument("alert_id")
    args = p.parse_args(argv)

    home = Path(home)
    fd = acquire_lock(home / "collector.lock")
    if fd is None:
        print("collector is running: try again later", file=sys.stderr)
        return EXIT_SKIPPED
    try:
        path = home / "alerts" / "state.json"
        try:
            state = acknowledge(load_state(path), args.alert_id)
        except ValueError as e:
            print(e, file=sys.stderr)
            return EXIT_FAILED
        save_state(state, path)
        print(f"acked {args.alert_id}")
        return EXIT_OK
    finally:
        os.close(fd)


if __name__ == "__main__":
    sys.exit(main())

