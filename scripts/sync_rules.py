"""Keep the browser distribution identical to the packaged canonical rules."""
import argparse
from pathlib import Path

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser()
parser.add_argument("--check", action="store_true")
args = parser.parse_args()
source = root / "src" / "skill_sentry" / "data" / "baseline.json"
target = root / "rules" / "baseline.json"
if args.check:
    if not target.is_file() or target.read_bytes() != source.read_bytes():
        raise SystemExit("Browser rules differ from packaged rules. Run python scripts/sync_rules.py.")
else:
    target.parent.mkdir(exist_ok=True)
    target.write_bytes(source.read_bytes())
