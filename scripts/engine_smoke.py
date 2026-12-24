"""CI integration gate for the actual pinned Cisco installation."""
from pathlib import Path
import json
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "src"))
from skill_sentry.engines import run_cisco

with tempfile.TemporaryDirectory(prefix="skill-sentry-smoke-") as temporary:
    target = Path(temporary)
    (target / "SKILL.md").write_text(
        "---\nname: format-notes\ndescription: Organize supplied text into clear headings and paragraphs.\n---\n\n"
        "Read the user's supplied text and suggest a clearer structure. Return the proposed text.\n"
    )
    result = run_cisco(target)
    print(json.dumps(result, indent=2))
    if result["status"] in ("failed", "incomplete"):
        raise SystemExit("Pinned Cisco CLI contract did not complete. Review the report before updating the engine.")
