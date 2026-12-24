"""Publish only trusted site assets and the reviewed baseline rule pack."""
from pathlib import Path
import shutil

root = Path(__file__).resolve().parents[1]
site = root / "_site"
if site.is_symlink():
    raise SystemExit("Refusing a symlinked site output directory.")
if site.exists():
    shutil.rmtree(site)
site.mkdir(exist_ok=True)
shutil.copytree(root / "web", site / "web", dirs_exist_ok=True)
(site / "rules").mkdir(exist_ok=True)
shutil.copy2(root / "src" / "skill_sentry" / "data" / "baseline.json", site / "rules" / "baseline.json")
(site / ".nojekyll").write_text("")
(site / "index.html").write_text(
    '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
    '<title>Skill Sentry</title><meta http-equiv="refresh" content="0; url=./web/">'
    '<p><a href="./web/">Open Skill Sentry</a></p></html>\n'
)
print("Built _site with web assets and baseline rules only.")
