import runpy
from pathlib import Path

CURRENT_FILE = Path(__file__).resolve()
PROJECT_ROOT = CURRENT_FILE.parents[1]
TARGET_FILE = PROJECT_ROOT / "app" / "pages" / CURRENT_FILE.name

if not TARGET_FILE.exists():
    raise FileNotFoundError(f"Linked page not found: {TARGET_FILE}")

runpy.run_path(str(TARGET_FILE), run_name="__main__")