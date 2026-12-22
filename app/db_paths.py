"""Storage locations (kept separate so db and vault can both import them)."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = Path(os.environ.get("TRACESURE_DATA", ROOT / "data"))
DATA.mkdir(parents=True, exist_ok=True)
