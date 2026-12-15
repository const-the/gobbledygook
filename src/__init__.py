import sys
from pathlib import Path

_api_src = str(Path(__file__).resolve().parent.parent / "api" / "src")
if _api_src not in sys.path:
    sys.path.insert(0, _api_src)
