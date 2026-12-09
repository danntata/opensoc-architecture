import importlib.util
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "pipeline"))


def load_misp_integration():
    """Import wazuh/integrations/custom-misp.py (hyphenated filename)."""
    spec = importlib.util.spec_from_file_location("custom_misp", ROOT / "wazuh/integrations/custom-misp.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod
