#!/usr/bin/python3
# WANT_JSON
import json
import os
import sys
from pathlib import Path

asked = json.loads(Path(sys.argv[1]).read_text())["id"]
Path(os.environ["INSTALLED"]).write_text("\n".join(asked))
print(json.dumps({"changed": False}))
