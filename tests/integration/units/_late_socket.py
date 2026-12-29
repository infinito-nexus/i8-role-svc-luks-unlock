import socket
import sys
import time
from pathlib import Path

path = Path(sys.argv[1])
with socket.socket(socket.AF_UNIX) as slow:
    slow.bind(str(path))
    time.sleep(1)
    path.chmod(0o600)
    time.sleep(1)
    slow.listen()
    time.sleep(60)
