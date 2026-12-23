import os
import pwd
import socket
import sys
import time

WAIT = 0.5


def listen(ports):
    family = socket.AF_INET6 if socket.has_dualstack_ipv6() else socket.AF_INET
    dual = family == socket.AF_INET6
    servers = [
        socket.create_server(("", int(port)), family=family, dualstack_ipv6=dual)
        for port in ports
    ]
    print(f"{len(servers)} ports open", flush=True)
    time.sleep(3600)


def connect(user, source, target, port):
    os.setuid(pwd.getpwnam(user).pw_uid)
    try:
        socket.create_connection((target, int(port)), WAIT, (source, 0)).close()
    except OSError:
        sys.exit(1)


if __name__ == "__main__":
    if sys.argv[1] == "listen":
        listen(sys.argv[2:])
    else:
        connect(*sys.argv[2:])
