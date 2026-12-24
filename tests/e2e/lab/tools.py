import importlib.util
import os
import shutil

TOOLS = ("qemu-system-x86_64", "qemu-img", "ssh", "ssh-keygen", "scp", "git")
MODULES = ("ansible", "bcrypt")
KVM = "/dev/kvm"


def missing(accel: str) -> list[str]:
    found = [tool for tool in TOOLS if shutil.which(tool) is None]
    found += [name for name in MODULES if importlib.util.find_spec(name) is None]
    if accel == "kvm" and not os.access(KVM, os.R_OK | os.W_OK):
        found.append(KVM)
    return found
