"""Child process entry point for a resource-limited, network-disabled validator."""

import ctypes
import errno
import os
import resource
import sys

ENGINE_BINARY = "/usr/bin/nuclei"
ENGINE_VERSION = "v3.11.1"


def deny_network() -> None:
    library = ctypes.CDLL("libseccomp.so.2")
    library.seccomp_init.argtypes = (ctypes.c_uint32,)
    library.seccomp_init.restype = ctypes.c_void_p
    library.seccomp_syscall_resolve_name.argtypes = (ctypes.c_char_p,)
    library.seccomp_syscall_resolve_name.restype = ctypes.c_int
    library.seccomp_rule_add.argtypes = (
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_int,
        ctypes.c_uint,
    )
    library.seccomp_load.argtypes = (ctypes.c_void_p,)
    library.seccomp_release.argtypes = (ctypes.c_void_p,)
    default_allow = 0x7FFF0000
    permission_denied = 0x00050000 | errno.EPERM
    context = library.seccomp_init(default_allow)
    if not context:
        raise OSError("could not allocate seccomp policy")
    try:
        for name in ("socket", "socketpair", "socketcall", "io_uring_setup"):
            number = library.seccomp_syscall_resolve_name(name.encode())
            if (
                number != -1
                and library.seccomp_rule_add(context, permission_denied, number, 0) != 0
            ):
                raise OSError("could not apply seccomp rule")
        if library.seccomp_load(context) != 0:
            raise OSError("could not load seccomp policy")
    finally:
        library.seccomp_release(context)


def main() -> None:
    if sys.platform != "linux" or len(sys.argv) != 2 or sys.argv[1] not in {"version", "validate"}:
        sys.exit(125)
    try:
        deny_network()
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_CPU, (8, 8))
        resource.setrlimit(resource.RLIMIT_FSIZE, (2 * 1024**2, 2 * 1024**2))
        resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
        resource.setrlimit(resource.RLIMIT_AS, (4 * 1024**3, 4 * 1024**3))
    except (OSError, ValueError):
        sys.exit(125)
    args = (
        ["-version", "-duc", "-nc"]
        if sys.argv[1] == "version"
        else ["-validate", "-t", "draft.yaml", "-duc", "-ni", "-nc"]
    )
    os.execve(ENGINE_BINARY, [ENGINE_BINARY, *args], dict(os.environ))


if __name__ == "__main__":
    main()
