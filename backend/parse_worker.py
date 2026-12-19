import json
import sys

if sys.platform == "linux":
    import resource

    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024**2,) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (30, 30))

from .inventory import inspect_archive

if __name__ == "__main__":
    stream = sys.stdin.buffer
    size = int.from_bytes(stream.read(4), "big")
    previous = json.loads(stream.read(size))
    try:
        result = json.dumps(
            inspect_archive(stream.read(), previous, sys.argv[1] == "github")
        )
    except ImportError:
        sys.exit(3)
    except (OverflowError, MemoryError):
        sys.exit(4)
    if len(result) > 12000000:
        sys.exit(4)
    sys.stdout.buffer.write(result.encode("ascii"))
