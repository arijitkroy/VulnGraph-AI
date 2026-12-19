"""In-memory archive readers. Never extract paths onto the host."""

from contextlib import contextmanager
import io, zipfile, stat, tarfile, gzip


@contextmanager
def archive(raw, github):
    if raw.startswith(b"PK"):
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            if len(z.filelist) > 3000:
                raise ValueError()
            root = None
            files = {}
            for item in z.filelist:
                if (
                    stat.S_ISLNK(item.external_attr >> 16)
                    or item.flag_bits & 1
                    or item.compress_type not in (0, 8)
                ):
                    raise ValueError()
                path = item.filename
                if github:
                    prefix, sep, path = path.partition("/")
                    if (
                        not sep
                        or not prefix
                        or prefix in (".", "..")
                        or (root and root != prefix)
                    ):
                        raise ValueError()
                    root = prefix
                if item.is_dir():
                    continue
                if path in files:
                    raise ValueError()
                files[path] = (item.file_size, lambda entry=item: z.read(entry))
            yield files
    else:
        if github:
            raise ValueError()
        if raw.startswith(b"\x1f\x8b"):
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f:
                raw = f.read(24000001)
        if len(raw) > 24000000:
            raise ValueError()
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
            files = {}
            for i, item in enumerate(tar):
                if i >= 3000:
                    raise ValueError()
                if item.isdir():
                    continue
                if (
                    not item.isfile()
                    or item.sparse is not None
                    or item.name in files
                    or item.size < 0
                ):
                    raise ValueError()
                files[item.name] = (
                    item.size,
                    lambda entry=item: tar.extractfile(entry).read(),
                )
            yield files
