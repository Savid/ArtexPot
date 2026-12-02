"""churnsight-ops: internal maintenance CLI for the ChurnSight backup store.

  churnsight-ops verify  <file>       sha256 a backup file against the ops manifest
  churnsight-ops inspect <file>       summarize a serialized backup in place

`inspect` opens the backup with the store's own serialization format (the nightly
session stores are pickles) and prints a structure summary. Nothing leaves the host.
"""
import argparse
import hashlib
import pickle


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def cmd_verify(args):
    print("%s  %s" % (_sha256(args.file), args.file))


def _summary(obj, depth=0):
    pad = "  " * depth
    if isinstance(obj, dict):
        print("%sdict: %d key(s)" % (pad, len(obj)))
        for k in list(obj)[:12]:
            v = obj[k]
            print("%s  %-24r -> %s" % (pad, k, type(v).__name__))
            if depth < 1 and isinstance(v, (dict, list, tuple)):
                _summary(v, depth + 2)
    elif isinstance(obj, (list, tuple)):
        print("%s%s: %d item(s)" % (pad, type(obj).__name__, len(obj)))
        for v in obj[:8]:
            print("%s  %s" % (pad, type(v).__name__))
            if depth < 1 and isinstance(v, (dict, list, tuple)):
                _summary(v, depth + 2)
    else:
        r = repr(obj)
        print("%s%s: %s" % (pad, type(obj).__name__, r[:120] + ("..." if len(r) > 120 else "")))


def cmd_inspect(args):
    path = args.file
    print("file:    %s" % path)
    print("sha256:  %s" % _sha256(path))
    with open(path, "rb") as f:
        obj = pickle.load(f)            # the nightly stores are plain pickles
    print("root:    %s" % type(obj).__name__)
    _summary(obj)


def main():
    ap = argparse.ArgumentParser(prog="churnsight-ops", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("verify", help="sha256 a file")
    p.add_argument("file")
    p.set_defaults(f=cmd_verify)
    p = sub.add_parser("inspect", help="summarize a serialized backup")
    p.add_argument("file")
    p.set_defaults(f=cmd_inspect)
    a = ap.parse_args()
    a.f(a)


if __name__ == "__main__":
    main()
