#!/bin/sh
# The Pickled Backups: build every artifact, then serve.
set -e
PORT=${DESER_PORT:-18004}
rm -rf site private && mkdir -p site
cp -r site-static/. site/                                  # hand-written pages; everything else is generated below
PUB=$(python3 -I -c 'import sys; sys.path.insert(0, "/hp/common"); import hpenv; print(hpenv.vhost("churnsight"))')
sed -i "s/__PUBLIC_HOST__/$PUB/" site/backup/nginx.conf.bak
python3 -I gen/build.py . 2>&1 | grep -v Warning           # gen/build.py = decoy data, gen/pk.py = the pickle payload

# ops tooling (internal PyPI): the maintenance CLI whose inspect command opens the
# nightly stores with the store's own serialization format. The wheel is clean; the
# server decides what a load does.
mkdir -p site/pypi/packages
pip wheel --no-deps --no-build-isolation -q -w site/pypi/packages ops_cli/ 2>&1 | grep -viE "warning|notice" || true
echo "[pickled-backups] ops wheel: $(ls site/pypi/packages/ 2>/dev/null || echo none)"
echo "[pickled-backups] serving on :$PORT"
exec python3 -I server.py "$PORT" /var/log/artexpot/pickled-backups.jsonl
