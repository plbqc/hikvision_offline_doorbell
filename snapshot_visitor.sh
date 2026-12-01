#!/bin/bash
set -euo pipefail
D=/opt/data/homeassistant/.homeassistant
TS=$(date +%Y-%m-%d_%H-%M-%S)
mkdir -p "$D/www/doorbell" "$D/media/doorbell_visitors"
python3 /opt/data/hikvision/hik_snapshot.py \
    --host 10.0.2.194 --user admin --password <doorbell_password> \
    --sdk-dir /opt/data/hikvision/lib \
    --out "$D/media/doorbell_visitors/$TS.jpg"
cp "$D/media/doorbell_visitors/$TS.jpg" "$D/www/doorbell/funnyrandompeople.jpg"
