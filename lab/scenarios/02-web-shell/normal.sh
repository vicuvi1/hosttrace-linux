#!/bin/bash
# Visitors use the shop, and the administrator logs in as usual.
set -eu
. /lab/lib/guard.sh 2>/dev/null || { echo "REFUSED: runs only inside the hosttrace lab" >&2; exit 97; }
for path in / /css/site.css / /index.php /favicon.ico; do curl -s -o /dev/null --interface "$ADMIN_IP" -A 'Mozilla/5.0 (visitor)' "http://$TARGET_IP$path" || true; done
printf 'not really a picture' > /tmp/cat.png
curl -s -o /dev/null --interface "$ADMIN_IP" -A 'Mozilla/5.0 (visitor)' -F avatar=@/tmp/cat.png "http://$TARGET_IP/upload.php"
bash /lab/lib/normal.sh "$1"
