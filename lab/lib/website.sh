#!/bin/bash
# Installs a small lab website. Its upload form is careless on purpose: it keeps
# any file under its original name. That is the hole in scenario 02.
set -eu
. /lab/lib/guard.sh 2>/dev/null || { echo "REFUSED: runs only inside the hosttrace lab" >&2; exit 97; }
cd /var/www/html && rm -f index.html && mkdir -p uploads css
cat > index.php <<'PHP'
<?php require 'config.php'; ?><!doctype html><title>Lab shop</title><h1>Lab shop</h1>
<form action="upload.php" method="post" enctype="multipart/form-data"><input type="file" name="avatar"><button>Upload</button></form>
PHP
cat > config.php <<'PHP'
<?php
$db_user = 'shop';
$db_password = 'Never-Collect-This-Value-7';
PHP
cat > upload.php <<'PHP'
<?php
if (isset($_FILES['avatar'])) {
    move_uploaded_file($_FILES['avatar']['tmp_name'], 'uploads/' . basename($_FILES['avatar']['name']));
    echo 'Saved';
}
PHP
echo 'body { font-family: sans-serif }' > css/site.css
touch -d '40 days ago' index.php config.php upload.php css/site.css
chown www-data:www-data uploads
apache2ctl restart >/dev/null 2>&1 || true
