# The lab server plus Apache and PHP, for the web shell scenario and the control.
# Two ordinary packages are downloaded but not installed: the lab network has no
# way out, and the control server installs them during its working day.
FROM hosttrace-lab-target
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends apache2 libapache2-mod-php \
 && mkdir -p /srv/packages && cd /srv/packages && apt-get download at htop libnl-3-200 libnl-genl-3-200 \
 && rm -rf /var/lib/apt/lists/* \
 && echo 'ServerName localhost' > /etc/apache2/conf-available/servername.conf && a2enconf -q servername
