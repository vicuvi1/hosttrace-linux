# The lab server plus Apache and PHP, for the web shell scenario and the control.
FROM hosttrace-lab-target
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends apache2 libapache2-mod-php \
 && rm -rf /var/lib/apt/lists/* \
 && echo 'ServerName localhost' > /etc/apache2/conf-available/servername.conf && a2enconf -q servername
