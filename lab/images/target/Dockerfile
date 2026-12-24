# The throwaway server that gets "attacked". Never publish a port from it.
ARG BASE_IMAGE=ubuntu:24.04
FROM ${BASE_IMAGE}
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-server rsyslog cron sudo curl iproute2 procps tzdata logrotate \
 && rm -rf /var/lib/apt/lists/* \
 && sed -i 's/^module(load="imklog"/#&/' /etc/rsyslog.conf \
 && sed -i 's/^session *required *pam_loginuid.so/session optional pam_loginuid.so/' /etc/pam.d/sshd /etc/pam.d/cron \
 && mkdir -p /run/sshd \
 && touch /var/log/wtmp /var/log/btmp && chgrp utmp /var/log/wtmp /var/log/btmp && chmod 664 /var/log/wtmp && chmod 660 /var/log/btmp \
 && echo 'throwaway hosttrace lab machine' > /etc/hosttrace-lab
COPY start.sh /usr/local/sbin/lab-start
CMD ["/usr/local/sbin/lab-start"]
