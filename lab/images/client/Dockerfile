# Plays both the attacker and the administrator's workstation.
ARG BASE_IMAGE=ubuntu:24.04
FROM ${BASE_IMAGE}
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-client sshpass curl iproute2 \
 && rm -rf /var/lib/apt/lists/* \
 && echo 'throwaway hosttrace lab machine' > /etc/hosttrace-lab
CMD ["sleep", "infinity"]
