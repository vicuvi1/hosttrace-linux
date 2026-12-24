# Fetches the few packages the VM needs. The VM itself has no internet access.
ARG BASE_IMAGE=ubuntu:24.04
FROM ${BASE_IMAGE}
RUN mkdir /debs && cd /debs && apt-get update && apt-get download auditd libauparse0t64 sshpass
