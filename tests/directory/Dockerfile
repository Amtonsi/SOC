# Optional fixture for an isolated test. Not part of the production Compose deployment.
FROM python:3.12.16-slim-bookworm
RUN sed -i 's@http://deb.debian.org@https://deb.debian.org@g' /etc/apt/sources.list.d/debian.sources && \
    apt-get -o Acquire::Retries=2 update && \
    echo 'slapd slapd/no_configuration boolean true' | debconf-set-selections && \
    DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=2 install -y --no-install-recommends slapd=2.5.13+dfsg-5 && \
    rm -rf /var/lib/apt/lists/*
USER 11000
COPY slapd.conf start.sh /fixture/
ENTRYPOINT ["/bin/sh","/fixture/start.sh"]
