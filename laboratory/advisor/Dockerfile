FROM python:3.12.16-slim-bookworm AS unpack
WORKDIR /build
COPY cpu_build.py pins.py models.lock.json ./
COPY media/ media/
RUN python -E -s -B cpu_build.py

FROM python:3.12.16-slim-bookworm
WORKDIR /opt/advisor
COPY --from=unpack /opt/cpu /opt/cpu
COPY app.js reader.js casebook.js index.html icon.svg style.css models.lock.json pins.py engine.py policy.py connection.py capacity.py cards.py server.py ./
COPY examples/site.json examples/card.csv examples/events.csv examples/
USER 11010:11010
ENTRYPOINT ["python", "-E", "-s", "-B", "-u", "/opt/advisor/server.py"]
