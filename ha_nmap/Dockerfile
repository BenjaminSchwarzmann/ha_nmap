FROM python:3.12-alpine

RUN apk add --no-cache nmap iproute2 ca-certificates tzdata

WORKDIR /app

COPY ha_nmap.py /app/ha_nmap.py
COPY run.sh /app/run.sh

RUN chmod 755 /app/run.sh

ENV PYTHONUNBUFFERED=1

CMD ["/app/run.sh"]
