# vuln-app -- intentionally SSRF-vulnerable lab web app.
#
# The only service published to the host. Sits on both `edge` and `internal`,
# so an SSRF through it can reach services the client cannot. Pure stdlib
# Python, no third-party packages. Never expose this outside the lab.

FROM python:3.12-alpine

WORKDIR /app
COPY app.py .

RUN adduser -D appuser
USER appuser

EXPOSE 8080
CMD ["python", "-u", "app.py"]
