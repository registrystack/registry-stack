FROM docker.io/library/python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /opt/intake-status
COPY intake_status.py .
USER 65532:65532
EXPOSE 8080
CMD ["python", "intake_status.py"]
