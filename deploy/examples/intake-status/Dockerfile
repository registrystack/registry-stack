FROM docker.io/library/python:3.15-slim@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /opt/intake-status
COPY intake_status.py .
USER 65532:65532
EXPOSE 8080
CMD ["python", "intake_status.py"]
