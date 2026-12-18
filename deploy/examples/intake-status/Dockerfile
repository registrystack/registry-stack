FROM docker.io/library/python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /opt/intake-status
COPY intake_status.py .
USER 65532:65532
EXPOSE 8080
CMD ["python", "intake_status.py"]
