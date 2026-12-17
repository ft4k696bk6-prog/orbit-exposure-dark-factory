FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    EXPOSURE_DATA=/data

WORKDIR /opt/exposure
COPY src/ ./
RUN mkdir -p /data

ENV PORT=8080
EXPOSE 8080

# Single process, no daemon; the container's PID 1 is the server.
CMD ["python", "server.py"]
