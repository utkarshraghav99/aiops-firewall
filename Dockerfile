FROM python:3.12-slim
WORKDIR /app
COPY firewall.py .
USER 65534:65534
ENTRYPOINT ["python", "firewall.py"]
