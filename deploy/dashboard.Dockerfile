FROM python:3.13-alpine
LABEL com.guardpolicy.demo=live-deploy
WORKDIR /opt/guardpolicy
COPY agent agent
COPY web web
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
ENTRYPOINT ["python3", "-m", "agent", "dashboard"]
