# ❌ Dirty Dockerfile — usado para testear DockerPulse
# Problemas intencionales:
#   - Imagen base antigua con CVEs conocidos
#   - Corre como root
#   - Sin HEALTHCHECK
#   - Instala herramientas innecesarias en producción
#   - No usa multi-stage build

FROM python:3.9

RUN apt-get update && apt-get install -y \
    curl \
    wget \
    vim \
    git \
    netcat \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . .

EXPOSE 8080

CMD ["python", "app.py"]
