FROM python:3.11-slim

# Install Trivy so the container can scan images without Docker-in-Docker
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates \
    && curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
       | sh -s -- -b /usr/local/bin \
    && apt-get purge -y curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy only what pip needs first (better layer caching)
COPY pyproject.toml README.md ./
COPY src/ ./src/

RUN pip install --no-cache-dir .

# Mount /var/run/docker.sock at runtime so Trivy can reach local images
VOLUME ["/var/run/docker.sock"]

ENTRYPOINT ["dockerpulse"]
