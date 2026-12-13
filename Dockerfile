FROM python:3.11-slim

WORKDIR /app

# Install dependencies
COPY pyproject.toml ./
RUN pip install --no-cache-dir -e .

# Copy source
COPY src/ ./src/
COPY daemons/ ./daemons/

# Create non-root user
RUN useradd --create-home cyber && chown -R cyber:cyber /app
USER cyber

EXPOSE 8080

CMD ["python", "-m", "cyberrouter.gateway.main"]