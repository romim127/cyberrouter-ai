FROM python:3.11-slim

WORKDIR /app

# Copy the package before installing it
COPY pyproject.toml ./
COPY src/ ./src/
RUN pip install --no-cache-dir .
COPY daemons/ ./daemons/

# Create non-root user
RUN useradd --create-home cyber && chown -R cyber:cyber /app
USER cyber

EXPOSE 8080

CMD ["python", "-m", "uvicorn", "cyberrouter.gateway.main:app", "--host", "0.0.0.0", "--port", "8080"]