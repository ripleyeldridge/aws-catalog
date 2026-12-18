FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir . && useradd --uid 10001 --create-home catalog
USER catalog
EXPOSE 8080
CMD ["aws-catalog-web", "--host", "0.0.0.0", "--snapshot", "/data/latest.json"]
