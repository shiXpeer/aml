FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
RUN useradd --create-home --uid 10001 aml
COPY pyproject.toml ./
COPY app ./app
COPY config ./config
RUN pip install --no-cache-dir . && chown -R aml:aml /app
USER aml
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/health',timeout=3)"
CMD ["uvicorn","app.server:app","--host","0.0.0.0","--port","8787","--no-access-log"]
