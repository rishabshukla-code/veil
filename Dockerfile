FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    VEIL_ENV=production VEIL_DATA_DIR=/data HOST=0.0.0.0 PORT=8000
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY veil ./veil
COPY static ./static
COPY server.py .
# Fail the build on an invalid policy.
RUN python -c "from veil.policy import validate, load_policy; import pathlib; load_policy(pathlib.Path('veil/policies.yaml'))"
RUN useradd --uid 10001 --no-create-home veil && mkdir -p /data && chown veil /data
USER veil
VOLUME /data
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/readyz').status == 200 else 1)"
# VEIL_API_KEYS must be supplied at run time (production refuses to start without it).
CMD ["python", "server.py"]
