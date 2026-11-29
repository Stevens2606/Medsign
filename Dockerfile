FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt gunicorn

COPY . .

# /data menyimpan kunci server dan citra bertanda tangan (dipasang sebagai volume)
RUN useradd --create-home app && mkdir -p /data && chown -R app:app /data /app
USER app

EXPOSE 8000

# --preload: init_db() dan seed_admin() hanya jalan sekali, bukan per worker.
# --forwarded-allow-ips: percaya header X-Forwarded-Proto dari Caddy (satu jaringan Docker).
CMD ["gunicorn", "--preload", "--workers", "2", "--threads", "2", "--timeout", "90", \
     "--bind", "0.0.0.0:8000", "--forwarded-allow-ips", "*", "--access-logfile", "-", "app:app"]