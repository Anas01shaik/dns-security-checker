FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
EXPOSE 8000
# One worker with many threads: scan results are held in memory, so every request must reach the same process.
CMD ["sh", "-c", "gunicorn -w 1 --threads 16 --timeout 90 -b 0.0.0.0:${PORT:-8000} app:app"]
