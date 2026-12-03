FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT=8080
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY vibe_publisher ./vibe_publisher

RUN useradd --uid 10001 --create-home publisher
USER 10001

CMD ["sh", "-c", "exec uvicorn --factory vibe_publisher.app:app_factory --host 0.0.0.0 --port ${PORT} --proxy-headers --timeout-keep-alive 75"]
