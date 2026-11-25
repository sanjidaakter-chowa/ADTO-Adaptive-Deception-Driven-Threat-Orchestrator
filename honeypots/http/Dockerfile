FROM python:3.13-slim

WORKDIR /app

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .
COPY templates/ templates/

RUN useradd --create-home --uid 10001 honey \
    && mkdir -p /app/logs \
    && chown -R honey:honey /app

USER honey

EXPOSE 8080

CMD ["python", "-u", "app.py"]
