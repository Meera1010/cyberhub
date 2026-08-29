FROM python:3.10-slim

WORKDIR /app

COPY requirements.txt requirements.lock ./
RUN pip install --no-cache-dir -r requirements.lock

COPY . .

EXPOSE 5000

ENV PORT=5000
ENV FLASK_ENV=production

CMD ["python", "main.py"]
