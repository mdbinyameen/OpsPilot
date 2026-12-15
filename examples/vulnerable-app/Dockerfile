FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends openssl && rm -rf /var/lib/apt/lists/*
WORKDIR /app
RUN openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024 -out /app/demo-rsa-1024.pem
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py ./
CMD ["python", "app.py"]
