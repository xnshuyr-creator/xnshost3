FROM python:3.11-slim

# System tools + Node.js 20 & npm install karna
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl ca-certificates bash git \
    && curl -fsSL https://deb.nodesource.com/setup_20.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Python dependencies install karna
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Baaki project files copy karna
COPY . .

# Start server
CMD ["python", "h2.py"]
