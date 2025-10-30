FROM python:3.11-slim

# Set working directory
WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    sqlite3 \
    cron \
    && rm -rf /var/lib/apt/lists/*

# Copy application files
COPY . /app/

# Install Python dependencies
RUN pip install --no-cache-dir flask requests

# Create data and logs directories
RUN mkdir -p /app/data /app/logs

# Set permissions
RUN chmod +x /app/scripts/*.py
RUN chmod +x /app/start_app.sh

# Expose Flask port (will use >1900 via docker run -p)
EXPOSE 5001

# Setup cron job for data collection (every 10 minutes)
RUN echo "*/10 * * * * cd /app/scripts && /usr/local/bin/python3 collect_dns_data.py >> /app/logs/cron.log 2>&1" > /etc/cron.d/dns-collector
RUN chmod 0644 /etc/cron.d/dns-collector
RUN crontab /etc/cron.d/dns-collector

# Create startup script that runs cron and Flask
RUN echo '#!/bin/bash\n\
service cron start\n\
cd /app\n\
python3 app.py\n\
' > /app/start.sh && chmod +x /app/start.sh

# Run startup script
CMD ["/app/start.sh"]
