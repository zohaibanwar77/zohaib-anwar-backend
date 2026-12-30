FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
# ShellHunt-Pro frontend scanner is copied in at deploy time (see README)
COPY ShellHunt-Pro ./ShellHunt-Pro
ENV SHELLHUNT_PATH=/app/ShellHunt-Pro DATABASE_PATH=/data/portal.db
RUN mkdir -p /data
EXPOSE 8000
CMD ["uvicorn","app.main:app","--host","0.0.0.0","--port","8000"]
