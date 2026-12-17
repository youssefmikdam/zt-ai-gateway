FROM python:3.11-slim
RUN pip install --no-cache-dir fastapi uvicorn
COPY main.py /srv/main.py
WORKDIR /srv
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "9999"]
