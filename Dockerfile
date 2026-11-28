# Build either app:  docker build --build-arg APP=vulnerable -t notes-app .
#                    docker build --build-arg APP=secure     -t notes-app .
FROM python:3.12-slim

ARG APP=vulnerable
ENV APP=${APP} HOST=0.0.0.0 PORT=5000 PYTHONDONTWRITEBYTECODE=1

RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 appuser \
    && mkdir -p /srv/securenotes/files && echo "hello" > /srv/securenotes/files/readme.txt

WORKDIR /srv/app
COPY app/${APP}/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app/${APP}/ .
RUN chown -R appuser:appuser /srv/app

USER appuser
EXPOSE 5000
HEALTHCHECK CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:5000/')" || exit 1

# Secure app runs under gunicorn; vulnerable app uses the Flask dev server on purpose.
CMD ["sh", "-c", "python -c 'import app; app.init_db()' && if [ \"$APP\" = secure ]; then gunicorn -b 0.0.0.0:5000 app:app; else python app.py; fi"]
