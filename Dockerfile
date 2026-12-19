FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY pyproject.toml README.md ./
COPY sql ./sql
COPY src ./src
COPY data ./data
COPY evals ./evals

RUN pip install --upgrade pip && pip install .

EXPOSE 8000

CMD ["uvicorn", "copilot.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
