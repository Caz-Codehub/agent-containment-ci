FROM python:3.12-slim
RUN useradd --create-home --uid 10001 app
WORKDIR /app
COPY containment_ci ./containment_ci
USER app
ENV PYTHONUNBUFFERED=1
CMD ["python", "-m", "containment_ci.stub_server"]
