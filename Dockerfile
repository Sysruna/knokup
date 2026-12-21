FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN useradd --create-home --uid 1000 knokup
WORKDIR /app
COPY pyproject.toml requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY knokup ./knokup
RUN pip install --no-cache-dir --no-deps .
USER knokup
EXPOSE 8793
CMD ["knokup", "serve", "--host", "0.0.0.0", "--port", "8793"]
