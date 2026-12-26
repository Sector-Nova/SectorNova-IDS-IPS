FROM node:20-alpine AS frontend-build
WORKDIR /app/frontend
COPY frontend/package*.json ./
RUN npm install
COPY frontend/ ./
RUN npm run build

FROM python:3.11-slim
WORKDIR /app
COPY backend/requirements.txt ./backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt
COPY backend/ ./backend/
COPY ml/ ./ml/
COPY data/samples/ ./data/samples/
COPY scripts/seed_admin.py ./scripts/seed_admin.py
COPY scripts/run_server.py ./scripts/run_server.py
COPY --from=frontend-build /app/frontend/dist ./frontend/dist
ENV FRONTEND_DIST=/app/frontend/dist
EXPOSE 8000
CMD ["sh", "-c", "python scripts/seed_admin.py && export PYTHONPATH=/app && exec python scripts/run_server.py"]
