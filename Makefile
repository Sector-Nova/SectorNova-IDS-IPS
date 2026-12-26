.PHONY: install frontend test run

install:
	pip install -r backend/requirements.txt
	cd frontend && npm install

frontend:
	cd frontend && npm run build

test:
	python -m unittest discover -s backend/tests

run: frontend
	python scripts/seed_admin.py
	python -m uvicorn backend.app.main:app --host 0.0.0.0 --port 8000
