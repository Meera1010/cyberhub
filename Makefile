.PHONY: install run test docker-build docker-run clean

install:
	pip install -r requirements.lock

run:
	python app.py

test:
	python -m pytest

docker-build:
	docker build -t cyberhub:latest .

docker-run:
	docker run -p 5000:5000 cyberhub:latest

clean:
	find . -type d -name "__pycache__" -exec rm -rf {} +
	rm -f cyberhub.db
