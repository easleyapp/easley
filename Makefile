TAILWIND ?= tailwindcss
UV ?= uv
PYTHON ?= python3
WEB_DIR := src/easley_core/web
ARGS ?=
EASLEY_ENV ?= dev

.PHONY: css build test packages check run dev

css:
	$(TAILWIND) -i $(WEB_DIR)/styles/tailwind.css -o $(WEB_DIR)/static/app.min.css --minify

build: css
	$(UV) build --all-packages

test: css
	$(UV) run --locked --all-packages pytest -q

packages: css
	$(PYTHON) scripts/check_packages.py --uv $(UV)

check: test packages

run: css
	EASLEY_ENV=$(EASLEY_ENV) $(UV) run --locked easley serve $(ARGS)

dev: run
