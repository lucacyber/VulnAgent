.PHONY: help install fixtures seed tools test scenarios docs diagrams lint clean all

PYTHON ?= python3
export PYTHONPATH := src

help:
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

install:          ## install the package and the development extras
	$(PYTHON) -m pip install -e ".[dev]"

fixtures:         ## regenerate the Tenable export fixtures
	$(PYTHON) scripts/generate_fixtures.py

seed:             ## rebuild the information system from the synthetic dataset
	$(PYTHON) -m vulnagent.sidb.seed --reset

tools:            ## list the tools the MCP server publishes
	$(PYTHON) -m vulnagent.harness.cli tools

test:             ## unit tests
	$(PYTHON) -m pytest -q

scenarios:        ## the functional scenario set, priced as a paid model
	$(PYTHON) -m vulnagent.harness.cli scenarios --price-per-mtok "0.15,0.60" \
		--out docs/test-results.json

docs:             ## regenerate docs/tools.md from the live server
	$(PYTHON) scripts/generate_tool_docs.py

diagrams:         ## render the PlantUML diagrams (needs plantuml.jar)
	cd docs/diagrams && for f in *.puml; do \
		java -jar $${PLANTUML_JAR:-plantuml.jar} -tsvg $$f; \
		java -jar $${PLANTUML_JAR:-plantuml.jar} -tpng -SdpiScale=2 $$f; \
	done

lint:             ## ruff
	$(PYTHON) -m ruff check src tests scripts

clean:            ## remove the database, the logs and the caches
	rm -rf data/*.db logs .pytest_cache .ruff_cache
	find . -name __pycache__ -type d -exec rm -rf {} +

all: fixtures seed test scenarios docs  ## full rebuild
