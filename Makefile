PYTHON ?= $(shell if [ -x .venv/bin/python ]; then echo .venv/bin/python; else echo python3; fi)
NUCLEI ?= nuclei
TARGET ?= https://example.com

.PHONY: help validate test dedupe advisories manifest update update-apply scan scan-critical scan-urgent scan-all

help:
	@echo "make validate      - nuclei -validate -t templates"
	@echo "make test          - run local positive/negative fixture tests"
	@echo "make dedupe        - duplicate ID and policy report"
	@echo "make manifest      - build docs/templates.md and templates.manifest.json"
	@echo "make advisories    - refresh data/advisories.json and docs/coverage.md"
	@echo "make update        - fetch upstream sources and refresh reports"
	@echo "make update-apply  - fetch and import new non-ignored upstream templates"
	@echo "make scan TARGET=https://site.tld          - safe scan, critical+high, no intrusive"
	@echo "make scan-critical TARGET=https://site.tld - critical+high profile"
	@echo "make scan-urgent TARGET=https://site.tld   - only critical severity"

validate:
	$(NUCLEI) -validate -t templates

test:
	$(PYTHON) tests/test_templates.py

dedupe:
	$(PYTHON) scripts/dedupe.py

manifest:
	$(PYTHON) scripts/build_manifest.py

advisories:
	$(PYTHON) scripts/update_advisories.py

update:
	./scripts/update.sh

update-apply:
	./scripts/update.sh --apply

scan:
	$(NUCLEI) -u $(TARGET) -t templates -etags intrusive -severity critical,high,medium -stats

scan-critical:
	$(NUCLEI) -u $(TARGET) -t templates -profile profiles/bitrix-critical.yml -stats

scan-urgent:
	$(NUCLEI) -u $(TARGET) -t templates -profile profiles/bitrix-critical-only.yml -stats

scan-all:
	@echo "WARNING: this includes templates/intrusive; use only with explicit authorization"
	$(NUCLEI) -u $(TARGET) -t templates -severity critical,high,medium -stats
