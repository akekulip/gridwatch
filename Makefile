.PHONY: help setup pcap detect all sim-test lint clean live

help:  ## show targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  %-10s %s\n", $$1, $$2}'

setup:  ## create the venv and install deps (uv)
	uv sync

pcap:  ## generate the deterministic scenario pcap (no root needed)
	uv run python scripts/make_pcap.py capture/gridwatch.pcap

detect:  ## run Suricata over the pcap and summarize alerts
	bash scripts/run_detection.sh capture/gridwatch.pcap

all: setup pcap detect  ## setup -> pcap -> detect (the full offline demo)

sim-test:  ## smoke-test the live PLC simulator for a few seconds
	uv run python scripts/sim_smoketest.py

live:  ## run the live simulator + attacks with real capture (needs sudo)
	sudo bash scripts/run_lab.sh

lint:  ## ruff check
	uv run ruff check .

clean:  ## remove generated pcaps and detection output
	rm -f capture/*.pcap capture/*.log
	rm -rf detection/suricata/output detection/zeek/output
