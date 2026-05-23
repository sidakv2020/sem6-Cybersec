.PHONY: demo-vulnerable demo-patched setup

setup:
	pip install -r requirements.txt
	@echo "Checking for Syft and Grype..."
	@which syft || echo "WARNING: syft not found. Please install syft."
	@which grype || echo "WARNING: grype not found. Please install grype."
	chmod +x scanner.py

demo-vulnerable:
	@echo "=== DEMO: Scanning Vulnerable Image (nginx:1.14) ==="
	@echo "This should detect CRITICAL vulnerabilities and block the pipeline."
	-./scanner.py nginx:1.14

demo-patched:
	@echo "=== DEMO: Scanning Patched Image (nginx:alpine) ==="
	@echo "This should detect no CRITICAL vulnerabilities and pass."
	./scanner.py nginx:alpine
