.PHONY: demo-vulnerable demo-patched demo-high setup interactive-demo run-demo ui start-demo serve

setup:
	pip install -r requirements.txt
	@echo "Checking for Syft and Grype..."
	@which syft || echo "WARNING: syft not found. Please install syft."
	@which grype || echo "WARNING: grype not found. Please install grype."
	chmod +x scanner.py
	mkdir -p logs

demo-vulnerable:
	@echo "=== DEMO: Scanning Vulnerable Image (nginx:1.14) ==="
	@echo "This will use the default threshold (CRITICAL) and block the pipeline."
	-./scanner.py nginx:1.14

demo-patched:
	@echo "=== DEMO: Scanning Patched Image (nginx:alpine) ==="
	@echo "This should pass the default threshold (CRITICAL)."
	./scanner.py nginx:alpine

demo-high:
	@echo "=== DEMO: Scanning Patched Image with HIGH threshold ==="
	@echo "This will block if there are any HIGH or CRITICAL vulnerabilities."
	-./scanner.py nginx:alpine --threshold HIGH


# Interactive demo target (prompts for image and threshold)
interactive-demo:
	@read -p "Enter Docker image (e.g. nginx:alpine): " IMG; \
	read -p "Threshold (CRITICAL/HIGH): " THRESH; \
	./scanner.py $$IMG --threshold $$THRESH

# Menu script demo target
run-demo:
	@./run_demo.sh

# UI server target (requires Flask)
ui:
ui:
	@python3 ui/app.py  # Use PORT env var to change port, e.g., PORT=8000 make ui

# Alternative UI target on port 8000
ui-alt:
	@PORT=8000 make ui
