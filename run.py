"""
SENTINEL - start the whole platform with one command:

    .venv\\Scripts\\python.exe run.py

1. Trains the AI models first if no trained model exists yet.
2. Starts the backend server (which also serves the dashboard).
3. Opens the dashboard in your browser.

Options:
    --no-browser   do not open the browser
    --retrain      retrain the models even if a trained model exists
    --port 8000    use another port
"""

import argparse
import threading
import webbrowser

import uvicorn

from ai_detection.train import MODEL_PATH, train

HOST = "127.0.0.1"  # only reachable from this computer


def main():
    parser = argparse.ArgumentParser(description="Start the SENTINEL SOC platform")
    parser.add_argument("--no-browser", action="store_true", help="do not open the browser")
    parser.add_argument("--retrain", action="store_true", help="retrain the AI models first")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()

    if args.retrain or not MODEL_PATH.exists():
        print("Training the AI models (takes a few seconds)...\n")
        train()

    url = f"http://{HOST}:{args.port}"
    print("\n" + "=" * 60)
    print(f"  SENTINEL dashboard : {url}")
    print(f"  API documentation  : {url}/docs")
    print("  Press Ctrl+C to stop")
    print("=" * 60 + "\n")

    if not args.no_browser:
        threading.Timer(2.0, lambda: webbrowser.open(url)).start()
    uvicorn.run("backend.app:app", host=HOST, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
