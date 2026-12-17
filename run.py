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
import os
import threading
import webbrowser

import uvicorn

from ai_detection.train import MODEL_PATH, train

LOCAL_HOST = "127.0.0.1"  # only reachable from this computer


def main():
    parser = argparse.ArgumentParser(description="Start the SENTINEL SOC platform")
    parser.add_argument("--no-browser", action="store_true", help="do not open the browser")
    parser.add_argument("--retrain", action="store_true", help="retrain the AI models first")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", 8000)))
    parser.add_argument("--cloud", action="store_true",
                        help="hosting mode (on a server or container): accept outside visitors, no browser, "
                             "read the visitor's address from the host's proxy")
    args = parser.parse_args()

    if args.retrain or not MODEL_PATH.exists():
        print("Training the AI models (takes a few seconds)...\n")
        train()

    if args.cloud:
        # 0.0.0.0 = accept connections from outside this machine. The hosting
        # service's proxy sits in front; proxy_headers lets the app see each
        # visitor's real address (needed for the per-address login lockout).
        print(f"SENTINEL starting in cloud mode on port {args.port}")
        uvicorn.run("backend.app:app", host="0.0.0.0", port=args.port,
                    proxy_headers=True, forwarded_allow_ips="*", log_level="info")
        return

    url = f"http://{LOCAL_HOST}:{args.port}"
    print("\n" + "=" * 60)
    print(f"  SENTINEL dashboard : {url}")
    print(f"  API documentation  : {url}/docs")
    print("  Press Ctrl+C to stop")
    print("=" * 60 + "\n")

    if not args.no_browser:
        threading.Timer(2.0, lambda: webbrowser.open(url)).start()
    uvicorn.run("backend.app:app", host=LOCAL_HOST, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
