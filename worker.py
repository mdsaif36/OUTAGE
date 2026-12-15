from sitewatch.store import initialize
from sitewatch.worker import run_forever

if __name__ == "__main__":
    initialize()
    print("Sitewatch scheduler and queue workers running. Stop with Ctrl+C.")
    try:
        run_forever()
    except KeyboardInterrupt:
        print("\nWorker stopped.")
