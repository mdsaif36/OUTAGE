"""Generate an external encryption key for Sitewatch webhook credentials."""
import argparse
from sitewatch.secrets import generate_key

def main():
    parser = argparse.ArgumentParser(description="Manage local Sitewatch encryption setup.")
    parser.add_argument("command", choices=("generate-key",))
    args = parser.parse_args()
    if args.command == "generate-key":
        print("Generated key (store it in a secret manager; do not commit it):")
        print(generate_key())
        print("PowerShell for this terminal: $env:SITEWATCH_SECRET_KEY = '<paste-key-here>'")

if __name__ == "__main__":
    main()
