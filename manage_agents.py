"""Provision and inspect tenant-scoped remote probe agents."""
import argparse
import re
import secrets
from sitewatch.auth import token_hash
from sitewatch.store import create_probe_agent, disable_probe_agent, initialize, list_probe_agents

def main():
    parser = argparse.ArgumentParser(description="Manage signed Sitewatch probe agents.")
    commands = parser.add_subparsers(dest="action", required=True)
    create = commands.add_parser("create", help="Create an agent credential (shown once)")
    create.add_argument("--organization-id", required=True, type=int)
    create.add_argument("--region", required=True)
    listing = commands.add_parser("list", help="List agents for an organization")
    listing.add_argument("--organization-id", required=True, type=int)
    disable = commands.add_parser("disable", help="Revoke an agent credential")
    disable.add_argument("--organization-id", required=True, type=int)
    disable.add_argument("--region", required=True)
    args = parser.parse_args()
    initialize()
    if args.action == "create":
        region = args.region.strip().lower()
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,62}", region):
            parser.error("region must be 2 to 63 lowercase letters, digits, dots, underscores, or hyphens")
        token = secrets.token_urlsafe(32)
        try:
            create_probe_agent(args.organization_id, region, token_hash(token))
        except Exception as exc:
            if "UNIQUE" in str(exc): parser.error("this organization already has an agent for that region")
            raise
        print("Agent created. Copy this credential to the probe host now; it cannot be retrieved later:")
        print(token)
        print("On the agent host, set SITEWATCH_AGENT_TOKEN to this value.")
    elif args.action == "list":
        for agent in list_probe_agents(args.organization_id):
            print("%(region)s enabled=%(enabled)s last_seen=%(last_seen)s created_at=%(created_at)s" % agent)
    elif args.action == "disable":
        if not disable_probe_agent(args.organization_id, args.region.strip().lower()):
            parser.error("agent not found")
        print("Agent disabled. Its credential is revoked and it no longer counts toward quorum.")

if __name__ == "__main__":
    main()
