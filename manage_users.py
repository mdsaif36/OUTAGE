"""Local administrator commands for bootstrapping Sitewatch organizations."""
import argparse
import getpass
import re
from sitewatch import auth
from sitewatch.store import create_organization_owner, has_users, initialize

def main():
    parser = argparse.ArgumentParser(description="Provision a Sitewatch organization owner.")
    parser.add_argument("--organization", required=True, help="Organization/team name")
    parser.add_argument("--email", required=True, help="Owner email address")
    parser.add_argument("--additional-organization", action="store_true",
                        help="Provision a separate tenant on an existing local database")
    args = parser.parse_args()
    email = args.email.strip().lower()
    if len(args.organization.strip()) < 2 or len(args.organization) > 100:
        parser.error("organization name must be 2 to 100 characters")
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email) or len(email) > 254:
        parser.error("enter a valid email address")
    initialize()
    if has_users() and not args.additional_organization:
        parser.error("an account already exists; use --additional-organization only for deliberate local tenant provisioning")
    password = getpass.getpass("Owner password (12 to 128 characters): ")
    confirm = getpass.getpass("Confirm password: ")
    if not 12 <= len(password) <= 128:
        parser.error("password must be 12 to 128 characters")
    if password != confirm:
        parser.error("passwords do not match")
    create_organization_owner(args.organization.strip(), email, auth.hash_password(password))
    print("Owner account created for %s." % email)

if __name__ == "__main__":
    main()
