"""Local administrator commands for bootstrapping Sitewatch organizations."""
import argparse
import getpass
import re
from sitewatch import auth
from sitewatch.store import create_organization_owner, get_user_by_email, has_users, initialize, reset_user_password

def main():
    parser = argparse.ArgumentParser(description="Provision or recover local Sitewatch accounts.")
    parser.add_argument("--organization", help="Organization/team name")
    parser.add_argument("--email", help="Owner email address")
    parser.add_argument("--reset-password-for", help="Reset an existing account using local administrator access")
    parser.add_argument("--additional-organization", action="store_true",
                        help="Provision a separate tenant on an existing local database")
    args = parser.parse_args()
    initialize()
    if args.reset_password_for:
        email = args.reset_password_for.strip().lower()
        if not get_user_by_email(email): parser.error("no account exists with that email")
        password = getpass.getpass("New password (12 to 128 characters): ")
        confirm = getpass.getpass("Confirm new password: ")
        if not 12 <= len(password) <= 128: parser.error("password must be 12 to 128 characters")
        if password != confirm: parser.error("passwords do not match")
        reset_user_password(email, auth.hash_password(password))
        print("Password reset for %s. Existing sessions were revoked." % email)
        return
    if not args.organization or not args.email:
        parser.error("--organization and --email are required to create an owner")
    email = args.email.strip().lower()
    if len(args.organization.strip()) < 2 or len(args.organization) > 100:
        parser.error("organization name must be 2 to 100 characters")
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email) or len(email) > 254:
        parser.error("enter a valid email address")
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
