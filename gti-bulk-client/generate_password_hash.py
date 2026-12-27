#!/usr/bin/env python3
"""One-time CLI helper to generate salted password hashes for Docker / .env Environment Variables.

Prompts twice for each password and verifies both entries match before hashing.

Usage:
    python gti-bulk-client/generate_password_hash.py
    # or via Docker:
    docker compose run --rm gti-mcp-client python gti-bulk-client/generate_password_hash.py
"""

from __future__ import annotations

import getpass
import secrets

from auth import hash_password


def prompt_confirmed_password(label: str, min_length: int = 8) -> str:
    """Prompts for a password twice and confirms both entries match (blank to skip)."""
    while True:
        first = getpass.getpass(f"Enter {label} password (leave blank to skip): ").strip()
        if not first:
            return ""
        if len(first) < min_length:
            print(f"  [!] Password must be at least {min_length} characters. Please try again.\n")
            continue
        second = getpass.getpass(f"Confirm {label} password: ").strip()
        if first != second:
            print("  [!] Passwords do not match. Please try again.\n")
            continue
        print(f"  [OK] {label} password confirmed.\n")
        return first


def main() -> None:
    print("=== GTI Bulk Client — Password Hash Generator ===")
    print("Paste the generated values into your local `.env` file or Docker environment.\n")

    admin_pw = prompt_confirmed_password("Master Admin")
    team_pw = prompt_confirmed_password("Shared Team")

    print("--- Copy these into your `.env` file ---")
    if admin_pw:
        print(f"AUTH_ADMIN_PASSWORD_HASH={hash_password(admin_pw)}")
    if team_pw:
        print(f"AUTH_TEAM_PASSWORD_HASH={hash_password(team_pw)}")
    print(f"AUTH_TOKEN_SECRET={secrets.token_urlsafe(32)}")
    print("AUTH_SESSION_TTL_HOURS=8")
    print("---------------------------------------------")


if __name__ == "__main__":
    main()
