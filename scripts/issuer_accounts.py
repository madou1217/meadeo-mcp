#!/usr/bin/env python3
"""Inspect and manage accounts in the Meadeo issuer SQLite database.

Run on the issuer host (default: production issuer database). Changes to
identities/accounts are read live by issuer.mjs; no restart is required.
Tokens belonging to merged/removed accounts are deleted.

Examples:
  python3 scripts/issuer_accounts.py list
  python3 scripts/issuer_accounts.py merge --from madou1217 --from madou1217-2 --into member
  python3 scripts/issuer_accounts.py disable --account foo
  python3 scripts/issuer_accounts.py enable --account foo
"""
import argparse
import json
import os
import sqlite3
import sys
from datetime import datetime, timezone

DEFAULT_DB = '/home/ubuntu/.local/share/meadeo-prod/roles/issuer/issuer.sqlite3'


def connect(path):
    if not os.path.exists(path):
        raise SystemExit(f'issuer database not found: {path}')
    db = sqlite3.connect(path, timeout=20)
    db.row_factory = sqlite3.Row
    return db


def find_account(db, username):
    row = db.execute('SELECT * FROM accounts WHERE username=? COLLATE NOCASE', (username,)).fetchone()
    if not row:
        raise SystemExit(f'account not found: {username}')
    return row


def account_json(row):
    return {
        'subject': row['subject'],
        'username': row['username'],
        'displayName': row['display_name'],
        'email': row['email'],
        'clients': json.loads(row['clients'] or '[]'),
        'source': row['source'],
        'disabled': bool(row['disabled']),
        'providers': [dict(r) for r in []],
    }


def list_accounts(db):
    accounts = []
    for row in db.execute('SELECT * FROM accounts ORDER BY created_at, username'):
        item = account_json(row)
        item['identities'] = [{'provider': r['provider'], 'providerSubject': r['provider_subject']}
                              for r in db.execute('SELECT provider, provider_subject FROM account_identities WHERE subject=? ORDER BY provider, provider_subject', (row['subject'],))]
        accounts.append(item)
    return accounts


def delete_account_objects(db, subject):
    for model in ('AccessToken', 'RefreshToken', 'Grant', 'AuthorizationCode', 'Session', 'Interaction'):
        try:
            db.execute(f"DELETE FROM objects WHERE model=? AND json_extract(data,'$.accountId')=?", (model, subject))
        except sqlite3.OperationalError:
            pass


def merge(db, sources, target):
    target_row = find_account(db, target)
    target_subject = target_row['subject']
    moved = []
    db.execute('BEGIN IMMEDIATE')
    try:
        for username in sources:
            row = find_account(db, username)
            subject = row['subject']
            if subject == target_subject:
                continue
            identities = db.execute('SELECT provider, provider_subject FROM account_identities WHERE subject=?', (subject,)).fetchall()
            for ident in identities:
                conflict = db.execute('SELECT subject FROM account_identities WHERE provider=? AND provider_subject=?',
                                      (ident['provider'], ident['provider_subject'])).fetchone()
                if conflict and conflict['subject'] != subject:
                    raise SystemExit(f"identity {ident['provider']}:{ident['provider_subject']} already linked elsewhere")
                db.execute('UPDATE account_identities SET subject=? WHERE provider=? AND provider_subject=?',
                           (target_subject, ident['provider'], ident['provider_subject']))
                moved.append({'provider': ident['provider'], 'providerSubject': ident['provider_subject'], 'from': row['username']})
            if not target_row['display_name'] or target_row['display_name'] == target_row['username']:
                if row['display_name']:
                    db.execute('UPDATE accounts SET display_name=?, updated_at=? WHERE subject=?',
                               (row['display_name'], datetime.now(timezone.utc).isoformat(), target_subject))
                    target_row = db.execute('SELECT * FROM accounts WHERE subject=?', (target_subject,)).fetchone()
            if not target_row['email'] and row['email']:
                db.execute('UPDATE accounts SET email=?, updated_at=? WHERE subject=?',
                           (row['email'], datetime.now(timezone.utc).isoformat(), target_subject))
                target_row = db.execute('SELECT * FROM accounts WHERE subject=?', (target_subject,)).fetchone()
            delete_account_objects(db, subject)
            db.execute('DELETE FROM accounts WHERE subject=?', (subject,))
        db.execute('COMMIT')
    except Exception:
        db.execute('ROLLBACK')
        raise
    return {'target': target_row['username'], 'moved': moved}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--db', default=os.environ.get('MEADEO_ISSUER_DB', DEFAULT_DB))
    sub = ap.add_subparsers(dest='action', required=True)
    sub.add_parser('list')
    mg = sub.add_parser('merge')
    mg.add_argument('--from', dest='sources', action='append', required=True)
    mg.add_argument('--into', dest='target', required=True)
    for action in ('disable', 'enable'):
        p = sub.add_parser(action)
        p.add_argument('--account', required=True)
    un = sub.add_parser('unlink')
    un.add_argument('--provider', required=True)
    un.add_argument('--provider-subject', required=True)
    args = ap.parse_args()
    db = connect(args.db)
    try:
        if args.action == 'list':
            print(json.dumps(list_accounts(db), ensure_ascii=False, indent=2))
        elif args.action == 'merge':
            print(json.dumps(merge(db, args.sources, args.target), ensure_ascii=False, indent=2))
        elif args.action in ('disable', 'enable'):
            row = find_account(db, args.account)
            db.execute('UPDATE accounts SET disabled=?, updated_at=? WHERE subject=?',
                       (1 if args.action == 'disable' else 0, datetime.now(timezone.utc).isoformat(), row['subject']))
            db.commit()
            print(json.dumps({'account': row['username'], 'disabled': args.action == 'disable'}))
        elif args.action == 'unlink':
            cur = db.execute('DELETE FROM account_identities WHERE provider=? AND provider_subject=?',
                             (args.provider, args.provider_subject))
            db.commit()
            print(json.dumps({'unlinked': cur.rowcount}))
    finally:
        db.close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
