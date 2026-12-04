"""Explicit bounded lookup of an author's existing native proposal by request ID.

This is a read, not creation idempotency. Absence is one snapshot observation and
must never authorize automatic resubmission of a possibly in-flight request.
"""
from contextlib import contextmanager
import json

from brain_federation import fields
from knowledge_store import StoreError
from native_inspection import InspectionBudget, inspection_budget

MAX_CANDIDATES = 1000
MAX_READ_BYTES = 8 * 1024 * 1024
MAX_BODY_BYTES = 2 * 1024 * 1024


def validate_arguments(operation, args):
    if operation != 'proposal.reconcile':
        raise StoreError('Unsupported proposal recovery operation')
    fields(args, ('record', 'requestId'))
    if any(not isinstance(args[key], str) or not 1 <= len(args[key]) <= 2000 for key in args):
        raise StoreError('Invalid proposal recovery identity')


class PortableBudget(InspectionBudget):
    def __init__(self, dialect):
        super().__init__(max_bytes=MAX_READ_BYTES, max_row_bytes=MAX_BODY_BYTES)
        self.dialect = dialect

    def body(self, db, table, column, value):
        if (table, column) not in (('records', 'id'), ('proposals', 'id')):
            raise StoreError('Unsupported proposal recovery lookup')
        row = self.dialect.execute(
            f'SELECT {self.dialect.byte_length("body")} FROM {table} WHERE {column}=?', (value,)
        ).fetchone()
        self.charge((row[0] or 0) if row else 0)

    def receipts(self, db, intent):
        rows = self.dialect.execute(
            f'SELECT {self.dialect.byte_length("body")} FROM receipts WHERE intent=? LIMIT ?',
            (intent, self.remaining_rows + 1),
        ).fetchall()
        for row in rows:
            self.charge(row[0])
        return self.dialect.execute('SELECT body FROM receipts WHERE intent=? LIMIT ?',
                                    (intent, len(rows))).fetchall()


@contextmanager
def recovery_budget(store):
    if not store.dialect.in_transaction or getattr(store, '_inspection_budget', None) is not None:
        raise StoreError('Proposal recovery requires an unnested native read transaction')
    if store.dialect.driver == 'sqlite':
        with inspection_budget(store, max_bytes=MAX_READ_BYTES, max_row_bytes=MAX_BODY_BYTES) as budget:
            yield budget
    elif store.dialect.driver in ('postgres', 'mysql'):
        budget = PortableBudget(store.dialect)
        store._inspection_budget = budget
        try:
            yield budget
        finally:
            del store._inspection_budget
    else:
        raise StoreError('Proposal recovery is not packaged for this adapter')


def reconcile(store, args, *, actor, at):
    validate_arguments('proposal.reconcile', args)
    store._read_state()
    with recovery_budget(store) as budget:
        # Preflight lengths before fetching any ID/body, including inaccessible
        # rows. The read transaction keeps this inventory fixed through inspect.
        sizes = store.dialect.execute(
            f'SELECT {store.dialect.byte_length("id")}, {store.dialect.byte_length("body")} '
            'FROM proposals ORDER BY id LIMIT ?', (MAX_CANDIDATES + 1,),
        ).fetchall()
        if len(sizes) > MAX_CANDIDATES:
            raise StoreError('Proposal recovery is unavailable within its inspection bounds')
        for id_bytes, body_bytes in sizes:
            if (type(id_bytes) is not int or not 1 <= id_bytes <= 2000
                    or type(body_bytes) is not int or body_bytes < 1):
                raise StoreError('Proposal recovery metadata is invalid')
            budget.charge(id_bytes + body_bytes)
        rows = store.dialect.execute('SELECT id, body FROM proposals ORDER BY id LIMIT ?',
                                     (MAX_CANDIDATES,)).fetchall()
        if len(rows) != len(sizes):
            raise StoreError('Proposal inventory changed during recovery')
        matches = []
        def unique_members(items):
            value = {}
            for key, item in items:
                if key in value:
                    raise ValueError('Duplicate proposal member')
                value[key] = item
            return value

        for identity, raw in rows:
            try:
                proposal = json.loads(raw, object_pairs_hook=unique_members)
            except (ValueError, RecursionError, UnicodeError):
                raise StoreError('Proposal recovery body is invalid') from None
            if (not isinstance(proposal, dict) or proposal.get('id') != identity
                    or not isinstance(proposal.get('request'), dict)):
                raise StoreError('Proposal recovery body is invalid')
            if (proposal.get('actor') == actor and proposal.get('contract') == store.contract.binding
                    and proposal['request'].get('id') == args['requestId']
                    and proposal['request'].get('record') == args['record']):
                matches.append(identity)
        if len(matches) > 1:
            raise StoreError('Proposal recovery is ambiguous')
        observation = store.inspect(matches[0], actor, at=at) if matches else None
        return {'format': 'native-proposal-reconciliation/v1',
                'state': 'found' if observation is not None else 'not-found',
                'record': args['record'], 'requestId': args['requestId'], 'inspection': observation}
