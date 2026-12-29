"""Private redo records for *known* transport dispositions. Never authorize or send."""
import json
import os
from contextlib import contextmanager
from dataclasses import asdict

from ..agent_protocol import correlation, identifier
from ..security import SafetyError
from . import dispatch, receipt_facts
from .state import DIR_FLAGS, publish, read_json, validate


@contextmanager
def directory(service):
    with service.home.private(create=True) as parent:
        try:
            os.mkdir('delivery-redo', 0o700, dir_fd=parent)
        except FileExistsError:
            pass
        os.fsync(parent)  # even if a previous creator failed syncing its directory
        fd = os.open('delivery-redo', DIR_FLAGS, dir_fd=parent)
        try:
            validate(os.fstat(fd), directory=True)
            yield fd
        finally:
            os.close(fd)


def apply(service, db, name, record, *, validate_only=False):
    instance = service.instance
    if set(record)=={'instance','start'} and record['instance']==instance:
        from . import start_receipts
        fact=record['start']; mid=correlation(fact['ids'])['messageId']
        prefixes=(('marker-','late-marker-','ack-') if fact.get('unconfirmed') is True else ('final-','late-final-')
                  if 'final' in fact else ('ack-',) if fact['result'] is None else ('start-',))
        if not any(name==prefix+mid for prefix in prefixes):
            raise SafetyError('Start recovery correlation mismatch')
        return start_receipts.apply(service,db,fact,validate_only=validate_only)
    if set(record) == {'instance','stdin'} and record['instance'] == instance:
        from . import process_effects
        fact = record['stdin']
        ids = correlation(fact['ids'])
        if ids != fact['ids'] or ids['messageId'] != name:
            raise SafetyError('Stdin recovery correlation mismatch')
        if fact.get('unconfirmed') is True:
            if set(fact)!={'binding','ids','task','target','unconfirmed'}:raise SafetyError('Invalid stdin marker')
            row=receipt_facts.original(service,db,fact['binding'],ids,fact['task'],fact['target']['digest'])
            if row['tool']!='interact_with_process':raise SafetyError('Unbound stdin marker')
            if not validate_only:receipt_facts.quarantine(db,row)
            return
        process_effects.apply(service, db, fact['binding'], ids, fact['task'], process_effects.Target(**fact['target']),
                              fact['result'], fact['ack'], fact['stamp'], validate_only=validate_only)
        return
    if set(record) != {'instance','action','intent'} or record['instance'] != instance:
        raise SafetyError('Unbound delivery disposition')
    intent = dispatch.Intent(**record['intent'])
    ids, bind = intent.ids, intent.binding
    if (correlation(ids) != ids or name != ids['messageId'] or set(bind) != {'deviceId','epoch','schemaVersion'}
            or not identifier(bind['deviceId']) or type(bind['epoch']) is not int or bind['epoch'] < 1
            or bind['schemaVersion'] != 1 or type(intent.durable) is not bool
            or (intent.key is not None and (len(intent.key)!=2 or not identifier(intent.key[0])
                or type(intent.key[1]) is not int or intent.key[1]<1))):
        raise SafetyError('Invalid delivery disposition')
    if record['action'] == 'unsent':
        dispatch.settle_unsent(db, instance, intent)
    elif record['action'] == 'sent_search' and intent.tool == 'start_search' and intent.durable:
        dispatch.promote_search(db, instance, intent)
    else:
        raise SafetyError('Unknown delivery disposition')


class Disposition:
    """A witnessed transport outcome; the event means fsynced redo, not success."""
    def __init__(self, service, action, intent):
        from threading import Event
        self.service = service
        self.name = intent.ids['messageId']
        self.data = dict(instance=service.instance, action=action, intent=asdict(intent))
        self.durable = Event()

    @classmethod
    def effect(cls, service, name, fact, *, kind='stdin'):
        from threading import Event
        obj = cls.__new__(cls)
        obj.service, obj.name, obj.durable = service, name, Event()
        obj.data = {'instance':service.instance,kind:fact}
        return obj

    def handoff(self):
        if 'stdin' in self.data or 'start' in self.data:
            with self.service.session(no_wait=True) as (db, _):
                apply(self.service, db, self.name, self.data, validate_only=True)
        with directory(self.service) as fd:
            try:
                previous = read_json(fd, self.name)
            except FileNotFoundError:
                publish(fd, self.name, self.data)
            else:
                if previous != json.loads(json.dumps(self.data)):
                    raise SafetyError('Conflicting delivery disposition')
                os.fsync(fd)  # also cover a prior failed directory sync
            self.durable.set()

    def __call__(self):
        try:
            if not self.durable.is_set():
                self.handoff()
        except receipt_facts.Conflict:
            # No unverified payload in the redo directory. Commit the fixed
            # quarantine using only the independently checked original keys.
            with self.service.session(write=True,no_wait=True) as (db,_):
                return apply_checked(self.service,db,self.name,self.data)
        with directory(self.service) as fd:
            with self.service.session(write=True, no_wait=True) as (db, _):
                ok = apply_checked(self.service, db, self.name, self.data)
            # A retry after unlink/fsync failure may see no file. SQL has
            # committed first, and both SQL operations are exactly idempotent.
            try:
                os.unlink(self.name, dir_fd=fd)
            except FileNotFoundError:
                pass
            os.fsync(fd)

        return ok


def apply_checked(service, db, name, data):
    # All evidence comparisons precede mutation. Roll back any partial SQL
    # before recording a conflict, including on idempotent startup recovery.
    db.execute('SAVEPOINT received_fact')
    try:
        apply(service,db,name,data)
    except receipt_facts.Conflict:
        db.execute('ROLLBACK TO received_fact')
        receipt_facts.quarantine_fact(service,db,data.get('stdin') or data['start'])
        ok=False
    else:
        ok=True
    db.execute('RELEASE received_fact')
    return ok


def recover(service, db):
    # Exclusive instance startup, before calls are moved to reconciling.
    # Unlink only AFTER the surrounding transaction commits (idempotent redo).
    with directory(service) as fd, os.scandir(fd) as entries:
        limit=52 + 3*16*db.execute('SELECT count(*) FROM device_channels').fetchone()[0]
        names = []
        for entry in entries:
            if entry.name.startswith('.publish-'):
                continue  # not an atomically published proof
            if len(names)>=limit:raise SafetyError('Unexpected receipt recovery capacity')
            names.append(entry.name)
        # Per-device start quota is charged across epochs. Result records carry
        # their own witnessed ACK; the explicit order also supports final-only redo.
        devices={}; ordinary=0
        for name in sorted(names,key=lambda n: 0 if n.startswith('ack-') else 1 if n.startswith('start-') else 3 if n.startswith(('final-','late-final-')) else 2):
            data=read_json(fd,name)
            if 'start' in data:
                fact=data['start']; slots=devices.setdefault((fact['binding']['deviceId'],name.startswith('late-')),set()); slots.add(fact['ids']['messageId'])
                if len(slots)>16:raise SafetyError('Unexpected start recovery capacity')
            else:
                ordinary+=1
                if ordinary>52:raise SafetyError('Unexpected delivery recovery capacity')
            apply_checked(service,db,name,data)
        return names


def retired(service, names):
    with directory(service) as fd:
        for name in names:
            os.unlink(name, dir_fd=fd)
        os.fsync(fd)
