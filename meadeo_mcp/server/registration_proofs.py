"""One in-flight directory proof per peer and authorization scope; never share a tool result."""
import asyncio
from dataclasses import dataclass
import json

from ..agent_protocol import audit
from .dispatch import owned_io
from .observation_io import MATCH, settled_markers
from .resources import ACTIVE_GRANTS, DeviceError
from .workspaces import registration


@dataclass(frozen=True)
class Approval:
    owner: str
    manager: str
    approval: str
    root: str
    identity: str
    source: int


def approval(db, ref):
    row = db.execute(f'''SELECT g.*, r.source_event FROM ({ACTIVE_GRANTS}) g
        JOIN workspace_roots r USING(workspace_id) WHERE g.workspace_id=? AND g.generation=?''',
        (ref.workspace, ref.workspace_revision)).fetchone()
    if row is None:
        raise DeviceError('workspace_registration_changed')
    proof = json.loads(row['proof'])
    if (proof['deviceId'] != ref.device or proof['revision'] != ref.workspace_revision or
            proof['confirmation']['registration'] != registration(row) or
            proof['confirmation']['canonicalRoot'] != row['canonical_root']):
        raise DeviceError('workspace_registration_changed')
    return Approval(row['owner'], row['manager'], row['proof'], row['canonical_root'],
                    row['root_identity'], row['source_event'])


class RegistrationProofs:
    def __init__(self):
        self.flights = {}
        self.waiters = 0
        self.candidates = {}
        self.authorities = {}  # flight-owned even after its last waiter departs

    def proving(self, key):
        # Includes the first DB read, before an authenticated flight exists.
        return any(k == key and all(v.value == n for v, n in stamp)
                   for k, stamp in (*self.candidates.values(), *self.authorities.values()))

    async def ensure(self, channels, peer, current_peer, grant, ref, rid):
        key = ref.workspace, ref.workspace_revision
        barrier = channels.proof_fences.get(key)
        epoch = peer.binding['epoch']
        if key in channels.checking_roots:
            raise DeviceError('workspace_registration_changed')
        if barrier is None and peer.registrations.get(ref.workspace) == ref.workspace_revision:
            return
        if ref.cleanup_only or key in channels.root_holds or self.waiters >= 16:
            raise DeviceError('device_busy' if self.waiters >= 16 else 'workspace_registration_changed')

        token = object()
        sample = channels.admissions.sample(ref.device, ref.workspace, key)
        self.candidates[token] = (key, sample)
        self.waiters += 1
        try:
            async with asyncio.timeout(4):
                await self._ensure(channels, peer, current_peer, grant, ref, rid, key, barrier, epoch, sample)
        finally:
            self.waiters -= 1
            del self.candidates[token]

    async def _ensure(self, channels, peer, current_peer, grant, ref, rid, key, barrier, epoch, sample):
        def live():
            channels.admissions.validate(sample)
            current = channels.proof_fences.get(key)
            same_proof = (current is None and peer.registrations.get(key[0]) == key[1])
            if (channels.online(ref.device, epoch) is not peer or key in channels.root_holds
                    or key in channels.checking_roots or (current is not barrier and not same_proof)):
                raise DeviceError('workspace_registration_changed')

        def snapshot(db):
            if current_peer(db) != epoch:
                raise DeviceError('workspace_registration_changed')
            return approval(db, ref)

        def read_original():
            with channels.service.session(no_wait=True) as (db, _):
                return snapshot(db)

        original = await owned_io(read_original)
        live()
        scope = (ref.instance, ref.issuer, grant.actor.audience, ref.subject, grant.actor.scopes,
                 ref.device, epoch, key, ref.permission, original, barrier)

        def route(db):
            if snapshot(db) != original:
                raise DeviceError('workspace_registration_changed')
            return epoch

        def markers():
            with channels.service.session(no_wait=True) as (db, _):
                route(db)
                return settled_markers(db, *key, ref.device, epoch)

        def compact(rows):
            with channels.service.session(write=True, no_wait=True) as (db, _):
                route(db)
                eligible = set(settled_markers(db, *key, ref.device, epoch))
                db.executemany('DELETE FROM observation_guards WHERE ' + MATCH,
                               (row.args for row in rows if row in eligible))

        async def prove():
            covered = await owned_io(markers) if barrier is not None else ()
            live()
            approved = json.loads(original.approval)['confirmation']['registration']
            expected = {'canonicalRoot': original.root, 'rootIdentity': json.loads(original.identity)}
            reply = await channels.exchange(grant, route, rid, approved, ref.workspace_revision, expected_root=expected,
                                            device=ref.device, live=live)
            if reply['epoch'] != epoch or reply['confirmation'].get('reason') == 'root_unavailable':
                raise DeviceError('workspace_registration_changed')
            if any(reply['confirmation'].get(k) != v for k, v in expected.items()):
                raise DeviceError('workspace_reregistration_required')
            if covered:
                await owned_io(compact, covered)
            if await owned_io(read_original) != original:
                raise DeviceError('workspace_registration_changed')
            await grant.recheck()
            channels.admissions.validate(sample)
            live()
            if barrier is not None and channels.proof_fences.get(key) is barrier:
                del channels.proof_fences[key]
                audit('workspace.reproved', workspaceId=key[0], generation=key[1], **peer.binding)
            peer.registrations[key[0]] = key[1]

        task = self.flights.get(scope)
        if task is None:
            if len(self.flights) >= 16:
                raise DeviceError('device_busy')
            # The proof belongs to the original authenticated exchange. A waiter
            # leaving must not cancel it for others. The exchange has its own deadline.
            task = self.flights[scope] = asyncio.create_task(prove())

            self.authorities[task] = (key, sample)

            def finished(job):
                self.authorities.pop(job, None)
                if self.flights.get(scope) is job:
                    del self.flights[scope]
                if not job.cancelled():
                    job.exception()  # also consume a refusal if every waiter left

            task.add_done_callback(finished)
        await asyncio.shield(task)
        await grant.recheck()
        if (await owned_io(read_original) != original or channels.disclosure_blocked(*key)
                or peer.registrations.get(key[0]) != key[1]):
            raise DeviceError('workspace_registration_changed')
        live()
        grant.actor.require_live()
