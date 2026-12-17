import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
import uuid

from app.editor import Editor, EMPTY_GRAPH
from app.editor_transport import static_asset
from app.protocol import Error, request_id
from app.server import UnconfiguredProjectAccess
from app.service import Application
from app.task_store import Principal, TaskStore
from app.workflow import WorkflowPolicy


class EditorTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root/'vf-embed.html').write_text('<html></html>')
        self.actor = Principal(request_id(), request_id())
        self.app = Application(TaskStore(self.root/'db.sqlite3'), alias='comfyuiA', instance_id=request_id(),
                               principal=self.actor, project_access=UnconfiguredProjectAccess(), policy=WorkflowPolicy())
        self.now = 1000
        self.boot = str(uuid.uuid4())
        self.native_calls = []
        def request(method, path, **kwargs):
            self.native_calls.append((method, path, kwargs))
            return [] if path == '/models' else {'native': True}
        self.native = SimpleNamespace(identity=lambda _: self.boot, token='test-internal-token',
                                      client=SimpleNamespace(request=request))
        self.editor = Editor(self.app, self.native, self.root, clock=lambda:self.now)
        self.client = str(uuid.uuid4())
        self.opened = self.editor.open(self.actor,self.client)
        self.sid = self.opened['session_id']

    def test_independent_single_writer_lease_and_boot_fence(self):
        self.assertEqual(self.opened['graph']['nodes'],[])
        self.assertFalse(self.opened['saved_to_project'])
        # Same-tab reconnect rotates session_id so a late pagehide close(old_sid) never kills a refreshed tab.
        reconnected = self.editor.open(self.actor,self.client)
        self.assertNotEqual(reconnected['session_id'],self.sid)
        self.editor.close(self.actor,self.sid)
        self.assertEqual(self.editor.check(self.actor,reconnected['session_id'])['session_id'],reconnected['session_id'])
        self.sid = reconnected['session_id']
        with self.assertRaisesRegex(Error,'EDITOR_IN_USE'):
            self.editor.open(self.actor,str(uuid.uuid4()))
        with self.assertRaisesRegex(Error,'NOT_FOUND'):
            self.editor.check(Principal(request_id(),request_id()),self.sid)
        # Closing the active session on pagehide immediately frees the lease for a new tab/client_id.
        self.editor.close(self.actor,self.sid)
        tab2_client = str(uuid.uuid4())
        tab2_opened = self.editor.open(self.actor,tab2_client)
        self.assertNotEqual(tab2_opened['session_id'],self.sid)
        self.sid = tab2_opened['session_id']
        self.boot = str(uuid.uuid4())
        with self.assertRaisesRegex(Error,'SESSION_EXPIRED'):
            self.editor.update(self.actor,self.sid,0,EMPTY_GRAPH)
        new = self.editor.open(self.actor,str(uuid.uuid4()))
        self.assertNotEqual(new['session_id'],self.sid)

    def test_draft_restart_restore_cas_and_lost_response_retry(self):
        graph = {**EMPTY_GRAPH,'nodes':[{'id':1,'type':'Note','pos':[30,50]}]}
        self.assertEqual(self.editor.update(self.actor,self.sid,0,graph)['version'],1)
        self.assertEqual(self.editor.update(self.actor,self.sid,0,graph)['version'],1)
        with self.assertRaisesRegex(Error,'VERSION_CONFLICT'):
            self.editor.update(self.actor,self.sid,0,EMPTY_GRAPH)
        self.editor.close(self.actor,self.sid)
        reopened = Editor(self.app,self.native,self.root,clock=lambda:self.now).open(self.actor,str(uuid.uuid4()))
        self.assertEqual(reopened['graph'],graph)
        self.assertEqual(reopened['version'],1)

    def test_expiry_clock_rollback_and_close_reject_writes(self):
        self.now = 999
        with self.assertRaisesRegex(Error,'SESSION_EXPIRED'):self.editor.check(self.actor,self.sid,renew=True)
        self.now = 1120
        with self.assertRaisesRegex(Error,'SESSION_EXPIRED'):self.editor.check(self.actor,self.sid,renew=True)
        self.now = 1050
        self.editor.close(self.actor,self.sid)
        with self.assertRaisesRegex(Error,'SESSION_EXPIRED'):self.editor.update(self.actor,self.sid,0,EMPTY_GRAPH)

    def request(self,method,path,body=None):
        return self.editor.request(self.actor,self.sid,dict(method=method,path=path,body=body))

    def test_userdata_is_scoped_json_not_a_filesystem_or_execution_proxy(self):
        self.request('POST','/api/userdata/workflows%2Fempty.json?overwrite=true',json.dumps(EMPTY_GRAPH))
        result=self.request('GET','/api/userdata/workflows%2Fempty.json')
        self.assertEqual(json.loads(result['body']),EMPTY_GRAPH)
        self.request('POST','/api/settings/Comfy.Locale','"en"')
        self.assertEqual(json.loads(self.request('GET','/settings')['body'])['Comfy.Locale'],'en')
        for path in ['/userdata/..%2Fsecret.json','/userdata/%252e%252e%252fsecret.json','/userdata/user.css','/prompt','/interrupt','/free','/users']:
            with self.subTest(path=path),self.assertRaises(Error):self.request('POST',path,'{}')
        self.assertEqual(self.native_calls,[])

    def test_metadata_retains_array_and_boot_bound_internal_identity(self):
        self.assertEqual(json.loads(self.request('GET','/api/models')['body']),[])
        headers=self.native_calls[-1][2]['headers']
        self.assertEqual(headers['X-VF-Boot-Id'],self.boot)
        self.assertEqual(headers['X-VF-Editor'],'1')

    def test_static_routes_cannot_read_state_or_escape_build_root(self):
        self.assertEqual(static_asset(self.root,'vf-embed.html')[1],'text/html')
        for path in ['../secret.json','/vf-embed.html','%2e%2e/secret.json','db.sqlite3','vf-embed.html?key=1']:
            with self.subTest(path=path),self.assertRaises(Error):static_asset(self.root,path)

    def test_completed_tasks_do_not_block_open_and_backfill_workflow_while_active_tasks_block(self):
        self.editor.close(self.actor, self.sid)
        with self.app.store.transaction() as db:
            db.execute("DELETE FROM base_editor WHERE instance_id=?", (self.app.instance_id,))
            db.execute(
                "INSERT OR IGNORE INTO instances(id, organization_id, owner_id, generation, draining) VALUES (?,?,?,1,0)",
                (self.app.instance_id, self.actor.organization_id, self.actor.user_id),
            )
            active_snap = json.dumps({
                'workflow': {},
                'prompt': {
                    '1': {'class_type': 'CheckpointLoaderSimple', 'inputs': {'ckpt_name': 'sd_xl_base_1.0.safetensors'}},
                    '2': {'class_type': 'KSampler', 'inputs': {'model': ['1', 0], 'steps': 20}},
                },
                'dependencies': {},
                'inputs': [],
            })
            db.execute(
                """INSERT INTO tasks(id, instance_id, organization_id, owner_id, project_id, generation,
                   idempotency_key, fingerprint, snapshot, state, prompt_id, created_ns)
                   VALUES (?,?,?,?,?,1,'k1','f1',?,'running',?,100)""",
                (str(uuid.uuid4()), self.app.instance_id, self.actor.organization_id, self.actor.user_id, 'proj-1', active_snap, str(uuid.uuid4())),
            )
        # Active task must still block base editor open with 409 EDITOR_TASK_CONTEXT_REQUIRED
        with self.assertRaisesRegex(Error, 'EDITOR_TASK_CONTEXT_REQUIRED'):
            self.editor.open(self.actor, str(uuid.uuid4()))

        # Once the task reaches succeeded/failed/cancelled, open succeeds and backfills synthesized LiteGraph
        with self.app.store.transaction() as db:
            db.execute("UPDATE tasks SET state='succeeded' WHERE instance_id=?", (self.app.instance_id,))
        reopened = self.editor.open(self.actor, str(uuid.uuid4()))
        self.assertEqual(len(reopened['graph']['nodes']), 2)
        self.assertEqual(len(reopened['graph']['links']), 1)

    def test_standby_default_metadata_and_post_scrub_catalog_merge(self):
        from worker.supervisor import DEFAULT_STANDBY_METADATA, MetadataCache, Supervisor
        self.assertIn('CheckpointLoaderSimple', DEFAULT_STANDBY_METADATA['/object_info'])
        self.assertIn('embeddings', DEFAULT_STANDBY_METADATA['/models'])
        cache = MetadataCache(self.root / 'missing_cache.json')
        self.assertIn('KSampler', cache.get('/object_info'))
        self.assertIn('checkpoints', cache.get('/models'))

        scrubbed_live = {
            'CheckpointLoaderSimple': {
                'input': {'required': {'ckpt_name': [[], {'tooltip': 'model'}]}},
            }
        }
        merged = Supervisor._merge_discovered_models_into_object_info(
            scrubbed_live, {'checkpoints': ['sd_xl_base_1.0.safetensors']}
        )
        self.assertEqual(
            merged['CheckpointLoaderSimple']['input']['required']['ckpt_name'][0],
            ['sd_xl_base_1.0.safetensors'],
        )


if __name__=='__main__':unittest.main()
