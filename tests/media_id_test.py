import hashlib
import io
import json
import urllib.error
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock

import pytest

from app.api_compiler import validate_and_resolve_invocation_inputs
from app.artifact_bridge import StudioArtifactClient
from app.protocol import Error, request_id, validate_media_transport
from app.task_store import Principal


@pytest.mark.parametrize('kind', ['artifact_image', 'artifact_mask', 'artifact_video'])
def test_fixed_binding(kind):
    spec = dict(seed_policy='fixed', exposed_inputs=[
        dict(name='input', param_type=kind, node_id='1', input_key='file', max_pixels=64)])
    media = 'vfa1_' + request_id()
    resolve = validate_and_resolve_invocation_inputs
    assert resolve(spec, {}, {'input': media})['media_bindings'][0]['artifact_id'] == media
    for bad in (media[5:], media + ' ', media.upper(), media[:19] + '4' + media[20:], {'artifact_id': media}):
        with pytest.raises(Error):
            resolve(spec, {}, {'input': bad})


def response(data, mime='image/png'):
    resp = io.BytesIO(data)
    resp.status = 200
    resp.headers = {'Content-Type': mime}
    return resp


def test_quote_metadata_only_uses_budget(monkeypatch):
    actor = Principal(request_id(), request_id())
    project, media = request_id(), 'vfa1_' + request_id()
    client = StudioArtifactClient('http://localhost', 'test')
    opener = Mock()
    monkeypatch.setattr(client, '_build_opener', lambda: opener)

    def reply(req, timeout):
        assert req.full_url == 'http://localhost/mcp' and req.get_method() == 'POST'
        headers = {k.lower(): v for k, v in req.header_items()}
        assert headers['authorization'] == 'Bearer test'
        assert headers['x-user-id'] == actor.user_id and headers['x-organization-id'] == actor.organization_id
        assert headers['x-project-id'] == project and headers['x-request-id']
        assert headers['accept-encoding'] == 'identity'
        rpc = json.loads(req.data)
        assert rpc['method'] == 'tools/call' and rpc['jsonrpc'] == '2.0'
        assert rpc['params'] == dict(name='artifact.budget', arguments=dict(
            tool='artifact.lookup', arguments=dict(project_id=project, artifact_id=media)))
        basis = dict(operation='lookup', count=1, size_bytes=12, mime='image/png')
        quote = dict(tool='artifact.lookup', status='free', items=[], points=None, reason=None, basis=basis)
        result = dict(isError=False, structuredContent=quote)
        envelope = dict(jsonrpc='2.0', id=rpc['id'], result=result)
        mutate(envelope, result, quote, basis)
        return response(json.dumps(envelope).encode(), 'application/json')

    opener.open.side_effect = reply
    mutate = lambda *args: None
    assert client.quote_metadata(actor, project, media) == dict(size=12, mime='image/png')
    assert opener.open.call_count == 1
    for mutate, expected in [
        (lambda e, r, q, b: e.update(id='stale'), 'ARTIFACT_UNAVAILABLE'),
        (lambda e, r, q, b: e.update(error={}), 'ARTIFACT_UNAVAILABLE'),
        (lambda e, r, q, b: r.pop('isError'), 'ARTIFACT_UNAVAILABLE'),
        (lambda e, r, q, b: q.update(tool='artifact.read'), 'ARTIFACT_UNAVAILABLE'),
        (lambda e, r, q, b: q.update(status='unknown'), 'ARTIFACT_UNAVAILABLE'),
        (lambda e, r, q, b: b.pop('mime'), 'ARTIFACT_UNAVAILABLE'),
        (lambda e, r, q, b: b.update(mime='text/html'), 'ARTIFACT_UNAVAILABLE'),
        (lambda e, r, q, b: b.update(size_bytes=True), 'ARTIFACT_UNAVAILABLE'),
        (lambda e, r, q, b: b.update(size_bytes=(256 << 20) + 1), 'ARTIFACT_UNAVAILABLE'),
        (lambda e, r, q, b: r.update(isError=True, structuredContent=dict(code='NOT_FOUND')), 'ARTIFACT_NOT_FOUND'),
        (lambda e, r, q, b: r.update(isError=True, structuredContent=dict(code='PERMISSION_DENIED')), 'FORBIDDEN'),
    ]:
        opener.reset_mock()
        with pytest.raises(Error, match=expected):
            client.quote_metadata(actor, project, media)
        assert opener.open.call_count == 1


def test_fixed_media_rechecks_scope_and_bytes(monkeypatch):
    actor = Principal(request_id(), request_id())
    project = request_id()
    client = StudioArtifactClient('http://localhost', 'test')
    opener = Mock()
    monkeypatch.setattr(client, '_build_opener', lambda: opener)
    content = b'sample'
    version = dict(organization_id=actor.organization_id, source=dict(project_id=project),
                   artifact_id=request_id(), store_id=request_id(), version_id=request_id(),
                   mime='image/png', size=len(content), sha256=hashlib.sha256(content).hexdigest())
    media = 'vfa1_' + version['version_id']

    def read(metadata, result):
        opener.open.side_effect = [response(json.dumps(metadata).encode(), 'application/json'), result]
        return client.read_artifact(actor, project, media)

    assert read(version, response(content))['data'] == content
    resolve, download = [c.args[0] for c in opener.open.call_args_list]
    assert json.loads(resolve.data) == dict(project_id=project, artifact_id=media)
    assert resolve.full_url.endswith('/media/resolve')
    assert download.full_url.endswith('/media/' + media + '/content')
    assert download.headers['X-project-id'] == project
    assert download.headers['X-request-id'] != resolve.headers['X-request-id']
    for patch in (dict(version_id=request_id()), dict(source={}), dict(organization_id=request_id()),
                  dict(size=True), dict(size=1 << 30), dict(mime='text/html'), dict(store_id='bad')):
        with pytest.raises(Error):
            read({**version, **patch}, AssertionError('unexpected download'))
    encoded = response(content)
    encoded.headers['Content-Encoding'] = 'gzip'
    for bad in (response(b'Sample'), response(content + b'x'), response(content, 'video/mp4'), encoded):
        with pytest.raises(Error):
            read(version, bad)
    with pytest.raises(Error, match='FORBIDDEN'):
        read(version, urllib.error.HTTPError(download.full_url, 403, 'revoked', {}, None))


@pytest.mark.parametrize('lost', ['commit', 'put', 'before_put'])
def test_original_key_survives_lost_commit_and_restart(monkeypatch, request, lost):
    directory = TemporaryDirectory()
    request.addfinalizer(directory.cleanup)
    path = Path(directory.name) / 'index.sqlite'
    actor = Principal(request_id(), request_id())
    args = dict(principal=actor, project_id=request_id(), data=b'image', mime_type='image/png',
                filename='out_9_00001_' + 'x' * 130 + 'a.png', task_id=request_id(), node_id='9')
    writes, originals, puts = [], {}, []

    def handle(req, timeout):
        if req.full_url.endswith('/generation-originals'):
            body = json.loads(req.data)
            writes.append(body)
            slot = body['output_id']
            if slot not in originals:
                originals[slot] = dict(upload_id=request_id(), artifact_id=request_id(),
                                       version_id=request_id(), state='prepared')
            result = originals[slot]
        elif req.get_method() == 'PUT':
            if lost == 'before_put' and len(writes) <= 2:
                raise ConnectionResetError()
            puts.append(req.data)
            if lost == 'put' and len(writes) == 1:
                raise ConnectionResetError()
            result = {}
        else:
            entry = originals[writes[-1]['output_id']]
            if not puts:
                body = io.BytesIO(b'{"code":"CONTENT_NOT_READY"}')
                raise urllib.error.HTTPError(req.full_url, 409, 'not ready', {}, body)
            entry['state'] = 'committed'
            if len(writes) <= 2:
                raise ConnectionResetError()
            result = dict(writes[-1]['upload'], organization_id=actor.organization_id, store_id=store,
                          artifact_id=entry['artifact_id'], version_id=entry['version_id'])
        return response(json.dumps(result).encode(), 'application/json')

    store = request_id()
    monkeypatch.setattr(StudioArtifactClient, '_build_opener', lambda self: Mock(open=handle))

    def publish(**updates):
        client = StudioArtifactClient('http://localhost', 'test', db_path=path)
        return client.upload_artifact(**{**args, **updates})

    with pytest.raises(Error, match='ARTIFACT_UPLOAD_FAILED'):
        publish()
    first = publish()
    assert publish() == first
    assert first['media_id'] == 'vfa1_' + first['version_id']
    assert len(writes) == 4 and all(w == writes[0] for w in writes)
    with pytest.raises(Error, match='ARTIFACT_OUTPUT_CONFLICT'):
        publish(data=b'changed')
    assert len(writes) == 4 and puts == [args['data']]
    second = publish(filename=args['filename'][:-5] + 'b.png')
    third = publish(node_id='10')
    assert len({v['media_id'] for v in (first, second, third)}) == 3
    assert len(puts) == len(originals) == 3



@pytest.mark.parametrize('entry', [
    {'source_content_ref': {'store_id': request_id()}}, {'artifactId': request_id()},
    {'imageBase64': 'payload'}, {'chunk_data': [1, 2]}, 'data:image/png;base64,AAAA',
    'https://example.invalid/image', 'file:///input.png', 'relative/path/photo.JPG',
    'iVBORw0KGgoAAAANSUhEUgAA', json.dumps({'nested': [{'localPath': 'input.png'}]}),
    list(range(100)), {'maskUrl': 'hidden'},
])
def test_nested_transport_rejected(entry):
    with pytest.raises(Error):
        validate_media_transport({'nodes': [{'widgets_values': ['a prompt', entry]}]})


def test_legacy_receipt_does_not_leak_into_mcp():
    from app.server import public_media_result
    with pytest.raises(Error):
        public_media_result({'result': [{'artifact_id': request_id(), 'version_id': request_id()}]})
