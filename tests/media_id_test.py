import hashlib
import io
import json
import urllib.error
from unittest.mock import Mock

import pytest

from app.api_compiler import validate_and_resolve_invocation_inputs
from app.artifact_bridge import StudioArtifactClient
from app.protocol import Error, request_id
from app.task_store import Principal


@pytest.mark.parametrize('kind', ['artifact_image', 'artifact_mask', 'artifact_video'])
def test_fixed_binding(kind):
    spec = dict(seed_policy='fixed', exposed_inputs=[
        dict(name='input', param_type=kind, node_id='1', input_key='file', max_pixels=64)])
    media = 'vfa1_' + request_id()
    resolve = validate_and_resolve_invocation_inputs
    assert resolve(spec, {}, {'input': media})['media_bindings'][0]['artifact_id'] == media
    for bad in (media + ' ', media.upper(), media[:19] + '4' + media[20:], {'artifact_id': media}):
        with pytest.raises(Error):
            resolve(spec, {}, {'input': bad})


def response(data, mime='image/png'):
    resp = io.BytesIO(data)
    resp.status = 200
    resp.headers = {'Content-Type': mime}
    return resp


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
