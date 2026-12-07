"""Small GitHub REST client: bounded reads, no credential output or unsafe redirects."""
import base64
import json
import os
import re
from urllib.error import HTTPError
from urllib.request import Request, urlopen, build_opener, HTTPRedirectHandler


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class GitHub:
    def __init__(self, repository=None, token=None):
        self.repository = repository or os.environ['GITHUB_REPOSITORY']
        self.token = token or os.environ['GITHUB_TOKEN']
        if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', self.repository):
            raise ValueError('Repositorio invalido.')

    def request(self, method, path, data=None):
        if path.startswith('/') or '..' in path or '://' in path:
            raise ValueError('Ruta API invalida.')
        request = Request('https://api.github.com/repos/' + self.repository + '/' + path,
                          data=json.dumps(data).encode() if data is not None else None, method=method,
                          headers={'Authorization': 'Bearer ' + self.token, 'Accept': 'application/vnd.github+json',
                                   'Content-Type': 'application/json', 'X-GitHub-Api-Version': '2022-11-28'})
        with build_opener(NoRedirect()).open(request, timeout=30) as response:
            content = response.read(8 * 1024 * 1024 + 1)
            if len(content) > 8 * 1024 * 1024:
                raise ValueError('Respuesta API excesiva.')
            return json.loads(content) if content else None

    def pages(self, path, key=None):
        output = []
        for page in range(1, 51):
            data = self.request('GET', path + ('&' if '?' in path else '?') + f'per_page=100&page={page}')
            batch = data[key] if key else data
            output.extend(batch)
            if len(batch) < 100:
                return output
        raise ValueError('Paginacion incompleta.')

    def file(self, path, ref):
        from urllib.parse import quote
        data = self.request('GET', f'contents/{quote(path, safe="/")}?ref={quote(ref, safe="")}')
        if data.get('type') != 'file' or data.get('encoding') != 'base64':
            raise ValueError('Contenido GitHub invalido.')
        return base64.b64decode(data['content'], validate=False)

    def artifact(self, identifier):
        # GitHub redirects downloads. Never forward Authorization to the signed storage URL.
        path = f'actions/artifacts/{int(identifier)}/zip'
        try:
            self.request('GET', path)
        except HTTPError as error:
            if error.code != 302:
                raise
            location = error.headers.get('Location', '')
            error.close()
        else:
            raise ValueError('Descarga sin redireccion esperada.')
        from urllib.parse import urlsplit
        target = urlsplit(location)
        if target.scheme != 'https' or target.username or target.password:
            raise ValueError('Destino de artefacto inseguro.')
        with urlopen(Request(location), timeout=60) as response:
            content = response.read(10 * 1024 * 1024 + 1)
        if len(content) > 10 * 1024 * 1024:
            raise ValueError('Artefacto demasiado grande.')
        return content
