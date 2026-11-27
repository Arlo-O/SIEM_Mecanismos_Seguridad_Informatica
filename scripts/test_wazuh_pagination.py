import requests
from pathlib import Path

config = {}
for line in Path('.env').read_text().splitlines():
    line = line.strip()
    if line and not line.startswith('#') and '=' in line:
        key, value = line.split('=', 1)
        config[key] = value

api = requests.Session()
api.verify = config['WAZUH_SERVER_CA_BUNDLE']

indexer = requests.Session()
indexer.verify = config['WAZUH_INDEXER_CA_BUNDLE']
indexer.auth = (
    config['WAZUH_INDEXER_USER'],
    config['WAZUH_INDEXER_PASSWORD'],
)

def authenticate():
    response = api.post(
        config['WAZUH_SERVER_URL'] + '/security/user/authenticate',
        auth=(config['WAZUH_SERVER_USER'], config['WAZUH_SERVER_PASSWORD']),
        timeout=10,
    )
    response.raise_for_status()
    api.headers.update({
        'Authorization': 'Bearer ' + response.json()['data']['token']
    })

def test_sca():
    print('\n=== PAGINACION SCA ===')
    authenticate()

    agent_id = '001'
    policy_id = 'cis_win11_enterprise'
    all_ids = []

    for offset in (0, 2):
        response = api.get(
            config['WAZUH_SERVER_URL'] + '/sca/' + agent_id
            + '/checks/' + policy_id,
            params={'limit': 2, 'offset': offset},
            timeout=20,
        )
        print('Offset:', offset, 'HTTP:', response.status_code)
        response.raise_for_status()

        data = response.json().get('data', {})
        checks = data.get('affected_items', [])
        ids = [item.get('id') for item in checks]
        all_ids.extend(ids)

        print('IDs:', ids)
        print('Total reportado:', data.get('total_affected_items'))

    print('IDs distintos:', len(set(all_ids)))
    print('Sin duplicados entre páginas:', len(all_ids) == len(set(all_ids)))

def test_indexer(label, pattern, sort_fields):
    print('\n=== PAGINACION INDEXER:', label, '===')

    url = config['WAZUH_INDEXER_URL'] + '/' + pattern + '/_search'
    search_after = None
    all_ids = []

    for page in (1, 2):
        body = {
            'size': 3,
            'sort': sort_fields,
            'query': {'match_all': {}},
        }
        if search_after is not None:
            body['search_after'] = search_after

        response = indexer.post(url, json=body, timeout=20)
        print('Pagina:', page, 'HTTP:', response.status_code)
        response.raise_for_status()

        hits = response.json().get('hits', {}).get('hits', [])
        ids = [hit.get('_id') for hit in hits]
        all_ids.extend(ids)

        print('Documentos:', len(hits))
        print('IDs:', ids)
        if hits:
            search_after = hits[-1].get('sort')
            print('Cursor:', search_after)
        else:
            print('Sin resultados.')
            break

    print('IDs distintos:', len(set(all_ids)))
    print('Sin duplicados entre páginas:', len(all_ids) == len(set(all_ids)))

try:
    test_sca()

    test_indexer(
        'ALERTAS',
        'wazuh-alerts-*',
        [{'@timestamp': 'desc'}, {'id': 'asc'}],
    )

    test_indexer(
        'VULNERABILIDADES',
        'wazuh-states-vulnerabilities-*',
        [
            {'vulnerability.detected_at': 'desc'},
            {'vulnerability.id': 'asc'},
            {'agent.id': 'asc'},
            {'package.name': 'asc'},
            {'package.version': 'asc'},
        ],
    )

except requests.HTTPError as error:
    print('Error HTTP:', error.response.status_code)
    print('No se imprime el cuerpo de respuesta para evitar exponer datos.')
except (requests.RequestException, ValueError, KeyError, TypeError) as error:
    print('Error:', type(error).__name__)
