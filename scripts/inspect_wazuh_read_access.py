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

print('=== API: AGENTES ===')
try:
    response = api.post(
        config['WAZUH_SERVER_URL'] + '/security/user/authenticate',
        auth=(config['WAZUH_SERVER_USER'], config['WAZUH_SERVER_PASSWORD']),
        timeout=10,
    )
    response.raise_for_status()
    token = response.json()['data']['token']
    api.headers.update({'Authorization': 'Bearer ' + token})

    response = api.get(
        config['WAZUH_SERVER_URL'] + '/agents',
        params={'limit': 10},
        timeout=15,
    )
    print('HTTP:', response.status_code)
    if response.ok:
        data = response.json().get('data', {})
        print('Agentes encontrados:', data.get('total_affected_items', 'No informado'))
    else:
        print('Consulta no autorizada o fallida.')
except (requests.RequestException, KeyError, ValueError) as error:
    print('Error:', type(error).__name__)

for pattern, label in [
    ('wazuh-alerts-*', 'ALERTAS'),
    ('wazuh-states-vulnerabilities-*', 'VULNERABILIDADES'),
]:
    print('=== INDEXER:', label, '===')
    try:
        response = indexer.post(
            config['WAZUH_INDEXER_URL'] + '/' + pattern + '/_search',
            json={'size': 1, 'track_total_hits': True, '_source': False},
            timeout=20,
        )
        print('HTTP:', response.status_code)
        if response.ok:
            total = response.json().get('hits', {}).get('total', 0)
            if isinstance(total, dict):
                total = total.get('value', 0)
            print('Documentos encontrados:', total)
        else:
            print('Consulta no autorizada, índice inexistente o error de consulta.')
    except requests.RequestException as error:
        print('Error:', type(error).__name__)
