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

def show_sample(pattern, label):
    print('\n===', label, '===')
    try:
        response = indexer.post(
            config['WAZUH_INDEXER_URL'] + '/' + pattern + '/_search',
            json={'size': 1, 'query': {'match_all': {}}},
            timeout=20,
        )
        print('HTTP:', response.status_code)
        if not response.ok:
            return

        hits = response.json().get('hits', {}).get('hits', [])
        print('Muestra disponible:', bool(hits))
        if not hits:
            return

        source = hits[0].get('_source', {})
        print('Campos principales:', sorted(source.keys()))

        if label == 'ALERTAS':
            rule = source.get('rule') or {}
            agent = source.get('agent') or {}
            print('Timestamp:', source.get('timestamp'))
            print('Rule ID:', rule.get('id'))
            print('Rule level:', rule.get('level'))
            print('Agent ID:', agent.get('id'))
            print('Agent name:', agent.get('name'))
        else:
            vulnerability = source.get('vulnerability') or {}
            package = source.get('package') or {}
            agent = source.get('agent') or {}
            print('Vulnerability fields:', sorted(vulnerability.keys()))
            print('Package fields:', sorted(package.keys()))
            print('Agent ID:', agent.get('id'))
            print('Agent name:', agent.get('name'))
    except (requests.RequestException, ValueError, TypeError) as error:
        print('Error:', type(error).__name__)

print('=== AUTENTICACION API ===')
try:
    response = api.post(
        config['WAZUH_SERVER_URL'] + '/security/user/authenticate',
        auth=(config['WAZUH_SERVER_USER'], config['WAZUH_SERVER_PASSWORD']),
        timeout=10,
    )
    response.raise_for_status()
    api.headers.update({
        'Authorization': 'Bearer ' + response.json()['data']['token']
    })

    print('HTTP: 200')
    response = api.get(
        config['WAZUH_SERVER_URL'] + '/agents',
        params={'limit': 100},
        timeout=15,
    )
    response.raise_for_status()
    agents = response.json().get('data', {}).get('affected_items', [])
    print('Agentes:', len(agents))

    for agent in agents:
        agent_id = agent.get('id')
        print('\n=== SCA AGENTE', agent_id, '===')
        try:
            sca = api.get(
                config['WAZUH_SERVER_URL'] + '/sca/' + str(agent_id),
                timeout=20,
            )
            print('HTTP:', sca.status_code)
            if sca.ok:
                data = sca.json().get('data', {})
                items = data.get('affected_items', [])
                print('Politicas encontradas:', data.get('total_affected_items', len(items)))
                if items:
                    print('Campos de politica:', sorted(items[0].keys()))
        except (requests.RequestException, ValueError, TypeError) as error:
            print('Error:', type(error).__name__)
except (requests.RequestException, KeyError, ValueError) as error:
    print('Error de API:', type(error).__name__)

show_sample('wazuh-alerts-*', 'ALERTAS')
show_sample('wazuh-states-vulnerabilities-*', 'VULNERABILIDADES')
