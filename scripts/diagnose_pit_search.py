import requests
from pathlib import Path

config = {}
for line in Path('.env').read_text().splitlines():
    line = line.strip()
    if line and not line.startswith('#') and '=' in line:
        key, value = line.split('=', 1)
        config[key] = value

session = requests.Session()
session.verify = config['WAZUH_INDEXER_CA_BUNDLE']
session.auth = (
    config['WAZUH_INDEXER_USER'],
    config['WAZUH_INDEXER_PASSWORD'],
)

base_url = config['WAZUH_INDEXER_URL']

for label, pattern in [
    ('ALERTAS', 'wazuh-alerts-*'),
    ('VULNERABILIDADES', 'wazuh-states-vulnerabilities-*'),
]:
    print('\n===', label, '===')
    pit_id = None

    try:
        opened = session.post(
            base_url + '/' + pattern + '/_search/point_in_time',
            params={'keep_alive': '2m'},
            timeout=20,
        )
        print('Apertura HTTP:', opened.status_code)
        opened.raise_for_status()
        pit_id = opened.json().get('pit_id')

        response = session.post(
            base_url + '/_search',
            json={
                'size': 1,
                'pit': {
                    'id': pit_id,
                    'keep_alive': '1m',
                },
                'query': {'match_all': {}},
            },
            timeout=20,
        )

        print('Búsqueda mínima HTTP:', response.status_code)

        if response.ok:
            hits = response.json().get('hits', {}).get('hits', [])
            print('Documentos:', len(hits))
        else:
            try:
                error = response.json().get('error', {})
                if isinstance(error, dict):
                    print('Tipo:', error.get('type'))
                    print('Razón:', error.get('reason'))
                    root = error.get('root_cause', [])
                    for item in root[:3]:
                        print('Causa:', item.get('type'), item.get('reason'))
                else:
                    print('Error:', str(error)[:1000])
            except ValueError:
                print('Respuesta no JSON:', response.text[:1000])

    except (requests.RequestException, ValueError, TypeError) as error:
        print('Error:', type(error).__name__)

    finally:
        if pit_id:
            try:
                closed = session.delete(
                    base_url + '/_search/point_in_time',
                    json={'pit_id': [pit_id]},
                    timeout=15,
                )
                print('Cierre PIT HTTP:', closed.status_code)
            except requests.RequestException:
                print('No se pudo confirmar el cierre del PIT.')
