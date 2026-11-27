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

tests = [
    ('ALERTAS', 'wazuh-alerts-*', '@timestamp'),
    (
        'VULNERABILIDADES',
        'wazuh-states-vulnerabilities-*',
        'vulnerability.detected_at',
    ),
]

sort_variants = [
    ('SIN ORDEN', None),
    ('SOLO FECHA', 'date'),
    ('FECHA + SHARD DOC', 'shard'),
]

for label, pattern, date_field in tests:
    for variant, sort_type in sort_variants:
        print('\n===', label, '-', variant, '===')
        pit_id = None

        try:
            opened = session.post(
                base_url + '/' + pattern + '/_search/point_in_time',
                params={'keep_alive': '2m'},
                timeout=20,
            )
            opened.raise_for_status()
            pit_id = opened.json().get('pit_id')

            body = {
                'size': 3,
                'pit': {'id': pit_id, 'keep_alive': '1m'},
                'query': {'match_all': {}},
            }

            if sort_type == 'date':
                body['sort'] = [{date_field: 'desc'}]
            elif sort_type == 'shard':
                body['sort'] = [
                    {date_field: 'desc'},
                    {'_shard_doc': 'asc'},
                ]

            response = session.post(
                base_url + '/_search',
                json=body,
                timeout=20,
            )
            print('HTTP:', response.status_code)

            if response.ok:
                hits = response.json().get('hits', {}).get('hits', [])
                print('Documentos:', len(hits))
                if hits:
                    print('Cursor:', hits[-1].get('sort'))
            else:
                try:
                    error = response.json().get('error', {})
                    print('Error:', str(error)[:1200])
                except ValueError:
                    print('Error no JSON:', response.text[:500])

        except (requests.RequestException, ValueError, TypeError) as error:
            print('Excepción:', type(error).__name__)

        finally:
            if pit_id:
                try:
                    closed = session.delete(
                        base_url + '/_search/point_in_time',
                        json={'pit_id': [pit_id]},
                        timeout=15,
                    )
                    print('Cierre PIT:', closed.status_code)
                except requests.RequestException:
                    print('Error al cerrar PIT.')
