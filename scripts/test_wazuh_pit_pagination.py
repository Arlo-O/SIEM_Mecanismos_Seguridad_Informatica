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

tests = [
    ('ALERTAS', 'wazuh-alerts-*', '@timestamp'),
    (
        'VULNERABILIDADES',
        'wazuh-states-vulnerabilities-*',
        'vulnerability.detected_at',
    ),
]

base_url = config['WAZUH_INDEXER_URL']

for label, pattern, date_field in tests:
    print('\n=== PIT:', label, '===')
    pit_id = None

    try:
        open_response = session.post(
            base_url + '/' + pattern + '/_search/point_in_time',
            params={'keep_alive': '2m'},
            timeout=20,
        )
        print('Apertura HTTP:', open_response.status_code)
        open_response.raise_for_status()
        pit_id = open_response.json().get('pit_id')

        if not pit_id:
            print('No se recibió PIT ID.')
            continue

        search_after = None
        all_ids = []

        for page in (1, 2):
            body = {
                'size': 3,
                'pit': {
                    'id': pit_id,
                    'keep_alive': '2m',
                },
                'sort': [
                    {date_field: 'desc'},
                    {'_shard_doc': 'asc'},
                ],
                'query': {'match_all': {}},
            }

            if search_after is not None:
                body['search_after'] = search_after

            response = session.post(
                base_url + '/_search',
                json=body,
                timeout=20,
            )
            print('Página:', page, 'HTTP:', response.status_code)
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
                break

        print('IDs únicos:', len(set(all_ids)))
        print('Sin duplicados:', len(all_ids) == len(set(all_ids)))

    except (requests.RequestException, ValueError, TypeError) as error:
        print('Error:', type(error).__name__)

    finally:
        if pit_id:
            try:
                close_response = session.delete(
                    base_url + '/_search/point_in_time',
                    json={'pit_id': [pit_id]},
                    timeout=15,
                )
                print('Cierre PIT HTTP:', close_response.status_code)
            except requests.RequestException:
                print('No se pudo confirmar el cierre del PIT.')
