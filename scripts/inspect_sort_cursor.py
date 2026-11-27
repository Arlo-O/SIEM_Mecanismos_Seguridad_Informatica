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
    (
        'ALERTAS',
        'wazuh-alerts-*',
        [
            {'@timestamp': 'desc'},
            {'id': 'asc'},
        ],
        ['id', '@timestamp', 'timestamp'],
    ),
    (
        'VULNERABILIDADES',
        'wazuh-states-vulnerabilities-*',
        [
            {'vulnerability.detected_at': 'desc'},
            {'vulnerability.id': 'asc'},
            {'agent.id': 'asc'},
            {'package.name': 'asc'},
            {'package.version': 'asc'},
        ],
        [],
    ),
]

for label, pattern, sort, fields in tests:
    print('\n===', label, '===')

    try:
        response = session.post(
            config['WAZUH_INDEXER_URL'] + '/' + pattern + '/_search',
            json={
                'size': 10,
                'sort': sort,
                'query': {'match_all': {}},
            },
            timeout=20,
        )
        print('HTTP:', response.status_code)
        response.raise_for_status()

        hits = response.json().get('hits', {}).get('hits', [])
        cursors = []

        for hit in hits:
            source = hit.get('_source', {})
            cursors.append(tuple(hit.get('sort', [])))

            print('_id:', hit.get('_id'))
            print('sort:', hit.get('sort'))

            if label == 'ALERTAS':
                print('source.id:', source.get('id'))
                print('@timestamp:', source.get('@timestamp'))
                print('timestamp:', source.get('timestamp'))

        print('Documentos:', len(hits))
        print('Cursores únicos:', len(set(cursors)))
        print('Sin colisiones:', len(cursors) == len(set(cursors)))

    except (requests.RequestException, ValueError, TypeError):
        print('Error durante la inspección.')

print('\n=== DISPONIBILIDAD PIT ===')
try:
    response = session.post(
        config['WAZUH_INDEXER_URL']
        + '/wazuh-alerts-*/_search/point_in_time?keep_alive=1m',
        timeout=20,
    )
    print('HTTP:', response.status_code)

    if response.ok:
        data = response.json()
        print('PIT creado:', bool(data.get('pit_id')))
        if data.get('pit_id'):
            pit_id = data['pit_id']
            close_response = session.delete(
                config['WAZUH_INDEXER_URL'] + '/_search/point_in_time',
                json={'pit_id': [pit_id]},
                timeout=15,
            )
            print('Cierre PIT HTTP:', close_response.status_code)
    else:
        print('PIT no confirmado; no se modifica ninguna configuración.')

except (requests.RequestException, ValueError, TypeError):
    print('No fue posible comprobar PIT.')
