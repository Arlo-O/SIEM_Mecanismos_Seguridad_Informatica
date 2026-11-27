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

indexes = {
    'ALERTAS': (
        'wazuh-alerts-*',
        ['@timestamp', 'timestamp', 'id', 'agent.id', 'rule.id']
    ),
    'VULNERABILIDADES': (
        'wazuh-states-vulnerabilities-*',
        [
            'agent.id',
            'vulnerability.id',
            'vulnerability.detected_at',
            'vulnerability.score.base',
            'vulnerability.under_evaluation',
            'package.name'
        ]
    ),
}

for label, (pattern, fields) in indexes.items():
    print('\n===', label, '===')
    try:
        response = session.get(
            config['WAZUH_INDEXER_URL'] + '/' + pattern + '/_mapping',
            timeout=20,
        )
        print('HTTP:', response.status_code)
        response.raise_for_status()
        mappings = response.json()

        for index_name, index_data in mappings.items():
            properties = (
                index_data.get('mappings', {})
                .get('properties', {})
            )
            print('Indice:', index_name)

            for field in fields:
                current = properties
                field_type = 'NO ENCONTRADO'

                for part in field.split('.'):
                    if part not in current:
                        break
                    definition = current[part]
                    field_type = definition.get('type', 'objeto')
                    current = definition.get('properties', {})
                else:
                    pass

                print(' ', field, '->', field_type)

    except (requests.RequestException, ValueError, TypeError):
        print('No fue posible inspeccionar el mapping.')
